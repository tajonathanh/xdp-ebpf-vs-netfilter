// combined.c
//
// Combine les trois fonctions XDP du projet :
//
//   Firewall
//        ↓
//   DPI
//        ↓
//   Rate Limiter
//
// Ce programme est utilisé uniquement pour les essais
// où les trois mécanismes sont actifs simultanément.

#include "common.h"

#define CFG_ALLOW_ICMP    0
#define CFG_PROTECT_HTTP  1

#define MAX_PORTS         16

#define HTTP_PORT_DEFAULT 80
#define MAX_SCAN          192
#define SIG_LEN           20
#define NUM_SIGS          3

/* ---------- Structures ---------- */

struct fw_bucket {
    __u64 tokens;
    __u64 last_refill_ns;
};

struct rl_bucket_state {
    __s64 tokens_bytes;
    __u64 last_refill_ns;
};

/* ---------- Firewall Maps ---------- */

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_PORTS);
    __type(key, __u16);
    __type(value, __u8);
} allowed_ports SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_PORTS);
    __type(key, __u16);
    __type(value, __u8);
} blocked_ports SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u32);
} fw_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct fw_bucket);
} http_bucket SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} fw_stats SEC(".maps");

/* ---------- DPI Maps ---------- */

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} http_port_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, NUM_SIGS);
    __type(key, __u32);
    __type(value, __u8[SIG_LEN]);
} signatures SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, NUM_SIGS);
    __type(key, __u32);
    __type(value, __u32);
} sig_lens SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, NUM_SIGS);
    __type(key, __u32);
    __type(value, __u64);
} detections SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} dpi_stats SEC(".maps");

/* ---------- Rate Limiter Maps ---------- */

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u64);
} rl_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct rl_bucket_state);
} rl_bucket SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u64);
} rl_stats SEC(".maps");

/* ---------- Helpers ---------- */

static __always_inline void bump_fw(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&fw_stats, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

static __always_inline void bump_dpi(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&dpi_stats, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

static __always_inline void bump_rl(__u32 idx, __u64 amount)
{
    __u64 *v = bpf_map_lookup_elem(&rl_stats, &idx);
    if (v)
        __sync_fetch_and_add(v, amount);
}

/* ----------------------------------------------------------- */
/*                    XDP Combined Program                      */
/* ----------------------------------------------------------- */

SEC("xdp")
int xdp_combined(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct hdr_cursor nh;
    nh.pos = data;

    struct ethhdr *eth;
    struct iphdr  *iph;
    struct tcphdr *tcp = NULL;
    struct udphdr *udp = NULL;

    int eth_type;
    int ip_proto;

    __u16 dst_port = 0;

    /* ------------------------------------------------------- */
    /*                 Ethernet / IPv4 Parsing                 */
    /* ------------------------------------------------------- */

    eth_type = parse_ethhdr(&nh, data_end, &eth);
    if (eth_type < 0)
        return XDP_PASS;

    if (bpf_ntohs(eth_type) != ETH_P_IP)
        return XDP_PASS;

    ip_proto = parse_iphdr(&nh, data_end, &iph);
    if (ip_proto < 0)
        return XDP_PASS;

    if (ip_proto == IPPROTO_TCP) {

        tcp = nh.pos;

        if ((void *)(tcp + 1) > data_end)
            return XDP_PASS;

        dst_port = bpf_ntohs(tcp->dest);

    } else if (ip_proto == IPPROTO_UDP) {

        udp = nh.pos;

        if ((void *)(udp + 1) > data_end)
            return XDP_PASS;

        dst_port = bpf_ntohs(udp->dest);
    }

    /* ======================================================= */
    /*                     FIREWALL MODULE                     */
    /* ======================================================= */

    bump_fw(0);

    /* Autorisation ICMP */

    if (ip_proto == IPPROTO_ICMP) {

        __u32 key = CFG_ALLOW_ICMP;
        __u32 *allow = bpf_map_lookup_elem(&fw_config, &key);

        if (allow && *allow)
            return XDP_PASS;

        bump_fw(2);
        return XDP_DROP;
    }

    /* Ports bloqués */

    if (ip_proto == IPPROTO_TCP || ip_proto == IPPROTO_UDP) {

        __u8 *blocked =
            bpf_map_lookup_elem(&blocked_ports, &dst_port);

        if (blocked) {

            bump_fw(2);
            return XDP_DROP;
        }

        /* Si une liste blanche existe,
           seuls ces ports sont acceptés */

        __u8 *allowed =
            bpf_map_lookup_elem(&allowed_ports, &dst_port);

        if (allowed_ports.max_entries > 0 && !allowed) {

            bump_fw(2);
            return XDP_DROP;
        }
    }

    /* Protection HTTP */

    if (ip_proto == IPPROTO_TCP &&
        dst_port == HTTP_PORT_DEFAULT) {

        __u32 key = CFG_PROTECT_HTTP;
        __u32 *enabled =
            bpf_map_lookup_elem(&fw_config, &key);

        if (enabled && *enabled) {

            __u32 bucket_key = 0;

            struct fw_bucket *bucket =
                bpf_map_lookup_elem(&http_bucket,
                                    &bucket_key);

            if (bucket) {

                __u64 now = bpf_ktime_get_ns();

                if (bucket->last_refill_ns == 0)
                    bucket->last_refill_ns = now;

                __u64 elapsed =
                    now - bucket->last_refill_ns;

                bucket->tokens +=
                    elapsed / 1000000000ULL;

                if (bucket->tokens > 20)
                    bucket->tokens = 20;

                bucket->last_refill_ns = now;

                if (bucket->tokens == 0) {

                    bump_fw(2);
                    return XDP_DROP;
                }

                bucket->tokens--;
            }
        }
    }

    bump_fw(1);

    /* ======================================================= */
    /*                       DPI MODULE                        */
    /* ======================================================= */

    bump_dpi(0);

    if (ip_proto == IPPROTO_TCP &&
        dst_port == HTTP_PORT_DEFAULT) {

        unsigned char *payload =
            (unsigned char *)(tcp + 1);

        if ((void *)payload >= data_end)
            return XDP_PASS;

        int payload_len =
            (void *)data_end - (void *)payload;

        if (payload_len > MAX_SCAN)
            payload_len = MAX_SCAN;

        #pragma unroll

        for (__u32 sig = 0; sig < NUM_SIGS; sig++) {

            __u32 *len =
                bpf_map_lookup_elem(&sig_lens, &sig);

            __u8 (*pattern)[SIG_LEN] =
                bpf_map_lookup_elem(&signatures, &sig);

            if (!len || !pattern)
                continue;

            if (*len == 0)
                continue;

            for (int i = 0;
                 i <= payload_len - *len;
                 i++) {

                bool match = true;

                #pragma unroll

                for (int j = 0;
                     j < SIG_LEN;
                     j++) {

                    if (j >= *len)
                        break;

                    if (payload[i + j] !=
                        (*pattern)[j]) {

                        match = false;
                        break;
                    }
                }

                if (match) {

                    __u64 *cnt =
                        bpf_map_lookup_elem(
                            &detections,
                            &sig);

                    if (cnt)
                        __sync_fetch_and_add(cnt, 1);

                    bump_dpi(1);

                    return XDP_DROP;
                }
            }
        }
    }
