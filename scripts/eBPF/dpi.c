#include "common.h"

#define HTTP_PORT_DEFAULT 80
#define MAX_SCAN 192   
#define SIG_LEN  20    
#define NUM_SIGS 3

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

static __always_inline void bump(void *map, __u32 idx) {
    __u64 *v = bpf_map_lookup_elem(map, &idx);
    if (v) __sync_fetch_and_add(v, 1);
}

/*
 * __noinline (real BPF-to-BPF call) instead of __always_inline:
 * this function is called 3 times (once per signature) from xdp_dpi().
 * If it were inlined, the verifier would have to re-analyze the full
 * nested loop below 3 times, tripling the number of branch states it
 * has to explore and pushing it straight into the "jumps too complex"
 * (-E2BIG) ceiling. Compiling it once and calling it keeps the
 * verifier's work bounded to a single analysis of the loop.
 */
static __noinline int match_one_signature(void *payload, void *data_end, __u32 sig_idx) {
    __u8 *sig = bpf_map_lookup_elem(&signatures, &sig_idx);
    __u32 *len_ptr = bpf_map_lookup_elem(&sig_lens, &sig_idx);
    if (!sig || !len_ptr || *len_ptr != SIG_LEN) return 0; // exige un padding exact

    #pragma clang loop unroll(disable)
    for (int offset = 0; offset < MAX_SCAN; offset++) {
        __u8 *cur = (__u8 *)payload + offset;
        if ((void *)(cur + SIG_LEN) > data_end) break;

        __u64 a0, a1, b0, b1;
        __u32 a2, b2;
        __builtin_memcpy(&a0, cur,      8);
        __builtin_memcpy(&a1, cur + 8,  8);
        __builtin_memcpy(&a2, cur + 16, 4);
        __builtin_memcpy(&b0, sig,      8);
        __builtin_memcpy(&b1, sig + 8,  8);
        __builtin_memcpy(&b2, sig + 16, 4);

        __u64 diff = (a0 ^ b0) | (a1 ^ b1) | (__u64)(a2 ^ b2);
        if (diff == 0) return 1;
    }
    return 0;
}

SEC("xdp")
int xdp_dpi(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;
    struct hdr_cursor nh = { .pos = data };
    struct ethhdr *eth;
    struct iphdr *iph;

    int eth_proto = parse_ethhdr(&nh, data_end, &eth);
    if (eth_proto < 0 || eth_proto != ETH_P_IP) return XDP_PASS;

    int ip_proto = parse_iphdr(&nh, data_end, &iph);
    if (ip_proto < 0 || ip_proto != IPPROTO_TCP) return XDP_PASS;

    struct tcphdr *tcph = nh.pos;
    if ((void *)tcph + sizeof(*tcph) > data_end) return XDP_PASS;

    __u32 pcfg_key = 0;
    __u32 *http_port = bpf_map_lookup_elem(&http_port_cfg, &pcfg_key);
    __u16 http_port_val = http_port ? (__u16)*http_port : HTTP_PORT_DEFAULT;

    if (bpf_ntohs(tcph->dest) != http_port_val && bpf_ntohs(tcph->source) != http_port_val) return XDP_PASS;

    int tcp_hdrlen = tcph->doff * 4;
    if (tcp_hdrlen < (int)sizeof(*tcph)) return XDP_PASS;

    __u8 *payload = (__u8 *)tcph + tcp_hdrlen;
    if ((void *)payload >= data_end) {
        bump(&dpi_stats, 0);
        return XDP_PASS; 
    }

    for (__u32 i = 0; i < NUM_SIGS; i++) {
        if (match_one_signature(payload, data_end, i)) {
            bump(&detections, i);
            bump(&dpi_stats, 1);
            return XDP_DROP;
        }
    }

    bump(&dpi_stats, 0);
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";