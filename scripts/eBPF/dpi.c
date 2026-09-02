#include "common.h"

#define HTTP_PORT_DEFAULT 80
#define MAX_SCAN 192
#define SIG_LEN  24
#define NUM_SIGS 3
#define SCAN_BUF_SIZE (MAX_SCAN + SIG_LEN) // 216 bytes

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

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8[SCAN_BUF_SIZE]);
} dpi_scan_buf SEC(".maps");

static __always_inline void bump(void *map, __u32 idx) {
    __u64 *v = bpf_map_lookup_elem(map, &idx);
    if (v) __sync_fetch_and_add(v, 1);
}

struct match_ctx {
    __u8 *buf;   // local (non-packet) buffer, already bounds-checked once
    __u8 *sig;
    __u32 sig_len; 
    int   found;
};


static long scan_cb(__u32 index, void *ctx) {
    struct match_ctx *m = ctx;

    if (index > MAX_SCAN)
        return 1;

    __u8 *cur = m->buf + index;

    __u64 diff = 0;
    #pragma clang loop unroll(full)
    for (int i = 0; i < SIG_LEN; i++) {
        __u8 expected = (i < (int)m->sig_len) ? m->sig[i] : cur[i];
        diff |= (__u64)(cur[i] ^ expected);
    }

    if (diff == 0) {
        m->found = 1;
        return 1; // non-zero return stops bpf_loop early
    }
    return 0; // continue
}


static __noinline int match_one_signature(__u8 *buf, __u32 buf_len, __u32 sig_idx) {
    __u8 *sig = bpf_map_lookup_elem(&signatures, &sig_idx);
    __u32 *len_ptr = bpf_map_lookup_elem(&sig_lens, &sig_idx);

    if (!sig || !len_ptr) return 0;
    __u32 len = *len_ptr;
    if (len == 0 || len > SIG_LEN) return 0;
    if (buf_len < len) return 0;

    struct match_ctx mctx = { .buf = buf, .sig = sig, .sig_len = len, .found = 0 };
    // Fenêtre glissante bornée par la longueur RÉELLE de la signature (et
    // non plus par SIG_LEN), pour que la dernière position testée soit
    // toujours valide même quand len < SIG_LEN.
    __u32 nr_loops = buf_len - len + 1;
    bpf_loop(nr_loops, scan_cb, &mctx, 0);
    return mctx.found;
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

    if (!peer_filter_pass(iph)) return XDP_PASS;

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

    __u32 avail = (__u32)((long)data_end - (long)payload);
    if (avail > SCAN_BUF_SIZE) avail = SCAN_BUF_SIZE;

    asm volatile("" : "+r"(avail));

    // Copy the scan window into a NON-stack buffer (PERCPU_ARRAY map, see
    // dpi_scan_buf above) via a single helper call. bpf_xdp_load_bytes()
    // does its own bounds checking in the kernel, so the verifier just
    // sees one call, not N unrolled packet reads. Requires kernel >= 5.10.
    __u32 buf_key = 0;
    __u8 *buf = bpf_map_lookup_elem(&dpi_scan_buf, &buf_key);
    if (!buf) {
        bump(&dpi_stats, 0);
        return XDP_PASS;
    }
    __u32 pkt_off = (__u32)((long)payload - (long)data);

    if (avail == 0) {
        bump(&dpi_stats, 0);
        return XDP_PASS;
    }

    if (bpf_xdp_load_bytes(ctx, pkt_off, buf, avail) < 0) {
        bump(&dpi_stats, 0);
        return XDP_PASS;
    }

    for (__u32 i = 0; i < NUM_SIGS; i++) {
        if (match_one_signature(buf, avail, i)) {
            bump(&detections, i);
            bump(&dpi_stats, 1);
            return XDP_DROP;
        }
    }

    bump(&dpi_stats, 0);
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";