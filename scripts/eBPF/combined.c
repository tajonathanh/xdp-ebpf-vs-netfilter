// eBPF/combined.c
#include "common.h"

#define CFG_ALLOW_ICMP    0
#define CFG_PROTECT_HTTP  1
#define MAX_PORTS 16

#define HTTP_PORT_DEFAULT 80
#define MAX_SCAN 192   
#define SIG_LEN  20    
#define NUM_SIGS 3

struct fw_bucket {
    __u64 tokens;
    __u64 last_refill_ns;
};

struct rl_bucket_struct {
    __s64 tokens_bytes;
    __u64 last_refill_ns;
};

// ==========================================
// DECLARATION DES MAPS (SYNTAXE LIBBPF)
// ==========================================

// --- Maps Firewall ---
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
} config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct fw_bucket);
} http_conn_bkt SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

// --- Maps Rate Limiter ---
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
    __type(value, struct rl_bucket_struct);
} rl_bucket SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u64);
} rl_stats SEC(".maps");

// --- Maps DPI ---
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
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} dpi_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, NUM_SIGS);
    __type(key, __u32);
    __type(value, __u64);
} detections SEC(".maps");

// ==========================================
// FONCTIONS AUXILIAIRES DE STATISTIQUES
// ==========================================
static __always_inline void fw_bump(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v) __sync_fetch_and_add(v, 1);
}

static __always_inline void rl_bump(__u32 idx, __u64 val) {
    __u64 *v = bpf_map_lookup_elem(&rl_stats, &idx);
    if (v) __sync_fetch_and_add(v, val);
}

static __always_inline void dpi_bump(__u32 idx, __u64 val) {
    __u64 *v = bpf_map_lookup_elem(&dpi_stats, &idx);
    if (v) __sync_fetch_and_add(v, val);
}

static __always_inline void detection_bump(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&detections, &idx);
    if (v) __sync_fetch_and_add(v, 1);
}

// ==========================================
// SOUS-ROUTINES (FIREWALL, RL, DPI)
// ==========================================
static __always_inline int http_new_conn_allowed(void) {
    __u32 key = 0;
    struct fw_bucket *b = bpf_map_lookup_elem(&http_conn_bkt, &key);
    if (!b) return 1;

    __u64 now = bpf_ktime_get_ns();
    __u64 elapsed = now - b->last_refill_ns;
    __u64 refill = elapsed / 3000000000ULL;
    if (refill > 0) {
        b->tokens += refill;
        if (b->tokens > 10) b->tokens = 10;
        b->last_refill_ns = now;
    }
    if (b->tokens == 0) return 0;
    b->tokens -= 1;
    return 1;
}

static __always_inline int run_firewall(struct xdp_md *ctx, struct hdr_cursor *nh, void *data_end, int ip_proto) {
    struct hdr_cursor local_nh = *nh;
    struct iphdr *iph;

    if (parse_iphdr(&local_nh, data_end, &iph) < 0) return XDP_PASS;

    __u32 icmp_key = CFG_ALLOW_ICMP;
    __u32 http_key = CFG_PROTECT_HTTP;
    __u32 *allow_icmp = bpf_map_lookup_elem(&config, &icmp_key);
    __u32 *protect_http = bpf_map_lookup_elem(&config, &http_key);

    if (ip_proto == IPPROTO_ICMP) {
        if (allow_icmp && *allow_icmp == 1) { fw_bump(2); return XDP_PASS; }
        fw_bump(1); return XDP_DROP;
    }

    if (ip_proto == IPPROTO_TCP) {
        struct tcphdr *tcph = local_nh.pos;
        if ((void *)tcph + sizeof(*tcph) > data_end) return XDP_PASS;

        __u16 dport = bpf_ntohs(tcph->dest);
        __u16 sport = bpf_ntohs(tcph->source);

        if (dport == 22) { fw_bump(0); return XDP_PASS; }

        __u8 *blocked = bpf_map_lookup_elem(&blocked_ports, &dport);
        if (blocked) { fw_bump(1); return XDP_DROP; }

        __u8 *sport_allowed = bpf_map_lookup_elem(&allowed_ports, &sport);
        if (sport_allowed) { fw_bump(0); return XDP_PASS; }

        __u8 *dport_allowed = bpf_map_lookup_elem(&allowed_ports, &dport);
        if (dport_allowed) {
            if (dport == 80 && protect_http && *protect_http == 1 && tcph->syn && !tcph->ack) {
                if (!http_new_conn_allowed()) { fw_bump(3); return XDP_DROP; }
            }
            fw_bump(0); return XDP_PASS;
        }
        fw_bump(1); return XDP_DROP;
    }

    if (ip_proto == IPPROTO_UDP) {
        struct udphdr *udph = local_nh.pos;
        if ((void *)udph + sizeof(*udph) > data_end) return XDP_PASS;

        __u16 dport = bpf_ntohs(udph->dest);
        __u16 sport = bpf_ntohs(udph->source);

        __u8 *blocked = bpf_map_lookup_elem(&blocked_ports, &dport);
        if (blocked) { fw_bump(1); return XDP_DROP; }

        __u8 *sport_allowed = bpf_map_lookup_elem(&allowed_ports, &sport);
        if (sport_allowed) { fw_bump(0); return XDP_PASS; }

        __u8 *dport_allowed = bpf_map_lookup_elem(&allowed_ports, &dport);
        if (dport_allowed) { fw_bump(0); return XDP_PASS; }

        fw_bump(1); return XDP_DROP;
    }

    return XDP_PASS;
}

static __always_inline int run_rate_limiter(struct xdp_md *ctx, struct hdr_cursor *nh, void *data_end, int ip_proto) {
    struct hdr_cursor local_nh = *nh;
    struct iphdr *iph;
    __u64 pkt_len = (void *)(long)ctx->data_end - (void *)(long)ctx->data;

    if (parse_iphdr(&local_nh, data_end, &iph) < 0) return XDP_PASS;
    if (ip_proto != IPPROTO_TCP && ip_proto != IPPROTO_UDP) return XDP_PASS;

    __u16 dport = 0, sport = 0;
    if (ip_proto == IPPROTO_TCP) {
        struct tcphdr *tcph = local_nh.pos;
        if ((void *)tcph + sizeof(*tcph) > data_end) return XDP_PASS;
        dport = bpf_ntohs(tcph->dest);
        sport = bpf_ntohs(tcph->source);
    } else {
        struct udphdr *udph = local_nh.pos;
        if ((void *)udph + sizeof(*udph) > data_end) return XDP_PASS;
        dport = bpf_ntohs(udph->dest);
        sport = bpf_ntohs(udph->source);
    }

    __u32 port_key = 2;
    __u64 *watched_port = bpf_map_lookup_elem(&rl_config, &port_key);
    __u16 wport = watched_port ? (__u16)*watched_port : 5201;

    if (dport != wport && sport != wport) return XDP_PASS;

    __u32 rate_key = 0, burst_key = 1, bkey = 0;
    __u64 *rate = bpf_map_lookup_elem(&rl_config, &rate_key);
    __u64 *burst = bpf_map_lookup_elem(&rl_config, &burst_key);
    struct rl_bucket_struct *b = bpf_map_lookup_elem(&rl_bucket, &bkey);

    if (!rate || !burst || !b) {
        rl_bump(0, 1); rl_bump(2, pkt_len); return XDP_PASS;
    }

    __u64 now = bpf_ktime_get_ns();
    __u64 elapsed = now - b->last_refill_ns;
    b->last_refill_ns = now;

    __s64 refill = (elapsed * (*rate)) / 1000000000ULL;
    b->tokens_bytes += refill;
    if (b->tokens_bytes > (__s64)*burst) b->tokens_bytes = (__s64)*burst;

    if (b->tokens_bytes < (__s64)pkt_len) {
        rl_bump(1, 1); return XDP_DROP;
    }

    b->tokens_bytes -= (__s64)pkt_len;
    rl_bump(0, 1); rl_bump(2, pkt_len);
    return XDP_PASS;
}

/*
 * __noinline (real BPF-to-BPF call) instead of __always_inline:
 * this function is called NUM_SIGS times from run_dpi(). If it were
 * inlined, the verifier would re-analyze the full nested loop below
 * once per call site, multiplying the number of branch states it has
 * to explore and risking the "jumps too complex" (-E2BIG) verifier
 * error. Compiling it once and calling it keeps the verifier's work
 * bounded to a single analysis of the loop.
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

static __always_inline int run_dpi(struct xdp_md *ctx, struct hdr_cursor *nh, void *data_end, int ip_proto) {
    struct hdr_cursor local_nh = *nh;
    struct iphdr *iph;

    if (parse_iphdr(&local_nh, data_end, &iph) < 0) return XDP_PASS;
    if (ip_proto != IPPROTO_TCP) return XDP_PASS;

    struct tcphdr *tcph = local_nh.pos;
    if ((void *)tcph + sizeof(*tcph) > data_end) return XDP_PASS;

    __u32 pcfg_key = 0;
    __u32 *http_port = bpf_map_lookup_elem(&http_port_cfg, &pcfg_key);
    __u16 http_port_val = http_port ? (__u16)*http_port : HTTP_PORT_DEFAULT;

    if (bpf_ntohs(tcph->dest) != http_port_val && bpf_ntohs(tcph->source) != http_port_val) return XDP_PASS;

    int tcp_hdrlen = tcph->doff * 4;
    if (tcp_hdrlen < (int)sizeof(*tcph)) return XDP_PASS;

    __u8 *payload = (__u8 *)tcph + tcp_hdrlen;
    if ((void *)payload >= data_end) { dpi_bump(0, 1); return XDP_PASS; }

    for (__u32 i = 0; i < NUM_SIGS; i++) {
        if (match_one_signature(payload, data_end, i)) {
            detection_bump(i); dpi_bump(1, 1); return XDP_DROP;
        }
    }
    dpi_bump(0, 1); return XDP_PASS;
}

// ==========================================
// POINT D'ENTRÉE XDP
// ==========================================
SEC("xdp")
int xdp_combined_stack(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;
    struct hdr_cursor nh = { .pos = data };
    struct ethhdr *eth;
    int eth_proto = parse_ethhdr(&nh, data_end, &eth);
    
    if (eth_proto < 0 || eth_proto != ETH_P_IP) return XDP_PASS;

    struct hdr_cursor ip_nh = nh;
    struct iphdr *iph;
    int ip_proto = parse_iphdr(&ip_nh, data_end, &iph);
    if (ip_proto < 0) return XDP_PASS;

    if (run_firewall(ctx, &nh, data_end, ip_proto) == XDP_DROP) return XDP_DROP;
    if (run_rate_limiter(ctx, &nh, data_end, ip_proto) == XDP_DROP) return XDP_DROP;
    if (run_dpi(ctx, &nh, data_end, ip_proto) == XDP_DROP) return XDP_DROP;

    return XDP_PASS;
    }

char _license[] SEC("license") = "GPL";