// rate_limiter_xdp.c
// Equivalent noyau (XDP) de test/rate_limiter_v1.py (tc/HTB en user-space).
// Implémente un token bucket en octets/seconde appliqué uniquement au
// trafic vers/depuis IPERF_PORT, pour limiter le débit au plus tôt dans
// le chemin de réception (avant la pile IP), contrairement à tc qui agit
// en sortie (egress) sur cette VM. A noter dans le rapport : XDP limite
// ici le débit ENTRANT, alors que tc/HTB dans la version user-space
// limite le débit SORTANT — ce sont deux points d'application différents,
// pertinent à discuter dans l'analyse comparative.

#include "common.h"

struct bucket {
    __s64 tokens_bytes;
    __u64 last_refill_ns;
};

/* config[0] = rate en octets/s ; config[1] = burst max en octets ; config[2] = port surveillé */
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
    __type(value, struct bucket);
} rl_bucket SEC(".maps");

/* stats[0]=passed  stats[1]=dropped  stats[2]=bytes_passed */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u64);
} rl_stats SEC(".maps");

static __always_inline void bump(__u32 idx, __u64 amount) {
    __u64 *v = bpf_map_lookup_elem(&rl_stats, &idx);
    if (v)
        __sync_fetch_and_add(v, amount);
}

SEC("xdp")
int xdp_rate_limiter(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;
    struct hdr_cursor nh = { .pos = data };
    struct ethhdr *eth;
    struct iphdr *iph;
    int eth_proto, ip_proto;
    __u16 pkt_len = (__u16)(data_end - data);

    eth_proto = parse_ethhdr(&nh, data_end, &eth);
    if (eth_proto < 0 || eth_proto != ETH_P_IP)
        return XDP_PASS;

    ip_proto = parse_iphdr(&nh, data_end, &iph);
    if (ip_proto < 0 || ip_proto != IPPROTO_TCP)
        return XDP_PASS;

    struct tcphdr *tcph = nh.pos;
    if ((void *)tcph + sizeof(*tcph) > data_end)
        return XDP_PASS;

    __u32 port_key = 2;
    __u64 *watched_port = bpf_map_lookup_elem(&rl_config, &port_key);
    __u16 wport = watched_port ? (__u16)*watched_port : 5201;

    if (bpf_ntohs(tcph->dest) != wport && bpf_ntohs(tcph->source) != wport)
        return XDP_PASS;

    __u32 rate_key = 0, burst_key = 1, bkey = 0;
    __u64 *rate = bpf_map_lookup_elem(&rl_config, &rate_key);
    __u64 *burst = bpf_map_lookup_elem(&rl_config, &burst_key);
    struct bucket *b = bpf_map_lookup_elem(&rl_bucket, &bkey);
    if (!rate || !burst || !b) {
        bump(0, 1);
        bump(2, pkt_len);
        return XDP_PASS;
    }

    __u64 now = bpf_ktime_get_ns();
    __u64 elapsed_ns = now - b->last_refill_ns;
    /* refill = rate(B/s) * elapsed(s) */
    __s64 refill = (__s64)((*rate) * elapsed_ns / 1000000000ULL);
    if (refill > 0) {
        b->tokens_bytes += refill;
        if (b->tokens_bytes > (__s64)(*burst))
            b->tokens_bytes = (__s64)(*burst);
        b->last_refill_ns = now;
    }

    if (b->tokens_bytes < (__s64)pkt_len) {
        bump(1, 1);
        return XDP_DROP;
    }

    b->tokens_bytes -= pkt_len;
    bump(0, 1);
    bump(2, pkt_len);
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";