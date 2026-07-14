// firewall_xdp.c
// Equivalent noyau (XDP) de test/firewall_v1.py (règles iptables stateful).
//
// Politique reproduite :
//   - port 22 toujours autorisé (SSH)
//   - ports dans `allowed_ports` autorisés (ex: 80, 53)
//   - ports dans `blocked_ports` explicitement droppés (ex: 23, 445, 3389)
//   - ICMP echo-request autorisé si `config[CFG_ALLOW_ICMP] == 1`
//   - si `config[CFG_PROTECT_HTTP] == 1`, les nouvelles connexions TCP
//     (paquets SYN) vers le port 80 sont limitées par un token bucket
//     (équivalent du "-m limit --limit 20/min --limit-burst 10" iptables)
//
// LIMITE CONNUE : XDP n'a pas de conntrack natif comme Netfilter.
// "ESTABLISHED,RELATED" est donc approximé : on ne bloque pas le trafic
// retour (paquets dont le port source correspond à un port autorisé),
// ce qui est moins précis qu'un vrai suivi d'état. A documenter dans le
// rapport de comparaison user-space vs kernel-space.

#include "common.h"

#define CFG_ALLOW_ICMP    0
#define CFG_PROTECT_HTTP  1

#define MAX_PORTS 16

struct bucket {
    __u64 tokens;
    __u64 last_refill_ns;
};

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
    __type(value, struct bucket);
} http_new_conn_bucket SEC(".maps");

/* stats[0]=passed  stats[1]=dropped  stats[2]=icmp_passed  stats[3]=http_new_dropped */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

static __always_inline void bump(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

/* Limit ~20 new conns/min with burst 10, refilled continuously. */
static __always_inline int http_new_conn_allowed(void) {
    __u32 key = 0;
    struct bucket *b = bpf_map_lookup_elem(&http_new_conn_bucket, &key);
    if (!b)
        return 1;

    __u64 now = bpf_ktime_get_ns();
    __u64 elapsed = now - b->last_refill_ns;
    /* refill rate: 20 tokens / 60s -> 1 token per 3s (in ns) */
    __u64 refill = elapsed / 3000000000ULL;
    if (refill > 0) {
        b->tokens += refill;
        if (b->tokens > 10)
            b->tokens = 10;
        b->last_refill_ns = now;
    }

    if (b->tokens == 0)
        return 0;

    b->tokens -= 1;
    return 1;
}

SEC("xdp")
int xdp_firewall(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;
    struct hdr_cursor nh = { .pos = data };
    struct ethhdr *eth;
    struct iphdr *iph;
    int eth_proto, ip_proto;

    eth_proto = parse_ethhdr(&nh, data_end, &eth);
    if (eth_proto < 0)
        return XDP_PASS;

    if (eth_proto != ETH_P_IP)
        return XDP_PASS; /* laisse passer ARP/IPv6 pour ce lab */

    ip_proto = parse_iphdr(&nh, data_end, &iph);
    if (ip_proto < 0)
        return XDP_PASS;

    __u32 icmp_key = CFG_ALLOW_ICMP;
    __u32 http_key = CFG_PROTECT_HTTP;
    __u32 *allow_icmp = bpf_map_lookup_elem(&config, &icmp_key);
    __u32 *protect_http = bpf_map_lookup_elem(&config, &http_key);

    if (ip_proto == IPPROTO_ICMP) {
        if (allow_icmp && *allow_icmp == 1) {
            bump(2);
            return XDP_PASS;
        }
        bump(1);
        return XDP_DROP;
    }

    if (ip_proto == IPPROTO_TCP) {
        struct tcphdr *tcph = nh.pos;
        if ((void *)tcph + sizeof(*tcph) > data_end)
            return XDP_PASS;

        __u16 dport = bpf_ntohs(tcph->dest);
        __u16 sport = bpf_ntohs(tcph->source);

        if (dport == 22) {
            bump(0);
            return XDP_PASS;
        }

        __u8 *blocked = bpf_map_lookup_elem(&blocked_ports, &dport);
        if (blocked) {
            bump(1);
            return XDP_DROP;
        }

        /* approximation de ESTABLISHED,RELATED : trafic retour depuis un
         * port autorisé */
        __u8 *sport_allowed = bpf_map_lookup_elem(&allowed_ports, &sport);
        if (sport_allowed) {
            bump(0);
            return XDP_PASS;
        }

        __u8 *dport_allowed = bpf_map_lookup_elem(&allowed_ports, &dport);
        if (dport_allowed) {
            if (dport == 80 && protect_http && *protect_http == 1 && tcph->syn && !tcph->ack) {
                if (!http_new_conn_allowed()) {
                    bump(3);
                    return XDP_DROP;
                }
            }
            bump(0);
            return XDP_PASS;
        }

        bump(1);
        return XDP_DROP; /* politique par défaut : DROP */
    }

    if (ip_proto == IPPROTO_UDP) {
        struct udphdr *udph = nh.pos;
        if ((void *)udph + sizeof(*udph) > data_end)
            return XDP_PASS;

        __u16 dport = bpf_ntohs(udph->dest);
        __u16 sport = bpf_ntohs(udph->source);

        __u8 *blocked = bpf_map_lookup_elem(&blocked_ports, &dport);
        if (blocked) {
            bump(1);
            return XDP_DROP;
        }
        __u8 *sport_allowed = bpf_map_lookup_elem(&allowed_ports, &sport);
        __u8 *dport_allowed = bpf_map_lookup_elem(&allowed_ports, &dport);
        if (sport_allowed || dport_allowed) {
            bump(0);
            return XDP_PASS;
        }
        bump(1);
        return XDP_DROP;
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";