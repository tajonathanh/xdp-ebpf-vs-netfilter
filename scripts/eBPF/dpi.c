// dpi_xdp.c
// Equivalent noyau (XDP) de test/dpi_v1.py : inspection applicative sur le
// port HTTP configuré, recherche de signatures dans la charge utile et
// DROP si détection (comme les règles iptables -m string du user-space).
//
// LIMITE CONNUE : XDP voit le paquet tel qu'il arrive à la NIC/driver ; une
// requête HTTP fragmentée sur plusieurs segments TCP ne sera vue que
// paquet par paquet (pas de réassemblage de flux comme un vrai DPI
// applicatif). Pour ce lab, les payloads de test tiennent dans un seul
// paquet donc la comparaison reste valide.

#include "common.h"

#define HTTP_PORT_DEFAULT 80
#define MAX_SCAN 192   /* fenêtre de payload inspectée, bornée pour le vérifieur */
#define SIG_LEN  20    /* longueur max d'une signature, avec padding 0 */
#define NUM_SIGS 3

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} http_port_cfg SEC(".maps"); /* key 0 -> port HTTP surveillé */

/* signatures[i] = SIG_LEN octets, complétés par des zéros ; sig_lens[i] = longueur réelle */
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

/* detections[i] = nb de paquets ayant matché la signature i */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, NUM_SIGS);
    __type(key, __u32);
    __type(value, __u64);
} detections SEC(".maps");

/* stats[0]=passed  stats[1]=dropped_dpi */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} dpi_stats SEC(".maps");

static __always_inline void bump(void *map, __u32 idx) {
    __u64 *v = bpf_map_lookup_elem(map, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

static __always_inline int match_one_signature(__u8 *payload, void *data_end, __u32 sig_idx) {
    __u8 *sig = bpf_map_lookup_elem(&signatures, &sig_idx);
    __u32 *lenp = bpf_map_lookup_elem(&sig_lens, &sig_idx);
    if (!sig || !lenp || *lenp == 0 || *lenp > SIG_LEN)
        return 0;
    __u32 slen = *lenp;

    /* fenêtre glissante bornée sur les MAX_SCAN premiers octets du payload */
    #pragma unroll
    for (int offset = 0; offset < MAX_SCAN; offset++) {
        __u8 *p = payload + offset;
        if ((void *)(p + SIG_LEN) > data_end)
            break;

        int matched = 1;
        #pragma unroll
        for (int j = 0; j < SIG_LEN; j++) {
            if (j >= (int)slen)
                break;
            if (p[j] != sig[j]) {
                matched = 0;
                break;
            }
        }
        if (matched)
            return 1;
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
    int eth_proto, ip_proto;

    eth_proto = parse_ethhdr(&nh, data_end, &eth);
    if (eth_proto < 0 || eth_proto != ETH_P_IP)
        return XDP_PASS;

    ip_proto = parse_iphdr(&nh, data_end, &iph);
    if (ip_proto < 0 || ip_proto != IPPROTO_TCP)
        return XDP_PASS;

    struct tcphdr *tcph = nh.pos;
    if ((void *)tcph + sizeof(*tcph) > data_end)
        return XDP_PASS;

    __u32 pcfg_key = 0;
    __u32 *http_port = bpf_map_lookup_elem(&http_port_cfg, &pcfg_key);
    __u16 http_port_val = http_port ? (__u16)*http_port : HTTP_PORT_DEFAULT;

    if (bpf_ntohs(tcph->dest) != http_port_val && bpf_ntohs(tcph->source) != http_port_val) {
        return XDP_PASS;
    }

    int tcp_hdrlen = tcph->doff * 4;
    if (tcp_hdrlen < (int)sizeof(*tcph))
        return XDP_PASS;

    __u8 *payload = (__u8 *)tcph + tcp_hdrlen;
    if ((void *)payload >= data_end) {
        bump(&dpi_stats, 0);
        return XDP_PASS; /* pas de payload (ACK pur, SYN, etc.) */
    }

    #pragma unroll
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