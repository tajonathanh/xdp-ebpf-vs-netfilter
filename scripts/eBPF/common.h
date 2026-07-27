#ifndef XDP_COMMON_H
#define XDP_COMMON_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct hdr_cursor {
    void *pos;
};

/*
 * Filtre d'adresse IP "pair de test", partagé par les 4 programmes XDP.
 *
 * Jusqu'ici, aucun des .c ne comparait quoi que ce soit à ip->saddr /
 * ip->daddr : le verdict (pass/drop) ne dépendait que du port. Ça marche
 * tant que la seule machine qui parle à l'interface est celle du test,
 * mais dès qu'on passe de deux VM isolées à deux machines physiques
 * distinctes (potentiellement sur un réseau partagé avec d'autres
 * hôtes/du bruit), le programme XDP s'applique alors à TOUT le trafic
 * reçu sur l'interface, pas seulement au trafic du banc de test.
 *
 * Ce map (une seule entrée, clé 0) contient l'adresse IPv4 du pair de
 * test, au même format brut (network byte order / __be32) que
 * iph->saddr et iph->daddr — donc comparable directement, sans htonl/
 * ntohl. main_xdp.py la configure à partir de la même variable SERVER_IP
 * que la partie user_space (voir configure_peer_filter()).
 *
 * Valeur 0 (non configurée) = pas de filtre : tout le trafic est traité,
 * comme avant ce changement (comportement rétro-compatible si le map
 * n'est jamais rempli).
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} peer_cfg SEC(".maps");

static __always_inline int peer_filter_pass(struct iphdr *iph) {
    __u32 key = 0;
    __u32 *peer = bpf_map_lookup_elem(&peer_cfg, &key);
    if (!peer || *peer == 0)
        return 1; /* pas de filtre configuré */
    return (iph->saddr == *peer || iph->daddr == *peer);
}

static __always_inline int parse_ethhdr(struct hdr_cursor *nh, void *data_end, struct ethhdr **ethhdr) {
    struct ethhdr *eth = nh->pos;
    int hdrsize = sizeof(*eth);

    if ((void *)eth + hdrsize > data_end)
        return -1;

    nh->pos += hdrsize;
    *ethhdr = eth;
    return bpf_ntohs(eth->h_proto);
}

static __always_inline int parse_iphdr(struct hdr_cursor *nh, void *data_end, struct iphdr **iphdr) {
    struct iphdr *iph = nh->pos;
    int hdrsize;

    if ((void *)iph + sizeof(*iph) > data_end)
        return -1;

    hdrsize = iph->ihl * 4;
    if (hdrsize < (int)sizeof(*iph))
        return -1;

    if ((void *)iph + hdrsize > data_end)
        return -1;

    nh->pos += hdrsize;
    *iphdr = iph;
    return iph->protocol;
}

#endif