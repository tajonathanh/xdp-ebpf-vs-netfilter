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

/* Generic bounds-checked header walk helper.
 * NOTE: XDP has no connection tracking like Netfilter's conntrack module.
 * "ESTABLISHED,RELATED" from the firewall_v1.py iptables rules is only
 * approximated here (see firewall_xdp.c comments) — this is a known
 * limitation to call out in the report when comparing to the user-space
 * iptables version. */

struct hdr_cursor {
    void *pos;
};

static __always_inline int parse_ethhdr(struct hdr_cursor *nh, void *data_end,
                                         struct ethhdr **ethhdr) {
    struct ethhdr *eth = nh->pos;
    int hdrsize = sizeof(*eth);

    if ((void *)eth + hdrsize > data_end)
        return -1;

    nh->pos += hdrsize;
    *ethhdr = eth;
    return bpf_ntohs(eth->h_proto);
}

static __always_inline int parse_iphdr(struct hdr_cursor *nh, void *data_end,
                                        struct iphdr **iphdr) {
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