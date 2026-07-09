#include <linux/bpf.h>

#include <bpf/bpf_helpers.h>

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>

char LICENSE[] SEC("license") = "GPL";


SEC("xdp")
int firewall(struct xdp_md *ctx)
{
    /* Début et fin du paquet */
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    /* ===========================
       Ethernet
       =========================== */

    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    /* On ne traite que IPv4 */

    if (eth->h_proto != __constant_htons(ETH_P_IP))
        return XDP_PASS;

    /* ===========================
       IPv4
       =========================== */

    struct iphdr *ip = (void *)(eth + 1);

    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    /* Longueur réelle de l'en-tête IP */

    int ip_header_len = ip->ihl * 4;

    if (ip_header_len < sizeof(struct iphdr))
        return XDP_PASS;

    if ((void *)ip + ip_header_len > data_end)
        return XDP_PASS;

    /* ===========================
       TCP
       =========================== */

    if (ip->protocol == IPPROTO_TCP)
    {
        struct tcphdr *tcp =
            (void *)ip + ip_header_len;

        if ((void *)(tcp + 1) > data_end)
            return XDP_PASS;

        /*
            Les futures règles TCP
            seront ici.
        */
    }

    /* ===========================
       UDP
       =========================== */

    else if (ip->protocol == IPPROTO_UDP)
    {
        struct udphdr *udp =
            (void *)ip + ip_header_len;

        if ((void *)(udp + 1) > data_end)
            return XDP_PASS;

        /*
            Les futures règles UDP
            seront ici.
        */
    }

    /* ===========================
       ICMP
       =========================== */

    else if (ip->protocol == IPPROTO_ICMP)
    {
        /*
            Les futures règles ICMP
            seront ici.
        */
    }

    /* ===========================
       Pour l'instant
       =========================== */

    return XDP_PASS;
}