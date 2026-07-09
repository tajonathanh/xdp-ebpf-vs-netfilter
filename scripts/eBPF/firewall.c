#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>

char LICENSE[] SEC("license") = "GPL";

/* ==========================================================
 *  Blacklist IPv4
 *  key   : IPv4 (network byte order)
 *  value : 1
 * * ========================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);

    __type(key, __u32);
    __type(value, __u8);

} blacklist SEC(".maps");


SEC("xdp")
int firewall(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    /* ---------------- Ethernet ---------------- */

    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != __constant_htons(ETH_P_IP))
        return XDP_PASS;

    /* ---------------- IPv4 ---------------- */

    struct iphdr *ip = (void *)(eth + 1);

    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    int ip_header_len = ip->ihl * 4;

    if (ip_header_len < sizeof(struct iphdr))
        return XDP_PASS;

    if ((void *)ip + ip_header_len > data_end)
        return XDP_PASS;

    /* ---------------- Blacklist ---------------- */

    __u32 src_ip = ip->saddr;

    __u8 *blocked = bpf_map_lookup_elem(&blacklist, &src_ip);

    if (blocked)
        return XDP_DROP;

    /* ---------------- TCP ---------------- */

    if (ip->protocol == IPPROTO_TCP)
    {
        struct tcphdr *tcp =
            (void *)ip + ip_header_len;

        if ((void *)(tcp + 1) > data_end)
            return XDP_PASS;

        /*
            Futures règles TCP
        */
    }

    /* ---------------- UDP ---------------- */

    else if (ip->protocol == IPPROTO_UDP)
    {
        struct udphdr *udp =
            (void *)ip + ip_header_len;

        if ((void *)(udp + 1) > data_end)
            return XDP_PASS;

        /*
            Futures règles UDP
        */
    }

    /* ---------------- ICMP ---------------- */

    else if (ip->protocol == IPPROTO_ICMP)
    {
        /*
            Futures règles ICMP
        */
    }

    return XDP_PASS;
}