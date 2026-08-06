#include "common.h"

#define HTTP_PORT_DEFAULT 80
#define MAX_SCAN 192
// BUGFIX : était fixé à 20, mais la signature "malicious_payload_test"
// (envoyée par main_xdp.py / dpi_v1.py / main_v1.py) fait 22 octets. Toute
// valeur >= la plus longue signature réellement utilisée doit tenir ici.
// 24 laisse une marge sans grossir excessivement SCAN_BUF_SIZE.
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

// BUGFIX (pile combinée trop grande) : le buffer de scan (SCAN_BUF_SIZE =
// 216 octets) était déclaré comme tableau local sur la pile de xdp_dpi().
// Il s'ajoutait aux frames de match_one_signature() et scan_cb() (callback
// de bpf_loop()) dans le calcul de "combined stack size" du vérifieur
// (limite : 512 octets pour la chaîne d'appels), d'où :
//   "combined stack size of 3 calls is 592. Too large"
// En sortant ce buffer vers une map PERCPU_ARRAY à une seule entrée,
// bpf_xdp_load_bytes() écrit dans la mémoire de la map au lieu de la pile,
// ce qui retire ~216 octets de la frame de xdp_dpi et fait repasser le
// total sous la limite. PERCPU évite tout partage/lock entre CPU, adapté
// à un buffer de scratch réinitialisé à chaque paquet.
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
    __u32 sig_len; // BUGFIX : longueur RÉELLE de la signature (<= SIG_LEN).
                   // Sans ce champ, la comparaison portait sur les SIG_LEN
                   // octets complets, y compris le padding \x00 ajouté côté
                   // Python -- une signature plus courte que SIG_LEN ne
                   // pouvait donc matcher que si elle était suivie, dans le
                   // payload capturé, d'autant d'octets NUL, ce qui
                   // n'arrive jamais dans une requête HTTP réelle.
    int   found;
};

/*
 * Callback for bpf_loop(). Operates on a plain stack buffer, not on packet
 * pointers, so the verifier treats every offset access as an ordinary
 * bounded array read instead of packet-pointer arithmetic.
 */
static long scan_cb(__u32 index, void *ctx) {
    struct match_ctx *m = ctx;

    // bpf_loop() vérifie le corps du callback une seule fois, indépendamment
    // du site d'appel : il ne connaît pas la valeur réelle de nr_loops passée
    // à bpf_loop() et traite donc `index` comme un u32 non borné. Sans cette
    // comparaison à une constante littérale, le vérifieur ne peut pas prouver
    // que `m->buf + index` reste dans les limites du buffer local (pile) et
    // rejette la lecture avec "invalid unbounded variable-offset read from
    // stack" (-EACCES). MAX_SCAN + SIG_LEN = SCAN_BUF_SIZE = taille de buf,
    // donc index <= MAX_SCAN garantit cur[0..SIG_LEN-1] dans buf.
    if (index > MAX_SCAN)
        return 1;

    __u8 *cur = m->buf + index;

    // BUGFIX : ne compare que les m->sig_len premiers octets (la signature
    // réelle) ; au-delà, on compare cur[i] à lui-même (contribution nulle à
    // `diff`) au lieu de comparer contre le padding \x00 de m->sig. Le tour
    // de boucle reste déroulé sur une constante (SIG_LEN) pour le vérifieur,
    // seule la borne testée à l'intérieur est dynamique.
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

/*
 * __noinline (real BPF-to-BPF call): called once per signature from
 * xdp_dpi(). Historically this also carried a dynamic `for` loop over
 * MAX_SCAN packet offsets directly. That pattern forces the verifier to
 * unroll and re-simulate every offset (each byte load off a packet
 * pointer creates a fresh scalar register ID it can't prove equivalent
 * to the previous iteration's, so no state pruning kicks in), which
 * blew past the 1,000,000-instruction verifier ceiling well before
 * MAX_SCAN=192 was reached (-E2BIG at load time).
 *
 * Fix: bpf_loop() lets the verifier analyze the callback body exactly
 * once, independent of how many times it actually runs — this is
 * precisely the bounded dynamic-search pattern it exists for. Requires
 * kernel >= 5.17 for bpf_loop().
 */
static __noinline int match_one_signature(__u8 *buf, __u32 buf_len, __u32 sig_idx) {
    __u8 *sig = bpf_map_lookup_elem(&signatures, &sig_idx);
    __u32 *len_ptr = bpf_map_lookup_elem(&sig_lens, &sig_idx);
    // BUGFIX : l'ancienne condition `*len_ptr != SIG_LEN` exigeait une
    // longueur de signature strictement égale à SIG_LEN. Aucune des 3
    // signatures réelles ("malicious_payload_test"=22, "sqlmap"=6,
    // "union select"=12 octets) n'était égale à l'ancien SIG_LEN=20 : cette
    // fonction retournait donc TOUJOURS 0, et xdp_dpi() ne détectait jamais
    // rien, quel que soit le trafic envoyé (voir sig_lens rempli avec la
    // vraie longueur par main_xdp.py -- configure_dpi_maps()).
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

    // Single bounds check against the packet, done once, outside any
    // dynamic loop — this is the pattern the verifier handles cleanly.
    __u32 avail = (__u32)((long)data_end - (long)payload);
    if (avail > SCAN_BUF_SIZE) avail = SCAN_BUF_SIZE;

    // Barrière de compilation : sans elle, clang recompile le test
    // `avail == 0` plus bas en une comparaison directe des pointeurs
    // (`data_end == payload`) au lieu d'utiliser le registre `avail` dont
    // les bornes viennent d'être resserrées ci-dessus (<= SCAN_BUF_SIZE).
    // Le vérifieur eBPF ne relie alors jamais "avail != 0" à la valeur
    // réellement passée en argument de taille à bpf_xdp_load_bytes, et
    // rejette l'appel avec "invalid zero-sized read" (plage encore vue
    // comme [0, SCAN_BUF_SIZE]). La barrière force clang à conserver
    // `avail` comme une valeur concrète à cet endroit précis du flot.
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

    // Test de nullité séparé de l'appel : quand les deux étaient combinés
    // dans un seul `if (avail == 0 || bpf_xdp_load_bytes(...) < 0)`, le
    // compilateur optimisait `avail == 0` en une comparaison directe des
    // pointeurs (`data_end == payload`) plutôt que sur `avail` lui-même.
    // Le vérifieur ne pouvait alors pas déduire que `avail >= 1` au moment
    // de l'appel (il voyait toujours la plage complète [0, SCAN_BUF_SIZE]
    // pour l'argument de taille) et rejetait l'appel avec "invalid
    // zero-sized read". En testant `avail` explicitement dans son propre
    // `if`, le vérifieur relie la borne inférieure à cette même variable.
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