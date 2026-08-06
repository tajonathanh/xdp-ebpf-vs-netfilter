// eBPF/combined.c
#include "common.h"

#define CFG_ALLOW_ICMP    0
#define CFG_PROTECT_HTTP  1
#define MAX_PORTS 16

#define HTTP_PORT_DEFAULT 80
#define MAX_SCAN 192
// BUGFIX : était fixé à 20, mais la signature "malicious_payload_test"
// (envoyée par main_xdp.py / dpi_v1.py / main_v1.py) fait 22 octets. Toute
// valeur >= la plus longue signature réellement utilisée doit tenir ici.
// 24 laisse une marge sans grossir excessivement SCAN_BUF_SIZE.
#define SIG_LEN  24
#define NUM_SIGS 3
#define SCAN_BUF_SIZE (MAX_SCAN + SIG_LEN) // 216 octets, tient largement sur la pile BPF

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

// BUGFIX (stack combinée trop grande en mode combined) : le buffer de scan
// DPI (SCAN_BUF_SIZE = 216 octets) était déclaré comme tableau local sur la
// pile de run_dpi(). Comme run_dpi() est __always_inline, ces 216 octets
// se retrouvaient dans la frame de xdp_combined_stack elle-même, laquelle
// s'additionne à celles de match_one_signature() et scan_cb() (callback de
// bpf_loop()) dans le calcul de "combined stack size" du vérifieur
// (limite : 512 octets pour la chaîne d'appels). D'où l'erreur :
//   "combined stack size of 3 calls is 640. Too large"
// En sortant ce buffer vers une map PERCPU_ARRAY à une seule entrée,
// bpf_xdp_load_bytes() écrit dans la mémoire de la map au lieu de la pile,
// ce qui retire ~216 octets de la frame principale et fait repasser le
// total sous la limite. PERCPU évite tout partage entre CPU (pas besoin de
// lock, chaque CPU a sa propre copie), ce qui convient bien à un buffer de
// scratch réinitialisé à chaque paquet.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8[SCAN_BUF_SIZE]);
} dpi_scan_buf SEC(".maps");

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

    __s64 refill = (__s64)((*rate) * elapsed / 1000000000ULL);
    if (refill > 0) {
        b->tokens_bytes += refill;
        if (b->tokens_bytes > (__s64)*burst) b->tokens_bytes = (__s64)*burst;
        b->last_refill_ns = now;
    }

    if (b->tokens_bytes < (__s64)pkt_len) {
        rl_bump(1, 1); return XDP_DROP;
    }

    b->tokens_bytes -= (__s64)pkt_len;
    rl_bump(0, 1); rl_bump(2, pkt_len);
    return XDP_PASS;
}

/*
 * Contexte passé au callback bpf_loop() ci-dessous : buf pointe vers un
 * buffer LOCAL (pile), pas vers le paquet — voir la note dans run_dpi().
 */
struct match_ctx {
    __u8 *buf;
    __u8 *sig;
    __u32 sig_len; // BUGFIX : longueur RÉELLE de la signature (<= SIG_LEN),
                    // voir la note dans scan_cb() ci-dessous.
    int   found;
};

/*
 * Callback pour bpf_loop(). Opère sur un buffer local déjà borné une seule
 * fois par bpf_xdp_load_bytes(), donc le vérifieur traite chaque accès
 * comme une lecture de tableau ordinaire, plutôt que de l'arithmétique de
 * pointeur paquet.
 *
 * bpf_loop() vérifie ce callback UNE SEULE FOIS, indépendamment du site
 * d'appel : il ne connaît pas la valeur réelle de nr_loops passée à
 * bpf_loop() et traite donc `index` comme un u32 non borné. Sans le test
 * explicite ci-dessous sur une constante littérale, le vérifieur ne peut
 * pas prouver que `m->buf + index` reste dans les limites du buffer local
 * (pile) et rejette la lecture avec "invalid unbounded variable-offset
 * read from stack" (-EACCES).
 */
static long scan_cb(__u32 index, void *ctx) {
    struct match_ctx *m = ctx;

    if (index > MAX_SCAN)
        return 1;

    __u8 *cur = m->buf + index;

    // BUGFIX : ne compare que les m->sig_len premiers octets (la signature
    // réelle) ; au-delà, on compare cur[i] à lui-même (contribution nulle à
    // `diff`) au lieu de comparer contre le padding \x00 de m->sig.
    __u64 diff = 0;
    #pragma clang loop unroll(full)
    for (int i = 0; i < SIG_LEN; i++) {
        __u8 expected = (i < (int)m->sig_len) ? m->sig[i] : cur[i];
        diff |= (__u64)(cur[i] ^ expected);
    }

    if (diff == 0) {
        m->found = 1;
        return 1; // retour non nul: arrête bpf_loop() plus tôt
    }
    return 0;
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
static __noinline int match_one_signature(__u8 *buf, __u32 buf_len, __u32 sig_idx) {
    __u8 *sig = bpf_map_lookup_elem(&signatures, &sig_idx);
    __u32 *len_ptr = bpf_map_lookup_elem(&sig_lens, &sig_idx);
    // BUGFIX : voir dpi.c -- l'ancienne condition `*len_ptr != SIG_LEN`
    // empêchait toute détection, quelles que soient les données reçues.
    if (!sig || !len_ptr) return 0;
    __u32 len = *len_ptr;
    if (len == 0 || len > SIG_LEN) return 0;
    if (buf_len < len) return 0;

    struct match_ctx mctx = { .buf = buf, .sig = sig, .sig_len = len, .found = 0 };
    __u32 nr_loops = buf_len - len + 1;
    bpf_loop(nr_loops, scan_cb, &mctx, 0);
    return mctx.found;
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

    // Bornage unique contre le paquet, fait une fois, hors de toute boucle
    // dynamique — c'est le pattern que le vérifieur accepte proprement.
    __u32 avail = (__u32)((long)data_end - (long)payload);
    if (avail > SCAN_BUF_SIZE) avail = SCAN_BUF_SIZE;

    // Barrière de compilation : sans elle, clang recompile le test
    // `avail == 0` plus bas en une comparaison directe des pointeurs
    // (`data_end == payload`) au lieu d'utiliser le registre `avail` dont
    // les bornes viennent d'être resserrées ci-dessus (<= SCAN_BUF_SIZE).
    // Le vérifieur ne relie alors jamais "avail != 0" à la valeur
    // réellement passée en argument de taille à bpf_xdp_load_bytes, et
    // rejette l'appel avec "invalid zero-sized read".
    asm volatile("" : "+r"(avail));

    // Copie la fenêtre de scan dans un buffer NON-pile (map PERCPU_ARRAY,
    // voir dpi_scan_buf ci-dessus) via un seul appel d'assistance.
    // bpf_xdp_load_bytes() fait son propre bornage côté noyau, donc le
    // vérifieur ne voit qu'un seul appel, pas N lectures paquet déroulées.
    // Nécessite kernel >= 5.10.
    __u32 buf_key = 0;
    __u8 *buf = bpf_map_lookup_elem(&dpi_scan_buf, &buf_key);
    if (!buf) { dpi_bump(0, 1); return XDP_PASS; }

    __u32 pkt_off = (__u32)((long)payload - (long)((void *)(long)ctx->data));

    if (avail == 0) {
        dpi_bump(0, 1);
        return XDP_PASS;
    }

    if (bpf_xdp_load_bytes(ctx, pkt_off, buf, avail) < 0) {
        dpi_bump(0, 1);
        return XDP_PASS;
    }

    for (__u32 i = 0; i < NUM_SIGS; i++) {
        if (match_one_signature(buf, avail, i)) {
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

    if (!peer_filter_pass(iph)) return XDP_PASS;

    if (run_firewall(ctx, &nh, data_end, ip_proto) == XDP_DROP) return XDP_DROP;
    if (run_rate_limiter(ctx, &nh, data_end, ip_proto) == XDP_DROP) return XDP_DROP;
    if (run_dpi(ctx, &nh, data_end, ip_proto) == XDP_DROP) return XDP_DROP;

    return XDP_PASS;
    }

char _license[] SEC("license") = "GPL";