# Fichiers de résultats et métriques

## Fichiers produits

Chaque script produit :

- un fichier JSON détaillé pour le run
- un fichier CSV historique
- un master CSV cumulatif

Les fichiers CSV utilisent un schéma commun entre les deux stacks pour permettre une comparaison directe sans renommage de colonnes.

## Mesures communes à `netfilter_tc` et `xdp_ebpf`

- `stack` : `netfilter_tc` ou `xdp_ebpf`
- `traffic_profile` : profil de trafic testé (`simple`, `saturated`, `malicious`)
- `concurrent_users` : nombre d'utilisateurs simulés simultanément
- `cpu_softirq_pct` : part du temps CPU passé en softirq
- `cpu_context_switches` : nombre total de changements de contexte
- `ram_used_after_mb` / `ram_used_delta_mb` : RAM utilisée en fin de cycle et delta avant/après (voir correctif 2026-08-06)
- `throughput_mbps` : débit observé par iperf3 (quand applicable)
- `pps` : paquets/seconde mesurés par la sonde UDP (voir correctif 2026-08-06)
- `packet_loss_pct` : perte de paquets sur la sonde UDP (voir correctif 2026-08-06)
- `test_duration_s` : durée totale du cycle de mesure, chronométrée de bout en bout
- `extra_metrics_json` : métriques spécifiques conservées côté résultat pour chaque module

Depuis le correctif 2026-08-06, `firewall`/`dpi` (les deux stacks) exécutent aussi une sonde débit iperf TCP + UDP une fois par lancement, en plus de leur propre logique métier — auparavant seul `rate_limiter` mesurait un débit, ce qui rendait `throughput_mbps`/`pps`/`packet_loss_pct` incomparables entre modules.

## Mesures spécifiques à `netfilter_tc`

Ces métriques viennent de sondes côté client et d'iptables/`tc`.

- `ping_latency_ms` / `ping_loss_pct` : latence et perte ICMP
- `http_success_rate` : taux de requêtes HTTP qui ont réussi
- `port_80_allowed` / `port_23_blocked` : validation des règles de firewall
- `before_limit_mbps` / `after_limit_mbps` : débit mesuré avant et après application du rate limiter
- `pps_flood_pps` / `pps_probe_pps` : capacité en paquets par seconde sur petit paquet
- `iptables_hits` : compteurs des règles iptables liées à la DPI
- `kernel_log_count` : nombre d'occurrences de logs DPI dans `dmesg`
- `https_bypass_demo` : démonstration de contournement HTTPS (test facultatif)

## Mesures spécifiques à `xdp_ebpf`

Ces métriques sont liées à l'attache XDP et aux compteurs BPF noyau.

- `attach_mode` : `native` ou `generic (SKB)` selon le support de la carte — **fiabilisé par le correctif 2026-08-09** (voir plus bas), à surveiller particulièrement sur des VM (drivers réseau virtuels sans support XDP natif).
- compteurs BPF noyau (`stats`, `dpi_stats`, `rl_stats`, `detections`) : paquets passés, paquets bloqués, détections DPI, paquets limités, octets passés
- `http_via_ssh_peer` (module DPI, voir correctif 2026-08-08) : `true` si le test a bien été déclenché depuis `SSH_HOST` (chemin représentatif), `false` s'il s'est replié sur l'ancien comportement local (non représentatif)
- `diagnostics` (voir correctif 2026-08-08) : `bpftool_net_show`, `ethtool_gro`, `traffic_direction`, `kernel_stats_timeline` — bloc de diagnostic ajouté au JSON de sortie, distinct des métriques de benchmark, utile pour déboguer un run qui semble incohérent (compteurs noyau figés, débit inchangé malgré une limite, etc.)
- `kernel_metrics` ou `extra_metrics_json` : lecture des compteurs en mémoire depuis le programme eBPF
