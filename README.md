# Comparaison netfilter/tc vs XDP/eBPF

Ce projet compare deux architectures de filtrage réseau sous Linux :

- `netfilter_tc` : firewall + DPI + rate limiter configurés par `iptables` et `tc`.
- `xdp_ebpf` : mêmes fonctions implémentées en XDP/eBPF dans un hook précoce.

L'objectif est de mesurer la même logique de protection sur les deux piles, avec des résultats exportés dans un format commun pour comparer :

- performance
- coût CPU
- comportement fonctionnel
- capacité de détection et de limitation

## Structure du projet

- `scripts/user_space/` : stack `netfilter_tc`
  - `firewall_v1.py`
  - `dpi_v1.py`
  - `rate_limiter_v1.py`
  - `main_v1.py`
- `scripts/eBPF/` : stack `xdp_ebpf`
  - `firewall.c`, `dpi.c`, `rate_limiter.c`, `combined.c`
  - `main_xdp.py`
  - `Makefile`

- `scripts/user_space/results/` : résultats JSON/CSV pour le stack `netfilter_tc`
- `scripts/eBPF/results/` : résultats JSON/CSV pour le stack `xdp_ebpf`

## Démarrage rapide

Pour une procédure détaillée pas à pas (quelle commande sur quelle VM, configuration SSH, dépannage), voir **`test_ssh.md`**. Résumé ci-dessous.

### 1. Stack netfilter/tc

```bash
cd scripts/user_space
python3 main_v1.py <SERVER_IP> <INTERFACE>
```

- `SERVER_IP` : adresse IP du serveur de test.
- `INTERFACE` : interface réseau utilisée par les modules.
- `TRAFFIC_PROFILE` : `simple`, `saturated`, ou `malicious`. Si la variable d'environnement `TRAFFIC_PROFILE` n'est pas définie, le script vous demandera de choisir un profil.

### 2. Stack XDP/eBPF

```bash
cd scripts/eBPF
make
sudo python3 main_xdp.py <SERVER_IP> <INTERFACE>
```

- `SERVER_IP` : adresse IP du pair de test.
- `INTERFACE` : interface réseau sur laquelle attacher le hook XDP.
- `TRAFFIC_PROFILE` : `simple`, `saturated`, ou `malicious`. Ce profil est sélectionné interactivement par le script.
- `SSH_USER` (optionnel, recommandé) : voir **Correctifs 2026-08-08 à 2026-08-14** plus bas — nécessaire pour que le module DPI mesure quelque chose de représentatif, et pour que `port_80_allowed`/`port_23_blocked` (module firewall) reflètent le pare-feu réel du DUT plutôt qu'une valeur ≈ 1.0 par construction.

Après le test de connectivité, `main_xdp.py` demande de choisir la protection à évaluer :

1. Firewall isolé (`firewall.o`)
2. DPI isolé (`dpi.o`)
3. Rate limiter isolé (`rate_limiter.o`)
4. Mode séquentiel (1, puis 2, puis 3 à la suite, avec un résumé agrégé)
5. Mode combiné global (pile complète `combined.o`)

Tous les correctifs listés dans ce document s'appliquent identiquement aux 5 modes ci-dessus, y compris le mode combiné : `execute_traffic_plan()` exécute le même code pour chaque sous-module (firewall/dpi/rate_limiter) que le mode combiné soit actif ou non — aucune modification séparée n'est nécessaire pour lui.

Pour chaque module choisi, `main_xdp.py` vérifie le support XDP/noyau, charge l'objet `.o`, configure les maps, exécute le plan de trafic (`REPEATS` répétitions), lit les compteurs noyau, puis détache proprement le hook.

## Variables d'environnement communes

Les deux stacks supportent ces variables :

- `SERVER_IP` : adresse IP du serveur de test.
- `HTTP_PORT` : port HTTP cible (défaut `80`).
- `IPERF_PORT` : port iperf3 cible (défaut `5201`).
- `TRAFFIC_PROFILE` : `simple`, `saturated`, `malicious`.
- `REPEATS` : nombre de répétitions de chaque mesure (défaut `3`).
- `CONCURRENT_USERS` : nombre de clients simultanés (défaut `1`).
- `INTERFACE` : interface pour `tc` et le hook XDP (défaut `enp0s8`).
- `HTTPS_PORT` : port TLS optionnel pour le test HTTPS dans `dpi_v1.py`.

Spécifique à `xdp_ebpf` (voir correctif 2026-08-08) :

- `SSH_USER` : (optionnel) déclenche, **depuis `SERVER_IP`, via SSH, vers le DUT** : le test DPI (charge malveillante, nécessaire pour qu'elle traverse le hook XDP en ingress) **et** la vérification `port_80_allowed`/`port_23_blocked` du module firewall (`_check_port_via_peer()`, voir correctif 2026-08-14). Sans cette variable, les deux replis sur l'ancien comportement local (non représentatif) s'affichent en avertissement.
- `SSH_HOST` : (optionnel) hôte SSH cible, défaut = `SERVER_IP`.

## Résultats

Chaque script produit :

- un fichier JSON détaillé pour le run
- un fichier CSV historique
- un master CSV cumulatif

Les fichiers CSV utilisent un schéma commun entre les deux stacks pour permettre une comparaison directe sans renommage de colonnes.

## Métriques mesurées

Le projet collecte des métriques fonctionnelles et de performance pour comparer les deux stacks.

### Mesures communes à `netfilter_tc` et `xdp_ebpf`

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

### Mesures spécifiques à `netfilter_tc`

Ces métriques viennent de sondes côté client et d'iptables/`tc`.

- `ping_latency_ms` / `ping_loss_pct` : latence et perte ICMP
- `http_success_rate` : taux de requêtes HTTP qui ont réussi
- `port_80_allowed` / `port_23_blocked` : validation des règles de firewall
- `before_limit_mbps` / `after_limit_mbps` : débit mesuré avant et après application du rate limiter
- `pps_flood_pps` / `pps_probe_pps` : capacité en paquets par seconde sur petit paquet
- `iptables_hits` : compteurs des règles iptables liées à la DPI
- `kernel_log_count` : nombre d'occurrences de logs DPI dans `dmesg`
- `https_bypass_demo` : démonstration de contournement HTTPS (test facultatif)

### Mesures spécifiques à `xdp_ebpf`

Ces métriques sont liées à l'attache XDP et aux compteurs BPF noyau.

- `attach_mode` : `native` ou `generic (SKB)` selon le support de la carte — **fiabilisé par le correctif 2026-08-09** (voir plus bas), à surveiller particulièrement sur des VM (drivers réseau virtuels sans support XDP natif).
- compteurs BPF noyau (`stats`, `dpi_stats`, `rl_stats`, `detections`) : paquets passés, paquets bloqués, détections DPI, paquets limités, octets passés
- `http_via_ssh_peer` (module DPI, voir correctif 2026-08-08) : `true` si le test a bien été déclenché depuis `SSH_HOST` (chemin représentatif), `false` s'il s'est replié sur l'ancien comportement local (non représentatif)
- `diagnostics` (voir correctif 2026-08-08) : `bpftool_net_show`, `ethtool_gro`, `traffic_direction`, `kernel_stats_timeline` — bloc de diagnostic ajouté au JSON de sortie, distinct des métriques de benchmark, utile pour déboguer un run qui semble incohérent (compteurs noyau figés, débit inchangé malgré une limite, etc.)
- `kernel_metrics` ou `extra_metrics_json` : lecture des compteurs en mémoire depuis le programme eBPF

## Ce que compare le projet

- **filtrage tardif** : `netfilter_tc` applique ses règles après la pile IP, avec `iptables` et `tc`.
- **filtrage précoce** : `xdp_ebpf` prend ses décisions avant l'allocation du `sk_buff`, dans un hook XDP.
- **mêmes fonctions** : firewall, rate limiter, DPI, et mode combiné.
- **même plan de trafic** : les tests utilisent les mêmes profils de charge et les mêmes scénarios de trafic pour garantir une comparaison directe.

## Notes importantes

- La DPI XDP est implémentée, mais elle est plus contraignante que la DPI `iptables` en raison des limites du vérificateur eBPF.
- Le mode combiné applique firewall, rate limiter et DPI sur le même flux.
- Les routines de nettoyage sont garanties sur les deux stacks, même en cas d'interruption (`Ctrl+C`, `SIGTERM`).
- Les résultats incluent le champ `stack` (`netfilter_tc` ou `xdp_ebpf`) pour permettre la comparaison directe.
- **XDP natif n'est pas garanti** : sur des VM avec un driver réseau virtuel (virtio-net, e1000...), le hook peut basculer silencieusement en mode générique (SKB) — voir correctif 2026-08-09. Ce n'est pas un défaut du projet, mais une limite matérielle/driver à documenter comme telle dans l'analyse de résultats CPU/latence.

## Passage de deux VM à des tests réels

Tester d'abord sur deux VM est une bonne démarche : cela permet de valider la logique en environnement contrôlé — c'est l'étape en cours sur ce projet (voir `test_ssh.md` pour la procédure suivie).

Pour passer au matériel réel, vérifier :

- le support XDP natif de la carte réseau (voir correctif 2026-08-09 — sur VM, attendez-vous au mode générique par défaut)
- la version du noyau (`uname -r`, `bpf_loop()` nécessite >= 5.17)
- la présence de `clang`, `bpftool`, `iproute2`
- l'usage d'une même paire de machines (machine de test + machine cible)
- l'utilisation des mêmes paramètres (`TRAFFIC_PROFILE`, `REPEATS`, `CONCURRENT_USERS`, `SERVER_IP`)
- un accès SSH sans mot de passe du DUT vers `SERVER_IP` (voir `test_ssh.md`), nécessaire pour un test DPI représentatif

### Vérifier la compatibilité du noyau et des outils

Sur chaque machine, exécuter :

```bash
uname -r
python3 --version
which clang
which bpftool
which ip
which tc
which iperf3
which curl
which hping3
```

Pour vérifier le support XDP et la compatibilité BPF :

```bash
sudo bpftool prog show | head -n 20
sudo ip link show dev <INTERFACE>
sudo bpftool net show dev <INTERFACE>   # confirme le mode réel (native/generic) — voir correctif 2026-08-09
```

Et pour vérifier la version du noyau minimale pour `bpf_loop()` :

```bash
uname -r | awk -F. '{print $1"."$2}'
```

La sortie doit être `5.17` ou supérieure pour que `dpi.c` et `combined.c` puissent fonctionner.

## Prérequis

- Python 3
- `iptables`, `tc`, `curl`, `iperf3`, `nc`, `hping3`
- pour XDP : `clang`, `bpftool`, `iproute2`, et un noyau compatible
- pour un test DPI XDP représentatif : `curl` installé **sur `SERVER_IP`** et un accès SSH sans mot de passe **du DUT vers `SERVER_IP`** (la clé doit être accessible par l'utilisateur qui exécute `main_xdp.py`, généralement `root` via `sudo` — voir `test_ssh.md` §3 et Dépannage)

## Fichiers de documentation

- `etat_du_projet.md` : état d'avancement, corrections, limites et prochaines étapes.
- `test_ssh.md` : procédure pas à pas (quelle commande sur quelle VM) pour préparer l'environnement, configurer SSH, lancer une campagne et déboguer les problèmes courants.
- `scripts/user_space/parameters.md` : paramètres et justification pour la stack `netfilter_tc`
- `scripts/eBPF/parameters.md` : paramètres et justification pour la stack `xdp_ebpf`