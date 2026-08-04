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

### 1. Stack netfilter/tc

```bash
cd scripts/user_space
python3 main_v1.py <SERVER_IP> <TRAFFIC_PROFILE>
```

- `SERVER_IP` : adresse IP du serveur de test.
- `TRAFFIC_PROFILE` : `simple`, `saturated`, ou `malicious`.

### 2. Stack XDP/eBPF

```bash
cd scripts/eBPF
make
sudo python3 main_xdp.py <SERVER_IP> <INTERFACE>
```

- `SERVER_IP` : adresse IP du pair de test.
- `INTERFACE` : interface réseau sur laquelle attacher le hook XDP.

`main_xdp.py` vérifie le support XDP/noyau, charge l'objet `.o`, configure les maps, exécute le plan de trafic, lit les compteurs, puis détache proprement le hook.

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

## Résultats

Chaque script produit :

- un fichier JSON détaillé pour le run
- un fichier CSV historique
- un master CSV cumulatif

Les fichiers CSV utilisent un schéma commun entre les deux stacks pour permettre une comparaison directe sans renommage de colonnes.

## Métriques mesurées

Le projet collecte des métriques fonctionnelles et de performance pour comparer les deux stacks.

### Commun aux deux stacks

- `stack` : `netfilter_tc` ou `xdp_ebpf`
- `cpu_softirq_pct` : part du temps CPU en softirq
- `cpu_context_switches` : nombre de changements de contexte
- `traffic_profile` : profil de trafic testé (`simple`, `saturated`, `malicious`)
- `concurrent_users` : nombre d'utilisateurs simulés simultanément

### Mesures principales côté `netfilter_tc`

- `ping_latency_ms` / `ping_loss_pct` : latence et perte ICMP
- `http_success_rate` : taux de réussite HTTP dans les tests DPI
- `allowed_port_80_ratio` / `blocked_port_23_ratio` : validation de la politique de firewall
- `before_limit_mbps` / `after_limit_mbps` : débit avant et après application du rate limiter
- `pps_flood_pps` / `pps_probe_pps` : capacité en paquets par seconde sur petit paquet
- `detected_count` : nombre de détections DPI
- `kernel_log_count` : compte des logs liés à la DPI
- `https_bypass_ran` : démonstration de contournement HTTPS

### Mesures principales côté `xdp_ebpf`

- `attach_mode` : `native` ou `generic (SKB)` pour l'attache XDP
- compteurs BPF noyau : paquets passés, paquets bloqués, détections par signature, paquets limités, octets passés
- `throughput_mbps` : débit observé pour le module testé
- `extra_metrics_json` : données spécifiques de chaque programme XDP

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

## Passage de deux VM à des tests réels

Tester d'abord sur deux VM est une bonne démarche : cela permet de valider la logique en environnement contrôlé.

Pour passer au matériel réel, vérifier :

- le support XDP natif de la carte réseau
- la version du noyau (`uname -r`, `bpf_loop()` nécessite >= 5.17)
- la présence de `clang`, `bpftool`, `iproute2`
- l'usage d'une même paire de machines (machine de test + machine cible)
- l'utilisation des mêmes paramètres (`TRAFFIC_PROFILE`, `REPEATS`, `CONCURRENT_USERS`, `SERVER_IP`)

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

## Fichiers de documentation

- `etat_du_projet.md` : état d'avancement, corrections, limites et prochaines étapes
- `scripts/user_space/parameters.md` : paramètres et justification pour la stack `netfilter_tc`
- `scripts/eBPF/parameters.md` : paramètres et justification pour la stack `xdp_ebpf`
