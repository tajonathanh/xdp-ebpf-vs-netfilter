# Paramètres du dossier eBPF/XDP

Ce document explique les paramètres réels utilisés par `main_xdp.py` et les programmes `.c` de ce dossier.

## Variables d'environnement

- `SERVER_IP` : adresse IP du pair de test.
- `INTERFACE` : interface réseau sur laquelle attacher le hook XDP.
- `HTTP_PORT` : port HTTP cible (défaut `80`).
- `IPERF_PORT` : port iperf3 cible (défaut `5201`).
- `REPEATS` : nombre de répétitions du benchmark (défaut `3`).
- `CONCURRENT_USERS` : nombre de requêtes HTTP concurrentes ou clients iperf3 simultanés (défaut `1`).

## Principes

Ce dossier est le pendant XDP/eBPF du stack `netfilter_tc`.

La différence n'est pas "user-space vs kernel" : les deux stacks s'exécutent dans le noyau.
La différence est **où** et **à quel moment** dans le chemin réseau :

- `netfilter_tc` : filtrage tardif, après la pile IP
- `xdp_ebpf` : filtrage précoce, avant l'allocation du `sk_buff`

## Support XDP et compilation

- `make` doit être exécuté dans `scripts/eBPF/` avant de lancer `main_xdp.py`.
- `clang` et les en-têtes BPF sont nécessaires.
- Le kernel doit être compatible avec XDP et le chargement des programmes.
- `dpi.c` et `combined.c` requièrent kernel >= 5.17 pour `bpf_loop()`.

## Choix de conception

### `firewall.c`
- ports autorisés/bloqués
- firewall drop-by-default
- protection HTTP sur les nouvelles connexions SYN

### `rate_limiter.c`
- rate limiter en octets/s pour le port `IPERF_PORT`
- seau à jetons en octets

### `dpi.c`
- scan sur 192 octets de payload HTTP
- signatures de longueur fixe
- `bpf_xdp_load_bytes()` + `bpf_loop()` pour respecter le vérificateur eBPF

### `combined.c`
- combine `run_firewall`, `run_rate_limiter`, `run_dpi`
- verdict `XDP_DROP` immédiat si l'un des modules bloque

## Exemple de commande

```bash
cd scripts/eBPF
make
sudo SERVER_IP=10.0.0.2 INTERFACE=enp0s8 TRAFFIC_PROFILE=simple python3 main_xdp.py
```

ou en argument positionnel :

```bash
cd scripts/eBPF
make
sudo python3 main_xdp.py 10.0.0.2 enp0s8 simple
```

## Comparaison avec netfilter/tc

Les mêmes variables d'environnement et profils sont partagés pour simplifier la comparaison entre les deux stacks.

Chaque résultat porte le champ `stack` :

- `stack: "netfilter_tc"`
- `stack: "xdp_ebpf"`

Cela permet de concaténer et d'analyser les résultats ensemble.
