# Passer des VM à du matériel réel

Les mesures de ce projet ont été faites sur deux VM. Pour passer à du matériel réel, vérifier :

- le support XDP natif de la carte réseau (voir correctif 2026-08-09 — sur VM, attendez-vous au mode générique par défaut)
- la version du noyau (`uname -r`, `bpf_loop()` nécessite >= 5.17)
- la présence de `clang`, `bpftool`, `iproute2`
- l'usage d'une même paire de machines (machine de test + machine cible)
- l'utilisation des mêmes paramètres (`TRAFFIC_PROFILE`, `REPEATS`, `CONCURRENT_USERS`, `SERVER_IP`)
- un accès SSH sans mot de passe du DUT vers `SERVER_IP`, nécessaire pour un test DPI représentatif

## Vérifier la compatibilité du noyau et des outils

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
