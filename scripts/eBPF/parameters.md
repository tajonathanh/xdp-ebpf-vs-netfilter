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

> **Correctif (2026-08-05)** : côté pilotage (`main_xdp.py::execute_traffic_plan`),
> la limite est explicitement levée avant chaque mesure "avant limite", à
> chaque répétition (pas seulement au tout début du run) — voir aussi la
> note équivalente dans `scripts/user_space/parameters.md` (`rate_limiter_v1.py`
> avait le même défaut, désormais corrigé des deux côtés pour rester
> comparable).

### `dpi.c`
- scan sur 192 octets de payload HTTP
- signatures de longueur variable, stockées dans un buffer de 24 octets
  (`SIG_LEN`) ; seuls les `sig_len` premiers octets de chaque entrée
  comptent dans la comparaison (voir correctif ci-dessous)
- `bpf_xdp_load_bytes()` + `bpf_loop()` pour respecter le vérificateur eBPF

> **Correctif (2026-08-05)** : la comparaison de signature exigeait
> auparavant une longueur strictement égale à `SIG_LEN` (alors fixé à 20),
> alors qu'aucune des 3 signatures réelles ("malicious_payload_test" = 22
> octets, "sqlmap" = 6, "union select" = 12) ne mesure 20 octets. Résultat :
> `xdp_dpi()` ne détectait jamais rien, quel que soit le trafic envoyé, et
> `dpi_stats`/`detections` restaient à 0 dans tous les runs. `SIG_LEN` est
> désormais 24 (assez pour la plus longue signature sans troncature) et la
> comparaison ne porte plus que sur la longueur réelle de chaque signature.
> Le même correctif s'applique à `combined.c`. **Recompiler avec `make
> clean && make` après ce changement.**

### `combined.c`
- combine `run_firewall`, `run_rate_limiter`, `run_dpi`
- verdict `XDP_DROP` immédiat si l'un des modules bloque

## Exemple de commande

```bash
cd scripts/eBPF
make
sudo SERVER_IP=10.0.0.2 INTERFACE=enp0s8 python3 main_xdp.py
```

Le script demandera ensuite de choisir un profil de trafic si `TRAFFIC_PROFILE` n'est pas défini, puis la protection à évaluer (firewall isolé, DPI isolé, rate limiter isolé, séquentiel, ou combiné global — voir le README).

## Comparaison avec netfilter/tc

Les mêmes variables d'environnement et profils sont partagés pour simplifier la comparaison entre les deux stacks.

> **Correctif (2026-08-05)** : le trafic DPI envoyé par `main_xdp.py` (module
> DPI) ne correspondait pas exactement à celui de `dpi_v1.py`/`main_v1.py` :
> la signature d'attaque était injectée dans l'en-tête HTTP `User-Agent`
> (`curl -A ...`) au lieu de la query string de l'URL (`?probe=...`), et le
> trafic bénin envoyait un faux user-agent sans équivalent côté
> `netfilter_tc`. `_run_curl()` reproduit désormais exactement le même
> schéma de requête que la stack `netfilter_tc`, condition nécessaire pour
> que "mêmes variables d'environnement et profils" ci-dessus implique aussi
> "même trafic réellement envoyé sur le réseau".

Chaque résultat porte le champ `stack` :

- `stack: "netfilter_tc"`
- `stack: "xdp_ebpf"`

Cela permet de concaténer et d'analyser les résultats ensemble.