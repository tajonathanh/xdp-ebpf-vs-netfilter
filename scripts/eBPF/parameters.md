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

> **Correctif (2026-08-06)** : `run_benchmark_cycle()` / `execute_traffic_plan()`
> suivent désormais la même séquence **warm-up → ping → iperf TCP → iperf
> UDP → HTTP → CPU → RAM → export** que les 4 scripts `scripts/user_space`
> (voir leur `parameters.md` pour le détail complet du correctif). Côté
> `main_xdp.py` :
> - `_run_warmup()` (même cible/port/durée 2s que côté netfilter/tc) est
>   appelée une fois par cycle, après l'attache XDP et la configuration des
>   maps du module, avant la boucle de répétitions — pour que le hook
>   filtre/limite déjà comme il le fera pendant la mesure réelle.
> - Les blocs `firewall` et `dpi` d'`execute_traffic_plan()` exécutent
>   désormais aussi une sonde débit iperf TCP (réutilise `_run_iperf_client()`,
>   déjà utilisé par le module `rate_limiter`) et une sonde pps/perte UDP
>   (réutilise `_run_pps_probe()`), une fois par lancement — même cadence
>   que le flood pps existant. `_run_pps_probe()` a été corrigée pour
>   capturer aussi `lost_packets` (absent auparavant), condition nécessaire
>   pour calculer `packet_loss_pct` avec la même formule que côté
>   `rate_limiter_v1.py`.
> - `_read_meminfo()` / `_ram_deltas()` (mêmes clés `/proc/meminfo` que côté
>   netfilter/tc) encadrent chaque cycle, exposées sous `results["ram"]` et
>   dans les colonnes CSV `ram_used_after_mb` / `ram_used_delta_mb`.
> - `MASTER_FIELDNAMES` gagne `packet_loss_pct`, `pps`, `ram_used_after_mb`,
>   `ram_used_delta_mb`, `test_duration_s` — **exactement les mêmes noms de
>   colonnes**, dans le même ordre, que `scripts/user_space/main_v1.py`,
>   pour que les deux `master_results.csv` se concatènent sans renommage.
>
> Aucune modification des fichiers `.c` : la logique noyau de chaque
> module (`firewall.c`, `rate_limiter.c`, `dpi.c`, `combined.c`) est
> inchangée — seule la couche de pilotage Python est concernée par ce
> correctif d'équivalence méthodologique.

> **Correctif (2026-08-08) — direction du trafic (ingress vs egress)** :
> un hook XDP natif est **ingress-only**. Comme `main_xdp.py` est toujours
> le client iperf3/curl (`iperf3 -c SERVER_IP`), le trafic de test massif
> partait en **egress** — invisible pour son propre hook. Avant ce
> correctif : `kstat_rl_dropped = 0` et `after_limit_mbps ≈
> before_limit_mbps` quelle que soit la limite configurée,
> `kstat_dpi_legit` figé à 0, aucune détection DPI possible.
>
> - **Rate limiter + sondes TCP/UDP (firewall, dpi)** : `_run_iperf_client()`
>   et `_run_pps_probe()` utilisent désormais `iperf3 -R` par défaut — le
>   serveur iperf3 sur `SERVER_IP` pousse les données vers le DUT au lieu
>   de l'inverse.
> - **DPI (charge utile HTTP)** : pas d'équivalent `-R` pour une requête
>   HTTP. Nouveau mécanisme optionnel activé par `SSH_USER`/`SSH_HOST` :
>   un serveur HTTP local démarre sur le DUT, puis les requêtes `curl`
>   sont déclenchées **depuis `SSH_HOST`, via SSH,** vers l'IP locale du
>   DUT. Sans `SSH_USER`, repli automatique sur l'ancien comportement
>   (non représentatif) avec avertissement.
>
> Confirmé en conditions réelles (VM) le 2026-08-10. Voir `README.md`
> pour le détail complet, et le correctif symétrique du 2026-08-14 côté
> `scripts/user_space/parameters.md` : `rate_limiter_v1.py` avait déjà ce
> traitement mais il n'avait jamais été répliqué sur `main_v1.py`
> (mode combiné), `firewall_v1.py` et `dpi_v1.py` avant cette date.

### Correctifs ultérieurs (2026-08-09 à 2026-08-22)

Résumé côté `main_xdp.py` uniquement — le détail complet et le rationale
de chaque correctif sont dans `README.md` (mêmes dates) :

- **2026-08-09** : `attach_mode` (`native`/`generic (SKB)`) est recalé sur
  `bpftool net show` plutôt que sur le seul code de sortie de
  `ip link set` — ce dernier peut rapporter un faux succès en mode natif
  alors que le noyau/driver bascule silencieusement en générique
  (observé en pratique sur les VM de test). `results/` est aussi recréé
  défensivement avant chaque écriture, et `_append_master_row()` renvoie
  un vrai statut de succès/échec.
- **2026-08-14** : la comparaison DPI porte désormais sur la forme
  réellement transmise sur le fil (`configure_dpi_maps()` stocke
  `quote("union select")` = `union%20select`), ce qui corrige la
  signature `union_select` qui ne déclenchait jamais aucune détection.
  `_check_port()` (module firewall) est désormais fiabilisé par
  `_check_port_via_peer()` : avec `SSH_USER`/`SSH_HOST` configurés, la
  vérification `nc -z` est déclenchée **depuis `SSH_HOST`** vers l'IP
  locale du DUT (avec un service d'écoute réel sur les ports 80 et 23),
  au lieu de tester la joignabilité de `SERVER_IP` depuis le DUT
  (`OUTPUT`, jamais filtré par les règles `INPUT` testées). Sans
  `SSH_USER`, repli automatique sur l'ancien comportement (avec
  avertissement) — `allowed_port_80_ratio`/`blocked_port_23_ratio` ne
  sont alors toujours pas significatifs. `MASTER_FIELDNAMES` gagne aussi
  `interface`/`repeats`/`repeats_completed`, déjà calculés en interne
  mais jamais exposés comme colonnes du CSV maître avant cette date.
- **2026-08-21** : `_run_iperf_client()` renvoie `None` (au lieu de
  `mbps: 0.0`) sur un échec réel d'iperf3 (timeout, JSON invalide), pour
  qu'un échec de mesure ne soit plus indiscernable d'un débit réellement
  nul et soit bien exclu de la moyenne par `_aggregate_repeats()`.
- **2026-08-22** : les sondes débit/pps des modules `firewall`/`dpi`
  (`_run_iperf_client()`/`_run_pps_probe()` dans `execute_traffic_plan()`)
  sont désormais mesurées à **chaque** répétition plutôt qu'une seule
  fois à la dernière — les colonnes `throughput_mbps`/`pps` du CSV maître
  viennent déjà de la moyenne des répétitions (`_aggregate_repeats()`),
  donc un échec isolé d'une seule répétition n'efface plus toute la
  métrique, il est simplement exclu de la moyenne.