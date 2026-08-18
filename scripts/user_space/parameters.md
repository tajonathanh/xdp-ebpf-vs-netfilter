# Paramètres du dossier `scripts/user_space`

Ce document décrit les variables d'environnement et les choix de profils pour le stack `netfilter_tc`.

## Variables d'environnement

- `SERVER_IP` : adresse IP du serveur de test.
- `HTTP_PORT` : port HTTP cible (défaut `80`).
- `IPERF_PORT` : port iperf3 cible (défaut `5201`).
- `TRAFFIC_PROFILE` : `simple`, `saturated`, `malicious`.
- `REPEATS` : nombre de répétitions de chaque mesure (défaut `3`).
- `CONCURRENT_USERS` : nombre de clients simultanés (défaut `1`).
- `INTERFACE` : interface réseau utilisée pour le rate limiter et le nettoyage (défaut `enp0s8`).
- `HTTPS_PORT` : port TLS optionnel pour la démonstration de contournement DPI.

## Profils de trafic

Les profils définissent des paramètres de charge et de sévérité :

- `simple` : trafic léger, scénario de fonctionnement normal.
- `saturated` : trafic élevé, charge plus forte pour stresser le rate limiter.
- `malicious` : trafic hostile avec plus de requêtes malveillantes et politiques plus strictes.

## Valeurs internes par module

### `firewall_v1.py`

Le profil contrôle :

- ports autorisés
- ports bloqués
- acceptation ICMP
- protection HTTP active ou non

### `dpi_v1.py`

Signatures détectées :

- `malicious_payload_test`
- `sqlmap`
- `union select`

Le profil change le nombre de requêtes bénignes et malveillantes envoyées.

### `rate_limiter_v1.py`

Chaque profil contrôle :

- débit (`rate`)
- rafale (`burst`)
- durée du test
- nombre de flux iperf3

## Conseils d'utilisation

Pour lancer un test avec des paramètres explicites :

```bash
SERVER_IP=10.0.0.2 HTTP_PORT=80 IPERF_PORT=5201 TRAFFIC_PROFILE=saturated REPEATS=3 CONCURRENT_USERS=2 INTERFACE=enp0s8 python3 main_v1.py 10.0.0.2 enp0s8
```

`main_v1.py` accepte désormais :

```bash
python3 main_v1.py <SERVER_IP> <INTERFACE>
```

## Notes de comparaison

Les mêmes variables de paramètres existent dans `scripts/eBPF/main_xdp.py`. Elles permettent de lancer des profils identiques sur les deux stacks et de comparer les résultats sans changer le format CSV/JSON.

> **Correctif (2026-08-06)** : les 4 scripts (`firewall_v1.py`, `dpi_v1.py`,
> `rate_limiter_v1.py`, `main_v1.py::run_combined_mode`) exécutent désormais
> tous la même séquence de benchmark **warm-up → ping → iperf TCP → iperf
> UDP → HTTP → CPU → RAM → export**, alors que seul `rate_limiter_v1.py`
> mesurait un débit avant ce correctif :
> - **Warm-up** (`_run_warmup()`, identique partout) : ping + rafale iperf3
>   TCP de 2s vers la même cible/port que la mesure réelle, résultats
>   ignorés, exécutée une fois juste avant la boucle de répétitions. Sans
>   ça, la toute première répétition mesurée pouvait être pénalisée par un
>   cache ARP/conntrack froid ou par la montée en fréquence du CPU — un
>   écart qui n'a rien à voir avec netfilter/tc vs XDP/eBPF.
> - **iperf TCP / iperf UDP** : `firewall_v1.py` et `dpi_v1.py` n'avaient
>   auparavant aucune mesure de débit — ajout de `_run_iperf_tcp_probe()`
>   (débit TCP) et réutilisation de `_run_pps_probe()` (déjà présent dans
>   `rate_limiter_v1.py`) pour un sondage pps/perte UDP, exécutés une fois
>   par lancement (même cadence que le flood pps existant), afin que
>   `throughput_mbps` / `pps` / `packet_loss_pct` soient des métriques
>   partagées par tous les modules et non plus propres à `rate_limiter_v1.py`.
> - **RAM** : nouvelle paire de fonctions `_read_meminfo()` /
>   `_ram_deltas()` (même source `/proc/meminfo`, même construction
>   avant/après que `_read_proc_stat()` / `_cpu_deltas()` pour le CPU),
>   ajoutée aux 4 scripts. Résultat exposé sous `results["ram"]`
>   (`ram_used_before_mb`, `ram_used_after_mb`, `ram_used_delta_mb`,
>   `ram_used_pct`) et dans les colonnes CSV `ram_used_after_mb` /
>   `ram_used_delta_mb`.
> - **Export** : `master_results.csv` gagne les colonnes `packet_loss_pct`,
>   `pps`, `ram_used_after_mb`, `ram_used_delta_mb`, `test_duration_s` (déjà
>   répercutées dans `MASTER_FIELDNAMES`). `test_duration_s` chronomètre
>   chaque cycle de bout en bout (`time.monotonic()`).
>
> Même correctif appliqué à l'identique côté `scripts/eBPF/main_xdp.py`
> (voir son propre `parameters.md`), avec les mêmes noms de fonctions, les
> mêmes constantes (durée de warm-up 2s, sondes de 3s) et les mêmes clés
> de sortie, pour que les deux `master_results.csv` restent directement
> concaténables sans renommage de colonnes.

> **Correctif (2026-08-14) — direction du trafic** : `rate_limiter_v1.py`
> shapait déjà correctement l'ingress (ifb0 + `mirred` + `iperf3 -R`), mais
> ce choix n'était documenté nulle part et n'avait jamais été répliqué
> ailleurs. Un audit croisé avec `xdp_ebpf` (voir `README.md` et
> `etat_du_projet.md`, correctif du même jour) a montré que
> `main_v1.py::run_combined_mode()` (implémentation de rate limiting propre
> à ce mode, ne réutilisant pas `rate_limiter_v1.py`) shapait encore
> l'**egress** via un simple `tc qdisc ... root`, et que les sondes débit
> standardisées ajoutées le 2026-08-06 dans `firewall_v1.py`/`dpi_v1.py`
> (`_run_iperf_tcp_probe`, `_run_pps_probe`) n'avaient jamais reçu `-R`.
> Les trois fichiers reprennent désormais le même montage ifb0/`mirred`/`-R`
> que `rate_limiter_v1.py`, symétrique du correctif XDP du 2026-08-08 (voir
> `scripts/eBPF/parameters.md`).
>
> **⚠️ Tout CSV/JSON `netfilter_tc` généré avant le 2026-08-14 n'est plus
> comparable** pour `throughput_mbps`/`pps`/`packet_loss_pct`/CPU en mode
> `combined`, et pour `firewall`/`dpi` en mode individuel. Le mode
> individuel `rate_limiter` seul n'est pas affecté (déjà correct).
>
> **Point ouvert, non couvert par ce correctif** : `_check_port()` dans
> `firewall_v1.py` (`allowed_port_80_ratio`/`blocked_port_23_ratio`) teste
> `nc -z SERVER_IP port` **depuis le DUT** — cette connexion sort par
> `OUTPUT`, jamais filtrée par les règles `INPUT` que `setup()` installe.
> Comme `SERVER_IP` héberge en permanence un serveur HTTP (port 80) et
> rien sur le port 23 (voir `test_ssh.md` §1), ces deux ratios valent
> structurellement ≈ 1.0 quel que soit l'état réel du pare-feu du DUT — ce
> n'est pas encore corrigé.