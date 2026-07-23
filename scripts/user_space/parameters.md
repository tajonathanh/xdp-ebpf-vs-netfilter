# Test Folder Parameters and Relevance

This document explains the actual test parameters used by the `test/` scripts and why they matter for your combined stack evaluation.

## ⚠️ Précision terminologique : "netfilter/tc" vs "XDP/eBPF" (pas "user-space vs kernel")

Cette suite de tests (`firewall_v1.py`, `dpi_v1.py`, `rate_limiter_v1.py`, `main_v1.py`) mesure une implémentation basée sur **iptables (netfilter) et tc (HTB)**. Ce ne sont pas des mécanismes "user-space" au sens strict : ce sont des outils user-space qui configurent des hooks qui s'exécutent **dans le noyau**, mais **tard** dans le chemin réseau — après l'allocation du `sk_buff` et la traversée complète de la pile IP, avec une évaluation séquentielle des règles.

Une future implémentation **XDP/eBPF** s'exécutera elle aussi dans le noyau, mais **beaucoup plus tôt** — directement au niveau du driver de la carte réseau, avant l'allocation du `sk_buff`, avec un verdict quasi immédiat (`XDP_DROP`/`XDP_PASS`).

Le contraste réel à documenter dans le rapport/mémoire est donc :

| | Stack actuel (`netfilter_tc`) | Futur stack (`xdp_ebpf`) |
|---|---|---|
| Terminologie correcte | Filtrage tardif, post-stack IP | Filtrage précoce, pré-`sk_buff` |
| Où | Hooks netfilter (`NF_HOOK`) + qdisc `tc` | Driver NIC, avant la pile IP |
| Coût par paquet | Traversée de pile + chaîne de règles séquentielle | Programme eBPF exécuté à la réception |

Chaque fichier JSON de résultats porte désormais un champ `"stack"` (valeur actuelle : `"netfilter_tc"`) précisément pour permettre de grouper/filtrer les résultats une fois la version XDP/eBPF ajoutée, sans avoir à changer le nom des fichiers ou le format.

## Nouveaux champs de mesure ajoutés à tous les modules

Pour préparer une comparaison directe avec la future version XDP/eBPF, chaque script (`firewall_v1.py`, `dpi_v1.py`, `rate_limiter_v1.py`, `main_v1.py` en mode combiné) rapporte désormais, en plus de ses métriques existantes :

- **`stack`** : identifiant de l'implémentation testée (`"netfilter_tc"` aujourd'hui, `"xdp_ebpf"` plus tard).
- **`cpu`** : `{"softirq_pct", "irq_pct", "context_switches"}`, calculé à partir de `/proc/stat` avant/après le test. Le softirq est la métrique la plus pertinente : c'est là que s'exécutent les hooks netfilter et la réception réseau, donc son pourcentage d'occupation CPU est le point de comparaison direct attendu face à XDP (censé y passer beaucoup moins de temps par paquet). Cette lecture utilise `/proc/stat` plutôt que `mpstat`/`sysstat` pour ne pas dépendre d'un paquet potentiellement absent sur une VM minimale.
- **`pps_flood` / `pps_probe`** (selon le module) : un test de charge en petits paquets (UDP, 64 octets, débit non bridé via `iperf3 -u -b 0 -l 64`, ou `hping3 --flood` si disponible pour `firewall_v1.py`) qui mesure les **paquets/seconde** effectivement traités. C'est le scénario où un gain XDP/eBPF est le plus susceptible d'apparaître : un test de débit classique (iperf3 TCP, gros segments) ne sollicite quasiment jamais assez le chemin de réception pour révéler un écart entre les deux implémentations.

Ces trois ajouts n'ont **aucun effet sur les métriques existantes** (ping, débit, détection DPI...), ils s'ajoutent en parallèle dans le même fichier JSON.

## Limite connue : la DPI (`dpi_v1.py`) restera probablement hors périmètre de comparaison XDP

La détection par correspondance de chaîne sur le payload HTTP (`sqlmap`, `union select`, etc.) est un traitement de couche 7 avec état/buffering. C'est beaucoup plus difficile — voire impossible en pratique — à porter en XDP/eBPF, à cause des limites du vérificateur eBPF (boucles bornées, accès mémoire restreint, pas de scan libre d'un buffer de taille variable). Il est probable que `dpi_v1.py` reste un point de comparaison "netfilter uniquement", même après l'introduction d'XDP pour le firewall et le rate limiter. À documenter explicitement comme limite connue plutôt que comme oubli.

## Réalisme du trafic : concurrence, timing aléatoire, et démonstration HTTPS

En plus des ajouts de mesure (`stack`, `cpu`, `pps_probe`/`pps_flood` — voir section précédente), les 4 scripts intègrent maintenant trois améliorations orientées **réalisme du trafic généré** (et non plus seulement fidélité de la mesure) :

### 1. `CONCURRENT_USERS` — trafic multi-client simultané

Nouvelle variable d'environnement (défaut `1`), lue par `firewall_v1.py`, `dpi_v1.py`, `rate_limiter_v1.py` et `main_v1.py` (mode combiné).

- **`firewall_v1.py`** : les tentatives de connexion sur les ports autorisé/interdit sont tirées en parallèle (via `ThreadPoolExecutor`) plutôt qu'en boucle séquentielle.
- **`dpi_v1.py`** : les requêtes HTTP bénignes et malveillantes sont envoyées par rafales concurrentes plutôt qu'une par une.
- **`rate_limiter_v1.py`** : ajoute une nouvelle métrique `concurrent_clients` — `CONCURRENT_USERS` processus **iperf3 indépendants** sont lancés en même temps contre le même lien limité. C'est différent du flag `-P` d'iperf3 (qui ouvre plusieurs flux TCP depuis **un seul** processus/client) : ici, on simule plusieurs utilisateurs réels distincts se partageant la même limite de bande passante au même instant.
  - ⚠️ **Prérequis serveur** : le `iperf3 -s` distant doit être lancé **sans** l'option `-1`/`--one-off`, sinon il ne traite qu'un seul client puis s'arrête, ce qui ferait échouer les clients concurrents suivants.
- **`main_v1.py`** (mode combiné) : le plan de trafic (`_build_traffic_plan`) est maintenant exécuté `CONCURRENT_USERS` fois en parallèle, chaque copie ayant son propre timing aléatoire (voir point 2), simulant plusieurs sessions client indépendantes.

Exemple d'utilisation :
```bash
CONCURRENT_USERS=5 INTERFACE=enp0s8 python3 test/main_v1.py
```

### 2. Timing fixe et déterministe (pas aléatoire)

**Ce point a été délibérément revu.** Une première version introduisait un tirage aléatoire (`random.uniform`) sur les délais entre requêtes, dans l'idée d'imiter un trafic réel. Cette approche a été abandonnée : dans une expérience dont le but est de comparer deux implémentations (`netfilter_tc` aujourd'hui, `xdp_ebpf` plus tard), le **stimulus de trafic doit rester strictement identique** entre les deux bras de la comparaison. Si le trafic généré varie (même légèrement, par un tirage aléatoire) d'un run à l'autre, un écart mesuré entre les deux stacks pourrait provenir du bruit dans le trafic plutôt que de l'implémentation testée elle-même — ce qui invaliderait la comparaison.

Les délais entre requêtes (`delay_s`) sont donc **fixes et déterministes**, identiques à chaque exécution, quel que soit le stack testé. La seule variable de charge qui doit varier intentionnellement d'un run à l'autre est `CONCURRENT_USERS` (section précédente) — un paramètre explicite et contrôlé, choisi avant le run, pas un bruit introduit pendant celui-ci.

**Principe à retenir pour la suite du projet** : quand tu ajouteras le stack XDP/eBPF, relance exactement les mêmes commandes avec les mêmes valeurs de `TRAFFIC_PROFILE`, `REPEATS`, `CONCURRENT_USERS`, etc. Seul le champ `"stack"` dans les résultats doit changer — c'est ce qui permettra une comparaison directe et défendable.

### 3. Démonstration HTTPS/TLS — limite réelle de la DPI par string-matching

Nouvelle fonction `_run_https_bypass_demo()` (présente dans `dpi_v1.py` et `main_v1.py`), qui envoie les mêmes charges d'attaque (`malicious_payload_test`, `sqlmap`, `union select`) mais **via HTTPS** plutôt qu'en HTTP clair. L'idée : la DPI par correspondance de chaîne (`iptables -m string`) inspecte les octets en clair du paquet — elle ne peut, par construction, rien voir dans un flux chiffré. Si les compteurs `iptables_hits`/`kernel_log_count` restent à 0 pour ces requêtes HTTPS alors que les mêmes signatures sont bien détectées en clair, c'est une démonstration concrète et mesurable d'une limite réelle et bien documentée de cette approche — un bon point de discussion pour un rapport/mémoire.

Résultat stocké sous la clé `https_bypass_demo` dans le JSON de résultats.

**Ce test est automatiquement ignoré (`"ran": false, "reason": "https_port_unreachable"`) si aucun service TLS n'écoute sur `HTTPS_PORT`** — il ne fait donc jamais échouer le reste du test.

#### Prérequis pour activer la démonstration HTTPS

Le serveur `python3 -m http.server 80` existant ne fait que du HTTP clair. Pour activer ce test, il faut un écouteur TLS sur le serveur distant. Option la plus simple (certificat auto-signé, suffisant pour ce test en laboratoire) :

```bash
# Sur le serveur distant (10.0.0.2 par défaut)
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj "/CN=test"
python3 - <<'EOF'
import http.server, ssl
httpd = http.server.HTTPServer(('0.0.0.0', 8443), http.server.SimpleHTTPRequestHandler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('cert.pem', 'key.pem')
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
EOF
```
Puis lancer les tests avec `HTTPS_PORT=8443` (valeur par défaut déjà utilisée par les scripts, à ajuster si besoin).

Si ce serveur TLS n'est pas démarré, aucune action n'est requise : le test se contente d'être marqué comme non exécuté dans les résultats.

## Robustesse et export des résultats

En plus des ajouts précédents, les 4 scripts ont été renforcés sur deux axes : **la robustesse d'exécution** (ne plus planter pour des raisons non essentielles) et **la simplicité d'export/analyse** (CSV cohérents et directement exploitables).

### Robustesse

- **Wrapper `_run(cmd, critical=True, timeout=15)`** (dupliqué dans les 4 fichiers, volontairement, puisqu'aucun nouveau fichier partagé n'a été créé) : remplace les appels `subprocess.run(..., check=True)` bruts.
  - `critical=True` (par défaut) : équivalent à l'ancien comportement — si la commande échoue, un message clair est affiché puis l'erreur est relevée (ex: "mettre la politique par défaut à DROP" doit réellement s'appliquer, sinon le test entier n'a pas de sens).
  - `critical=False` : utilisé pour les commandes de nettoyage/best-effort (ex: supprimer un qdisc qui n'existe pas encore) — l'échec est loggé mais n'interrompt pas le script.
  - **Timeout systématique** (15s par défaut) sur toutes les commandes, pour qu'une commande bloquée (réseau instable, serveur distant injoignable) ne fige plus le test indéfiniment.
- **`_check_sudo()`** : vérifié en tout début de chaque script (`sudo -n true`). Si `sudo` sans mot de passe n'est pas configuré, le script s'arrête immédiatement avec un message clair plutôt que d'échouer confusément (ou de rester bloqué) au premier `sudo iptables ...`.
- **Timeouts explicites sur `ping`/`iperf3`** dans les boucles de test, avec un message d'avertissement et une valeur de repli si la commande expire, au lieu de laisser le script suspendu.
- **Suppression du `shell=True`** sur les pipes `dmesg | grep ...` (`dpi_v1.py`, `main_v1.py`) : remplacé par un appel direct à `dmesg` suivi d'un filtrage en Python. Aucune entrée utilisateur n'atteignait ce shell aujourd'hui, mais c'est une mauvaise habitude à corriger avant qu'elle ne devienne un risque réel.
- **`cleanup()` non-fatal** dans les 4 scripts : le nettoyage final (`iptables -F`, `tc qdisc del`) ne doit jamais faire planter un bloc `finally` — les erreurs y sont maintenant loggées mais ignorées.
- **Capture des versions d'environnement** (`_capture_environment()`) : `uname -a`, version d'`iptables`, de `tc`, d'`iperf3` selon le module — stockée sous la clé `"environment"` dans chaque JSON de résultats. Utile pour distinguer un écart de résultats dû au code d'un écart dû à une mise à jour système (noyau, iptables...).

### Export et analyse simplifiés

- **CSV cohérent sur les 4 modules** : `dpi_v1.py` n'exportait auparavant que du JSON — il produit maintenant un CSV comme les 3 autres. Toutes les colonnes CSV suivent la même convention de nommage (`stack`, `module`, `target`, `traffic_profile`, `concurrent_users`, `cpu_softirq_pct`, `cpu_context_switches`, `kernel`...), pour pouvoir concaténer directement les 4 fichiers dans un même tableur ou `pandas.concat` sans renommage préalable.
- **Écriture via le module `csv`** (au lieu de concaténation de chaînes manuelle) : gère correctement l'échappement/quoting, évite qu'une valeur contenant une virgule ne corrompe silencieusement le fichier.
- **CSV consolidé en mode individuel** (`main_v1.py`) : `summary_{profil}.csv`, une ligne par module (`firewall_v1`, `dpi_v1`, `rate_limiter_v1`), avec les colonnes communes en premier (alignées entre les lignes) et le reste des métriques spécifiques à chaque module compacté dans une colonne `extra_metrics_json` — lisible directement dans Excel/pandas sans perdre aucune donnée.
- **CSV pour le mode combiné** (`main_v1.py`) : `combined_{profil}.csv`, même convention de colonnes que les modules individuels, en plus du JSON déjà existant.

Résultat pratique : après un run complet, le dossier `results/` contient, pour chaque profil, un fichier `.csv` par module **et** un `.csv` consolidé — directement important dans Excel/LibreOffice/pandas pour la partie analyse du mémoire, sans script de post-traitement supplémentaire.

## Shared test parameters

- `SERVER_IP`
  - Default: `10.0.0.2`
  - Remote host reached by ping, HTTP, and iperf traffic.
- `TRAFFIC_PROFILE`
  - Values: `simple`, `saturated`, `malicious`
  - Chooses how aggressive the generated traffic is.
- `INTERFACE`
  - Default: `enp0s8`
  - The interface used for `tc` rate limiting and cleanup.

## `firewall_v1.py`

### What it uses
- `SERVER_IP`: target for connectivity and policy validation.
- `TRAFFIC_PROFILE`: controls ping and port-check behavior.
- `DEFAULT_INTERFACE` / `INTERFACE`: used for cleanup and support utilities.

### What it does
- Applies a drop-by-default firewall policy.
- Allows SSH and HTTP while blocking other incoming traffic.
- Checks HTTP reachability and measures ping latency.

### Why it matters
- Tests the first line of defense under different traffic loads.
- Verifies that allowed services stay reachable while unauthorized access is blocked.
- Provides latency and loss metrics for the baseline firewall behavior.

## `rate_limiter_v1.py`

### What it uses
- `SERVER_IP`: iperf endpoint.
- `IPERF_PORT`: default `5201`.
- `TRAFFIC_PROFILE`: influences load size and duration.
- `INTERFACE`: where rate limiting is enforced.

### What it does
- Configures `tc`/HTB to throttle traffic on the selected interface.
- Measures throughput with `iperf3` in JSON output mode.
- Reports effective bandwidth, retransmits, and packet loss.

### Why it matters
- Shows how the rate limiter affects throughput under realistic load.
- Uses the same interface and port as the actual traffic stream.
- Produces the core performance metrics for this module.

## `dpi_v1.py`

### What it uses
- `SERVER_IP`: HTTP server target.
- `HTTP_PORT`: default `80`.
- `TRAFFIC_PROFILE`: chooses normal vs suspicious traffic patterns.
- `SIGNATURES`: strings such as `malicious_payload_test` and `sqlmap`.

### What it does
- Adds string-matching DPI rules to `iptables` for HTTP requests.
- Logs suspicious traffic and counts detections.
- Confirms detection with both benign and malicious HTTP probes.

### Why it matters
- Tests application-level inspection on standard HTTP.
- Uses realistic attack payload patterns for DPI validation.
- Generates detection metrics that show whether malicious traffic is caught.

## `main_v1.py`

### Modes
- `individual`: runs `firewall_v1.py`, `rate_limiter_v1.py`, and `dpi_v1.py` separately.
- `combined`: applies firewall, DPI, and rate limiting together and runs a single traffic scenario.

### Why combined mode matters
- Demonstrates how the full defense stack behaves as one system.
- Prevents separate isolated results from hiding interaction effects.
- Captures the performance and detection impact under the same profile.

## Combined report output
The combined JSON file now contains only the core metrics relevant for your project:

- `stack` (nouveau — identifiant de l'implémentation : `"netfilter_tc"`)
- `ping_avg_ms`
- `ping_loss_pct`
- `http_status`
- `http_code`
- `http_time_total_s`
- `throughput_mbps`
- `throughput_retransmits`
- `throughput_lost_packets`
- `pps_probe` (nouveau — débit en paquets/seconde sous forme de sonde UDP petits paquets)
- `kernel_log_count`
- `iptables_hits`
- `cpu` (nouveau — `softirq_pct`, `irq_pct`, `context_switches`)

This trimmed output avoids large raw logs and focuses on actionable results.

## Traffic profiles and relevance

The profile values are selected in [test/main_v1.py](test/main_v1.py) through `get_profile()` and then used by the combined launcher to decide which traffic pattern to generate.

### `simple`
- Defined as light, normal traffic.
- In the code, it corresponds to the basic request pattern used for a normal case: a small HTTP request and a simple DNS lookup.
- It is meant to represent ordinary service use rather than stress or attack behavior.
- This profile is useful for establishing a baseline and verifying that the defense stack behaves correctly under normal conditions.

### `saturated`
- Defined as heavy traffic that stresses the system.
- In the code, it is represented by an `iperf3` test with a large bandwidth target and a longer duration, which is meant to push the network path.
- It is meant to simulate congestion or a busy service under pressure.
- This profile is useful for testing the rate limiter and observing how the firewall and DPI behave when the system is under strain.

### `malicious`
- Defined as traffic that contains suspicious or attack-like content.
- In the code, it uses HTTP requests with payload-like query strings such as `?probe=malicious_payload_test` and `?probe=sqlmap`.
- It is meant to simulate hostile activity rather than normal service traffic.
- This profile is useful for validating that DPI detects suspicious requests and that the overall stack reacts appropriately.

## Realism improvements in this version

- Firewall now uses a restrictive default policy with explicit allow rules.
- DPI uses multiple HTTP payload signatures and logs suspicious hits.
- Rate limiting is implemented with Linux `tc`/HTB instead of a synthetic throttle.

## Is this close enough to reality for your project?

Yes, for a laboratory proof of concept it is already reasonably close to the kind of behavior you want to study.
It is especially useful for showing how a firewall, DPI, and rate limiter behave when they are applied together to the same traffic flow.

However, it is still a simplified model of real-world traffic. It does not yet include:
- mixed user behavior,
- encrypted traffic,
- background noise,
- realistic bursts and timing,
- multiple services running at the same time.


## Practical usage guidance

- Use `combined` mode when you want one result file for the full defense stack.
- Use `TRAFFIC_PROFILE` to compare the same protection stack under normal, saturated, and malicious conditions.
- Set `INTERFACE=enp0s8` so the rate limiter and cleanup target the correct network device.

## Server requirements

The remote test server should run:

- `iperf3 -s -p 5201`
- `sudo python3 -m http.server 80`

If the remote server uses different ports or IP, override `SERVER_IP`, `IPERF_PORT`, or `HTTP_PORT` accordingly.

### Requirements for the new pps measurements

- `iperf3` in UDP mode is used for the `pps_flood`/`pps_probe` metrics; no extra install needed since it is already a dependency of this test suite (make sure the `iperf3 -s` server on the remote host accepts UDP, which it does by default).
- `firewall_v1.py` will use `hping3` for its flood test if installed (`sudo apt install hping3`), and falls back to the iperf3-UDP method automatically if it isn't. Either path works; `hping3` gives a closer approximation of a real SYN flood.
- These probes are short (3 seconds) and generate a burst of small packets — expected on an isolated lab network, but avoid pointing `SERVER_IP` at anything outside your test environment.

## Example command

```bash
cd ~/stage
INTERFACE=enp0s8 python3 test/main_v1.py
```

Then choose `2` for combined mode.

## Métriques choisies et pourquoi elles sont intéressantes

Chaque métrique collectée par les 4 scripts répond à une question précise pour le mémoire/rapport, plutôt que d'être un chiffre collecté "parce que disponible". Le regroupement ci-dessous suit les questions de recherche, pas l'ordre d'apparition dans le JSON.

### Latence et disponibilité du service (`ping_avg_ms`, `ping_loss_pct`, `http_status`, `http_time_total_s`)
- Répond à : *"Le stack de défense dégrade-t-il l'expérience d'un utilisateur légitime ?"*
- Intéressant parce que c'est le compromis central de toute solution de sécurité réseau : bloquer le trafic malveillant sans pénaliser le trafic normal. Une hausse de `ping_avg_ms` ou de `http_time_total_s` entre le profil `simple` et un profil sous charge (`saturated`, `malicious`) quantifie directement ce coût.
- `ping_loss_pct` sert aussi de garde-fou : une perte de paquets anormale sur le profil `simple` indiquerait un problème de configuration (règle trop agressive) plutôt qu'un effet attendu de la charge.

### Débit et qualité du transport (`throughput_mbps`, `throughput_retransmits`, `throughput_lost_packets`)
- Répond à : *"Quelle est la capacité réelle du lien une fois le rate limiter et le firewall actifs ?"*
- `throughput_mbps` valide que le rate limiter `tc`/HTB applique bien la limite annoncée (comparaison attendue vs mesurée) plutôt que de se fier à la seule configuration déclarée.
- `throughput_retransmits`/`throughput_lost_packets` distinguent une limitation de bande passante "propre" (le lien est simplement plus lent) d'une dégradation "sale" (pertes, retransmissions TCP) — deux effets différents à documenter séparément dans l'analyse.

### Débit en paquets/seconde (`pps_probe` / `pps_flood`)
- Répond à : *"Le chemin de traitement tient-il la charge quand le nombre de paquets par seconde augmente, indépendamment du volume total en Mbps ?"*
- Intéressant précisément parce qu'un test de débit classique (gros segments TCP) ne sature quasiment jamais le chemin de réception. Un test en petits paquets UDP force chaque paquet à traverser individuellement la chaîne de règles netfilter — la métrique la plus pertinente pour une comparaison future avec XDP/eBPF (voir section en tête de document), car c'est là qu'un gain de performance apparaîtrait le plus nettement.

### Détection applicative (`kernel_log_count`, `iptables_hits`)
- Répond à : *"La DPI par correspondance de chaîne détecte-t-elle effectivement les charges malveillantes envoyées, et seulement celles-ci ?"*
- Un `iptables_hits` élevé sur le profil `malicious` et proche de zéro sur `simple`/`saturated` valide à la fois la détection (vrais positifs) et l'absence de faux positifs sur du trafic bénin — les deux faces nécessaires pour juger une DPI utilisable.
- `kernel_log_count` recoupe `iptables_hits` via une source indépendante (le journal noyau plutôt que le compteur de règle iptables), ce qui permet de repérer une éventuelle incohérence entre la règle de log et la règle de comptage.

### Limite du string-matching sur trafic chiffré (`https_bypass_demo`)
- Répond à : *"Cette DPI reste-t-elle efficace si le trafic malveillant passe par HTTPS ?"*
- Intéressant parce que c'est une limite structurelle (et non un bug) de l'approche par inspection de payload en clair : le résultat attendu et documenté est que la détection tombe à zéro en HTTPS, ce qui constitue en soi un résultat de mémoire plutôt qu'un échec de test.

### Coût système (`cpu.softirq_pct`, `cpu.irq_pct`, `cpu.context_switches`)
- Répond à : *"Quel est le coût, côté machine, du traitement réseau lui-même — indépendamment de ce que l'utilisateur observe en latence/débit ?"*
- `softirq_pct` est la métrique centrale ici : c'est le contexte d'exécution des hooks netfilter et de la réception réseau, donc le point de comparaison direct et attendu avec un futur stack XDP/eBPF (censé y passer beaucoup moins de temps par paquet).
- `context_switches` complète cette lecture en donnant un indicateur de la pression globale sur l'ordonnanceur pendant le test, utile pour expliquer une variance inhabituelle entre deux runs du même profil.

### Traçabilité de la mesure (`stack`, `environment`, `concurrent_users`)
- Répond à : *"Ce résultat est-il comparable à un autre run, aujourd'hui ou plus tard dans le projet ?"*
- `stack` permet de regrouper/filtrer les résultats une fois une implémentation XDP/eBPF ajoutée, sans changer le format ni les noms de fichiers.
- `environment` (versions noyau/iptables/tc/iperf3) permet d'écarter l'hypothèse qu'un écart de résultats vienne d'une mise à jour système plutôt que du code testé.
- `concurrent_users` documente explicitement la seule variable de charge volontairement variable d'un run à l'autre (voir section sur le timing déterministe) : toute différence de résultat reste ainsi attribuable à un paramètre contrôlé, pas à un artefact de mesure.