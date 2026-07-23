# Paramètres du dossier eBPF/XDP

Ce document explique les paramètres réels utilisés par `main_xdp.py` et les programmes `.c` de ce dossier, et pourquoi ils comptent pour ton évaluation du stack combiné.

## Précision terminologique : ce dossier est le bras "XDP/eBPF" de la comparaison

Ce dossier (`firewall.c`, `dpi.c`, `rate_limiter.c`, `combined.c`, `main_xdp.py`) est le pendant XDP/eBPF du stack `netfilter_tc` testé dans `test/`. La différence n'est pas "user-space vs kernel" : les deux stacks s'exécutent dans le noyau. La différence est **où** et **à quel moment** dans le chemin réseau :

| | Stack `netfilter_tc` | Stack `xdp_ebpf` (ce dossier) |
|---|---|---|
| Où | Hooks netfilter (`NF_HOOK`) + qdisc `tc`, après la traversée de la pile IP | Driver de la carte réseau, avant l'allocation du `sk_buff` |
| Verdict | Évaluation séquentielle d'une chaîne de règles | Verdict quasi immédiat (`XDP_DROP`/`XDP_PASS`) dans un seul programme BPF |
| Coût attendu | Traversée complète de la pile réseau par paquet | Coût concentré dans l'exécution du programme eBPF à la réception |

Chaque ligne de résultat produite ici porte `"stack": "xdp_ebpf"`, exactement comme le stack `netfilter_tc` porte `"stack": "netfilter_tc"` côté `test/` — même schéma de colonnes des deux côtés, pour permettre une comparaison directe sans renommage.

## Compilation statique (`Makefile`)

- Les 4 fichiers `.c` (`firewall.c`, `dpi.c`, `rate_limiter.c`, `combined.c`) sont compilés en bytecode BPF pur via `clang -O2 -target bpf`, sans passer par un JIT ou un compilateur au runtime (pas de bcc). Les `.o` produits sont chargés tels quels par `main_xdp.py`.
- `check-toolchain` vérifie la présence de `clang` et des en-têtes noyau (`/usr/include/linux/bpf.h`) avant de compiler, pour échouer avec un message clair plutôt qu'une erreur clang cryptique.
- Le triplet multiarch est détecté via `dpkg-architecture -qDEB_HOST_MULTIARCH` (avec repli sur `clang -dumpmachine` puis `uname -m`), pour rester portable entre x86_64 et arm64 au lieu d'être figé en dur. **Correctif appliqué** : `clang -dumpmachine` seul renvoie le triplet par défaut de LLVM (`x86_64-pc-linux-gnu`), qui ne correspond pas au dossier multiarch réel de Debian/Ubuntu (`x86_64-linux-gnu`, sans `-pc-`) — ce qui faisait échouer la compilation avec `asm/types.h file not found` avant la correction. `dpkg-architecture` donne directement le triplet attendu par le système de paquets.
- Compiler les 4 `.c` requiert aussi les en-têtes glibc 32 bits (`gcc-multilib` / `libc6-dev-i386`) sur certains systèmes, sinon `common.h` échoue avec `gnu/stubs-32.h file not found` — effet de bord de l'inclusion de headers glibc (`linux/tcp.h`, etc.) dans une compilation `clang -target bpf`.
- Commande : `make` dans ce dossier, avant tout lancement de `main_xdp.py` — le script s'arrête avec un message explicite ("avez-vous oublié `make` ?") si le `.o` attendu est introuvable.

## Paramètres partagés

- `SERVER_IP`
  - Défaut : `10.0.0.2`
  - Hôte distant utilisé pour ping, HTTP et iperf3, identique au stack `netfilter_tc`.
- `INTERFACE`
  - Défaut : `enp0s8`
  - Interface sur laquelle le programme XDP est attaché (mode natif si le driver le supporte, repli automatique en mode générique/SKB sinon).
- `HTTP_PORT`
  - Défaut : `80`
  - Port cible pour les requêtes curl et la DPI.
- `IPERF_PORT`
  - Défaut : `5201`
  - Port surveillé par le rate limiter et utilisé par le client iperf3.
- `CONCURRENT_USERS`
  - Défaut : `1`
  - Nombre de requêtes HTTP concurrentes envoyées (`ThreadPoolExecutor`) pendant le plan de trafic DPI/firewall.
- `REPEATS`
  - Défaut : `3`
  - Reporté tel quel dans chaque ligne de résultat, pour rester comparable au champ `repeats` du stack `netfilter_tc` (non utilisé pour répéter le run automatiquement dans ce script).

## `firewall.c` (`xdp_firewall`)

### Ce qu'il fait
- Autorise SSH (port 22) sans condition.
- Bloque une liste explicite de ports sensibles (`blocked_ports` : 23, 445, 3389).
- Autorise une liste explicite de ports (`allowed_ports` : 22, `HTTP_PORT`, 53) en entrée ou en sortie.
- Applique un rate limit spécifique aux nouvelles connexions HTTP (SYN sans ACK sur le port 80) via un bucket à jetons (`http_conn_bkt`, 10 jetons, recharge toutes les 3s) si `CFG_PROTECT_HTTP` est activé.
- Journalise chaque verdict dans la map `stats` (index 0 = passé, 1 = rejeté, 2 = ICMP autorisé, 3 = rejeté pour cause de rate limit HTTP).

### Pourquoi il compte
- C'est l'équivalent direct de la politique drop-by-default de `firewall_v1.py`, mais évalué avant l'allocation du `sk_buff` plutôt qu'après la traversée de la pile IP — le point de comparaison central pour la métrique `pps_probe`/`pps_flood`.

## `rate_limiter.c` (`xdp_rate_limiter`)

### Ce qu'il fait
- Limite le débit (en octets/seconde) du trafic TCP à destination ou en provenance du port surveillé (`rl_config[2]`, `IPERF_PORT` par défaut) via un seau à jetons en octets (`rl_bucket`).
- Le taux (`rl_config[0]`) et la capacité de rafale (`rl_config[1]`) sont configurés par `main_xdp.py` (`configure_rate_limiter_maps`, défauts : 1 000 000 o/s, rafale 250 000 o).
- Compte dans `rl_stats` : index 0 = paquets conformes, 1 = paquets rejetés, 2 = octets conformes cumulés.

### Pourquoi il compte
- Équivalent XDP du rate limiter `tc`/HTB : permet de comparer un débit appliqué **avant** la pile IP (ici) à un débit appliqué **après** (qdisc `tc`), à taux configuré identique.

## `dpi.c` (`xdp_dpi`)

### Ce qu'il fait
- N'inspecte que le trafic TCP sur le port HTTP configuré (`http_port_cfg`).
- Compare le payload HTTP à 3 signatures fixes (`malicious_payload_test`, `sqlmap`, `union select`), chacune paddée à 20 octets exacts, sur une fenêtre de recherche de 192 octets (`MAX_SCAN`).
- La fenêtre de scan (`SCAN_BUF_SIZE = MAX_SCAN + SIG_LEN = 212` octets) est d'abord copiée **une seule fois** depuis le paquet vers un buffer local (pile) via `bpf_xdp_load_bytes()` — le bornage contre `data_end` se fait donc une seule fois, côté noyau, plutôt qu'à chaque offset testé. Requiert kernel ≥ 5.10.
- Le scan lui-même (recherche de la signature à chaque offset possible du buffer local) est fait via `bpf_loop()` : le callback `scan_cb` compare la signature octet par octet (XOR) à un offset donné, et le vérifieur n'analyse ce callback qu'une seule fois, indépendamment du nombre réel d'itérations. Requiert kernel ≥ 5.17.
- `match_one_signature` est compilée en fonction BPF-to-BPF réelle (`__noinline`) plutôt qu'inlinée : appelée 3 fois (une par signature), l'inliner forcerait le vérifieur à ré-analyser la boucle 3 fois, ce qui pousse vers l'erreur "jumps too complex" (`-E2BIG`). Compiler la fonction une seule fois garde le travail du vérifieur borné.
- Compte les détections par signature dans `detections`, et le total dans `dpi_stats` (index 0 = passé, 1 = rejeté).

### Deux correctifs vérifieur appliqués (importants pour comprendre le code)
- **`scan_cb` borne explicitement `index`** (`if (index > MAX_SCAN) return 1;`) avant de calculer `m->buf + index`. `bpf_loop()` vérifie son callback une seule fois, indépendamment du site d'appel : il ne connaît pas la valeur réelle de `nr_loops` passée au site d'appel et traite donc `index` comme un `u32` non borné. Sans ce test sur une constante littérale, le vérifieur ne peut pas prouver que l'accès reste dans les limites du buffer local (pile) et rejette avec `invalid unbounded variable-offset read from stack` (`-EACCES`).
- **Le test `avail == 0` est isolé dans son propre `if`, avec une barrière de compilation** (`asm volatile("" : "+r"(avail));`) juste après le calcul/bornage d'`avail`. Sans cette barrière, clang recompile spontanément `avail == 0` en une comparaison directe des pointeurs (`data_end == payload`) plutôt que d'utiliser la variable `avail` elle-même (celle passée en taille à `bpf_xdp_load_bytes`) — le vérifieur ne relie alors jamais "on a exclu `avail == 0`" à la valeur réellement passée au helper, et rejette l'appel avec `invalid zero-sized read`.

### Pourquoi il compte
- Documente une limite connue et attendue de cette architecture : par construction, l'inspection de payload en clair sur des signatures de longueur fixe est ce que le vérifieur eBPF peut encore accepter, mais impose des contraintes (padding exact, boucle bornée, pas de scan libre, buffer local plutôt que pointeur paquet) qui n'existent pas côté `iptables -m string`. C'est un point de comparaison qualitatif important pour le mémoire, en plus du point quantitatif (débit/latence).

## `combined.c` (`xdp_combined_stack`)

### Ce qu'il fait
- Réunit les trois logiques ci-dessus (`run_firewall`, `run_rate_limiter`, `run_dpi`) dans un seul programme XDP, appelées séquentiellement sur le même paquet : un verdict `XDP_DROP` de n'importe laquelle des trois arrête immédiatement le traitement.
- Toutes les maps des trois modules sont déclarées et utilisées dans ce même fichier (pas d'`include` de fichier `.o` externe : les BPF-to-BPF calls et maps doivent vivre dans le même objet ELF chargé).
- `run_dpi` utilise exactement la même implémentation que `xdp_dpi` dans `dpi.c` (buffer local via `bpf_xdp_load_bytes` + scan via `bpf_loop` avec `index` borné + barrière de compilation sur `avail`, voir la section `dpi.c` ci-dessus pour le détail). **Correctif appliqué** : la version initiale de `combined.c` scannait encore directement le pointeur paquet dans une boucle dynamique (`for (int offset = 0; offset < MAX_SCAN; offset++)`) — le pattern que `dpi.c` avait justement abandonné pour cause d'échec vérifieur. Cette incohérence entre les deux fichiers faisait planter le chargement de `combined.o` en mode 5 alors que `dpi.o` isolé se chargeait normalement en mode 2.

### Pourquoi il compte
- Équivalent direct du mode `combined` de `main_v1.py` côté `netfilter_tc` : mesure le stack complet comme un seul système plutôt que trois modules isolés, pour capturer les effets d'interaction (ex. un paquet ralenti par le rate limiter avant même d'atteindre l'inspection DPI).

## `main_xdp.py`

### Modes (`mode_choice`)
- `1`/`2`/`3` : module isolé (`firewall.o`, `dpi.o`, `rate_limiter.o`).
- `4` : mode séquentiel — les trois `.o` isolés sont chargés et testés l'un après l'autre.
- `5` : mode combiné — charge `combined.o` et configure les trois jeux de maps en une fois.

### Cycle de vie d'un module (`run_benchmark_cycle`)
1. Recherche le `.o` attendu (répertoire courant, `eBPF/`, ou `../eBPF/`) — échec explicite si `make` n'a pas été lancé.
2. Capture `/proc/stat` avant le test (`cpu_before`).
3. Attache le programme XDP sur `INTERFACE` via `ip link` (tentative en mode natif, repli automatique en mode générique/SKB si le driver ne supporte pas XDP natif).
4. Résout les maps du programme chargé via `bpftool` (pas de nom de map codé en dur côté `id` : recherche par nom après résolution du `prog_id`).
5. Configure les maps du module (ports autorisés/bloqués, signatures DPI, taux du rate limiter).
6. Exécute le plan de trafic (`execute_traffic_plan`) selon le profil choisi.
7. Affiche les compteurs noyau lus en direct (`_display_live_kernel_stats`).
8. Détache le programme XDP (`finally`, donc même en cas d'erreur pendant le test).
9. Capture `/proc/stat` après le test (`cpu_after`), calcule les deltas CPU, écrit une ligne dans `results/master_benchmarks.csv`.

### Profils de trafic (`chosen_profile`)
- `simple` : ping + vérification des ports 80 (autorisé) et 23 (bloqué) ; requête HTTP bénigne unique.
- `saturated` : identique à `simple`, plus un flood SYN `hping3` sur le port 23 (si `hping3` est installé) et un client iperf3 de durée plus longue (6s au lieu de 4s).
- `malicious` : identique à `simple`, plus des requêtes HTTP concurrentes portant les signatures DPI (`malicious_payload_test`, `sqlmap`) en plus de la requête bénigne.

### Sortie CSV (`results/master_benchmarks.csv`)
Une ligne par cycle de benchmark (donc par module testé), avec les colonnes : `module`, `stack`, `target`, `traffic_profile`, `repeats`, `concurrent_users`, `cpu_softirq_pct`, `cpu_context_switches`, `status`, `extra_metrics_json` (contient les métriques spécifiques au module : `ping_ok`, `port_80_allowed`, `port_23_blocked`, `http_success_rate`, `throughput_mbps` selon le module testé) — même convention de colonnes que les CSV du stack `netfilter_tc`, pour permettre une concaténation directe.

## Prérequis serveur distant

- `iperf3 -s -p 5201` (sans `-1`/`--one-off` si des clients concurrents doivent s'enchaîner).
- `python3 -m http.server 80` (ou équivalent) pour les requêtes curl et la DPI.

## Prérequis machine locale (celle qui charge le programme XDP)

- Exécution en root obligatoire (`_check_sudo` vérifie `os.getuid() != 0` — plus strict que le `sudo -n true` utilisé côté `netfilter_tc`, car le chargement XDP natif nécessite des capacités noyau que `sudo` seul ne suffit pas toujours à déléguer proprement).
- `ip` (iproute2) et `bpftool` (`linux-tools-$(uname -r)` ou équivalent) doivent être installés — vérifié explicitement avant toute tentative d'attache.
- `clang` et les en-têtes noyau BPF pour la compilation (voir Makefile).
- Noyau ≥ 5.17 pour `bpf_loop()` (scan des signatures DPI dans `dpi.c` et `combined.c`) et ≥ 5.10 pour `bpf_xdp_load_bytes()` (copie de la fenêtre de scan). En dessous, `dpi.o`/`combined.o` échoueront au chargement quel que soit l'état du code.

## Exemple de commande

```bash
cd eBPF
make
sudo INTERFACE=enp0s8 SERVER_IP=10.0.0.2 python3 main_xdp.py
```

Puis choisir le profil de trafic (1-3) et le mode (1-5, `5` pour le stack combiné complet).

## Métriques choisies et pourquoi elles sont intéressantes

Comme pour le stack `netfilter_tc`, chaque métrique répond à une question précise pour la comparaison des deux stacks — pas à une simple disponibilité de la donnée.

### Verdicts par module (`stats`, `rl_stats`, `dpi_stats`, `detections`)
- Répond à : *"Chaque module XDP prend-il les bons verdicts (passer le trafic légitime, rejeter le trafic interdit/malveillant/hors-limite) ?"*
- Ces compteurs, lus directement depuis les maps noyau via `bpftool`, sont l'équivalent XDP de `iptables_hits`/`kernel_log_count` côté `netfilter_tc` : même rôle (valider vrais positifs et absence de faux positifs), mais lus à la source (la map BPF elle-même) plutôt que via un journal (`dmesg`) ou un compteur de règle `iptables`.
- `detections` (par signature DPI) permet, en plus du total, de vérifier qu'aucune des 3 signatures n'est "morte" (jamais déclenchée faute de padding correct par exemple).

### Coût système (`cpu_softirq_pct`, `cpu_context_switches`)
- Répond à : *"Le traitement réseau coûte-t-il moins cher au CPU en XDP qu'en netfilter/tc, à charge égale ?"*
- C'est la métrique de comparaison la plus directe entre les deux stacks (mêmes noms de colonnes des deux côtés). Une baisse significative de `cpu_softirq_pct` en XDP par rapport à `netfilter_tc`, sur le même profil de trafic, est le résultat quantitatif central attendu du mémoire — puisque XDP s'exécute avant l'allocation du `sk_buff` et évite une partie du travail fait en softirq par la pile IP classique.
- `cpu_context_switches` sert de garde-fou pour écarter une variance due à la charge globale de la VM plutôt qu'au stack testé.

### Débit et disponibilité (`throughput_mbps`, `ping_ok`, `port_80_allowed`, `port_23_blocked`, `http_success_rate`)
- Répond à : *"Le service reste-t-il utilisable, et à quel débit, une fois le programme XDP attaché ?"*
- Rôle identique aux métriques `throughput_mbps`/`ping_avg_ms`/`http_status` du stack `netfilter_tc` : valider que la protection ne casse pas le trafic légitime, avec les mêmes profils de trafic (`simple`, `saturated`, `malicious`) pour rester comparable point par point.
- `port_23_blocked` et `port_80_allowed` sont des booléens de conformité de politique : ils confirment que le programme XDP applique la même politique déclarée (SSH/HTTP/DNS autorisés, Telnet/SMB/RDP bloqués) que `firewall_v1.py`, condition nécessaire pour que toute différence de performance mesurée soit imputable au mécanisme (XDP vs netfilter) et non à une politique différente.

### Traçabilité (`stack`, `traffic_profile`, `concurrent_users`, `repeats`, mode d'attache natif/générique)
- Répond à : *"Ce résultat XDP est-il comparable ligne à ligne à un résultat `netfilter_tc` ?"*
- `stack: "xdp_ebpf"` et le même schéma de colonnes que côté `netfilter_tc` permettent de concaténer directement les deux jeux de CSV pour l'analyse finale.
- Le mode d'attache effectif (natif vs générique/SKB), affiché au chargement mais actuellement non écrit dans le CSV, est une information à ajouter manuellement au rapport si le mode générique a été utilisé : le mode générique (SKB) réintroduit une partie du coût que XDP natif est censé éviter, ce qui change l'interprétation d'un éventuel gain de `cpu_softirq_pct` mesuré.

## Journal des correctifs appliqués

Trois problèmes distincts ont bloqué la compilation puis le chargement de la stack sur la machine de test, corrigés dans cet ordre :

1. **`Makefile` — mauvais triplet multiarch** : `clang -dumpmachine` renvoie le triplet par défaut de LLVM (`x86_64-pc-linux-gnu`), différent du dossier multiarch réel de Debian/Ubuntu (`x86_64-linux-gnu`). Résultat : `asm/types.h file not found` dès `common.h`, avant même d'atteindre le code XDP. Corrigé en préférant `dpkg-architecture -qDEB_HOST_MULTIARCH`.
2. **`dpi.c` — lecture pile non bornée dans `scan_cb`** : `bpf_loop()` analyse son callback indépendamment du site d'appel, donc `index` y est vu comme un `u32` totalement libre. `m->buf + index` était donc un accès pile à offset non prouvé borné → `invalid unbounded variable-offset read from stack` (`-EACCES`) au chargement. Corrigé par un test explicite `if (index > MAX_SCAN) return 1;` en tête du callback.
3. **`dpi.c` — appel `bpf_xdp_load_bytes` avec une taille vue comme potentiellement nulle** : le test `avail == 0 || bpf_xdp_load_bytes(...) < 0)` était recompilé par clang en une comparaison de pointeurs (`data_end == payload`) déconnectée du registre `avail` réellement passé en taille au helper → `invalid zero-sized read`. Corrigé en isolant le test `avail == 0` dans son propre `if`, avec une barrière de compilation (`asm volatile("" : "+r"(avail));`) forçant clang à garder `avail` comme registre concret à cet endroit.
4. **`combined.c` — incohérence avec `dpi.c`** : `combined.c` n'avait pas reçu le correctif historique (documenté dans les commentaires de `dpi.c`) qui avait fait passer le scan DPI d'une boucle dynamique sur pointeur paquet à `bpf_loop()` + buffer local. `run_dpi`/`match_one_signature` dans `combined.c` scannaient donc encore directement le paquet, un pattern qui fait exploser le nombre d'états à explorer pour le vérifieur. Corrigé en reportant dans `combined.c` exactement la même implémentation que `dpi.c` (points 2 et 3 inclus).

Chaque correctif a été validé par compilation réelle (`clang -O2 -target bpf`) et, pour les points 2-4, confirmé en conditions réelles sur la machine de test (log du vérifieur eBPF).