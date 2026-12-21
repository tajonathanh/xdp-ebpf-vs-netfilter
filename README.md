# Filtrage réseau sous Linux : netfilter/tc contre XDP/eBPF

Ce projet compare deux façons de protéger une machine Linux contre du trafic indésirable, en implémentant les mêmes protections sur les deux et en les mesurant avec le même plan de trafic.

- `netfilter_tc` filtre tard, après la pile IP, avec des règles `iptables` et des qdiscs `tc`.
- `xdp_ebpf` filtre tôt, dans un hook XDP, avant même l'allocation du `sk_buff`. Les programmes sont écrits en C et chargés dans le noyau.

Les deux piles tournent dans le noyau. Ce qui les sépare, c'est l'endroit du chemin réseau où la décision est prise.

Chaque pile implémente trois protections, testables seules ou ensemble dans un mode combiné qui les applique au même flux :

- un pare-feu (ports autorisés et bloqués) ;
- une inspection de paquets (DPI) qui cherche des signatures dans les requêtes HTTP ;
- un limiteur de débit.

Les deux piles exportent leurs résultats (JSON détaillé, CSV par run, CSV maître cumulatif) avec le même schéma de colonnes, pour qu'on puisse les comparer directement : débit, paquets par seconde, pertes, latence, part du CPU en softirq, changements de contexte, RAM, taux de réussite HTTP, détections DPI et paquets bloqués ou limités. La liste complète est dans [`docs/metriques.md`](docs/metriques.md).

## Ce que le projet a mis en évidence

- Un hook XDP ne voit que le trafic entrant. Pour mesurer quelque chose, le trafic de test doit donc arriver sur la machine testée : iperf3 tourne en mode inversé (`-R`), et les requêtes HTTP de la DPI partent de la machine d'en face, via SSH. Côté netfilter, le limiteur de débit agit lui aussi sur l'entrée, via `ifb0` et une redirection `mirred`, pour que les deux piles mesurent le même sens.
- Sur une VM, `ip link set ... xdp` peut annoncer le mode natif alors que le pilote réseau virtuel bascule en mode générique (SKB) sans prévenir. Le script relit le mode réel avec `bpftool net show`.
- La DPI en XDP est plus limitée que celle d'`iptables`, à cause des contraintes du vérificateur eBPF. Elle utilise `bpf_loop()`, ce qui demande un noyau 5.17 ou plus récent.
- Une signature contenant un espace n'était jamais détectée, ni par XDP ni par `iptables`, parce que l'URL l'encodait en `%20`. Les deux piles comparent maintenant la forme réellement envoyée sur le réseau.

## Structure

```
scripts/
  user_space/   pile netfilter_tc
    firewall_v1.py, dpi_v1.py, rate_limiter_v1.py   un module chacun
    main_v1.py                                      lanceur, avec le mode combiné
    parameters.md                                   paramètres et choix de valeurs
  eBPF/         pile xdp_ebpf
    firewall.c, dpi.c, rate_limiter.c, combined.c   programmes XDP
    common.h, Makefile
    main_xdp.py                                     chargement, plan de trafic, lecture des compteurs
    parameters.md
docs/
  metriques.md, materiel-reel.md
```

## Environnement de test

Il faut deux machines (des VM ont suffi pour ce projet) :

- la machine testée (DUT), qui exécute les scripts et porte les protections ;
- la machine `SERVER_IP` en face, qui fait tourner `iperf3 -s` et un serveur HTTP.

Pour que la DPI et la vérification du pare-feu soient représentatives, le trafic doit venir de `SERVER_IP` vers le DUT. Il faut donc un accès SSH sans mot de passe du DUT vers `SERVER_IP`, avec une clé lisible par l'utilisateur qui lance les scripts (en général `root`, via `sudo`), et `curl` installé sur `SERVER_IP`. Sans `SSH_USER`, les scripts reviennent à un test local et l'affichent en avertissement.

Prérequis sur le DUT : Python 3, `iptables`, `tc`, `curl`, `iperf3`, `nc`, `hping3`, et pour XDP `clang`, `bpftool`, `iproute2` et un noyau 5.17 ou plus récent.

## Lancer une mesure

Pile netfilter/tc :

```bash
cd scripts/user_space
python3 main_v1.py <SERVER_IP> <INTERFACE> [individual|combined]
```

`main_v1.py` appelle `sudo` lui-même pour `iptables` et `tc`, et vérifie au démarrage que `sudo` fonctionne sans mot de passe.

Pile XDP/eBPF :

```bash
cd scripts/eBPF
make
sudo SSH_USER=<utilisateur> python3 main_xdp.py <SERVER_IP> <INTERFACE>
```

Chaque script demande un profil de trafic (`simple`, `saturated` ou `malicious`) si `TRAFFIC_PROFILE` n'est pas défini. `main_v1.py` demande le mode (modules un par un, ou combiné) s'il n'est pas passé en argument. `main_xdp.py` demande quoi évaluer : le pare-feu, la DPI ou le limiteur seuls, les trois à la suite, ou le programme combiné. Pour chaque module, il vérifie le support XDP, charge l'objet `.o`, configure les maps, joue le plan de trafic `REPEATS` fois, lit les compteurs du noyau puis détache le hook, y compris après un `Ctrl+C`.

Variables d'environnement communes aux deux piles :

| Variable | Rôle | Défaut |
|---|---|---|
| `SERVER_IP` | machine en face | `10.0.0.2` |
| `INTERFACE` | interface pour `tc` et le hook XDP | `enp0s8` |
| `TRAFFIC_PROFILE` | `simple`, `saturated` ou `malicious` | demandé au lancement |
| `REPEATS` | répétitions de chaque mesure | `3` |
| `CONCURRENT_USERS` | clients simultanés | `1` |
| `HTTP_PORT`, `IPERF_PORT` | ports cibles | `80`, `5201` |
| `HTTPS_PORT` | port TLS pour le test HTTPS de la DPI netfilter | `8443` |
| `SSH_USER`, `SSH_HOST` | lance la DPI et le test des ports depuis la machine d'en face | aucun, `SSH_HOST` = `SERVER_IP` |

Les paramètres propres à chaque pile sont dans [`scripts/user_space/parameters.md`](scripts/user_space/parameters.md) et [`scripts/eBPF/parameters.md`](scripts/eBPF/parameters.md). Pour passer des VM à du matériel réel, voir [`docs/materiel-reel.md`](docs/materiel-reel.md).

## Licence

[GPL-2.0](LICENSE). Les programmes XDP déclarent déjà la licence GPL au noyau (`SEC("license")`), ce qui leur donne accès aux helpers BPF réservés au GPL.
