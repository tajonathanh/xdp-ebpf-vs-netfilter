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
