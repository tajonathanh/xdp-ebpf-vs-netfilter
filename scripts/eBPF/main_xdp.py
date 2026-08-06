#!/usr/bin/env python3
"""
main_xdp.py
Script de pilotage interactif et de benchmark automatisé pour la stack XDP/eBPF.
Chargement 100% statique des objets .o produits par le Makefile : aucun
compilateur n'est invoqué au runtime (pas de bcc, pas de JIT). Le chargement
et l'attache XDP passent par les outils standards du noyau Linux (iproute2 /
bpftool, basés sur libbpf), et les maps sont manipulées via 'bpftool map'.
"""

import os
import sys
import time

# BUGFIX (limiteurs jamais actifs) : les seaux à jetons du firewall
# (http_conn_bkt) et du rate limiter (rl_bucket) stockent un timestamp
# "last_refill_ns" qui est ensuite comparé, côté eBPF, à bpf_ktime_get_ns()
# -- une horloge MONOTONE (temps depuis le boot), pas l'horloge murale.
# Initialiser ce champ avec time.time_ns() (epoch Unix, ~1.79e18 ns en 2026)
# alors que bpf_ktime_get_ns() ne vaut que ~1e13-1e14 ns fait déborder le
# calcul "now - last_refill_ns" (soustraction non signée, now << last_refill_ns)
# en une valeur aberrante d'environ 584 ans, qui elle-même fait déborder le
# calcul "rate * elapsed / 1e9" -- le seau se retrouve alors systématiquement
# recapé à `burst` (plein) à chaque paquet, donc plus aucun paquet n'est
# jamais droppé, quel que soit le débit réel. Symptôme observé : 0 drop dans
# rl_stats/kstat_fw_http_conn_bucket_rejected, débit "après limite" parfois
# supérieur au débit "avant limite".
# Correctif : utiliser la même base d'horloge que bpf_ktime_get_ns(), à
# savoir CLOCK_MONOTONIC, partout où last_refill_ns est initialisé/réinitialisé.
def _monotonic_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)
import json
import csv
import struct
import socket
import signal
import atexit
import subprocess
import shutil
import statistics
import re
import datetime
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

# ==========================================
# CONFIGURATIONS ET PARAMÈTRES GENERAUX
# ==========================================
STACK = "xdp_ebpf"
# Gestion des arguments : priorité à l'argument ligne de commande,
# sinon variable d'environnement, sinon défaut.
SERVER_IP = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("SERVER_IP", "10.0.0.2")
INTERFACE = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("INTERFACE", "enp0s8")
HTTP_PORT = int(os.environ.get("HTTP_PORT", "80"))
IPERF_PORT = int(os.environ.get("IPERF_PORT", "5201"))

CONCURRENT_USERS = int(os.environ.get("CONCURRENT_USERS", "1"))
REPEATS = int(os.environ.get("REPEATS", "3"))

# Force la création du dossier results dans le répertoire courant (celui du script)
RESULTS_DIR = Path(__file__).resolve().parent / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# Unique per-launch identifier so results from this run never overwrite a
# previous run's files -- every launch of main_xdp.py gets its own snapshot.
RUN_ID = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

# Ever-growing, append-only master CSV living in THIS script's own
# results/ folder (never merged with main_v1.py's folder). One row per
# test run (per module, per launch) -- this is the file to open in
# pandas/Excel to compare runs/profiles/attach-modes over time. The
# per-run JSON/CSV files stay as the detailed snapshot of a single run.
MASTER_CSV = RESULTS_DIR / "master_results.csv"
MASTER_FIELDNAMES = [
    "run_id", "timestamp", "script", "stack", "mode", "module", "target",
    "traffic_profile", "concurrent_users", "status", "throughput_mbps",
    "ping_avg_ms", "ping_loss_pct", "packet_loss_pct", "pps",
    "cpu_softirq_pct", "cpu_context_switches", "ram_used_after_mb",
    "ram_used_delta_mb", "test_duration_s",
    "extra_metrics_json",
]


def _append_master_row(row: dict):
    """Append one flattened row to master_results.csv (create with header
    on first call). Safe to call every run: this file is additive only,
    it is never truncated or rewritten."""
    row = {**{k: None for k in MASTER_FIELDNAMES}, **row}
    file_exists = MASTER_CSV.exists()
    try:
        with MASTER_CSV.open("a", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=MASTER_FIELDNAMES, extrasaction="ignore")
            if not file_exists:
                writer.writeheader()
            writer.writerow(row)
    except OSError as e:
        print(f"[main_xdp] ATTENTION : échec de l'ajout au master CSV ({e}).")

# ==========================================
# NETTOYAGE GLOBAL : Ctrl+C, SIGTERM, ou toute
# sortie inattendue ne doivent JAMAIS laisser un
# programme XDP attaché à l'interface.
# ==========================================
# Référence vers le loader actuellement attaché (le cas échéant), pour que
# le gestionnaire de signal et le hook atexit puissent le détacher même si
# l'interruption survient au milieu d'un subprocess.run() (ping, curl,
# iperf3...), donc en dehors du try/finally local de run_benchmark_cycle.
_active_loader = None


def _cleanup_active_loader():
    """Détache le hook XDP actif, si présent. Idempotent : sans effet si
    aucun loader n'est actif ou si le détachement a déjà eu lieu."""
    global _active_loader
    loader = _active_loader
    if loader is None:
        return
    try:
        print("\n[!] Nettoyage : détachement du hook XDP en cours...")
        loader.detach()
        print("[*] Hook XDP libéré et détaché (nettoyage).")
    except Exception as e:
        print(f"[!] ATTENTION : échec du détachement automatique ({e}).")
        print(f"    Vérifiez manuellement avec : sudo ip link set dev {INTERFACE} xdp off")
    finally:
        _active_loader = None


def _handle_termination_signal(signum, frame):
    try:
        name = signal.Signals(signum).name
    except ValueError:
        name = str(signum)
    print(f"\n[!] Signal {name} reçu — arrêt propre en cours (Ctrl+C répété = pas plus rapide, patientez).")
    _cleanup_active_loader()
    sys.exit(130 if signum == signal.SIGINT else 143)


# Enregistrés au chargement du module : couvre aussi bien les Ctrl+C reçus
# pendant les input() de l'étape de configuration que ceux reçus en plein
# milieu d'un test de trafic.
signal.signal(signal.SIGINT, _handle_termination_signal)
signal.signal(signal.SIGTERM, _handle_termination_signal)
# Filet de sécurité supplémentaire : couvre les sorties par exception non
# interceptée ou par sys.exit() ailleurs dans le script (atexit ne se
# déclenche pas sur un SIGKILL, mais rien ne peut s'en prémunir de toute
# façon).
atexit.register(_cleanup_active_loader)

# ==========================================
# OUTILS DE STATISTIQUES CPU & SYSTÈME
# ==========================================
def _check_sudo():
    if os.getuid() != 0:
        print("[XDP] ERREUR : Ce script doit obligatoirement être exécuté en root (sudo).")
        sys.exit(1)

def _kernel_version_tuple():
    """(major, minor) du noyau courant, ex. (5, 15) pour '5.15.0-91-generic'."""
    try:
        release = os.uname().release
        head = release.split("-")[0]
        parts = head.split(".")
        return (int(parts[0]), int(parts[1]))
    except (IndexError, ValueError, AttributeError):
        return None

# dpi.o et combined.o utilisent bpf_loop() (scan des signatures DPI), qui
# nécessite un noyau >= 5.17. Sans cette vérification préalable, un noyau
# trop ancien échoue quand même, mais avec un message brut du vérifieur
# eBPF (ex. "unknown func bpf_loop#181") bien moins clair pour l'utilisateur.
_MIN_KERNEL_BY_OBJ = {
    "dpi.o": (5, 17),
    "combined.o": (5, 17),
}

def _check_kernel_requirement(o_file_name):
    required = _MIN_KERNEL_BY_OBJ.get(o_file_name)
    if required is None:
        return True
    current = _kernel_version_tuple()
    if current is None:
        print("[!] Impossible de déterminer la version du noyau (uname) — poursuite sans vérification préalable.")
        return True
    if current < required:
        print(f"[!] ERREUR CRITIQUE : '{o_file_name}' nécessite bpf_loop(), disponible à partir du noyau "
              f"{required[0]}.{required[1]}. Noyau actuel : {os.uname().release} ({current[0]}.{current[1]}).")
        print("    Le chargement échouerait de toute façon au niveau du vérifieur eBPF, avec un message bien")
        print("    moins clair (ex. 'unknown func bpf_loop#...'). Mettez à jour le noyau ou choisissez un")
        print("    autre module (firewall.o / rate_limiter.o n'ont pas cette contrainte).")
        return False
    return True

def _read_proc_stat():
    ctxt = 0
    cpu_fields = []
    with open("/proc/stat") as f:
        for line in f:
            if line.startswith("cpu "):
                cpu_fields = [int(x) for x in line.split()[1:]]
            elif line.startswith("ctxt"):
                ctxt = int(line.split()[1])
    keys = ["user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal", "guest", "guest_nice"]
    stat = dict(zip(keys, cpu_fields))
    stat["ctxt"] = ctxt
    return stat

def _cpu_deltas(before: dict, after: dict) -> dict:
    total_delta = sum(v for k, v in after.items() if k != "ctxt") - sum(v for k, v in before.items() if k != "ctxt")
    if total_delta <= 0:
        return {"softirq_pct": None, "irq_pct": None, "context_switches": after["ctxt"] - before["ctxt"]}
    return {
        "softirq_pct": (after["softirq"] - before["softirq"]) / total_delta * 100,
        "irq_pct": (after["irq"] - before["irq"]) / total_delta * 100,
        "context_switches": after["ctxt"] - before["ctxt"],
    }

def _read_meminfo() -> dict:
    """Identique à _read_meminfo dans rate_limiter_v1.py / firewall_v1.py /
    dpi_v1.py / main_v1.py -- même source (/proc/meminfo), mêmes clés,
    pour que la métrique RAM soit directement comparable entre les deux
    stacks (voir _ram_deltas)."""
    values = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                parts = line.split(":")
                if len(parts) != 2:
                    continue
                key = parts[0].strip()
                if key in ("MemTotal", "MemAvailable"):
                    values[key] = int(parts[1].strip().split()[0])  # kB
    except OSError:
        pass
    return values

def _ram_deltas(before: dict, after: dict) -> dict:
    """Identique à _ram_deltas côté user_space : used_mb calculé de la même
    façon aux deux extrémités du run, plus le delta et le pourcentage."""
    def _used_mb(snap):
        total = snap.get("MemTotal")
        avail = snap.get("MemAvailable")
        if not total or avail is None:
            return None
        return (total - avail) / 1024.0

    before_mb = _used_mb(before)
    after_mb = _used_mb(after)
    total_kb = after.get("MemTotal") or before.get("MemTotal")
    return {
        "ram_used_before_mb": before_mb,
        "ram_used_after_mb": after_mb,
        "ram_used_delta_mb": (after_mb - before_mb) if before_mb is not None and after_mb is not None else None,
        "ram_used_pct": (after_mb / (total_kb / 1024.0) * 100) if after_mb is not None and total_kb else None,
    }

def _run_warmup(server_ip: str, port: int, duration: int = 2):
    """Identique à _run_warmup côté user_space (rate_limiter_v1.py /
    firewall_v1.py / dpi_v1.py / main_v1.py) : même cible, même port, même
    durée -- ping + rafale iperf3 TCP courte, résultats ignorés, exécutée
    une fois par cycle de benchmark (voir run_benchmark_cycle), APRÈS
    l'attache du hook XDP et la configuration des maps du module, pour que
    la toute première répétition mesurée ne soit pas pénalisée par un
    cache ARP/voisinage froid ou par la montée en fréquence du CPU --
    exactement le même rôle que côté netfilter/tc, pour que le warm-up
    lui-même ne devienne jamais une source d'asymétrie entre les deux
    stacks."""
    print(f"\n--- Warm-up ({duration}s, résultats ignorés) ---")
    try:
        subprocess.run(["ping", "-c", "2", "-W", "2", server_ip], capture_output=True, timeout=10)
    except (subprocess.TimeoutExpired, OSError):
        pass
    if shutil.which("iperf3"):
        try:
            subprocess.run(["iperf3", "-c", server_ip, "-p", str(port), "-t", str(duration), "-J"],
                            capture_output=True, timeout=duration + 10)
        except (subprocess.TimeoutExpired, OSError):
            pass
    time.sleep(1)  # stabilisation post warm-up, identique côté netfilter/tc

# ==========================================
# CHARGEUR XDP STATIQUE (ip link + bpftool, sans JIT)
# ==========================================
def _run(cmd, timeout=15, **kwargs):
    """Wrapper robuste autour de subprocess.run.

    Toute commande (ip, bpftool...) est bornée dans le temps par défaut :
    une commande bloquée (bpftool qui attend sur un verrou noyau, interface
    qui ne répond pas...) ne doit jamais figer le script indéfiniment.
    En cas d'échec (timeout, binaire absent, erreur OS quelconque), on
    renvoie un CompletedProcess synthétique en échec plutôt que de laisser
    l'exception remonter : tous les appelants de _run() se contentent déjà
    de tester res.returncode / res.stderr, donc aucun autre changement
    n'est nécessaire pour qu'ils gèrent proprement ce cas.
    """
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, stdout="", stderr=f"[timeout après {timeout}s] commande interrompue : {' '.join(cmd)}")
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, 127, stdout="", stderr=f"commande introuvable : {cmd[0]}")
    except OSError as e:
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=f"erreur système lors de l'exécution de '{cmd[0]}' : {e}")

def _require_tool(name, hint):
    if shutil.which(name) is None:
        raise RuntimeError(f"L'outil '{name}' est introuvable. Installez-le avec : {hint}")

def _find_key(obj, key):
    """Recherche récursive de la première occurrence de 'key' dans une structure JSON imbriquée."""
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            found = _find_key(v, key)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _find_key(item, key)
            if found is not None:
                return found
    return None

class XdpProgram:
    """
    Charge un objet ELF .o précompilé et l'attache en XDP via 'ip link'
    (chargeur libbpf intégré à iproute2), puis résout les maps du programme
    via 'bpftool' pour permettre leur lecture/écriture. Aucune compilation
    n'est effectuée ici : le .o est déjà du bytecode BPF final (voir Makefile).
    """

    def __init__(self, obj_path: Path, iface: str):
        self.obj_path = obj_path
        self.iface = iface
        self.prog_id = None
        self.mode = None
        self._maps_by_name = {}

    def attach(self, section="xdp"):
        _require_tool("ip", "sudo apt install iproute2")
        _require_tool("bpftool", "sudo apt install linux-tools-$(uname -r) (ou: bpfcc-tools/linux-tools-common)")

        # Détache tout programme XDP existant sur l'interface avant de charger le nôtre
        _run(["ip", "link", "set", "dev", self.iface, "xdp", "off"])
        _run(["ip", "link", "set", "dev", self.iface, "xdpgeneric", "off"])

        # Tentative en mode natif (driver), le plus performant
        res = _run(["ip", "link", "set", "dev", self.iface, "xdp", "obj", str(self.obj_path), "sec", section])
        if res.returncode == 0:
            self.mode = "native"
        else:
            # Repli en mode générique (SKB), fonctionne sur n'importe quelle carte
            res = _run(["ip", "link", "set", "dev", self.iface, "xdpgeneric", "obj", str(self.obj_path), "sec", section])
            if res.returncode != 0:
                err = (res.stderr or res.stdout).strip()
                raise RuntimeError(f"échec de l'attache XDP (natif et générique) : {err}")
            self.mode = "generic (SKB)"

        self._resolve_maps()

    def _resolve_maps(self):
        res = _run(["bpftool", "-j", "net", "show", "dev", self.iface])
        if res.returncode != 0:
            raise RuntimeError(f"impossible d'interroger l'attache XDP sur '{self.iface}' : {res.stderr.strip()}")
        try:
            net_info = json.loads(res.stdout)
        except json.JSONDecodeError:
            raise RuntimeError("réponse inattendue de 'bpftool net show' (format JSON invalide).")

        prog_id = _find_key(net_info, "id")
        if prog_id is None:
            raise RuntimeError("aucun programme XDP détecté après l'attache sur cette interface.")
        self.prog_id = prog_id

        res = _run(["bpftool", "-j", "prog", "show", "id", str(prog_id)])
        if res.returncode != 0:
            raise RuntimeError(f"impossible de lire le programme BPF id {prog_id} : {res.stderr.strip()}")
        prog_info = json.loads(res.stdout)

        for map_id in prog_info.get("map_ids", []) or []:
            res = _run(["bpftool", "-j", "map", "show", "id", str(map_id)])
            if res.returncode == 0:
                map_info = json.loads(res.stdout)
                name = map_info.get("name")
                if name:
                    self._maps_by_name[name] = map_id

    def detach(self):
        _run(["ip", "link", "set", "dev", self.iface, "xdp", "off"])
        _run(["ip", "link", "set", "dev", self.iface, "xdpgeneric", "off"])

    def has_map(self, name: str) -> bool:
        return name in self._maps_by_name

    def update(self, map_name: str, key_bytes: bytes, value_bytes: bytes):
        if map_name not in self._maps_by_name:
            raise KeyError(map_name)
        mid = self._maps_by_name[map_name]
        cmd = ["bpftool", "map", "update", "id", str(mid),
               "key"] + [str(b) for b in key_bytes] + \
              ["value"] + [str(b) for b in value_bytes]
        res = _run(cmd)
        if res.returncode != 0:
            raise RuntimeError(f"échec de mise à jour de la map '{map_name}' : {res.stderr.strip()}")

    def lookup(self, map_name: str, key_bytes: bytes):
        if map_name not in self._maps_by_name:
            raise KeyError(map_name)
        mid = self._maps_by_name[map_name]
        cmd = ["bpftool", "-j", "map", "lookup", "id", str(mid),
               "key"] + [str(b) for b in key_bytes]
        res = _run(cmd)
        if res.returncode != 0:
            return None
        try:
            data = json.loads(res.stdout)
        except json.JSONDecodeError:
            return None
        value = data.get("value")
        if value is None:
            return None
        # `bpftool -j map lookup` encodes each byte as a hex-string token
        # (e.g. "0x64"), not a raw int -- bytes(value) silently raised
        # "'str' object cannot be interpreted as an integer" on every call,
        # previously hidden by a bare "except Exception: pass" in the one
        # caller that existed at the time (read_u64 always returned 0).
        try:
            return bytes(int(b, 16) if isinstance(b, str) else b for b in value)
        except (TypeError, ValueError):
            return None

    def read_u64(self, map_name: str, index: int) -> int:
        raw = self.lookup(map_name, struct.pack("<I", index))
        if not raw or len(raw) < 8:
            return 0
        return struct.unpack("<Q", raw[:8])[0]

# ==========================================
# CONFIGURATION DES MAPS
# ==========================================
def configure_peer_filter(loader: XdpProgram):
    """
    Restreint le programme XDP chargé au trafic impliquant SERVER_IP (comme
    source OU destination), exactement comme SERVER_IP désigne déjà la seule
    machine ciblée côté user_space (ping/curl/iperf3). Sans ça, un programme
    XDP attaché sur INTERFACE traite tout paquet reçu, quelle que soit son
    adresse — indifférent sur deux VM isolées avec un lien dédié, mais plus
    du tout sur deux machines physiques distinctes si l'interface voit
    aussi d'autres hôtes/du bruit réseau.
    Appelée pour tous les modes (isolé, séquentiel, combiné) car le map
    'peer_cfg' est présent dans les 4 objets .o (défini dans common.h).
    """
    if not loader.has_map("peer_cfg"):
        return
    try:
        peer_bytes = socket.inet_aton(SERVER_IP)  # déjà en network byte order
        loader.update("peer_cfg", struct.pack("<I", 0), peer_bytes)
        print(f"[*] Filtre XDP restreint au pair {SERVER_IP}.")
    except (OSError, KeyError, RuntimeError) as e:
        print(f"[!] Filtre par adresse IP ignoré ({e})")

def _firewall_profile_settings(profile):
    """Mêmes valeurs que get_profile_settings() dans firewall_v1.py — les
    ports globalement autorisés (22/80/53) et le port iperf3 restent
    identiques quel que soit le profil (déjà gérés hors de cette table,
    voir plus bas) ; seuls les ports bloqués, ICMP et la protection HTTP
    varient par profil."""
    return {
        "simple": {"blocked_ports": [23, 445, 3389], "allow_icmp": True, "protect_http": False},
        "saturated": {"blocked_ports": [23, 445, 3389], "allow_icmp": True, "protect_http": True},
        "malicious": {"blocked_ports": [23, 445, 3389, 8080], "allow_icmp": False, "protect_http": True},
    }.get(profile, {"blocked_ports": [23, 445, 3389], "allow_icmp": True, "protect_http": False})

def configure_firewall_maps(loader: XdpProgram, profile="simple"):
    if not loader.has_map("allowed_ports"):
        return
    settings = _firewall_profile_settings(profile)
    try:
        loader.update("allowed_ports", struct.pack("<H", 22), struct.pack("<B", 1))
        loader.update("allowed_ports", struct.pack("<H", HTTP_PORT), struct.pack("<B", 1))
        loader.update("allowed_ports", struct.pack("<H", 53), struct.pack("<B", 1))
        # IPERF_PORT doit être whitelisté ici aussi : en mode combiné, run_firewall()
        # s'exécute avant run_rate_limiter() sur tout le trafic entrant. Sans cette
        # ligne, le firewall droppe (politique deny-by-default) tout le trafic de
        # retour iperf3 (port source 5201) avant qu'il n'atteigne le rate limiter,
        # ce qui mesure un débit de 0 Mbps alors que le rate limiter lui-même
        # fonctionne correctement.
        loader.update("allowed_ports", struct.pack("<H", IPERF_PORT), struct.pack("<B", 1))

        # Ports bloqués : dépend du profil (malicious ajoute le port 8080,
        # comme firewall_v1.py). Map de type BPF_MAP_TYPE_HASH côté firewall.c,
        # donc pas de souci à ajouter une clé de plus selon le profil.
        for port in settings["blocked_ports"]:
            loader.update("blocked_ports", struct.pack("<H", port), struct.pack("<B", 1))

        loader.update("config", struct.pack("<I", 0), struct.pack("<I", 1 if settings["allow_icmp"] else 0))  # CFG_ALLOW_ICMP
        loader.update("config", struct.pack("<I", 1), struct.pack("<I", 1 if settings["protect_http"] else 0))  # CFG_PROTECT_HTTP
        loader.update("http_conn_bkt", struct.pack("<I", 0),
                      struct.pack("<QQ", 10, _monotonic_ns()))
        print(f"[*] Configuration du pare-feu appliquée (profil {profile} : "
              f"ICMP {'autorisé' if settings['allow_icmp'] else 'bloqué'}, "
              f"HTTP rate-limité={'oui' if settings['protect_http'] else 'non'}, "
              f"ports bloqués={settings['blocked_ports']}).")
    except (KeyError, RuntimeError) as e:
        print(f"[!] Configuration du pare-feu ignorée ({e})")

def configure_dpi_maps(loader: XdpProgram, profile="simple"):
    if not loader.has_map("http_port_cfg"):
        return
    try:
        loader.update("http_port_cfg", struct.pack("<I", 0), struct.pack("<I", HTTP_PORT))

        # BUGFIX : le buffer côté noyau (signatures[], SIG_LEN dans dpi.c /
        # combined.c) doit être assez grand pour la plus longue signature
        # SANS la tronquer. "malicious_payload_test" fait 22 octets ; un
        # padding à 20 la tronquait silencieusement en "malicious_payload_te"
        # ET, combiné à un bug côté C (voir dpi.c), empêchait toute
        # détection quel que soit le trafic envoyé. SIG_MAP_LEN doit rester
        # égal à SIG_LEN défini dans dpi.c / combined.c.
        SIG_MAP_LEN = 24
        sigs = [b"malicious_payload_test", b"sqlmap", b"union select"]
        for idx, sig in enumerate(sigs):
            if len(sig) > SIG_MAP_LEN:
                raise RuntimeError(f"signature DPI '{sig}' ({len(sig)} octets) dépasse SIG_MAP_LEN={SIG_MAP_LEN}")
            padded = sig.ljust(SIG_MAP_LEN, b"\x00")[:SIG_MAP_LEN]
            loader.update("signatures", struct.pack("<I", idx), padded)
            loader.update("sig_lens", struct.pack("<I", idx), struct.pack("<I", len(sig)))
        print("[*] Signatures DPI chargées.")
    except (KeyError, RuntimeError) as e:
        print(f"[!] Configuration DPI ignorée ({e})")

def _rate_limiter_profile_settings(profile):
    """Mêmes valeurs que get_profile_settings() dans rate_limiter_v1.py,
    converties de la notation tc (mbit, k) vers des octets/s et octets
    bruts attendus par rl_config (rate_limiter.c travaille en octets, pas
    en bits)."""
    # BUGFIX (limite 8x trop permissive) : rl_config attend un débit en
    # OCTETS/s (voir rate_limiter.c / combined.c), mais ces valeurs reprenaient
    # telle quelle la valeur numérique du libellé "mbit" (mégaBITS/s) sans la
    # diviser par 8 -- un profil "8mbit" limitait donc en réalité à 64 Mbit/s,
    # pas 8 Mbit/s, ce qui ne correspondait plus au "8mbit" réellement
    # appliqué par tc côté rate_limiter_v1.py/main_v1.py.
    return {
        "simple": {"rate_bps": 1_000_000, "burst_bytes": 32 * 1024},      # 8mbit, burst 32k
        "saturated": {"rate_bps": 250_000, "burst_bytes": 16 * 1024},     # 2mbit, burst 16k
        "malicious": {"rate_bps": 125_000, "burst_bytes": 8 * 1024},      # 1mbit, burst 8k
    }.get(profile, {"rate_bps": 1_000_000, "burst_bytes": 32 * 1024})

def configure_rate_limiter_maps(loader: XdpProgram, profile="simple"):
    if not loader.has_map("rl_config"):
        return
    settings = _rate_limiter_profile_settings(profile)
    rate = settings["rate_bps"]
    burst = settings["burst_bytes"]
    try:
        loader.update("rl_config", struct.pack("<I", 0), struct.pack("<Q", rate))
        loader.update("rl_config", struct.pack("<I", 1), struct.pack("<Q", burst))
        loader.update("rl_config", struct.pack("<I", 2), struct.pack("<Q", IPERF_PORT))
        loader.update("rl_bucket", struct.pack("<I", 0),
                      struct.pack("<qQ", burst, _monotonic_ns()))
        print(f"[*] Limiteur de débit actif sur port {IPERF_PORT} (profil {profile} : "
              f"{rate * 8 / 1_000_000:.0f} Mbit/s, burst {burst} octets).")
    except (KeyError, RuntimeError) as e:
        print(f"[!] Configuration du limiteur de débit ignorée ({e})")

# ==========================================
# GENERATEURS DE TRAFIC RESEAU
# ==========================================
# ==========================================
# HELPERS REPRIS TELS QUELS DE firewall_v1.py
# (mesure côté client, indépendante du mécanisme de filtrage testé)
# ==========================================
def _run_concurrent(fn, args_list, max_workers):
    """Identique à _run_concurrent dans firewall_v1.py/dpi_v1.py."""
    results = []
    if max_workers <= 1:
        for args in args_list:
            results.append(fn(*args))
        return results
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(fn, *args) for args in args_list]
        for future in as_completed(futures):
            results.append(future.result())
    return results

def _parse_ping_stats(output):
    """Identique à _parse_ping_stats dans firewall_v1.py."""
    stats = {
        "packet_loss_pct": None,
        "rtt_min_ms": None,
        "rtt_avg_ms": None,
        "rtt_max_ms": None,
        "rtt_mdev_ms": None,
    }
    loss_match = re.search(r"(\d+) packets transmitted, (\d+) received, ([0-9.]+)% packet loss", output)
    if loss_match:
        stats["packet_loss_pct"] = float(loss_match.group(3))
    rtt_match = re.search(r"(?:round-trip|rtt).*?=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)\s*ms", output)
    if not rtt_match:
        rtt_match = re.search(r"(?:round-trip|rtt).*?=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)", output)
    if rtt_match:
        stats["rtt_min_ms"] = float(rtt_match.group(1))
        stats["rtt_avg_ms"] = float(rtt_match.group(2))
        stats["rtt_max_ms"] = float(rtt_match.group(3))
        stats["rtt_mdev_ms"] = float(rtt_match.group(4))
    return stats

def _run_pps_flood(server_ip, port, duration=3):
    """Identique à _run_pps_flood dans firewall_v1.py : mesure côté client
    (rapport hping3), donc valable sans changement quel que soit le
    mécanisme de filtrage testé côté serveur."""
    cmd = ["sudo", "hping3", "-S", "-p", str(port), "--flood", "-c", "20000", server_ip]
    raw_output = ""
    proc = None
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(duration)
        proc.send_signal(signal.SIGINT)
        stdout, stderr = proc.communicate(timeout=3)
        raw_output = stdout + stderr
    except subprocess.TimeoutExpired:
        if proc:
            proc.terminate()
            stdout, stderr = proc.communicate()
            raw_output = stdout + stderr
    except Exception as e:
        raw_output = f"Erreur lors du pps_flood: {e}"
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                proc.kill()

    match = re.search(r"(\d+)\s+packets transmitted", raw_output)
    packets = int(match.group(1)) if match else 0
    pps = round(packets / duration, 2) if duration > 0 else 0.0
    return {"pps": pps, "packets": packets, "raw": raw_output}

def _run_pps_probe(server_ip, port, duration=3, packet_len=64):
    """Identique à _run_pps_probe dans main_v1.py / rate_limiter_v1.py :
    petit paquet UDP en rafale pour mesurer les paquets/seconde effectifs
    -- c'est là qu'un écart netfilter/tc vs XDP/eBPF a le plus de chances
    d'apparaître. Distinct de _run_pps_flood ci-dessus (hping3, SYN flood
    sur un port bloqué) : cette sonde utilise iperf3 -u sur le port
    surveillé par le rate limiter, mesurée pendant que la limite est
    encore active (voir l'appel dans execute_traffic_plan)."""
    if not shutil.which("iperf3"):
        return {"packets": None, "pps": None, "error": "iperf3_not_available"}
    try:
        proc = subprocess.run(
            ["iperf3", "-c", server_ip, "-p", str(port), "-u", "-b", "0", "-l", str(packet_len), "-t", str(duration), "-J"],
            capture_output=True, text=True, timeout=duration + 15,
        )
        data = json.loads(proc.stdout)
        summary = data.get("end", {}).get("sum") or {}
        packets = summary.get("packets")
        seconds = summary.get("seconds")
        lost_packets = summary.get("lost_packets")
        return {
            "packets": packets,
            "seconds": seconds,
            "pps": (packets / seconds) if packets and seconds else None,
            # BUGFIX (parité) : rate_limiter_v1.py::_run_pps_probe capture
            # aussi lost_packets pour calculer packet_loss_pct -- absent
            # ici auparavant, ce qui aurait forcé un calcul de perte non
            # comparable (source différente) entre les deux stacks.
            "lost_packets": lost_packets,
        }
    except (subprocess.TimeoutExpired, json.JSONDecodeError, AttributeError, OSError):
        return {"packets": None, "pps": None, "error": "parse_failed"}

def check():
    """Test de connectivité préalable vers SERVER_IP — port pour port,
    probe pour probe, la même logique que check() dans main_v1.py (ping,
    puis sonde du port iperf3, puis sonde du port HTTP). Un échec ici
    arrête le script avant même de proposer le choix de profil/module,
    exactement comme côté user_space."""
    ok = True
    try:
        r = subprocess.run(["ping", "-c", "1", "-W", "2", SERVER_IP], capture_output=True, timeout=10)
    except (subprocess.TimeoutExpired, OSError) as e:
        print(f"[main_xdp] Ping vers {SERVER_IP} a échoué/expiré ({e})")
        r = subprocess.CompletedProcess(args=[], returncode=1)
    print(f"Ping {SERVER_IP}         : {'OK' if r.returncode == 0 else 'ECHEC'}")
    if r.returncode != 0:
        ok = False

    try:
        r = subprocess.run(["nc", "-z", "-w", "2", SERVER_IP, str(IPERF_PORT)], capture_output=True, timeout=10)
    except (subprocess.TimeoutExpired, OSError) as e:
        print(f"[main_xdp] Sonde du port iperf3 échouée/expirée ({e})")
        r = subprocess.CompletedProcess(args=[], returncode=1)
    print(f"iperf3 :{IPERF_PORT}          : {'OK' if r.returncode == 0 else f'ECHEC (lancer sur {SERVER_IP} : iperf3 -s -p {IPERF_PORT})'}")
    if r.returncode != 0:
        ok = False

    try:
        r = subprocess.run(["nc", "-z", "-w", "2", SERVER_IP, str(HTTP_PORT)], capture_output=True, timeout=10)
    except (subprocess.TimeoutExpired, OSError) as e:
        print(f"[main_xdp] Sonde du port HTTP échouée/expirée ({e})")
        r = subprocess.CompletedProcess(args=[], returncode=1)
    print(f"HTTP   :{HTTP_PORT}           : {'OK' if r.returncode == 0 else f'ECHEC (lancer sur {SERVER_IP} : python3 -m http.server {HTTP_PORT})'}")

    return ok

def _run_curl(payload: str = None) -> bool:
    """BUGFIX (cohérence) : injectait la signature via l'en-tête User-Agent
    (curl -A) alors que la stack netfilter_tc (main_v1.py::_run_curl_dpi,
    dpi_v1.py::_malicious_request) l'injecte dans la query string de l'URL
    ('?probe=<payload>'). Les deux stacks sont censées rejouer EXACTEMENT
    le même trafic (voir README : "même plan de trafic") pour rester
    comparables -- ce n'était pas le cas ici. Alignement sur le même format
    de requête que côté user_space."""
    url = f"http://{SERVER_IP}:{HTTP_PORT}/"
    if payload:
        url += f"?probe={payload}"
    cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "3", url]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return res.stdout.strip() == "200"
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return False

def _run_iperf_client(duration=4) -> dict:
    """Runs one iperf3 client and returns mbps plus retransmits/lost_packets
    -- iperf3's JSON already has these (see _parse_iperf_json), we just
    weren't keeping them before. retransmits/lost_packets matter for
    telling a rate limiter's shaping behavior apart from a firewall's
    (e.g. drops vs TCP backoff), which a bare mbps number hides."""
    cmd = ["iperf3", "-c", SERVER_IP, "-p", str(IPERF_PORT), "-t", str(duration), "-J"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=duration + 15)
        data = json.loads(res.stdout)
        end = data.get("end", {})
        bits = end.get("sum_received", {}).get("bits_per_second", 0)
        retransmits = end.get("sum_sent", {}).get("retransmits")
        lost_packets = end.get("sum_received", {}).get("lost_packets")
        return {"mbps": bits / 1_000_000, "retransmits": retransmits, "lost_packets": lost_packets}
    except (subprocess.TimeoutExpired, OSError, ValueError, json.JSONDecodeError):
        return {"mbps": 0.0, "retransmits": None, "lost_packets": None}

def _firewall_test_params(profile):
    """Mêmes valeurs que test() dans firewall_v1.py : nombre de pings et de
    tentatives de connexion par port, selon le profil."""
    if profile == "saturated":
        return {"ping_count": 10, "port_attempts": 5}
    elif profile == "malicious":
        return {"ping_count": 5, "port_attempts": 3}
    return {"ping_count": 3, "port_attempts": 1}

def _rate_limiter_test_duration(profile):
    """Mêmes durées que get_profile_settings() dans rate_limiter_v1.py."""
    return {"simple": 4, "saturated": 8, "malicious": 6}.get(profile, 4)

def _dpi_test_params(profile):
    """Mêmes valeurs que test() dans dpi_v1.py : nombre de requêtes
    bénignes/malveillantes par répétition, selon le profil."""
    if profile == "saturated":
        return {"benign_count": 4, "malicious_count": 2}
    elif profile == "malicious":
        return {"benign_count": 2, "malicious_count": 4}
    return {"benign_count": 2, "malicious_count": 1}

def execute_traffic_plan(profile, module_name, loader=None, repeat_index=0, total_repeats=1):
    print(f"[➔] Lancement du plan de trafic [{profile}] pour le module [{module_name}]")
    metrics = {}

    if module_name in ["firewall", "sequential", "combined"]:
        params = _firewall_test_params(profile)

        try:
            ping_res = subprocess.run(["ping", "-c", str(params["ping_count"]), SERVER_IP],
                                       capture_output=True, text=True,
                                       timeout=params["ping_count"] * 2 + 10)
        except (subprocess.TimeoutExpired, OSError) as e:
            print(f"[!] Ping vers {SERVER_IP} a échoué/expiré ({e}).")
            ping_res = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="timeout")
        ping_stats = _parse_ping_stats(ping_res.stdout)
        metrics["ping_ok"] = ping_stats["packet_loss_pct"] is not None and ping_stats["packet_loss_pct"] < 100
        metrics["ping_latency_ms"] = ping_stats["rtt_avg_ms"]
        metrics["ping_loss_pct"] = ping_stats["packet_loss_pct"]
        metrics["ping_jitter_ms"] = ping_stats["rtt_mdev_ms"]

        def _check_port(port):
            r = subprocess.run(["nc", "-z", "-v", "-w", "2", SERVER_IP, str(port)], capture_output=True, text=True)
            return r.returncode == 0

        allowed_results = _run_concurrent(_check_port, [(HTTP_PORT,) for _ in range(params["port_attempts"])], CONCURRENT_USERS)
        metrics["port_80_allowed"] = all(allowed_results) if allowed_results else False

        blocked_results = _run_concurrent(_check_port, [(23,) for _ in range(params["port_attempts"])], CONCURRENT_USERS)
        metrics["port_23_blocked"] = not any(blocked_results) if blocked_results else True

        # Comme firewall_v1.py : le flood pps ne se mesure qu'une fois, après
        # la dernière répétition — pas à chaque répétition, pour rester
        # comparable (même nombre de floods des deux côtés, quel que soit
        # REPEATS).
        if repeat_index == total_repeats - 1 and profile in ["saturated", "malicious"] and shutil.which("hping3"):
            print("[Trafic] Lancement d'un flood SYN par hping3 (mesure pps)...")
            pps_flood = _run_pps_flood(SERVER_IP, 23, duration=3)
            metrics["pps_flood_pps"] = pps_flood["pps"]
            metrics["pps_flood_packets"] = pps_flood["packets"]

        # Sondes standardisées débit/pps/perte (iperf TCP puis UDP), une
        # seule fois par lancement — même cadence que pps_flood ci-dessus
        # et exactement le même comportement que firewall_v1.py côté
        # netfilter/tc (voir _run_iperf_tcp_probe / _run_pps_probe dans
        # firewall_v1.py), pour que "throughput, PPS, packet loss" restent
        # des métriques partagées par tous les modules, pas seulement
        # rate_limiter.
        if repeat_index == total_repeats - 1:
            print("[Trafic] Sonde débit iperf TCP (port autorisé)...")
            iperf_tcp = _run_iperf_client(duration=3)
            metrics["throughput_mbps"] = iperf_tcp.get("mbps")
            print("[Trafic] Sonde pps iperf UDP (port autorisé)...")
            fw_pps_probe = _run_pps_probe(SERVER_IP, IPERF_PORT, duration=3)
            metrics["pps"] = fw_pps_probe.get("pps")
            packets = fw_pps_probe.get("packets")
            lost = fw_pps_probe.get("lost_packets")
            metrics["packet_loss_pct"] = (lost / (packets + lost) * 100) if packets and lost is not None and (packets + lost) else None

    if module_name in ["dpi", "sequential", "combined"]:
        params = _dpi_test_params(profile)
        dpi_signatures = ["malicious_payload_test", "sqlmap", "union select"]
        try:
            # BUGFIX (cohérence) : le trafic bénin ne doit porter aucune
            # charge utile, exactement comme _benign_request() dans
            # dpi_v1.py / _run_curl_dpi(None) dans main_v1.py (requête sur
            # l'URL nue). L'ancien "Mozilla/5.0 (Benign)" (auparavant un
            # user-agent) serait désormais interprété comme une valeur de
            # ?probe=... par _run_curl si on le laissait tel quel.
            benign_args = [(None,) for _ in range(params["benign_count"])]
            # Comme dpi_v1.py : malicious_count répétitions de CHACUNE des 3
            # signatures, pas malicious_count requêtes au total.
            malicious_args = [(sig,) for _ in range(params["malicious_count"]) for sig in dpi_signatures]
            all_results = _run_concurrent(_run_curl, benign_args + malicious_args, CONCURRENT_USERS)
            metrics["http_success_rate"] = sum(1 for r in all_results if r) / len(all_results) if all_results else 0.0
            metrics["http_requests_total"] = len(all_results)
        except Exception as e:
            print(f"[!] Sonde HTTP/DPI échouée ({e}).")
            metrics["http_success_rate"] = 0.0

        # Mêmes sondes standardisées débit/pps/perte que le bloc firewall
        # ci-dessus et que dpi_v1.py côté netfilter/tc (voir
        # _run_iperf_tcp_probe / _run_pps_probe dans dpi_v1.py) — une seule
        # fois par lancement, hors du chemin HTTP inspecté par la DPI.
        if repeat_index == total_repeats - 1 and "throughput_mbps" not in metrics:
            print("[Trafic] Sonde débit iperf TCP (hors chemin HTTP inspecté)...")
            dpi_iperf_tcp = _run_iperf_client(duration=3)
            metrics["throughput_mbps"] = dpi_iperf_tcp.get("mbps")
            print("[Trafic] Sonde pps iperf UDP (hors chemin HTTP inspecté)...")
            dpi_pps_probe = _run_pps_probe(SERVER_IP, IPERF_PORT, duration=3)
            metrics["pps"] = dpi_pps_probe.get("pps")
            packets = dpi_pps_probe.get("packets")
            lost = dpi_pps_probe.get("lost_packets")
            metrics["packet_loss_pct"] = (lost / (packets + lost) * 100) if packets and lost is not None and (packets + lost) else None

    if module_name in ["rate_limiter", "sequential", "combined"]:
        rl_settings = _rate_limiter_profile_settings(profile)
        duration = _rate_limiter_test_duration(profile)

        if loader is not None and loader.has_map("rl_config"):
            # "Avant limite" : comme rate_limiter_v1.py qui mesure le débit
            # avant d'appeler setup(), on lève temporairement la limite
            # (valeur très haute = effectivement non limité) sur le
            # programme déjà attaché, plutôt que de le recharger.
            try:
                loader.update("rl_config", struct.pack("<I", 0), struct.pack("<Q", 10_000_000_000))
                loader.update("rl_config", struct.pack("<I", 1), struct.pack("<Q", 10_000_000_000))
                loader.update("rl_bucket", struct.pack("<I", 0), struct.pack("<qQ", 10_000_000_000, _monotonic_ns()))
            except (KeyError, RuntimeError) as e:
                print(f"[!] Impossible de lever temporairement la limite ({e}).")

        before_result = _run_iperf_client(duration=duration)
        before_mbps = before_result["mbps"]
        metrics["before_limit_mbps"] = before_mbps
        metrics["before_limit_retransmits"] = before_result["retransmits"]
        metrics["before_limit_lost_packets"] = before_result["lost_packets"]
        print(f"[Mesure] Débit sans limite : {before_mbps:.2f} Mbps")

        if loader is not None and loader.has_map("rl_config"):
            # "Après limite" : on réapplique la vraie configuration du profil
            # (identique à ce que setup() réapplique dans rate_limiter_v1.py).
            try:
                loader.update("rl_config", struct.pack("<I", 0), struct.pack("<Q", rl_settings["rate_bps"]))
                loader.update("rl_config", struct.pack("<I", 1), struct.pack("<Q", rl_settings["burst_bytes"]))
                loader.update("rl_bucket", struct.pack("<I", 0), struct.pack("<qQ", rl_settings["burst_bytes"], _monotonic_ns()))
            except (KeyError, RuntimeError) as e:
                print(f"[!] Impossible de réappliquer la limite ({e}).")

        after_result = _run_iperf_client(duration=duration)
        after_mbps = after_result["mbps"]
        metrics["after_limit_mbps"] = after_mbps
        metrics["after_limit_retransmits"] = after_result["retransmits"]
        metrics["after_limit_lost_packets"] = after_result["lost_packets"]
        metrics["throughput_mbps"] = after_mbps  # conservé pour compat. des lecteurs existants
        metrics["reduction_mbps"] = before_mbps - after_mbps
        print(f"[Mesure] Débit avec limite {rl_settings['rate_bps'] * 8 / 1_000_000:.0f} Mbit/s : {after_mbps:.2f} Mbps")

        # Sondage pps (UDP, petits paquets), mesuré pendant que la limite
        # est encore active -- même emplacement/rationale que
        # rate_limiter_v1.py et main_v1.py ("sous limite").
        pps_probe = _run_pps_probe(SERVER_IP, IPERF_PORT, duration=3)
        metrics["pps_probe_pps"] = pps_probe.get("pps")
        metrics["pps"] = pps_probe.get("pps")  # standardized alias, mirrors rate_limiter_v1.py
        # Standardized packet-loss metric, identical formula to
        # rate_limiter_v1.py's packet_loss_pct (derived from the same UDP
        # pps probe, measured while the limit is still active).
        packet_loss_pct = None
        packets = pps_probe.get("packets")
        lost = pps_probe.get("lost_packets")
        if packets and lost is not None:
            total_sent = packets + lost
            packet_loss_pct = (lost / total_sent * 100) if total_sent else None
        metrics["packet_loss_pct"] = packet_loss_pct

    time.sleep(1)
    return metrics

def _aggregate_repeats(runs):
    """Agrège une liste de dicts de métriques (une entrée par répétition) en
    moyenne/médiane/écart-type par métrique numérique, plus les valeurs
    brutes de chaque répétition (clé 'runs') pour ne rien perdre.

    Miroir de ce que fait déjà `rate_limiter_v1.py` côté user_space
    (avant_list/after_list moyennés sur REPEATS), mais généralisé à
    n'importe quelle métrique numérique (booléens inclus, traités comme
    0/1 — leur moyenne est directement un taux de succès) et complété
    d'un écart-type, absent côté user_space.
    """
    if not runs:
        return {"repeats_completed": 0, "runs": []}

    keys = set()
    for r in runs:
        keys.update(r.keys())

    aggregated = {"repeats_completed": len(runs), "runs": runs}
    for key in sorted(keys):
        values = [r[key] for r in runs if r.get(key) is not None]
        numeric_values = [float(v) for v in values if isinstance(v, (int, float))]
        if not numeric_values:
            continue
        aggregated[f"{key}_mean"] = statistics.mean(numeric_values)
        aggregated[f"{key}_median"] = statistics.median(numeric_values)
        # pstdev (écart-type de population) plutôt que stdev (échantillon) :
        # accepte un nombre de valeurs 1 sans division par zéro, ce qui compte
        # puisqu'une répétition individuelle peut échouer sans faire échouer
        # les autres (voir l'isolation par répétition dans run_benchmark_cycle).
        aggregated[f"{key}_stdev"] = statistics.pstdev(numeric_values)
    return aggregated

# ==========================================
# CYCLE DE VIE ET CHARGEMENT STATIQUE eBPF
# ==========================================
def run_benchmark_cycle(o_file, function_name, map_config_fn, module_label, profile):
    global _active_loader
    print(f"\n--- Initialisation XDP : {module_label} (Profil: {profile}) ---")

    # Un couple .json/.csv par (module, profil, run) -- stampé avec RUN_ID
    # pour ne JAMAIS écraser un run précédent (voir aussi master_results.csv
    # plus bas, qui accumule une ligne par run pour l'analyse comparative).
    json_path = RESULTS_DIR / f"{module_label}_{profile}_{RUN_ID}.json"
    csv_path = json_path.with_suffix(".csv")

    base_dir = Path(__file__).resolve().parent
    full_o_path = base_dir / o_file

    # Recherche du fichier objet (.o)
    if not full_o_path.exists():
        full_o_path = base_dir / "eBPF" / o_file
    if not full_o_path.exists():
        full_o_path = base_dir.parent / "eBPF" / o_file

    if not full_o_path.exists():
        print(f"\n[!] ERREUR CRITIQUE : Impossible de trouver '{o_file}'.")
        print(f"    Avez-vous oublié d'exécuter la commande 'make' dans le dossier eBPF ?")
        return None

    if not _check_kernel_requirement(o_file):
        return None

    try:
        cpu_before = _read_proc_stat()
    except (OSError, ValueError) as e:
        print(f"[!] Impossible de lire /proc/stat avant le test ({e}) — les métriques CPU seront absentes.")
        cpu_before = None
    ram_before = _read_meminfo()
    cycle_start = time.monotonic()

    # Chargement statique du .o produit par le Makefile via 'ip link' (libbpf),
    # aucune compilation n'a lieu ici : function_name doit correspondre à la
    # SEC("xdp") définie dans le fichier .c (toutes utilisent "xdp" ici).
    print(f"[*] Chargement statique de l'objet eBPF ({full_o_path.name})...")
    loader = XdpProgram(full_o_path, INTERFACE)
    try:
        loader.attach(section="xdp")
    except Exception as e:
        print(f"[!] ERREUR CRITIQUE : échec du chargement/attache de '{full_o_path.name}' : {e}")
        # attach() détache déjà l'existant avant de tenter le chargement,
        # donc rien ne devrait être resté accroché ici, mais un détachement
        # défensif ne coûte rien en cas d'échec partiel.
        try:
            loader.detach()
        except Exception:
            pass
        return None

    # À partir d'ici, un programme XDP est réellement attaché à l'interface :
    # on l'enregistre comme "actif" pour que le gestionnaire de signal /
    # atexit puisse le détacher même si tout ce qui suit plante ou est
    # interrompu (Ctrl+C pendant execute_traffic_plan, par exemple).
    _active_loader = loader

    print(f"[*] Hook XDP attaché sur l'interface {INTERFACE} (mode {loader.mode}, fonction {function_name}).")
    if loader.mode != "native":
        print("[!] ATTENTION : mode générique (SKB), pas natif — le driver de la carte réseau ne supporte")
        print("    probablement pas XDP natif sur cette machine. Une partie du gain de performance attendu")
        print("    face à netfilter/tc peut ne pas se matérialiser dans ce mode. C'est enregistré dans le")
        print("    CSV (colonne 'attach_mode') : à prendre en compte dans l'interprétation des résultats.")

    extra_metrics = {}
    status = "ok"
    try:
        try:
            configure_peer_filter(loader)
        except Exception as e:
            print(f"[!] Filtre par adresse IP ignoré ({e})")

        if map_config_fn:
            try:
                map_config_fn(loader, profile)
            except Exception as e:
                print(f"[!] Configuration des maps du module échouée ({e}) — le module tourne avec ses valeurs par défaut.")
                status = "partial (config maps)"

        # Warm-up : même cible/port/durée que côté netfilter/tc, résultats
        # ignorés -- voir _run_warmup() pour le détail. Placé après
        # l'attache XDP et la configuration des maps (le hook doit déjà
        # filtrer/limiter comme il le fera pendant la mesure réelle),
        # avant la boucle de répétitions.
        _run_warmup(SERVER_IP, IPERF_PORT, duration=2)

        traffic_runs = []
        for i in range(REPEATS):
            print(f"\n--- Répétition {i+1}/{REPEATS} ({module_label}, profil {profile}) ---")
            try:
                traffic_runs.append(execute_traffic_plan(profile, module_label, loader=loader, repeat_index=i, total_repeats=REPEATS))
            except Exception as e:
                # Une répétition qui échoue ne doit pas priver les autres de
                # leur mesure : on la saute et on continue, comme pour les
                # blocs isolés de execute_traffic_plan() lui-même.
                print(f"[-] Répétition {i+1}/{REPEATS} échouée : {e}")

        if not traffic_runs:
            status = "partial (traffic)"
        elif len(traffic_runs) < REPEATS:
            status = f"partial (traffic: {len(traffic_runs)}/{REPEATS} répétitions)"
        extra_metrics = _aggregate_repeats(traffic_runs)
        extra_metrics.update(_read_kernel_stats(loader, module_label))

    except Exception as e:
        # Filet de sécurité final : ne devrait plus rien remonter jusqu'ici
        # vu les try/except ci-dessus, mais on ne veut sous aucun prétexte
        # sauter le detach() du bloc finally pour une erreur non prévue.
        print(f"[-] Erreur inattendue durant l'évaluation : {e}")
        status = "error"
    finally:
        try:
            loader.detach()
            print("[*] Hook XDP libéré et détaché.")
        except Exception as e:
            print(f"[!] ATTENTION : échec du détachement du hook XDP ({e}).")
            print(f"    Vérifiez manuellement avec : sudo ip link set dev {INTERFACE} xdp off")
        finally:
            _active_loader = None

    try:
        cpu_after = _read_proc_stat()
        cpu_deltas = _cpu_deltas(cpu_before, cpu_after) if cpu_before is not None else {}
    except (OSError, ValueError) as e:
        print(f"[!] Impossible de lire /proc/stat après le test ({e}) — les métriques CPU seront absentes.")
        cpu_deltas = {}
    ram_after = _read_meminfo()
    ram_deltas = _ram_deltas(ram_before, ram_after)
    test_duration_s = round(time.monotonic() - cycle_start, 3)

    results = {
        "module": module_label,
        "stack": STACK,
        "target": SERVER_IP,
        "traffic_profile": profile,
        "repeats": REPEATS,
        "repeats_completed": extra_metrics.get("repeats_completed", 0),
        "concurrent_users": CONCURRENT_USERS,
        "interface": INTERFACE,
        "attach_mode": loader.mode,
        "status": status,
        "cpu": cpu_deltas,
        "ram": ram_deltas,
        "test_duration_s": test_duration_s,
        "metrics": extra_metrics,
    }

    try:
        json_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
        print(f"[main_xdp] Résultats sauvegardés dans {json_path}")
    except OSError as e:
        print(f"[!] Échec de l'écriture du JSON de résultats ({e}).")

    # CSV export : une seule ligne, mêmes noms de colonnes communes que
    # firewall_v1.py / dpi_v1.py / rate_limiter_v1.py / le mode combiné de
    # main_v1.py (stack, module, target, traffic_profile, repeats,
    # concurrent_users, cpu_softirq_pct, cpu_context_switches, status), pour
    # que les CSV des deux stacks se concatènent sans renommage de colonnes.
    # Les métriques propres à chaque module (ports, débit, détections...)
    # restent compactées dans extra_metrics_json, comme déjà pour l'agrégat
    # des répétitions.
    csv_row = {
        "module": module_label,
        "stack": STACK,
        "target": SERVER_IP,
        "traffic_profile": profile,
        "repeats": REPEATS,
        "repeats_completed": results["repeats_completed"],
        "concurrent_users": CONCURRENT_USERS,
        "interface": INTERFACE,
        "attach_mode": loader.mode,
        "cpu_softirq_pct": cpu_deltas.get("softirq_pct"),
        "cpu_context_switches": cpu_deltas.get("context_switches"),
        "ram_used_after_mb": ram_deltas.get("ram_used_after_mb"),
        "ram_used_delta_mb": ram_deltas.get("ram_used_delta_mb"),
        "test_duration_s": test_duration_s,
        "status": status,
        "extra_metrics_json": json.dumps(extra_metrics),
    }
    try:
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(csv_row.keys()))
            writer.writeheader()
            writer.writerow(csv_row)
        print(f"[main_xdp] CSV sauvegardé dans {csv_path}")
    except OSError as e:
        print(f"[!] Échec de l'écriture du CSV ({e}). Ligne concernée :")
        print(f"    {json.dumps(csv_row)}")

    _append_master_row({
        "run_id": RUN_ID,
        "timestamp": datetime.datetime.now().isoformat(),
        "script": "main_xdp",
        "stack": STACK,
        "mode": "individual",
        "module": module_label,
        "target": SERVER_IP,
        "traffic_profile": profile,
        "concurrent_users": CONCURRENT_USERS,
        "status": status,
        "throughput_mbps": extra_metrics.get("throughput_mbps_mean", extra_metrics.get("after_limit_mbps_mean")),
        "ping_avg_ms": extra_metrics.get("ping_latency_ms_mean"),
        "ping_loss_pct": extra_metrics.get("ping_loss_pct_mean"),
        "packet_loss_pct": extra_metrics.get("packet_loss_pct_mean"),
        "pps": extra_metrics.get("pps_mean", extra_metrics.get("pps_probe_pps_mean")),
        "cpu_softirq_pct": cpu_deltas.get("softirq_pct"),
        "cpu_context_switches": cpu_deltas.get("context_switches"),
        "ram_used_after_mb": ram_deltas.get("ram_used_after_mb"),
        "ram_used_delta_mb": ram_deltas.get("ram_used_delta_mb"),
        "test_duration_s": test_duration_s,
        "extra_metrics_json": json.dumps(extra_metrics, ensure_ascii=False),
    })
    print(f"[main_xdp] Ligne ajoutée au master CSV : {MASTER_CSV}")

    return results

def _read_kernel_stats(loader: XdpProgram, label) -> dict:
    """Reads the eBPF program's own in-kernel counters -- these are exact
    (every packet the program actually saw), unlike client-side pass/fail
    checks which only sample what got through to the client. Also prints
    them for live visibility, same as before.

    Previously this only printed 'stats'/'dpi_stats' index 0/1 and
    'rl_stats' index 0/1, and never read the per-signature 'detections'
    map at all -- several kernel-side counters that already existed were
    silently discarded instead of being saved into the results.
    """
    print("[*] --- Compteurs du Noyau (Kernel Maps) ---")
    kstats = {}
    try:
        if label in ["firewall", "combined"] and loader.has_map("stats"):
            kstats["kstat_fw_passed"] = loader.read_u64("stats", 0)
            kstats["kstat_fw_dropped"] = loader.read_u64("stats", 1)
            kstats["kstat_fw_icmp_allowed"] = loader.read_u64("stats", 2)
            kstats["kstat_fw_http_conn_bucket_rejected"] = loader.read_u64("stats", 3)
            print(f"  | Firewall - Paquets Passés: {kstats['kstat_fw_passed']}")
            print(f"  | Firewall - Paquets Rejetés (DROP): {kstats['kstat_fw_dropped']}")
            print(f"  | Firewall - ICMP autorisés: {kstats['kstat_fw_icmp_allowed']}")
            print(f"  | Firewall - Connexions HTTP rejetées (seau à jetons): {kstats['kstat_fw_http_conn_bucket_rejected']}")
        if label in ["dpi", "combined"] and loader.has_map("dpi_stats"):
            kstats["kstat_dpi_legit"] = loader.read_u64("dpi_stats", 0)
            kstats["kstat_dpi_blocked"] = loader.read_u64("dpi_stats", 1)
            print(f"  | DPI - Paquets HTTP Légitimes: {kstats['kstat_dpi_legit']}")
            print(f"  | DPI - Paquets Bloqués: {kstats['kstat_dpi_blocked']}")
            if loader.has_map("detections"):
                # Même ordre que configure_dpi_maps() : index 0/1/2 ==
                # "malicious_payload_test"/"sqlmap"/"union select".
                sig_names = ["malicious_payload_test", "sqlmap", "union_select"]
                detections_by_signature = {}
                for idx, name in enumerate(sig_names):
                    detections_by_signature[name] = loader.read_u64("detections", idx)
                kstats["kstat_dpi_detections_by_signature"] = detections_by_signature
                print(f"  | DPI - Détections par signature: {detections_by_signature}")
        if label in ["rate_limiter", "combined"] and loader.has_map("rl_stats"):
            kstats["kstat_rl_compliant"] = loader.read_u64("rl_stats", 0)
            kstats["kstat_rl_dropped"] = loader.read_u64("rl_stats", 1)
            kstats["kstat_rl_bytes_passed"] = loader.read_u64("rl_stats", 2)
            print(f"  | Rate Limiter - Paquets Conformes: {kstats['kstat_rl_compliant']}")
            print(f"  | Rate Limiter - Paquets Rejetés: {kstats['kstat_rl_dropped']}")
            print(f"  | Rate Limiter - Octets passés: {kstats['kstat_rl_bytes_passed']}")
    except Exception as e:
        print(f"[!] Lecture des compteurs noyau incomplète ({e})")
    print("[*] ----------------------------------------")
    return kstats

def _write_sequential_summary(collected_results, profile):
    """Résumé multi-module en mode séquentiel — même principe que le mode
    'individual' de main_v1.py (summary_<profile>.json/.csv), qui agrège
    les résultats des 3 modules lancés à la suite dans un seul couple de
    fichiers, en plus des fichiers par module déjà écrits par
    run_benchmark_cycle."""
    summary_json = RESULTS_DIR / f"summary_{profile}_{RUN_ID}.json"
    summary_csv = RESULTS_DIR / f"summary_{profile}_{RUN_ID}.csv"

    try:
        summary_json.write_text(json.dumps(collected_results, indent=2), encoding="utf-8")
        print(f"[main_xdp] Résumé séquentiel sauvegardé dans {summary_json}")
    except OSError as e:
        print(f"[!] Échec de l'écriture du résumé JSON ({e}).")

    fieldnames = ["module", "stack", "target", "traffic_profile", "repeats", "repeats_completed",
                  "concurrent_users", "attach_mode", "cpu_softirq_pct", "cpu_context_switches", "status",
                  "extra_metrics_json"]
    try:
        with summary_csv.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for label, data in collected_results.items():
                cpu = data.get("cpu", {}) if isinstance(data, dict) else {}
                extra = {k: v for k, v in data.items() if k not in fieldnames and k != "cpu"}
                writer.writerow({
                    "module": label,
                    "stack": data.get("stack", STACK),
                    "target": data.get("target", SERVER_IP),
                    "traffic_profile": data.get("traffic_profile", profile),
                    "repeats": data.get("repeats", REPEATS),
                    "repeats_completed": data.get("repeats_completed", 0),
                    "concurrent_users": data.get("concurrent_users", CONCURRENT_USERS),
                    "attach_mode": data.get("attach_mode"),
                    "cpu_softirq_pct": cpu.get("softirq_pct"),
                    "cpu_context_switches": cpu.get("context_switches"),
                    "status": data.get("status", "failed"),
                    "extra_metrics_json": json.dumps(extra, ensure_ascii=False),
                })
        print(f"[main_xdp] CSV résumé sauvegardé dans {summary_csv}")
    except OSError as e:
        print(f"[!] Échec de l'écriture du CSV résumé ({e}).")

# ==========================================
# INTERFACE UTILISATEUR DE PILOTAGE
# ==========================================
def _safe_input(prompt: str) -> str:
    """input() qui traite une entrée non interactive (stdin fermé/redirigé,
    EOF) comme une sortie propre plutôt qu'une exception qui remonterait
    brute. Le Ctrl+C est normalement intercepté par le gestionnaire de
    signal installé plus haut avant même d'atteindre ce point ; le except
    KeyboardInterrupt ci-dessous n'est qu'une double sécurité."""
    try:
        return input(prompt)
    except EOFError:
        print("\n[!] Entrée standard fermée (EOF) — impossible de lire la réponse. Sortie.")
        sys.exit(1)
    except KeyboardInterrupt:
        _handle_termination_signal(signal.SIGINT, None)


if __name__ == "__main__":
    try:
        _check_sudo()

        print(f"=== Test de connectivité vers {SERVER_IP} ===\n")
        if not check():
            print("\nErreur : corriger les services manquants avant de lancer les tests.")
            sys.exit(1)

        print("==================================================")
        print("   BENCHMARK KERNEL-SPACE eBPF/XDP AUTOMATISÉ     ")
        print("==================================================")

        print("Étape 1 : Choisissez le profil de simulation de trafic :")
        print("  1) simple (Léger / Baseline)")
        print("  2) saturated (Charge iPerf maximale / Saturation)")
        print("  3) malicious (Requêtes avec signatures et flood)")

        traffic_choice = _safe_input("Votre choix (1-3) : ").strip()
        profile_map = {"1": "simple", "2": "saturated", "3": "malicious"}
        if traffic_choice not in profile_map:
            print("[!] Choix invalide. Sortie.")
            sys.exit(1)
        chosen_profile = profile_map[traffic_choice]

        print("\nÉtape 2 : Sélectionnez la protection eBPF à évaluer :")
        print("  1) Firewall isolé (firewall.o)")
        print("  2) DPI isolé (dpi.o)")
        print("  3) Rate Limiter isolé (rate_limiter.o)")
        print("  4) Mode SÉQUENTIEL (1, puis 2, puis 3)")
        print("  5) Mode COMBINÉ GLOBAL (Pile complète combined.o)")

        mode_choice = _safe_input("Votre choix (1-5) : ").strip()

        # NOTEZ LES EXTENSIONS .o ICI !
        targets = {
            "1": [("firewall.o", "xdp_firewall", configure_firewall_maps, "firewall")],
            "2": [("dpi.o", "xdp_dpi", configure_dpi_maps, "dpi")],
            "3": [("rate_limiter.o", "xdp_rate_limiter", configure_rate_limiter_maps, "rate_limiter")],
            "4": [
                ("firewall.o", "xdp_firewall", configure_firewall_maps, "firewall"),
                ("dpi.o", "xdp_dpi", configure_dpi_maps, "dpi"),
                ("rate_limiter.o", "xdp_rate_limiter", configure_rate_limiter_maps, "rate_limiter")
            ],
            "5": [("combined.o", "xdp_combined_stack",
                   lambda loader, profile: [configure_firewall_maps(loader, profile), configure_dpi_maps(loader, profile), configure_rate_limiter_maps(loader, profile)],
                   "combined")]
        }

        if mode_choice not in targets:
            print("[!] Choix de module invalide.")
            sys.exit(1)

        any_success = False
        collected_results = {}
        for o_file_name, func, config_fn, label in targets[mode_choice]:
            try:
                result = run_benchmark_cycle(o_file_name, func, config_fn, label, chosen_profile)
                if result is not None:
                    any_success = True
                    collected_results[label] = result
                else:
                    collected_results[label] = {"status": "failed"}
            except Exception as e:
                # run_benchmark_cycle gère déjà ses propres erreurs internes ;
                # ceci ne devrait donc normalement jamais se déclencher, mais
                # en mode séquentiel/combiné on ne veut sous aucun prétexte
                # qu'un module qui plante empêche les suivants de s'exécuter.
                print(f"[-] Le module '{label}' a échoué de façon inattendue : {e}")
                print("    Passage au module suivant (le cas échéant).")
                collected_results[label] = {"status": "failed", "error": str(e)}

        if mode_choice == "4":
            # Mode séquentiel : même principe que le mode "individual" de
            # main_v1.py, qui écrit un résumé agrégeant les 3 modules en plus
            # de leurs fichiers individuels.
            _write_sequential_summary(collected_results, chosen_profile)

        if any_success:
            print(f"\n[✔] Évaluation terminée. Résultats dans : {RESULTS_DIR}")
        else:
            print("\n[!] Aucun module n'a produit de résultat exploitable. Consultez les erreurs ci-dessus.")
            sys.exit(1)

    except SystemExit:
        raise
    except KeyboardInterrupt:
        # Filet de sécurité : ne devrait plus se produire (le signal SIGINT
        # est intercepté plus haut), mais on préfère un message propre à une
        # trace Python si jamais ce chemin est atteint quand même.
        _handle_termination_signal(signal.SIGINT, None)
    except Exception as e:
        print(f"\n[!] ERREUR INATTENDUE ET NON GÉRÉE : {e}")
        print("    Le hook XDP (si attaché) a été détaché par le mécanisme de nettoyage.")
        sys.exit(1)