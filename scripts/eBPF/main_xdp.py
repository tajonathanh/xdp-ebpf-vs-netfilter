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
import json
import csv
import struct
import socket
import signal
import atexit
import subprocess
import shutil
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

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
CSV_FILE = RESULTS_DIR / "master_benchmarks.csv"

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
        return bytes(value) if value is not None else None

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

def configure_firewall_maps(loader: XdpProgram):
    if not loader.has_map("allowed_ports"):
        return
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

        loader.update("blocked_ports", struct.pack("<H", 23), struct.pack("<B", 1))
        loader.update("blocked_ports", struct.pack("<H", 445), struct.pack("<B", 1))
        loader.update("blocked_ports", struct.pack("<H", 3389), struct.pack("<B", 1))

        loader.update("config", struct.pack("<I", 0), struct.pack("<I", 0))  # CFG_ALLOW_ICMP = 0
        loader.update("config", struct.pack("<I", 1), struct.pack("<I", 1))  # CFG_PROTECT_HTTP = 1
        loader.update("http_conn_bkt", struct.pack("<I", 0),
                      struct.pack("<QQ", 10, time.time_ns()))
        print("[*] Configuration du Pare-feu appliquée.")
    except (KeyError, RuntimeError) as e:
        print(f"[!] Configuration du pare-feu ignorée ({e})")

def configure_dpi_maps(loader: XdpProgram):
    if not loader.has_map("http_port_cfg"):
        return
    try:
        loader.update("http_port_cfg", struct.pack("<I", 0), struct.pack("<I", HTTP_PORT))

        sigs = [b"malicious_payload_test", b"sqlmap", b"union select"]
        for idx, sig in enumerate(sigs):
            padded = sig.ljust(20, b"\x00")[:20]
            loader.update("signatures", struct.pack("<I", idx), padded)
            loader.update("sig_lens", struct.pack("<I", idx), struct.pack("<I", len(sig)))
        print("[*] Signatures DPI chargées.")
    except (KeyError, RuntimeError) as e:
        print(f"[!] Configuration DPI ignorée ({e})")

def configure_rate_limiter_maps(loader: XdpProgram, rate=1000000, burst=250000):
    if not loader.has_map("rl_config"):
        return
    try:
        loader.update("rl_config", struct.pack("<I", 0), struct.pack("<Q", rate))
        loader.update("rl_config", struct.pack("<I", 1), struct.pack("<Q", burst))
        loader.update("rl_config", struct.pack("<I", 2), struct.pack("<Q", IPERF_PORT))
        loader.update("rl_bucket", struct.pack("<I", 0),
                      struct.pack("<qQ", burst, time.time_ns()))
        print(f"[*] Limiteur de débit actif sur port {IPERF_PORT}.")
    except (KeyError, RuntimeError) as e:
        print(f"[!] Configuration du limiteur de débit ignorée ({e})")

# ==========================================
# GENERATEURS DE TRAFIC RESEAU
# ==========================================
def _probe_tcp_port(port: int, timeout=1.0) -> bool:
    try:
        with socket.create_connection((SERVER_IP, port), timeout=timeout):
            return True
    except Exception:
        return False

def _run_curl(agent_signature: str = None) -> bool:
    cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "3", f"http://{SERVER_IP}:{HTTP_PORT}/"]
    if agent_signature:
        cmd.extend(["-A", agent_signature])
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return res.stdout.strip() == "200"
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return False

def _run_iperf_client(duration=4) -> float:
    cmd = ["iperf3", "-c", SERVER_IP, "-p", str(IPERF_PORT), "-t", str(duration), "-J"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=duration + 15)
        data = json.loads(res.stdout)
        bits = data.get("end", {}).get("sum_received", {}).get("bits_per_second", 0)
        return bits / 1_000_000
    except (subprocess.TimeoutExpired, OSError, ValueError, json.JSONDecodeError):
        return 0.0

def execute_traffic_plan(profile, module_name):
    print(f"[➔] Lancement du plan de trafic [{profile}] pour le module [{module_name}]")
    metrics = {}

    if module_name in ["firewall", "sequential", "combined"]:
        try:
            ping_res = subprocess.run(["ping", "-c", "3", "-W", "1", SERVER_IP], capture_output=True, text=True, timeout=10)
            metrics["ping_ok"] = "0% packet loss" in ping_res.stdout
        except (subprocess.TimeoutExpired, OSError) as e:
            print(f"[!] Ping vers {SERVER_IP} a échoué/expiré ({e}).")
            metrics["ping_ok"] = False

        metrics["port_80_allowed"] = _probe_tcp_port(HTTP_PORT)
        metrics["port_23_blocked"] = not _probe_tcp_port(23)

        if profile in ["saturated", "malicious"] and shutil.which("hping3"):
            print("[Trafic] Lancement d'un flood SYN par hping3...")
            try:
                subprocess.run(["sudo", "hping3", "-S", "-p", "23", "--flood", "-c", "4000", SERVER_IP],
                               capture_output=True, timeout=30)
            except (subprocess.TimeoutExpired, OSError) as e:
                print(f"[!] Flood hping3 interrompu/échoué ({e}) — poursuite du test.")

    if module_name in ["dpi", "sequential", "combined"]:
        try:
            with ThreadPoolExecutor(max_workers=CONCURRENT_USERS) as executor:
                futures = [executor.submit(_run_curl, "Mozilla/5.0 (Benign)")]
                if profile == "malicious":
                    futures.append(executor.submit(_run_curl, "malicious_payload_test"))
                    futures.append(executor.submit(_run_curl, "sqlmap"))
                results = [f.result() for f in futures]
                metrics["http_success_rate"] = sum(1 for r in results if r) / len(results)
        except Exception as e:
            print(f"[!] Sonde HTTP/DPI échouée ({e}).")
            metrics["http_success_rate"] = 0.0

    if module_name in ["rate_limiter", "sequential", "combined"]:
        duration = 6 if profile == "saturated" else 4
        mbps = _run_iperf_client(duration=duration)
        metrics["throughput_mbps"] = mbps
        print(f"[Mesure] Bande passante : {mbps:.2f} Mbps")

    time.sleep(1)
    return metrics

# ==========================================
# CYCLE DE VIE ET CHARGEMENT STATIQUE eBPF
# ==========================================
def run_benchmark_cycle(o_file, function_name, map_config_fn, module_label, profile):
    global _active_loader
    print(f"\n--- Initialisation XDP : {module_label} (Profil: {profile}) ---")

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

    try:
        cpu_before = _read_proc_stat()
    except (OSError, ValueError) as e:
        print(f"[!] Impossible de lire /proc/stat avant le test ({e}) — les métriques CPU seront absentes.")
        cpu_before = None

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

    extra_metrics = {}
    status = "ok"
    try:
        try:
            configure_peer_filter(loader)
        except Exception as e:
            print(f"[!] Filtre par adresse IP ignoré ({e})")

        if map_config_fn:
            try:
                map_config_fn(loader)
            except Exception as e:
                print(f"[!] Configuration des maps du module échouée ({e}) — le module tourne avec ses valeurs par défaut.")
                status = "partial (config maps)"

        try:
            extra_metrics = execute_traffic_plan(profile, module_label)
        except Exception as e:
            print(f"[-] Erreur durant la génération de trafic : {e}")
            status = "partial (traffic)"

        _display_live_kernel_stats(loader, module_label)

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

    report_data = {
        "module": module_label,
        "stack": STACK,
        "target": SERVER_IP,
        "traffic_profile": profile,
        "repeats": REPEATS,
        "concurrent_users": CONCURRENT_USERS,
        "cpu_softirq_pct": cpu_deltas.get("softirq_pct"),
        "cpu_context_switches": cpu_deltas.get("context_switches"),
        "status": status,
        "extra_metrics_json": json.dumps(extra_metrics)
    }

    _save_to_csv(report_data)
    return report_data

def _display_live_kernel_stats(loader: XdpProgram, label):
    print("[*] --- Compteurs du Noyau (Kernel Maps) ---")
    try:
        if label in ["firewall", "combined"] and loader.has_map("stats"):
            print(f"  | Firewall - Paquets Passés: {loader.read_u64('stats', 0)}")
            print(f"  | Firewall - Paquets Rejetés (DROP): {loader.read_u64('stats', 1)}")
        if label in ["dpi", "combined"] and loader.has_map("dpi_stats"):
            print(f"  | DPI - Paquets HTTP Légitimes: {loader.read_u64('dpi_stats', 0)}")
            print(f"  | DPI - Paquets Bloqués: {loader.read_u64('dpi_stats', 1)}")
        if label in ["rate_limiter", "combined"] and loader.has_map("rl_stats"):
            print(f"  | Rate Limiter - Paquets Conformes: {loader.read_u64('rl_stats', 0)}")
            print(f"  | Rate Limiter - Paquets Rejetés: {loader.read_u64('rl_stats', 1)}")
    except Exception:
        pass
    print("[*] ----------------------------------------")

def _save_to_csv(row_dict):
    ordered_fieldnames = [
        "module", "stack", "target", "traffic_profile", "repeats",
        "concurrent_users", "cpu_softirq_pct", "cpu_context_switches",
        "status", "extra_metrics_json"
    ]
    try:
        file_exists = CSV_FILE.exists()
        with CSV_FILE.open("a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=ordered_fieldnames)
            if not file_exists:
                writer.writeheader()
            writer.writerow(row_dict)
        print(f"[OK] Métriques écrites dans {CSV_FILE}")
    except OSError as e:
        # Disque plein, permissions, chemin supprimé entre-temps... Les
        # données restent disponibles dans report_data / le JSON affiché à
        # l'écran ; on ne fait pas échouer tout le run pour un problème
        # d'écriture du CSV.
        print(f"[!] Échec de l'écriture du CSV ({e}). Données de ce cycle :")
        print(f"    {json.dumps(row_dict)}")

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
                   lambda loader: [configure_firewall_maps(loader), configure_dpi_maps(loader), configure_rate_limiter_maps(loader)],
                   "combined")]
        }

        if mode_choice not in targets:
            print("[!] Choix de module invalide.")
            sys.exit(1)

        any_success = False
        for o_file_name, func, config_fn, label in targets[mode_choice]:
            try:
                result = run_benchmark_cycle(o_file_name, func, config_fn, label, chosen_profile)
                if result is not None:
                    any_success = True
            except Exception as e:
                # run_benchmark_cycle gère déjà ses propres erreurs internes ;
                # ceci ne devrait donc normalement jamais se déclencher, mais
                # en mode séquentiel/combiné on ne veut sous aucun prétexte
                # qu'un module qui plante empêche les suivants de s'exécuter.
                print(f"[-] Le module '{label}' a échoué de façon inattendue : {e}")
                print("    Passage au module suivant (le cas échéant).")

        if any_success:
            print(f"\n[✔] Évaluation terminée. Données agrégées dans : {CSV_FILE}")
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