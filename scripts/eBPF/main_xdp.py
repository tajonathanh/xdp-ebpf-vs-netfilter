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
def _run(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)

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
        res = subprocess.run(cmd, capture_output=True, text=True)
        return res.stdout.strip() == "200"
    except Exception:
        return False

def _run_iperf_client(duration=4) -> float:
    cmd = ["iperf3", "-c", SERVER_IP, "-p", str(IPERF_PORT), "-t", str(duration), "-J"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True)
        data = json.loads(res.stdout)
        bits = data.get("end", {}).get("sum_received", {}).get("bits_per_second", 0)
        return bits / 1_000_000
    except Exception:
        return 0.0

def execute_traffic_plan(profile, module_name):
    print(f"[➔] Lancement du plan de trafic [{profile}] pour le module [{module_name}]")
    metrics = {}

    if module_name in ["firewall", "sequential", "combined"]:
        ping_res = subprocess.run(["ping", "-c", "3", "-W", "1", SERVER_IP], capture_output=True, text=True)
        metrics["ping_ok"] = "0% packet loss" in ping_res.stdout
        metrics["port_80_allowed"] = _probe_tcp_port(HTTP_PORT)
        metrics["port_23_blocked"] = not _probe_tcp_port(23)

        if profile in ["saturated", "malicious"] and shutil.which("hping3"):
            print("[Trafic] Lancement d'un flood SYN par hping3...")
            subprocess.run(["sudo", "hping3", "-S", "-p", "23", "--flood", "-c", "4000", SERVER_IP], capture_output=True)

    if module_name in ["dpi", "sequential", "combined"]:
        with ThreadPoolExecutor(max_workers=CONCURRENT_USERS) as executor:
            futures = [executor.submit(_run_curl, "Mozilla/5.0 (Benign)")]
            if profile == "malicious":
                futures.append(executor.submit(_run_curl, "malicious_payload_test"))
                futures.append(executor.submit(_run_curl, "sqlmap"))
            results = [f.result() for f in futures]
            metrics["http_success_rate"] = sum(1 for r in results if r) / len(results)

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

    cpu_before = _read_proc_stat()

    # Chargement statique du .o produit par le Makefile via 'ip link' (libbpf),
    # aucune compilation n'a lieu ici : function_name doit correspondre à la
    # SEC("xdp") définie dans le fichier .c (toutes utilisent "xdp" ici).
    print(f"[*] Chargement statique de l'objet eBPF ({full_o_path.name})...")
    loader = XdpProgram(full_o_path, INTERFACE)
    try:
        loader.attach(section="xdp")
    except RuntimeError as e:
        print(f"[!] ERREUR CRITIQUE : échec du chargement/attache de '{full_o_path.name}' : {e}")
        return None

    print(f"[*] Hook XDP attaché sur l'interface {INTERFACE} (mode {loader.mode}, fonction {function_name}).")

    extra_metrics = {}
    try:
        if map_config_fn:
            map_config_fn(loader)

        extra_metrics = execute_traffic_plan(profile, module_label)
        _display_live_kernel_stats(loader, module_label)

    except Exception as e:
        print(f"[-] Erreur durant l'évaluation : {e}")
    finally:
        loader.detach()
        print("[*] Hook XDP libéré et détaché.")

    cpu_after = _read_proc_stat()
    cpu_deltas = _cpu_deltas(cpu_before, cpu_after)

    report_data = {
        "module": module_label,
        "stack": STACK,
        "target": SERVER_IP,
        "traffic_profile": profile,
        "repeats": REPEATS,
        "concurrent_users": CONCURRENT_USERS,
        "cpu_softirq_pct": cpu_deltas.get("softirq_pct"),
        "cpu_context_switches": cpu_deltas.get("context_switches"),
        "status": "ok",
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
    file_exists = CSV_FILE.exists()
    ordered_fieldnames = [
        "module", "stack", "target", "traffic_profile", "repeats",
        "concurrent_users", "cpu_softirq_pct", "cpu_context_switches",
        "status", "extra_metrics_json"
    ]
    with CSV_FILE.open("a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=ordered_fieldnames)
        if not file_exists:
            writer.writeheader()
        writer.writerow(row_dict)
    print(f"[OK] Métriques écrites dans {CSV_FILE}")

# ==========================================
# INTERFACE UTILISATEUR DE PILOTAGE
# ==========================================
if __name__ == "__main__":
    _check_sudo()

    print("==================================================")
    print("   BENCHMARK KERNEL-SPACE eBPF/XDP AUTOMATISÉ     ")
    print("==================================================")

    print("Étape 1 : Choisissez le profil de simulation de trafic :")
    print("  1) simple (Léger / Baseline)")
    print("  2) saturated (Charge iPerf maximale / Saturation)")
    print("  3) malicious (Requêtes avec signatures et flood)")

    traffic_choice = input("Votre choix (1-3) : ").strip()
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

    mode_choice = input("Votre choix (1-5) : ").strip()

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

    for o_file_name, func, config_fn, label in targets[mode_choice]:
        run_benchmark_cycle(o_file_name, func, config_fn, label, chosen_profile)

    print(f"\n[✔] Évaluation terminée avec succès. Données agrégées dans : {CSV_FILE}")