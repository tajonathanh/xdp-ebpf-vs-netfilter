#!/usr/bin/env python3
"""
main_xdp.py
Script de pilotage interactif et de benchmark automatisé pour la stack XDP/eBPF.
Version optimisée pour l'architecture statique (chargement de fichiers .o).
"""

import os
import sys
import time
import json
import csv
import ctypes
import socket
import subprocess
import shutil
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from bcc import BPF

# ==========================================
# CONFIGURATIONS ET PARAMÈTRES GENERAUX
# ==========================================
STACK = "xdp_ebpf"
# Gestion des arguments : priorité à l'argument ligne de commande, 
# sinon variable d'environnement, sinon défaut.
if len(sys.argv) > 1:
    SERVER_IP = sys.argv[1]
else:
    SERVER_IP = os.environ.get("SERVER_IP", "10.0.0.2")
    INTERFACE = os.environ.get("INTERFACE", "enp0s8")
HTTP_PORT = int(os.environ.get("HTTP_PORT", "80"))
IPERF_PORT = int(os.environ.get("IPERF_PORT", "5201"))

CONCURRENT_USERS = int(os.environ.get("CONCURRENT_USERS", "1"))
REPEATS = int(os.environ.get("REPEATS", "3"))

# Force la création du dossier results dans le répertoire courant (celui du script)
RESULTS_DIR = Path(__file__).resolve().parent / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)
CSV_FILE = RESULTS_DIR / "master_benchmarks.csv"

# ==========================================
# STRUCTURES CTYPES POUR LES MAPS eBPF
# ==========================================
class FwBucket(ctypes.Structure):
    _fields_ = [("tokens", ctypes.c_uint64), ("last_refill_ns", ctypes.c_uint64)]

class RlBucket(ctypes.Structure):
    _fields_ = [("tokens_bytes", ctypes.c_int64), ("last_refill_ns", ctypes.c_uint64)]

class Signature(ctypes.Structure):
    _fields_ = [("pattern", ctypes.c_ubyte * 20)]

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
# CONFIGURATION DES MAPS
# ==========================================
def configure_firewall_maps(bpf_obj):
    try:
        allowed = bpf_obj.get_table("allowed_ports")
        blocked = bpf_obj.get_table("blocked_ports")
        config = bpf_obj.get_table("config")
        bucket = bpf_obj.get_table("http_new_conn_bucket")

        allowed[ctypes.c_uint16(22)] = ctypes.c_uint8(1)
        allowed[ctypes.c_uint16(HTTP_PORT)] = ctypes.c_uint8(1)
        allowed[ctypes.c_uint16(53)] = ctypes.c_uint8(1)
        
        blocked[ctypes.c_uint16(23)] = ctypes.c_uint8(1)
        blocked[ctypes.c_uint16(445)] = ctypes.c_uint8(1)
        blocked[ctypes.c_uint16(3389)] = ctypes.c_uint8(1)
        
        config[ctypes.c_uint32(0)] = ctypes.c_uint32(0)
        config[ctypes.c_uint32(1)] = ctypes.c_uint32(1)
        bucket[ctypes.c_uint32(0)] = FwBucket(tokens=10, last_refill_ns=time.time_ns())
        print("[*] Configuration du Pare-feu appliquée.")
    except KeyError:
        pass

def configure_dpi_maps(bpf_obj):
    try:
        port_cfg = bpf_obj.get_table("http_port_cfg")
        signatures = bpf_obj.get_table("signatures")
        sig_lens = bpf_obj.get_table("sig_lens")

        port_cfg[ctypes.c_uint32(0)] = ctypes.c_uint32(HTTP_PORT)
        
        sigs = [b"malicious_payload_test", b"sqlmap", b"union select"]
        for idx, sig in enumerate(sigs):
            padded = sig.ljust(20, b'\x00')
            sig_struct = Signature()
            sig_struct.pattern = (ctypes.c_ubyte * 20).from_buffer_copy(padded)
            signatures[ctypes.c_uint32(idx)] = sig_struct
            sig_lens[ctypes.c_uint32(idx)] = ctypes.c_uint32(len(sig))
        print("[*] Signatures DPI chargées.")
    except KeyError:
        pass

def configure_rate_limiter_maps(bpf_obj, rate=1000000, burst=250000):
    try:
        rl_config = bpf_obj.get_table("rl_config")
        rl_bucket = bpf_obj.get_table("rl_bucket")

        rl_config[ctypes.c_uint32(0)] = ctypes.c_uint64(rate)
        rl_config[ctypes.c_uint32(1)] = ctypes.c_uint64(burst)
        rl_config[ctypes.c_uint32(2)] = ctypes.c_uint64(IPERF_PORT)
        rl_bucket[ctypes.c_uint32(0)] = RlBucket(tokens_bytes=burst, last_refill_ns=time.time_ns())
        print(f"[*] Limiteur de débit actif sur port {IPERF_PORT}.")
    except KeyError:
        pass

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
    full_o_path = base_dir / o_file_name
    
    # Recherche du fichier objet (.o)
    if not full_o_path.exists():
        full_o_path = base_dir / "eBPF" / o_file_name
    if not full_o_path.exists():
        full_o_path = base_dir.parent / "eBPF" / o_file_name

    if not full_o_path.exists():
        print(f"\n[!] ERREUR CRITIQUE : Impossible de trouver '{o_file_name}'.")
        print(f"    Avez-vous oublié d'exécuter la commande 'make' dans le dossier eBPF ?")
        return None

    cpu_before = _read_proc_stat()
    
    # CHANGEMENT MAJEUR : bpf_obj= charge l'objet ELF compilé au lieu de compiler le C
    print(f"[*] Chargement statique de l'objet eBPF ({full_o_path.name})...")
    bpf = BPF(bpf_obj=str(full_o_path))
    fn = bpf.load_func(function_name, BPF.XDP)
    
    print(f"[*] Hook XDP attaché sur l'interface {INTERFACE}...")
    bpf.attach_xdp(INTERFACE, fn, 0)
    
    extra_metrics = {}
    try:
        if map_config_fn:
            map_config_fn(bpf)
            
        extra_metrics = execute_traffic_plan(profile, module_label)
        _display_live_kernel_stats(bpf, module_label)
        
    except Exception as e:
        print(f"[-] Erreur durant l'évaluation : {e}")
    finally:
        bpf.remove_xdp(INTERFACE, 0)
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

def _display_live_kernel_stats(bpf_obj, label):
    print("[*] --- Compteurs du Noyau (Kernel Maps) ---")
    try:
        if label in ["firewall", "combined"]:
            stats = bpf_obj.get_table("stats")
            print(f"  | Firewall - Paquets Passés: {stats[ctypes.c_uint32(0)].value}")
            print(f"  | Firewall - Paquets Rejetés (DROP): {stats[ctypes.c_uint32(1)].value}")
        if label in ["dpi", "combined"]:
            dpi_stats = bpf_obj.get_table("dpi_stats")
            print(f"  | DPI - Paquets HTTP Légitimes: {dpi_stats[ctypes.c_uint32(0)].value}")
            print(f"  | DPI - Paquets Bloqués: {dpi_stats[ctypes.c_uint32(1)].value}")
        if label in ["rate_limiter", "combined"]:
            rl_stats = bpf_obj.get_table("rl_stats")
            print(f"  | Rate Limiter - Paquets Conformes: {rl_stats[ctypes.c_uint32(0)].value}")
            print(f"  | Rate Limiter - Paquets Rejetés: {rl_stats[ctypes.c_uint32(1)].value}")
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
        "5": [("combined.o", "xdp_combined_stack", lambda bpf: [configure_firewall_maps(bpf), configure_dpi_maps(bpf), configure_rate_limiter_maps(bpf)], "combined")]
    }

    if mode_choice not in targets:
        print("[!] Choix de module invalide.")
        sys.exit(1)

    for o_file_name, func, config_fn, label in targets[mode_choice]:
        run_benchmark_cycle(o_file_name, func, config_fn, label, chosen_profile)

    print(f"\n[✔] Évaluation terminée avec succès. Données agrégées dans : {CSV_FILE}")