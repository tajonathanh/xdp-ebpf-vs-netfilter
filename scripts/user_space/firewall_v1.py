import csv
import json
import os
import re
import subprocess
import shutil
import statistics
import sys
import atexit
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# Identifies which packet-filtering implementation produced these results.
# Keep this constant in sync across firewall_v1 / dpi_v1 / rate_limiter_v1 /
# main_v1: this current stack is netfilter (iptables) + tc (HTB), evaluated
# late in the network stack (after sk_buff allocation, full IP stack
# traversal, sequential rule-chain evaluation). A future XDP/eBPF stack
# should report "stack": "xdp_ebpf" using the SAME result schema, so a
# comparison script can group/diff runs purely on this field.
STACK = "netfilter_tc"


def _get_server_ip():
    if len(sys.argv) > 1:
        return sys.argv[1]
    return os.environ.get("SERVER_IP", "10.0.0.2")


def _get_interface():
    if len(sys.argv) > 2:
        return sys.argv[2]
    return os.environ.get("INTERFACE", "enp0s8")


def _get_profile():
    env_profile = os.environ.get("TRAFFIC_PROFILE", "").strip().lower()
    if env_profile:
        return env_profile
    print("Choisissez le profil de trafic :")
    print("  1) simple")
    print("  2) saturated")
    print("  3) malicious")
    choice = input("Votre choix [1/2/3] : ").strip().lower()
    mapping = {"1": "simple", "simple": "simple", "2": "saturated", "saturated": "saturated", "3": "malicious", "malicious": "malicious"}
    return mapping.get(choice, "simple")


SERVER_IP = _get_server_ip()
INTERFACE = _get_interface()
TRAFFIC_PROFILE = _get_profile()
# IPERF_PORT/HTTP_PORT: same env vars, same defaults as rate_limiter_v1.py /
# dpi_v1.py / main_v1.py / main_xdp.py. firewall_v1.py did not previously
# run any throughput/pps probe of its own -- added below (see
# _run_iperf_tcp_probe / _run_pps_probe) so "throughput, PPS, packet loss"
# are standardized, shared metrics across every module, not just
# rate_limiter, on both stacks (see parameters.md).
IPERF_PORT = int(os.environ.get("IPERF_PORT", "5201"))
HTTP_PORT = int(os.environ.get("HTTP_PORT", "80"))
# Number of simulated simultaneous clients probing the firewall. >1 fires
# the port checks concurrently instead of one after another, which is a
# closer approximation of real multi-client traffic than a strict
# sequential loop.
CONCURRENT_USERS = int(os.environ.get("CONCURRENT_USERS", "1"))
REPEATS = int(os.environ.get("REPEATS", "3"))
# SSH_USER : si renseigné, active le déclenchement à distance du test de
# ports (voir _check_port_via_peer) -- les tentatives de connexion aux
# ports 80/23 sont alors émises DEPUIS SSH_HOST (par défaut SERVER_IP)
# VERS ce DUT, au lieu de l'inverse. BUGFIX (2026-08-14) : sans ce
# correctif, _check_port() faisait "nc -z SERVER_IP port" DEPUIS ce DUT --
# cette connexion sort par OUTPUT (jamais filtrée par les règles INPUT
# installées ci-dessous) et ne teste donc jamais le pare-feu du DUT.
# Comme SERVER_IP fait tourner un serveur HTTP en permanence et rien sur
# le port 23 (voir test_ssh.md), allowed_port_80_ratio/blocked_port_23_ratio
# valaient structurellement ~1.0 quel que soit l'état réel des règles
# INPUT du DUT. Voir dpi_v1.py pour le même mécanisme déjà en place côté
# DPI. Laisser SSH_USER vide conserve l'ancien comportement (non fiable,
# affiché avec un avertissement).
SSH_USER = os.environ.get("SSH_USER", "")
SSH_HOST = os.environ.get("SSH_HOST", SERVER_IP)
RESULTS_FILE = Path(__file__).resolve().with_name("results") / f"firewall_v1_{TRAFFIC_PROFILE}.json"
CSV_FILE = RESULTS_FILE.with_suffix('.csv')
RESULTS_FILE.parent.mkdir(parents=True, exist_ok=True)


def _read_proc_stat():
    """Snapshot of aggregate CPU jiffies + context switches from /proc/stat.

    Using /proc/stat instead of mpstat/sysstat keeps this dependency-free
    (sysstat isn't always installed on a minimal test VM). Reading the
    "cpu" (aggregate) line is enough to compute a global softirq/irq share
    over the measurement window; per-core breakdown isn't needed here.
    """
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
    """Softirq/irq share (%) and context-switch count over a window.

    Softirq is where netfilter (NF_HOOK) and the network stack's RX path
    run, so its share of total CPU time is the most relevant baseline
    figure to compare later against an XDP/eBPF implementation, which is
    expected to spend far less time here per packet.
    """
    total_delta = sum(v for k, v in after.items() if k != "ctxt") - sum(v for k, v in before.items() if k != "ctxt")
    if total_delta <= 0:
        return {"softirq_pct": None, "irq_pct": None, "context_switches": after["ctxt"] - before["ctxt"]}
    return {
        "softirq_pct": (after["softirq"] - before["softirq"]) / total_delta * 100,
        "irq_pct": (after["irq"] - before["irq"]) / total_delta * 100,
        "context_switches": after["ctxt"] - before["ctxt"],
    }


def _read_meminfo() -> dict:
    """Same source/keys/rationale as rate_limiter_v1.py's _read_meminfo:
    RAM is now a standardized metric captured the same way (before/after
    snapshot of /proc/meminfo) in every module on both stacks, alongside
    the existing CPU softirq/context-switch snapshot."""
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
    """See rate_limiter_v1.py's _ram_deltas for the rationale."""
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
    """See rate_limiter_v1.py's _run_warmup for the rationale: same
    target/port/duration, run identically on the XDP/eBPF side
    (main_xdp.py's execute_traffic_plan) before the measured repeats, so
    the firewall module's benchmark starts from the same "warm" state
    (ARP/conntrack populated, CPU frequency settled) on both stacks."""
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
    time.sleep(1)  # stabilisation post warm-up, identique sur les deux stacks


def _run_iperf_tcp_probe(server_ip: str, port: int, duration: int = 3) -> dict:
    """Standardized TCP throughput probe -- same tool/JSON parsing as
    rate_limiter_v1.py's before/after measurements, but run once here
    (the firewall module has no "before/after limit" bracket to justify
    two runs per repeat). Gives firewall_v1.py a throughput_mbps figure
    directly comparable to the other modules' instead of leaving that
    column empty."""
    if not shutil.which("iperf3"):
        return {"mbps": None, "error": "iperf3_not_available"}
    try:
        proc = subprocess.run(["iperf3", "-c", server_ip, "-p", str(port), "-t", str(duration), "-J"],
                               capture_output=True, text=True, timeout=duration + 15)
        data = json.loads(proc.stdout)
        end = data.get("end", {})
        bits = end.get("sum_received", {}).get("bits_per_second")
        return {
            "mbps": (bits / 1_000_000) if bits is not None else None,
            "retransmits": end.get("sum_sent", {}).get("retransmits"),
            "lost_packets": end.get("sum_received", {}).get("lost_packets"),
        }
    except (subprocess.TimeoutExpired, json.JSONDecodeError, AttributeError, OSError):
        return {"mbps": None, "error": "parse_failed"}


def _run_pps_probe(server_ip: str, port: int, duration: int = 3, packet_len: int = 64) -> dict:
    """Identical to rate_limiter_v1.py's _run_pps_probe: small-packet UDP
    burst, used here to derive the standardized pps/packet_loss_pct
    metrics for the firewall module too."""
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
            "lost_packets": lost_packets,
        }
    except (subprocess.TimeoutExpired, json.JSONDecodeError, AttributeError, OSError):
        return {"packets": None, "pps": None, "error": "parse_failed"}


def _packet_loss_pct(pps_probe: dict):
    """Same formula everywhere (see rate_limiter_v1.py / main_v1.py /
    main_xdp.py): derived from the standardized UDP pps probe."""
    packets = pps_probe.get("packets")
    lost = pps_probe.get("lost_packets")
    if not packets or lost is None:
        return None
    total_sent = packets + lost
    return (lost / total_sent * 100) if total_sent else None


import subprocess
import signal
import time
import re

def _run_pps_flood(server_ip, port, duration=3):
    cmd = ["sudo", "hping3", "-S", "-p", str(port), "--flood", "-c", "20000", server_ip]
    raw_output = ""
    proc = None
    
    try:
        # Lancement de hping3
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        
        # Attente du flood
        time.sleep(duration)
        
        # Arrêt propre pour récupérer le rapport hping3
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
        # Sécurité absolue : si le processus tourne toujours (ex: Ctrl+C), on le tue
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                proc.kill()

    # Extraction des métriques
    match = re.search(r"(\d+)\s+packets transmitted", raw_output)
    packets = int(match.group(1)) if match else 0
    pps = round(packets / duration, 2) if duration > 0 else 0.0

    return {
        "pps": pps,
        "packets": packets,
        "raw": raw_output
    }

def _run_concurrent(fn, args_list, max_workers):
    """See dpi_v1.py's _run_concurrent for the rationale."""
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


def _run(cmd, critical=True, timeout=15, **kwargs):
    """Wrapper around subprocess.run that never lets a single non-essential
    command take down the whole test run.

    - critical=True (default): behaves like the previous `check=True`
      calls -- if the command fails, the error is printed clearly and then
      re-raised, since these are rules the test genuinely depends on (e.g.
      "set default policy to DROP"). Silently continuing here would give
      misleading results (a firewall test that thinks it's protected when
      it isn't).
    - critical=False: used for best-effort/cleanup-style commands (e.g.
      deleting a qdisc that may not exist yet). Failures are logged but do
      not stop the script.
    - Always applies a timeout so a hung command (e.g. a stuck network
      call) can't block the whole test run indefinitely.
    """
    kwargs.setdefault("capture_output", True)
    kwargs.setdefault("text", True)
    try:
        result = subprocess.run(cmd, timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired:
        print(f"[firewall_v1] ATTENTION : commande expirée après {timeout}s : {' '.join(cmd)}")
        if critical:
            raise
        return None
    if result.returncode != 0:
        msg = f"[firewall_v1] {'ERREUR' if critical else 'Avertissement'} : {' '.join(cmd)} -> code {result.returncode}"
        if result.stderr:
            msg += f" ({result.stderr.strip()[:200]})"
        print(msg)
        if critical:
            result.check_returncode()
    return result


def _check_sudo():
    """Fail fast with a clear message if passwordless sudo isn't configured,
    instead of dying later on the first `sudo iptables ...` call with a
    confusing password prompt / hang.
    """
    r = subprocess.run(["sudo", "-n", "true"], capture_output=True)
    if r.returncode != 0:
        print("[firewall_v1] ERREUR : sudo sans mot de passe n'est pas configuré pour cet utilisateur. "
              "Configurez /etc/sudoers (NOPASSWD) avant de lancer ce test.")
        raise SystemExit(1)


def _capture_environment() -> dict:
    """Record tool/kernel versions alongside the results so a run can be
    correctly attributed later (e.g. distinguishing "different results
    because of the code" from "different results because of a kernel or
    iptables upgrade").
    """
    def _first_line(cmd):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            return (r.stdout or r.stderr).strip().splitlines()[0] if (r.stdout or r.stderr) else None
        except (subprocess.TimeoutExpired, FileNotFoundError, IndexError):
            return None

    return {
        "kernel": _first_line(["uname", "-a"]),
        "iptables_version": _first_line(["sudo", "iptables", "--version"]),
        "tc_version": _first_line(["tc", "-V"]),
    }


def clean_previous_results():
    # RESULTS_FILE is a per-run snapshot, rewritten every launch -- safe to
    # clear so a crashed run can't leave stale data behind. CSV_FILE is
    # append-only by design (see the "a" mode below): it accumulates one
    # row per launch and must never be deleted here, or history is lost.
    if RESULTS_FILE.exists():
        RESULTS_FILE.unlink()
    print("[firewall_v1] Ancien snapshot JSON supprimé (l'historique CSV est conservé)")


def get_profile_settings(profile: str) -> dict:
    return {
        "simple": {
            "allowed_ports": [22, 80, 53],
            "blocked_ports": [23, 445, 3389],
            "allow_icmp": True,
            "protect_http": False,
        },
        "saturated": {
            "allowed_ports": [22, 80, 53],
            "blocked_ports": [23, 445, 3389],
            "allow_icmp": True,
            "protect_http": True,
        },
        "malicious": {
            "allowed_ports": [22, 80, 53],
            "blocked_ports": [23, 445, 3389, 8080],
            "allow_icmp": False,
            "protect_http": True,
        },
    }.get(profile, {
        "allowed_ports": [22, 80, 53],
        "blocked_ports": [23, 445, 3389],
        "allow_icmp": True,
        "protect_http": False,
    })


def setup():
    profile_settings = get_profile_settings(TRAFFIC_PROFILE)
    _run(["sudo", "iptables", "-F", "INPUT"])
    _run(["sudo", "iptables", "-P", "INPUT", "DROP"])
    _run(["sudo", "iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"])
    # BUGFIX (2026-08-12): allow_icmp=False had no real effect. The generic
    # ESTABLISHED,RELATED ACCEPT rule just below is unconditional and also
    # covers ICMP: when this host runs `ping SERVER_IP`, the echo-request
    # leaves via OUTPUT (never filtered here) and the echo-*reply* coming
    # back is seen by conntrack as RELATED to that request, so it always
    # got accepted regardless of allow_icmp. This DROP must come first (a
    # single-packet-match away from the top) so ICMP never reaches that
    # generic RELATED rule at all when the profile says ICMP should be
    # blocked.
    if not profile_settings["allow_icmp"]:
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "icmp", "-j", "DROP"])
    _run(["sudo", "iptables", "-A", "INPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
    _run(["sudo", "iptables", "-A", "INPUT", "-m", "conntrack", "--ctstate", "INVALID", "-j", "DROP"])
    _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"])

    # NOTE: when protect_http is active, port 80 must NOT get an
    # unconditional ACCEPT here, otherwise iptables matches that rule
    # first (rules are evaluated in order) and the rate-limiting rules
    # added later are dead code that never fires. Port 80 is instead
    # handled entirely by the protect_http block below.
    for port in profile_settings["allowed_ports"]:
        if port == 53:
            _run(["sudo", "iptables", "-A", "INPUT", "-p", "udp", "--dport", "53", "-j", "ACCEPT"])
            _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", "53", "-j", "ACCEPT"])
        elif port == 80 and not profile_settings["protect_http"]:
            _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", "80", "-j", "ACCEPT"])

    if profile_settings["allow_icmp"]:
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "icmp", "--icmp-type", "echo-request", "-j", "ACCEPT"])

    for port in profile_settings["blocked_ports"]:
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(port), "-j", "DROP"])

    if profile_settings["protect_http"]:
        # Established/related port-80 connections are already accepted by
        # the generic conntrack rule earlier, so this only rate-limits NEW
        # connections.
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", "80", "-m", "conntrack", "--ctstate", "NEW", "-m", "limit", "--limit", "20/min", "--limit-burst", "10", "-j", "ACCEPT"])
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", "80", "-m", "conntrack", "--ctstate", "NEW", "-j", "DROP"])

    # BUGFIX : ce print n'était pas indenté (colonne 0), donc en dehors de
    # setup(). Il s'exécutait au chargement du module (import), avant même
    # _check_sudo()/setup(), et affichait un message trompeur affirmant que
    # les règles étaient déjà appliquées avant qu'elles ne le soient
    # réellement. Il est maintenant la dernière instruction de setup(),
    # exécutée une fois les règles iptables effectivement posées.
    print(f"[firewall_v1] Règles stateful appliquées pour le profil {TRAFFIC_PROFILE} sur {INTERFACE}")


def _parse_ping_latency(output):
    match = re.search(r"(?:round-trip|rtt).*=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)", output)
    if match:
        return float(match.group(2))
    return None


def _parse_ping_stats(output):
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


def _get_local_ip(iface: str):
    """Adresse IPv4 locale sur `iface`. Repris de dpi_v1.py -- utilisée par
    _check_port_via_peer() pour indiquer à SSH_HOST quelle IP cibler
    quand on lui demande de tester les ports de CE DUT."""
    try:
        res = subprocess.run(["ip", "-j", "addr", "show", "dev", iface],
                              capture_output=True, text=True, timeout=10)
        if res.returncode == 0:
            addr_info = json.loads(res.stdout)
            for entry in addr_info:
                for a in entry.get("addr_info", []):
                    if a.get("family") == "inet":
                        return a.get("local")
    except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError, IndexError):
        pass
    return None


_local_listener_procs = {}  # port -> Popen, un serveur par port testé
LOCAL_IP = None  # résolu paresseusement par _ensure_local_http_server()
_USE_SSH_PEER = False  # résolu une fois en tête de test()


def _ensure_local_http_server(port: int):
    """Démarre un service d'écoute local (python3 -m http.server) sur ce
    DUT, sur `port`. Nécessaire pour _run_curl_via_peer() (port HTTP_PORT)
    ET pour _check_port_via_peer() (ports HTTP_PORT et 23) : sans service
    en écoute, un `nc -z`/`curl` échoué ne prouve rien -- ça arrive aussi
    bien avec un pare-feu grand ouvert que correctement fermé, tant que
    rien n'écoute derrière. Idempotent PAR PORT (voir main_xdp.py, même
    correctif 2026-08-14 : un unique global `_local_http_server_proc`
    valable pour un seul port à la fois faisait qu'un deuxième appel avec
    un port différent trouvait ce global déjà défini et ne démarrait
    jamais le second service)."""
    global LOCAL_IP
    LOCAL_IP = _get_local_ip(INTERFACE)
    proc = _local_listener_procs.get(port)
    if proc is not None and proc.poll() is None:
        return
    try:
        r = subprocess.run(["nc", "-z", "-w", "1", "127.0.0.1", str(port)], capture_output=True, timeout=5)
        if r.returncode == 0:
            print(f"[*] Un service écoute déjà localement sur le port {port} -- on ne relance rien.")
            return
    except (subprocess.TimeoutExpired, OSError):
        pass
    try:
        _local_listener_procs[port] = subprocess.Popen(
            ["python3", "-m", "http.server", str(port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        time.sleep(1)
        print(f"[*] Service d'écoute local démarré sur le port {port} (IP {LOCAL_IP}) "
              f"pour un test déclenché depuis {SSH_HOST}.")
    except OSError as e:
        print(f"[!] Impossible de démarrer le service d'écoute local sur le port {port} ({e}).")


def _stop_local_http_server():
    for proc in _local_listener_procs.values():
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    _local_listener_procs.clear()


atexit.register(_stop_local_http_server)


def _check_port_via_peer(port: int) -> bool:
    """Équivalent de l'ancien _check_port(), MAIS déclenché DEPUIS SSH_HOST
    (par défaut SERVER_IP) VERS l'IP locale de ce DUT, via SSH -- pour que
    la tentative de connexion traverse réellement la chaîne INPUT du DUT
    au lieu de sortir en OUTPUT (voir le commentaire sur SSH_USER plus
    haut pour le rationale complet). Nécessite SSH_USER renseigné et un
    accès SSH sans mot de passe DUT -> SSH_HOST déjà en place (voir
    test_ssh.md)."""
    if not SSH_USER or not LOCAL_IP:
        return False
    remote_cmd = f"nc -z -w 2 {LOCAL_IP} {port}"
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new",
           f"{SSH_USER}@{SSH_HOST}", remote_cmd]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    except (subprocess.TimeoutExpired, OSError):
        return False
    return res.returncode == 0


def _aggregate_repeats(runs):
    """BUGFIX (2026-08-14) : jusqu'ici, chaque script individuel netfilter
    faisait la moyenne de quelques champs À LA MAIN, à l'intérieur de la
    boucle REPEATS, et ne conservait jamais le détail brut par répétition
    -- une fois le script terminé, impossible de revoir la valeur de la
    répétition 2 sur 3, ni d'avoir un écart-type. Contrairement à
    main_xdp.py::_aggregate_repeats() (dont cette fonction est une copie
    conforme), qui garde `runs` (une entrée brute par répétition) et
    calcule moyenne/médiane/écart-type pour CHAQUE métrique numérique. Une
    valeur manquante (None) sur une répétition n'entache pas la moyenne
    des autres (contrairement à un simple compteur/ratio qui mélangeait
    les échecs partiels sans marqueur)."""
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
        aggregated[f"{key}_stdev"] = statistics.pstdev(numeric_values) if len(numeric_values) > 0 else 0.0
    return aggregated


def test():
    global _USE_SSH_PEER
    test_start = time.monotonic()
    _run_warmup(SERVER_IP, IPERF_PORT, duration=2)

    if SSH_USER:
        _ensure_local_http_server(HTTP_PORT)
        _ensure_local_http_server(23)
        _USE_SSH_PEER = LOCAL_IP is not None
        if not _USE_SSH_PEER:
            print(f"[!] SSH_USER configuré mais impossible de déterminer l'IP locale sur "
                  f"{INTERFACE} -- repli sur l'ancien test (ce DUT -> SERVER_IP, non fiable).")
    else:
        _USE_SSH_PEER = False
        print("[!] SSH_USER non configuré : le test de ports utilise \"nc -z SERVER_IP port\" "
              "depuis ce DUT (OUTPUT, jamais filtré par les règles INPUT testées) -- "
              "allowed_port_80_ratio/blocked_port_23_ratio ne reflètent pas le pare-feu réel de "
              "ce DUT. Voir SSH_USER/SSH_HOST pour un test fiable (nc déclenché depuis SSH_HOST "
              "vers ce DUT, en ingress).")

    ping_latencies = []
    ping_stats_list = []
    allowed_counts = 0
    blocked_counts = 0
    stateful_rules = []
    runs = []

    for i in range(REPEATS):
        ping_count = 3
        if TRAFFIC_PROFILE == "saturated":
            ping_count = 10
        elif TRAFFIC_PROFILE == "malicious":
            ping_count = 5

        print(f"\n--- Latence (run {i+1}/{REPEATS}) ---")
        try:
            ping = subprocess.run(["ping", "-c", str(ping_count), SERVER_IP], capture_output=True, text=True, timeout=ping_count * 2 + 10)
        except subprocess.TimeoutExpired:
            print(f"[firewall_v1] ATTENTION : ping vers {SERVER_IP} a expiré")
            ping = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="timeout")
        if ping.stdout:
            print(ping.stdout)
        if ping.stderr:
            print(ping.stderr)
        ping_stats = _parse_ping_stats(ping.stdout)
        if ping_stats["rtt_avg_ms"] is not None:
            ping_latencies.append(ping_stats["rtt_avg_ms"])
        ping_stats_list.append(ping_stats)

        attempts = 1
        if TRAFFIC_PROFILE == "saturated":
            attempts = 5
        elif TRAFFIC_PROFILE == "malicious":
            attempts = 3

        print(f"\n--- Port autorisé (80) ({CONCURRENT_USERS} client(s) simultané(s), run {i+1}/{REPEATS}) ---")

        # NOTE: no randomized delay here (deliberately). This traffic is
        # meant to be replayed identically against every packet-filtering
        # stack under comparison (netfilter/tc today, XDP/eBPF later); only
        # CONCURRENT_USERS should vary the load shape, as an explicit,
        # controlled parameter set per run.
        def _check_port(port):
            if _USE_SSH_PEER:
                return _check_port_via_peer(port)
            r = subprocess.run(["nc", "-z", "-v", "-w", "2", SERVER_IP, str(port)], capture_output=True, text=True)
            return r.returncode == 0

        allowed_results = _run_concurrent(_check_port, [(80,) for _ in range(attempts)], CONCURRENT_USERS)
        allowed_ok = all(allowed_results) if allowed_results else False
        print("80/tcp :", "OK" if allowed_ok else "BLOQUÉ")
        if allowed_ok:
            allowed_counts += 1

        print(f"\n--- Port interdit (23) ({CONCURRENT_USERS} client(s) simultané(s), run {i+1}/{REPEATS}) ---")
        blocked_results = _run_concurrent(_check_port, [(23,) for _ in range(attempts)], CONCURRENT_USERS)
        blocked_ok = not any(blocked_results) if blocked_results else True
        print("23/tcp :", "BLOQUÉ" if blocked_ok else "ATTENTION : non bloqué")
        if blocked_ok:
            blocked_counts += 1

        rules = subprocess.run(["sudo", "iptables", "-S", "INPUT"], capture_output=True, text=True)
        stateful_rules.append(rules.stdout.strip().splitlines()[:10])

        # BUGFIX (2026-08-22) : throughput/pps/packet_loss_pct n'étaient
        # mesurés qu'UNE FOIS, après la boucle REPEATS -- un point de
        # mesure unique sans aucune marge d'erreur. Confirmé sur 3 campagnes
        # distinctes : cette sonde ponctuelle a échoué (pps/packet_loss_pct
        # = null) sur firewall/saturated puis firewall/malicious, sur les
        # deux stacks, alors que rate_limiter/combined (qui mesurent à
        # CHAQUE répétition, comme ci-dessous) n'ont jamais ce problème.
        # Alignement sur ce même schéma : mesuré à chaque répétition,
        # accumulé dans `runs` (moyenne/médiane/écart-type via
        # _aggregate_repeats), tout en gardant les scalaires de premier
        # niveau = dernière répétition, comme rate_limiter_v1.py le fait
        # déjà pour throughput_mbps/pps/packet_loss_pct.
        print(f"\n--- Débit iperf TCP (port autorisé, run {i+1}/{REPEATS}) ---")
        iperf_tcp = _run_iperf_tcp_probe(SERVER_IP, IPERF_PORT, duration=3)
        print(f"\n--- Sondage pps iperf UDP (port autorisé, run {i+1}/{REPEATS}) ---")
        pps_probe = _run_pps_probe(SERVER_IP, IPERF_PORT, duration=3)

        runs.append({
            "ping_avg_ms": ping_stats["rtt_avg_ms"],
            "ping_loss_pct": ping_stats["packet_loss_pct"],
            "ping_jitter_ms": ping_stats["rtt_mdev_ms"],
            "port_80_allowed": allowed_ok,
            "port_23_blocked": blocked_ok,
            "throughput_mbps": iperf_tcp.get("mbps"),
            "pps": pps_probe.get("pps"),
            "packet_loss_pct": _packet_loss_pct(pps_probe),
        })

    print("\n--- Flood pps sur port bloqué (23) ---")
    pps_flood = _run_pps_flood(SERVER_IP, 23, duration=3)

    avg_ping = sum(ping_latencies) / len(ping_latencies) if ping_latencies else None
    packet_loss = [s["packet_loss_pct"] for s in ping_stats_list if s["packet_loss_pct"] is not None]
    jitter = [s["rtt_mdev_ms"] for s in ping_stats_list if s["rtt_mdev_ms"] is not None]
    results = {
        "stack": STACK,
        "target": SERVER_IP,
        "traffic_profile": TRAFFIC_PROFILE,
        "repeats": REPEATS,
        "interface": INTERFACE,
        "policy": "stateful-drop-by-default",
        "concurrent_users": CONCURRENT_USERS,
        "ping_ok": len(ping_latencies) > 0,
        "ping_latency_ms": avg_ping,
        "ping_avg_ms": avg_ping,  # standardized alias (shared across modules/stacks)
        "ping_loss_pct_avg": sum(packet_loss) / len(packet_loss) if packet_loss else None,
        "ping_jitter_ms_avg": sum(jitter) / len(jitter) if jitter else None,
        "ping_stats": ping_stats_list,
        "allowed_port_80_ratio": allowed_counts / REPEATS,
        "blocked_port_23_ratio": blocked_counts / REPEATS,
        "port_check_via_ssh_peer": _USE_SSH_PEER,
        "stateful_rules_sample": stateful_rules,
        "pps_flood": pps_flood,
        "throughput_mbps": iperf_tcp.get("mbps"),  # standardized alias
        "pps_probe": pps_probe,
        "pps": pps_probe.get("pps"),  # standardized alias
        "packet_loss_pct": _packet_loss_pct(pps_probe),  # standardized alias
        "test_duration_s": round(time.monotonic() - test_start, 3),
    }
    results.update(_aggregate_repeats(runs))
    print("\n--- Résultats firewall ---")
    print(json.dumps(results, indent=2))
    return results


def cleanup():
    _run(["sudo", "iptables", "-F", "INPUT"], critical=False)
    _run(["sudo", "iptables", "-P", "INPUT", "ACCEPT"], critical=False)
    print("[firewall_v1] Nettoyage OK")


# ==========================================
# NETTOYAGE GARANTI : Ctrl+C, SIGTERM, ou toute
# sortie inattendue ne doivent JAMAIS laisser la
# politique INPUT en DROP-par-défaut.
# ==========================================
# setup() applique la politique DROP + les règles ACCEPT/BLOCK avant même
# d'entrer dans le bloc try/finally de __main__ (voir plus bas) : un
# Ctrl+C reçu pendant setup() lui-même contournerait donc un simple
# try/finally classique. Un gestionnaire de signal global couvre ce cas,
# en plus de celui d'une interruption pendant test().
_cleanup_done = False


def _safe_cleanup():
    global _cleanup_done
    if _cleanup_done:
        return
    _cleanup_done = True
    try:
        cleanup()
    except Exception as e:
        print(f"[firewall_v1] ATTENTION : échec du nettoyage automatique ({e}).")
        print("    Vérifiez manuellement avec : sudo iptables -F INPUT && sudo iptables -P INPUT ACCEPT")


def _handle_termination_signal(signum, frame):
    try:
        name = signal.Signals(signum).name
    except ValueError:
        name = str(signum)
    print(f"\n[firewall_v1] Signal {name} reçu — nettoyage et arrêt en cours...")
    _safe_cleanup()
    sys.exit(130 if signum == signal.SIGINT else 143)


signal.signal(signal.SIGINT, _handle_termination_signal)
signal.signal(signal.SIGTERM, _handle_termination_signal)
atexit.register(_safe_cleanup)


if __name__ == "__main__":
    try:
        _check_sudo()
        clean_previous_results()
        environment = _capture_environment()
        setup()
        cpu_before = _read_proc_stat()
        ram_before = _read_meminfo()
        try:
            results = test()
        finally:
            cpu_after = _read_proc_stat()
            ram_after = _read_meminfo()
            _safe_cleanup()
        results["cpu"] = _cpu_deltas(cpu_before, cpu_after)
        results["ram"] = _ram_deltas(ram_before, ram_after)
        results["environment"] = environment

        try:
            RESULTS_FILE.write_text(json.dumps(results, indent=2), encoding="utf-8")
            print(f"[firewall_v1] Résultats sauvegardés dans {RESULTS_FILE}")
        except OSError as e:
            print(f"[firewall_v1] ATTENTION : échec de l'écriture du JSON de résultats ({e}).")

        # CSV export: one flat row per run, using Python's csv module (handles
        # quoting/escaping correctly) instead of manual string formatting, so
        # the file opens cleanly in Excel/pandas even if a value ever contains
        # a comma. Columns are intentionally named/ordered the same way across
        # all 4 test modules (see parameters.md) so the CSVs can be
        # concatenated directly for analysis.
        csv_row = {
            "stack": results["stack"],
            "module": "firewall_v1",
            "target": results["target"],
            "traffic_profile": results["traffic_profile"],
            "repeats": results["repeats"],
            "concurrent_users": results["concurrent_users"],
            "interface": results["interface"],
            "ping_latency_ms": results["ping_latency_ms"],
            "ping_loss_pct_avg": results["ping_loss_pct_avg"],
            "allowed_port_80_ratio": results["allowed_port_80_ratio"],
            "blocked_port_23_ratio": results["blocked_port_23_ratio"],
            "pps_flood_pps": results["pps_flood"].get("pps"),
            "throughput_mbps": results["throughput_mbps"],
            "pps": results["pps"],
            "packet_loss_pct": results["packet_loss_pct"],
            "cpu_softirq_pct": results["cpu"].get("softirq_pct"),
            "cpu_context_switches": results["cpu"].get("context_switches"),
            "ram_used_after_mb": results["ram"].get("ram_used_after_mb"),
            "ram_used_delta_mb": results["ram"].get("ram_used_delta_mb"),
            "test_duration_s": results["test_duration_s"],
            "kernel": environment.get("kernel"),
        }
        try:
            file_exists = CSV_FILE.exists()
            with CSV_FILE.open("a", newline="", encoding="utf-8") as fh:
                writer = csv.DictWriter(fh, fieldnames=list(csv_row.keys()))
                if not file_exists:
                    writer.writeheader()
                writer.writerow(csv_row)
        except OSError as e:
            print(f"[firewall_v1] ATTENTION : échec de l'écriture du CSV ({e}). Ligne concernée :")
            print(f"    {json.dumps(csv_row)}")

    except SystemExit:
        raise
    except KeyboardInterrupt:
        # Filet de sécurité : ne devrait plus se produire (SIGINT est déjà
        # intercepté par le gestionnaire de signal installé plus haut).
        _handle_termination_signal(signal.SIGINT, None)
    except Exception as e:
        print(f"\n[firewall_v1] ERREUR INATTENDUE ET NON GÉRÉE : {e}")
        print("    La politique iptables a été restaurée par le mécanisme de nettoyage.")
        sys.exit(1)
    print(f"[firewall_v1] CSV mis à jour : {CSV_FILE}")