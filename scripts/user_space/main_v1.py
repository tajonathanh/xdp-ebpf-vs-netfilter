import csv
import datetime
import json
import os
import re
import subprocess
import shutil
import sys
import signal
import atexit
import time
import statistics
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import quote

STACK = "netfilter_tc"
CONCURRENT_USERS = int(os.environ.get("CONCURRENT_USERS", "1"))
HTTPS_PORT = int(os.environ.get("HTTPS_PORT", "8443"))
SSH_USER = os.environ.get("SSH_USER", "")
SSH_HOST = os.environ.get("SSH_HOST", None)  # résolu après get_server_ip()
IFB_DEV = os.environ.get("IFB_DEV", "ifb0")


def get_server_ip():
    if len(sys.argv) > 1:
        return sys.argv[1]
    return os.environ.get("SERVER_IP", "10.0.0.2")


def get_interface():
    if len(sys.argv) > 2:
        return sys.argv[2]
    return os.environ.get("INTERFACE", "enp0s8")


def get_profile():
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


SERVER_IP = get_server_ip()
INTERFACE = get_interface()
TRAFFIC_PROFILE = get_profile()
IPERF_PORT = os.environ.get("IPERF_PORT", "5201")
HTTP_PORT = os.environ.get("HTTP_PORT", "80")
SSH_HOST = SSH_HOST or SERVER_IP
RESULTS_DIR = Path(__file__).resolve().parent / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)
MODULES = ("firewall_v1", "rate_limiter_v1", "dpi_v1")
RUN_ID = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
MASTER_CSV = RESULTS_DIR / "master_results.csv"
MASTER_FIELDNAMES = [
    "run_id", "timestamp", "script", "stack", "mode", "module", "target",
    "traffic_profile", "interface", "concurrent_users", "attach_mode",
    "repeats", "repeats_completed", "status", "throughput_mbps",
    "ping_avg_ms", "ping_loss_pct", "packet_loss_pct", "pps",
    "cpu_softirq_pct", "cpu_context_switches", "ram_used_after_mb",
    "ram_used_delta_mb", "test_duration_s",
    "extra_metrics_json",
]

_RUN_ID_SUFFIX_RE = re.compile(r"_\d{8}_\d{6}\.(json|csv)$")
_MODULE_CSV_RE = re.compile(r"^(firewall_v1|dpi_v1|rate_limiter_v1)_[a-z]+\.csv$")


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
        print(f"[main_v1] ATTENTION : échec de l'ajout au master CSV ({e}).")


def clean_results():
    removed = 0
    kept = 0
    for path in RESULTS_DIR.glob("*"):
        if not path.is_file():
            continue
        if path.name == MASTER_CSV.name or _RUN_ID_SUFFIX_RE.search(path.name) or _MODULE_CSV_RE.match(path.name):
            kept += 1
            continue
        path.unlink()
        removed += 1
    print(f"[main_v1] Nettoyé {removed} fichier(s) dans {RESULTS_DIR} "
          f"({kept} résultat(s) historique(s) conservé(s) : master CSV + runs précédents + CSV des modules)")


def _parse_ping_stats(output: str) -> dict:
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
    rtt_match = re.search(r"(?:rtt|round-trip).*?=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)\s*ms", output)
    if rtt_match:
        stats["rtt_min_ms"] = float(rtt_match.group(1))
        stats["rtt_avg_ms"] = float(rtt_match.group(2))
        stats["rtt_max_ms"] = float(rtt_match.group(3))
        stats["rtt_mdev_ms"] = float(rtt_match.group(4))
    return stats


def _parse_http(returncode: int, output: str) -> str:
    if returncode == 0:
        return "OK"
    return f"FAIL ({returncode})"


def _run_curl_latency(url: str, signature: str = None) -> dict:
    command = ["curl", "-s", "-o", "/dev/null", "-w", "%{time_total} %{http_code}", "-m", "5"]
    if signature:
        command.extend(["-A", signature])
    command.append(url)
    proc = subprocess.run(command, capture_output=True, text=True)
    result = {
        "returncode": proc.returncode,
        "stderr": proc.stderr.strip(),
        "http_code": None,
        "time_total_s": None,
        "signature": signature,
        "url": url,
    }
    if proc.stdout:
        fields = proc.stdout.strip().split()
        if len(fields) >= 2:
            try:
                result["time_total_s"] = float(fields[0])
            except ValueError:
                result["time_total_s"] = None
            try:
                result["http_code"] = int(fields[1])
            except ValueError:
                result["http_code"] = None
    return result


def _parse_iperf_json(output: str) -> dict:
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return {
            "mbps": None,
            "retransmits": None,
            "lost_packets": None,
            "raw": output,
        }
    end = data.get("end", {})
    summary = end.get("sum_received") or end.get("sum_sent") or {}
    bits = summary.get("bits_per_second")
    return {
        "mbps": bits / 1_000_000 if bits else None,
        "retransmits": summary.get("retransmits"),
        "lost_packets": summary.get("lost_packets"),
        "raw": data,
    }


def _run(cmd, critical=True, timeout=15, **kwargs):
    """See test/firewall_v1.py's _run for the rationale."""
    kwargs.setdefault("capture_output", True)
    kwargs.setdefault("text", True)
    try:
        result = subprocess.run(cmd, timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired:
        print(f"[main_v1] ATTENTION : commande expirée après {timeout}s : {' '.join(cmd)}")
        if critical:
            raise
        return None
    if result.returncode != 0:
        msg = f"[main_v1] {'ERREUR' if critical else 'Avertissement'} : {' '.join(cmd)} -> code {result.returncode}"
        if result.stderr:
            msg += f" ({result.stderr.strip()[:200]})"
        print(msg)
        if critical:
            result.check_returncode()
    return result


def _check_sudo():
    r = subprocess.run(["sudo", "-n", "true"], capture_output=True)
    if r.returncode != 0:
        print("[main_v1] ERREUR : sudo sans mot de passe n'est pas configuré pour cet utilisateur. "
              "Configurez /etc/sudoers (NOPASSWD) avant de lancer ce test.")
        raise SystemExit(1)


def _capture_environment() -> dict:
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
        "iperf3_version": _first_line(["iperf3", "--version"]),
    }


def _read_proc_stat():
    """See test/firewall_v1.py's _read_proc_stat for details."""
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


def _run_pps_probe(server_ip: str, port: int, duration: int = 3, packet_len: int = 64, reverse: bool = True):
    if not shutil.which("iperf3"):
        return {"packets": None, "pps": None, "error": "iperf3_not_available"}
    cmd = ["iperf3", "-c", server_ip, "-p", str(port), "-u", "-b", "0", "-l", str(packet_len), "-t", str(duration), "-J"]
    if reverse:
        cmd.append("-R")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    try:
        data = json.loads(proc.stdout)
        summary = data.get("end", {}).get("sum") or {}
        packets = summary.get("packets")
        seconds = summary.get("seconds")
        return {
            "packets": packets,
            "seconds": seconds,
            "pps": (packets / seconds) if packets and seconds else None,
            # Same field as rate_limiter_v1.py / main_xdp.py, used to derive
            # the standardized packet_loss_pct metric below.
            "lost_packets": summary.get("lost_packets"),
        }
    except (json.JSONDecodeError, AttributeError):
        return {"packets": None, "pps": None, "error": "parse_failed"}


def _packet_loss_pct(pps_probe: dict):
    """Standardized packet_loss_pct, same formula on both stacks (see
    rate_limiter_v1.py / main_xdp.py): derived from the UDP pps probe."""
    packets = pps_probe.get("packets")
    lost = pps_probe.get("lost_packets")
    if not packets or lost is None:
        return None
    total_sent = packets + lost
    return (lost / total_sent * 100) if total_sent else None


def _read_meminfo() -> dict:
    """See test/rate_limiter_v1.py's _read_meminfo for the rationale."""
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
    """See test/rate_limiter_v1.py's _ram_deltas for the rationale."""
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
    time.sleep(1)  # stabilisation post warm-up, identique côté XDP/eBPF


DPI_SIGNATURES = {
    "malicious_payload_test": "malicious_payload_test",
    "sqlmap": "sqlmap",
    "union_select": "union select",
}


def _https_reachable(server_ip: str, port: int) -> bool:
    r = subprocess.run(["nc", "-z", "-w", "2", server_ip, str(port)], capture_output=True)
    return r.returncode == 0


def _run_https_bypass_demo(server_ip: str, port: int):
    if not _https_reachable(server_ip, port):
        return {"ran": False, "reason": "https_port_unreachable", "port": port}
    requests_result = []
    for sig, payload in DPI_SIGNATURES.items():
        proc = subprocess.run(
            ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "-m", "3",
             f"https://{server_ip}:{port}/?probe={quote(payload)}"],
            capture_output=True, text=True,
        )
        requests_result.append({
            "signature": sig,
            "http_code": proc.stdout.strip() or None,
            "returncode": proc.returncode,
        })
    return {
        "ran": True,
        "port": port,
        "requests": requests_result,
        "note": "Memes signatures que les probes HTTP en clair, envoyees en HTTPS. "
                "Si aucune detection DPI n'est declenchee par ces requetes (voir "
                "iptables_hits / kernel_log_count), cela confirme que la DPI "
                "string-matching sur netfilter est aveugle au trafic chiffre.",
    }


def _fetch_iptables_hit_counts() -> dict:
    counts = {"HTTP_PACKET": 0, "DPI_HTTP_SIG": 0, "DNS_PACKET": 0}
    detections_by_signature = {name: 0 for name in DPI_SIGNATURES}
    res = subprocess.run(["sudo", "iptables-save", "-c"], capture_output=True, text=True)
    for line in res.stdout.splitlines():
        line = line.replace('"', '')
        if "-A INPUT" not in line and "-A OUTPUT" not in line:
            continue
        counter_match = re.match(r"\[(\d+):(\d+)\]", line.strip())
        if not counter_match:
            continue
        packets = int(counter_match.group(1))
        for key in counts:
            if key in line:
                counts[key] += packets
        if "-j DROP" in line:
            for name, payload in DPI_SIGNATURES.items():
                if f"--string {quote(payload)}" in line:
                    detections_by_signature[name] += packets
    counts["DPI_HTTP_SIG_by_signature"] = detections_by_signature
    return counts


def _reset_network_state():
    reset_cmds = [
        ["sudo", "iptables", "-P", "INPUT", "ACCEPT"],
        ["sudo", "iptables", "-P", "FORWARD", "ACCEPT"],
        ["sudo", "iptables", "-P", "OUTPUT", "ACCEPT"],
        ["sudo", "iptables", "-F"],
        ["sudo", "ufw", "--force", "reset"],
        ["sudo", "tc", "qdisc", "del", "dev", INTERFACE, "root"],
        ["sudo", "tc", "qdisc", "del", "dev", INTERFACE, "ingress"],
        ["sudo", "tc", "qdisc", "del", "dev", IFB_DEV, "root"],
        ["sudo", "ip", "link", "set", "dev", IFB_DEV, "down"],
        ["sudo", "ip", "link", "del", IFB_DEV],
    ]
    for cmd in reset_cmds:
        try:
            subprocess.run(cmd, capture_output=True, timeout=15)
        except (subprocess.TimeoutExpired, OSError) as e:
            print(f"[main_v1] Avertissement : échec de nettoyage sur '{' '.join(cmd)}' ({e})")

_cleanup_done = False


def _safe_cleanup():
    global _cleanup_done
    if _cleanup_done:
        return
    _cleanup_done = True
    print("\n[main_v1] Nettoyage réseau (iptables/ufw/tc) en cours...")
    _reset_network_state()
    print("[main_v1] Nettoyage OK")


def _handle_termination_signal(signum, frame):
    try:
        name = signal.Signals(signum).name
    except ValueError:
        name = str(signum)
    print(f"\n[main_v1] Signal {name} reçu — nettoyage et arrêt en cours...")
    _safe_cleanup()
    sys.exit(130 if signum == signal.SIGINT else 143)


signal.signal(signal.SIGINT, _handle_termination_signal)
signal.signal(signal.SIGTERM, _handle_termination_signal)
atexit.register(_safe_cleanup)


def _run_concurrent(fn, args_list, max_workers):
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


def _firewall_test_params(profile: str) -> dict:
    if profile == "saturated":
        return {"ping_count": 10, "port_attempts": 5}
    elif profile == "malicious":
        return {"ping_count": 5, "port_attempts": 3}
    return {"ping_count": 3, "port_attempts": 1}


def _dpi_test_params(profile: str) -> dict:
    if profile == "saturated":
        return {"benign_count": 4, "malicious_count": 2}
    elif profile == "malicious":
        return {"benign_count": 2, "malicious_count": 4}
    return {"benign_count": 2, "malicious_count": 1}


def _rate_limiter_profile_settings(profile: str) -> dict:
    return {
        "simple": {"rate": "8mbit", "burst": "32k", "duration": 4},
        "saturated": {"rate": "2mbit", "burst": "16k", "duration": 8},
        "malicious": {"rate": "1mbit", "burst": "8k", "duration": 6},
    }.get(profile, {"rate": "8mbit", "burst": "32k", "duration": 4})


def _run_pps_flood(server_ip: str, port: int, duration: int = 3) -> dict:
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


def _run_curl_dpi(payload: str = None) -> bool:
    url = f"http://{SERVER_IP}:{HTTP_PORT}/"
    if payload:
        url += f"?probe={quote(payload)}"
    try:
        proc = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "3", url],
            capture_output=True, text=True, timeout=10,
        )
        return proc.stdout.strip() == "200"
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return False


def _run_iperf_mbps(duration: int = 4, reverse: bool = True) -> dict:
    cmd = ["iperf3", "-c", SERVER_IP, "-p", str(IPERF_PORT), "-t", str(duration), "-J"]
    if reverse:
        cmd.append("-R")
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=duration + 15)
        data = json.loads(res.stdout)
        end = data.get("end", {})
        bits = end.get("sum_received", {}).get("bits_per_second", 0)
        retransmits = end.get("sum_sent", {}).get("retransmits")
        lost_packets = end.get("sum_received", {}).get("lost_packets")
        return {"mbps": bits / 1_000_000, "retransmits": retransmits, "lost_packets": lost_packets}
    except (subprocess.TimeoutExpired, OSError, ValueError, json.JSONDecodeError):
        return {"mbps": None, "retransmits": None, "lost_packets": None}


def _aggregate_repeats(runs: list) -> dict:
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
        aggregated[f"{key}_stdev"] = statistics.pstdev(numeric_values)
    return aggregated


def _setup_ifb():
    _run(["sudo", "modprobe", "ifb", "numifbs=1"], critical=False)
    _run(["sudo", "ip", "link", "add", IFB_DEV, "type", "ifb"], critical=False)
    _run(["sudo", "ip", "link", "set", "dev", IFB_DEV, "up"])


def _teardown_ifb():
    _run(["sudo", "ip", "link", "set", "dev", IFB_DEV, "down"], critical=False)
    _run(["sudo", "ip", "link", "del", IFB_DEV], critical=False)


def _get_local_ip(iface: str):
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
LOCAL_IP = None
_USE_SSH_PEER = False


def _ensure_local_http_server(port: int):
    global LOCAL_IP
    LOCAL_IP = _get_local_ip(INTERFACE)
    proc = _local_listener_procs.get(port)
    if proc is not None and proc.poll() is None:
        return
    try:
        r = subprocess.run(["nc", "-z", "-w", "1", "127.0.0.1", str(port)], capture_output=True, timeout=5)
        if r.returncode == 0:
            print(f"[main_v1] Un service écoute déjà localement sur le port {port} -- on ne relance rien.")
            return
    except (subprocess.TimeoutExpired, OSError):
        pass
    try:
        _local_listener_procs[port] = subprocess.Popen(
            ["python3", "-m", "http.server", str(port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        time.sleep(1)
        print(f"[main_v1] Service d'écoute local démarré sur le port {port} (IP {LOCAL_IP}) "
              f"déclenché depuis {SSH_HOST}.")
    except OSError as e:
        print(f"[main_v1] Impossible de démarrer le service d'écoute local sur le port {port} ({e}).")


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


def run_combined_mode():
    global _USE_SSH_PEER
    print("\n=== Mode combiné : firewall + DPI + rate limiter ===")
    _reset_network_state()
    interface = INTERFACE

    if SSH_USER:
        _ensure_local_http_server(HTTP_PORT)
        _ensure_local_http_server(23)
        _USE_SSH_PEER = LOCAL_IP is not None
        if not _USE_SSH_PEER:
            print(f"[main_v1] SSH_USER configuré mais IP locale introuvable sur {INTERFACE} -- "
                  f"repli sur l'ancien test de ports (non fiable, voir BUGFIX 2026-08-14).")
    else:
        _USE_SSH_PEER = False
        print("[main_v1] SSH_USER non configuré : port_80_allowed/port_23_blocked utilisent "
              "\"nc -z SERVER_IP port\" depuis ce DUT (OUTPUT, jamais filtré par les règles INPUT "
              "testées) -- ces deux métriques ne reflètent pas le pare-feu réel du DUT.")

    try:
        _run(["sudo", "iptables", "-P", "INPUT", "DROP"])
        _run(["sudo", "iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"])
        if TRAFFIC_PROFILE == "malicious":
            _run(["sudo", "iptables", "-A", "INPUT", "-p", "icmp", "-j", "DROP"])
        _run(["sudo", "iptables", "-A", "INPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"])
        _run(["sudo", "ufw", "allow", "22/tcp"])
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "udp", "--dport", "53", "-j", "LOG", "--log-prefix", "DNS_PACKET: "])
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "udp", "--dport", "53", "-j", "ACCEPT"])
        _run(["sudo", "ufw", "allow", "53/udp"])
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT), "-j", "LOG", "--log-prefix", "HTTP_PACKET: "])

        _run(["sudo", "iptables", "-A", "OUTPUT", "-p", "tcp", "--sport", str(HTTP_PORT), "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
        for sig in ("malicious_payload_test", "sqlmap", "union select"):
            wire_sig = quote(sig)
            _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT),
                  "-m", "string", "--string", wire_sig, "--algo", "bm", "--to", "256",
                  "-j", "LOG", "--log-prefix", "DPI_HTTP_SIG: "])
            _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT),
                  "-m", "string", "--string", wire_sig, "--algo", "bm", "--to", "256",
                  "-j", "DROP"])
            _run(["sudo", "iptables", "-A", "OUTPUT", "-p", "tcp", "--dport", str(HTTP_PORT),
                  "-m", "string", "--string", wire_sig, "--algo", "bm", "--to", "256",
                  "-j", "LOG", "--log-prefix", "DPI_HTTP_SIG: "])
            _run(["sudo", "iptables", "-A", "OUTPUT", "-p", "tcp", "--dport", str(HTTP_PORT),
                  "-m", "string", "--string", wire_sig, "--algo", "bm", "--to", "256",
                  "-j", "DROP"])
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT), "-j", "ACCEPT"])
        _run(["sudo", "iptables", "-A", "OUTPUT", "-p", "tcp", "--dport", str(HTTP_PORT), "-j", "ACCEPT"])
        _run(["sudo", "ufw", "allow", f"{HTTP_PORT}/tcp"])
        time.sleep(2)

        REPEATS = int(os.environ.get("REPEATS", "3"))
        fw_params = _firewall_test_params(TRAFFIC_PROFILE)
        dpi_params = _dpi_test_params(TRAFFIC_PROFILE)
        rl_settings = _rate_limiter_profile_settings(TRAFFIC_PROFILE)

        print(f"\n[main_v1] Mode combiné : {REPEATS} répétition(s), profil '{TRAFFIC_PROFILE}' "
              f"(ping={fw_params['ping_count']}, tentatives/port={fw_params['port_attempts']}, "
              f"bénignes={dpi_params['benign_count']}, malveillantes={dpi_params['malicious_count']}, "
              f"limite débit={rl_settings['rate']})")

        cpu_before = _read_proc_stat()
        ram_before = _read_meminfo()
        combined_start = time.monotonic()
        _run_warmup(SERVER_IP, int(IPERF_PORT), duration=2)

        traffic_runs = []

        for i in range(REPEATS):
            print(f"\n--- Répétition {i + 1}/{REPEATS} (combiné) ---")
            m = {}

            try:
                ping_res = subprocess.run(["ping", "-c", str(fw_params["ping_count"]), SERVER_IP],
                                           capture_output=True, text=True,
                                           timeout=fw_params["ping_count"] * 2 + 10)
            except subprocess.TimeoutExpired:
                print(f"[main_v1] ATTENTION : ping a expiré (répétition {i + 1})")
                ping_res = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="timeout")
            ping_stats = _parse_ping_stats(ping_res.stdout)
            m["ping_ok"] = ping_stats["packet_loss_pct"] is not None and ping_stats["packet_loss_pct"] < 100
            m["ping_latency_ms"] = ping_stats["rtt_avg_ms"]
            m["ping_loss_pct"] = ping_stats["packet_loss_pct"]
            m["ping_jitter_ms"] = ping_stats["rtt_mdev_ms"]

            def _check_port(port):
                if _USE_SSH_PEER:
                    return _check_port_via_peer(port)
                r = subprocess.run(["nc", "-z", "-v", "-w", "2", SERVER_IP, str(port)], capture_output=True, text=True)
                return r.returncode == 0

            allowed_results = _run_concurrent(_check_port, [(HTTP_PORT,) for _ in range(fw_params["port_attempts"])], CONCURRENT_USERS)
            m["port_80_allowed"] = all(allowed_results) if allowed_results else False
            blocked_results = _run_concurrent(_check_port, [(23,) for _ in range(fw_params["port_attempts"])], CONCURRENT_USERS)
            m["port_23_blocked"] = not any(blocked_results) if blocked_results else True
            m["port_check_via_ssh_peer"] = _USE_SSH_PEER

            if i == REPEATS - 1 and TRAFFIC_PROFILE in ("saturated", "malicious") and shutil.which("hping3"):
                print("[main_v1] Flood SYN (hping3) sur port bloqué 23 (mesure pps)...")
                pps_flood = _run_pps_flood(SERVER_IP, 23, duration=3)
                m["pps_flood_pps"] = pps_flood["pps"]
                m["pps_flood_packets"] = pps_flood["packets"]

            benign_args = [(None,) for _ in range(dpi_params["benign_count"])]
            malicious_args = [(payload,) for _ in range(dpi_params["malicious_count"]) for payload in DPI_SIGNATURES.values()]
            all_http = _run_concurrent(_run_curl_dpi, benign_args + malicious_args, CONCURRENT_USERS)
            m["http_success_rate"] = sum(1 for r in all_http if r) / len(all_http) if all_http else 0.0
            m["http_requests_total"] = len(all_http)

            before_result = _run_iperf_mbps(rl_settings["duration"])
            before_mbps = before_result["mbps"]
            m["before_limit_mbps"] = before_mbps
            m["before_limit_retransmits"] = before_result["retransmits"]
            m["before_limit_lost_packets"] = before_result["lost_packets"]
            _setup_ifb()
            _run(["sudo", "tc", "qdisc", "del", "dev", interface, "ingress"], critical=False)
            _run(["sudo", "tc", "qdisc", "del", "dev", IFB_DEV, "root"], critical=False)
            _run(["sudo", "tc", "qdisc", "add", "dev", interface, "ingress"])
            _run([
                "sudo", "tc", "filter", "add", "dev", interface, "parent", "ffff:", "protocol", "ip",
                "u32", "match", "u32", "0", "0",
                "action", "mirred", "egress", "redirect", "dev", IFB_DEV,
            ])
            _run(["sudo", "tc", "qdisc", "add", "dev", IFB_DEV, "root", "handle", "1:", "htb", "default", "30"])
            _run(["sudo", "tc", "class", "add", "dev", IFB_DEV, "parent", "1:", "classid", "1:1", "htb",
                  "rate", rl_settings["rate"], "ceil", rl_settings["rate"],
                  "burst", rl_settings["burst"], "cburst", rl_settings["burst"]])
            _run(["sudo", "tc", "filter", "add", "dev", IFB_DEV, "protocol", "ip", "parent", "1:0", "prio", "1", "u32",
                  "match", "ip", "sport", str(IPERF_PORT), "0xffff", "flowid", "1:1"])
            _run(["sudo", "tc", "filter", "add", "dev", IFB_DEV, "protocol", "ip", "parent", "1:0", "prio", "2", "u32",
                  "match", "ip", "dport", str(IPERF_PORT), "0xffff", "flowid", "1:1"])
            after_result = _run_iperf_mbps(rl_settings["duration"])
            after_mbps = after_result["mbps"]
            m["after_limit_mbps"] = after_mbps
            m["after_limit_retransmits"] = after_result["retransmits"]
            m["after_limit_lost_packets"] = after_result["lost_packets"]
            m["throughput_mbps"] = after_mbps  # conservé pour compat. des lecteurs existants
            m["reduction_mbps"] = (before_mbps - after_mbps) if before_mbps is not None and after_mbps is not None else None

            pps_probe = _run_pps_probe(SERVER_IP, IPERF_PORT, duration=3)
            m["pps_probe_pps"] = pps_probe.get("pps")
            m["pps"] = pps_probe.get("pps")  # standardized alias
            m["packet_loss_pct"] = _packet_loss_pct(pps_probe)  # standardized alias

            traffic_runs.append(m)

        cpu_after = _read_proc_stat()
        cpu_stats = _cpu_deltas(cpu_before, cpu_after)
        ram_after = _read_meminfo()
        ram_stats = _ram_deltas(ram_before, ram_after)
        combined_duration_s = round(time.monotonic() - combined_start, 3)
        aggregated_metrics = _aggregate_repeats(traffic_runs)

        https_bypass_demo = _run_https_bypass_demo(SERVER_IP, HTTPS_PORT)
        iptables_hits = _fetch_iptables_hit_counts()
        try:
            dmesg = subprocess.run(["dmesg"], capture_output=True, text=True, timeout=10)
            dmesg_lines = dmesg.stdout.splitlines()
        except (subprocess.TimeoutExpired, FileNotFoundError):
            dmesg_lines = []
        matching_log_lines = [
            line for line in dmesg_lines
            if "[HTTP_PACKET" in line or "[DNS_PACKET" in line or "DPI_HTTP_SIG" in line
        ][-20:]

        report = {
            "stack": STACK,
            "timestamp": datetime.datetime.now().isoformat(),
            "target": SERVER_IP,
            "interface": interface,
            "traffic_profile": TRAFFIC_PROFILE,
            "repeats": REPEATS,
            "repeats_completed": len(traffic_runs),
            "concurrent_users": CONCURRENT_USERS,
            "controls": {"firewall": "active", "dpi": "active", "rate_limiter": rl_settings["rate"]},
            "metrics": aggregated_metrics,
            "cpu": cpu_stats,
            "ram": ram_stats,
            "test_duration_s": combined_duration_s,
            "iptables_hits": iptables_hits,
            "kernel_log_count": len(matching_log_lines),
            "https_bypass_demo": https_bypass_demo,
            "environment": _capture_environment(),
        }
        out_file = RESULTS_DIR / f"combined_{TRAFFIC_PROFILE}_{RUN_ID}.json"
        out_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"[main_v1] JSON combiné sauvegardé : {out_file}")

        csv_file = RESULTS_DIR / f"combined_{TRAFFIC_PROFILE}_{RUN_ID}.csv"
        csv_row = {
            "module": "combined",
            "stack": report["stack"],
            "target": report["target"],
            "traffic_profile": report["traffic_profile"],
            "repeats": report["repeats"],
            "repeats_completed": report["repeats_completed"],
            "concurrent_users": report["concurrent_users"],
            "interface": report["interface"],
            "attach_mode": None,
            "cpu_softirq_pct": cpu_stats.get("softirq_pct"),
            "cpu_context_switches": cpu_stats.get("context_switches"),
            "ram_used_after_mb": ram_stats.get("ram_used_after_mb"),
            "ram_used_delta_mb": ram_stats.get("ram_used_delta_mb"),
            "test_duration_s": combined_duration_s,
            "status": "ok",
            "extra_metrics_json": json.dumps(aggregated_metrics, ensure_ascii=False),
        }
        file_exists = csv_file.exists()
        with csv_file.open("a", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(csv_row.keys()))
            if not file_exists:
                writer.writeheader()
            writer.writerow(csv_row)
        print(f"[main_v1] CSV combiné sauvegardé : {csv_file}")

        _append_master_row({
            "run_id": RUN_ID,
            "timestamp": report["timestamp"],
            "script": "main_v1",
            "stack": report["stack"],
            "mode": "combined",
            "module": "combined",
            "target": report["target"],
            "traffic_profile": report["traffic_profile"],
            "interface": report["interface"],
            "concurrent_users": report["concurrent_users"],
            "attach_mode": None,
            "repeats": report["repeats"],
            "repeats_completed": report["repeats_completed"],
            "status": "ok",
            "throughput_mbps": aggregated_metrics.get("throughput_mbps_mean"),
            "ping_avg_ms": aggregated_metrics.get("ping_latency_ms_mean"),
            "ping_loss_pct": aggregated_metrics.get("ping_loss_pct_mean"),
            "packet_loss_pct": aggregated_metrics.get("packet_loss_pct_mean"),
            "pps": aggregated_metrics.get("pps_mean", aggregated_metrics.get("pps_probe_pps_mean")),
            "cpu_softirq_pct": cpu_stats.get("softirq_pct"),
            "cpu_context_switches": cpu_stats.get("context_switches"),
            "ram_used_after_mb": ram_stats.get("ram_used_after_mb"),
            "ram_used_delta_mb": ram_stats.get("ram_used_delta_mb"),
            "test_duration_s": combined_duration_s,
            "extra_metrics_json": json.dumps(aggregated_metrics, ensure_ascii=False),
        })
        print(f"[main_v1] Ligne ajoutée au master CSV : {MASTER_CSV}")

        print("\n=== Résumé des résultats combinés ===")
        print(f"Traffic profile     : {TRAFFIC_PROFILE}")
        print(f"Répétitions         : {len(traffic_runs)}/{REPEATS}")
        print(f"Concurrent users    : {CONCURRENT_USERS}")
        print(f"Firewall            : enabled")
        print(f"DPI                 : enabled")
        print(f"Rate limiter        : {rl_settings['rate']}")
        print(f"Ping moyen          : {aggregated_metrics.get('ping_latency_ms_mean', 'unknown')} ms")
        print(f"Ping perte moyenne  : {aggregated_metrics.get('ping_loss_pct_mean', 'unknown')} %")
        print(f"HTTP taux de succès : {aggregated_metrics.get('http_success_rate_mean', 'unknown')}")
        print(f"Débit avant limite  : {aggregated_metrics.get('before_limit_mbps_mean', 'unknown')} Mbps")
        print(f"Débit après limite  : {aggregated_metrics.get('after_limit_mbps_mean', 'unknown')} Mbps")
        print(f"pps (sondage UDP)   : {aggregated_metrics.get('pps_probe_pps_mean', 'unknown')}")
        print(f"Kernel logs         : {len(matching_log_lines)} lignes correspondantes")
        print(f"iptables hits       : {iptables_hits}")
        print(f"HTTPS bypass demo   : {'ran' if https_bypass_demo.get('ran') else 'skipped (' + str(https_bypass_demo.get('reason')) + ')'}")
        print(f"CPU softirq %       : {cpu_stats.get('softirq_pct', 'unknown')}")
        print(f"Context switches    : {cpu_stats.get('context_switches', 'unknown')}")
        print(f"RAM utilisée (fin)  : {ram_stats.get('ram_used_after_mb', 'unknown')} MB")
        print(f"Durée totale        : {combined_duration_s} s")
        print(f"Report file         : {out_file}\n")

    finally:
        _safe_cleanup()
    return 0


def get_mode():
    if len(sys.argv) > 3:
        mode = sys.argv[3].strip().lower()
        mapping = {"combined": "combined", "combo": "combined", "all": "combined", "individual": "individual", "separate": "individual", "1": "individual", "2": "combined"}
        return mapping.get(mode, "individual")

    print("Choisissez le mode d'exécution :")
    print("  1) individuel")
    print("  2) combiné")
    choice = input("Votre choix [1/2] : ").strip().lower()
    mapping = {"1": "individual", "individual": "individual", "2": "combined", "combined": "combined"}
    return mapping.get(choice, "individual")


def check():
    ok = True
    try:
        r = subprocess.run(["ping", "-c", "1", "-W", "2", SERVER_IP], capture_output=True, timeout=10)
    except (subprocess.TimeoutExpired, OSError) as e:
        print(f"[main_v1] Ping vers {SERVER_IP} a échoué/expiré ({e})")
        r = subprocess.CompletedProcess(args=[], returncode=1)
    print(f"Ping {SERVER_IP}         : {'OK' if r.returncode == 0 else 'ECHEC'}")
    if r.returncode != 0:
        ok = False

    try:
        r = subprocess.run(["nc", "-z", "-w", "2", SERVER_IP, IPERF_PORT], capture_output=True, timeout=10)
    except (subprocess.TimeoutExpired, OSError) as e:
        print(f"[main_v1] Sonde du port iperf3 échouée/expirée ({e})")
        r = subprocess.CompletedProcess(args=[], returncode=1)
    print(f"iperf3 :{IPERF_PORT}          : {'OK' if r.returncode == 0 else f'ECHEC (lancer sur {SERVER_IP} : iperf3 -s -p {IPERF_PORT})'}")
    if r.returncode != 0:
        ok = False

    try:
        r = subprocess.run(["nc", "-z", "-w", "2", SERVER_IP, HTTP_PORT], capture_output=True, timeout=10)
    except (subprocess.TimeoutExpired, OSError) as e:
        print(f"[main_v1] Sonde du port HTTP échouée/expirée ({e})")
        r = subprocess.CompletedProcess(args=[], returncode=1)
    print(f"HTTP   :{HTTP_PORT}           : {'OK' if r.returncode == 0 else f'ECHEC (lancer sur {SERVER_IP} : python3 -m http.server {HTTP_PORT})'}")

    return ok


if __name__ == "__main__":
    try:
        _check_sudo()
        print(f"=== Test de connectivité vers {SERVER_IP} ===\n")
        print(f"Profil de trafic : {TRAFFIC_PROFILE}\n")
        if not check():
            print("\nErreur : corriger les services manquants avant de lancer les tests.")
            sys.exit(1)

        mode = get_mode()
        print(f"\n=== Lancement des tests v1 ({mode}) ===\n")
        clean_results()
        summary = {}

        if mode == "combined":
            returncode = run_combined_mode()
            summary["combined"] = {"status": "ok" if returncode == 0 else "failed", "returncode": returncode}
            summary_file = RESULTS_DIR / f"summary_combined_{RUN_ID}.json"
            try:
                summary_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
                print(f"\n[main_v1] Résumé combiné sauvegardé dans {summary_file}")
            except OSError as e:
                print(f"[main_v1] ATTENTION : échec de l'écriture du résumé combiné ({e}).")
            sys.exit(0)

        for module in MODULES:
            print(f"\n{'='*40}\n{module.upper()}\n{'='*40}")
            _reset_network_state()
            REPEATS = os.environ.get("REPEATS", "3")
            env = {**os.environ, "SERVER_IP": SERVER_IP,
                   "INTERFACE": INTERFACE, "IPERF_PORT": IPERF_PORT,
                   "HTTP_PORT": HTTP_PORT, "TRAFFIC_PROFILE": TRAFFIC_PROFILE,
                   "REPEATS": REPEATS}
            command = ["sudo", "env"]
            for key, value in env.items():
                command.append(f"{key}={value}")
            command.extend(["python3", f"{module}.py"])
            try:
                r = subprocess.run(command)
            finally:
                _reset_network_state()
            result_file = RESULTS_DIR / f"{module}_{TRAFFIC_PROFILE}.json"
            if result_file.exists():
                try:
                    with result_file.open(encoding="utf-8") as handle:
                        summary[module] = json.load(handle)
                    print(f"[main_v1] Résultats chargés depuis {result_file}")
                except (OSError, json.JSONDecodeError) as e:
                    print(f"[main_v1] ATTENTION : résultat de '{module}' illisible ({e}), traité comme échec.")
                    summary[module] = {"status": "failed", "returncode": r.returncode}
            else:
                summary[module] = {"status": "failed", "returncode": r.returncode}
                print(f"[main_v1] {module} a échoué (code={r.returncode}), on continue...")

            data = summary[module]
            extra = {k: v for k, v in data.items()
                     if k not in {"stack", "target", "traffic_profile", "cpu"}} if isinstance(data, dict) else {}
            _append_master_row({
                "run_id": RUN_ID,
                "timestamp": datetime.datetime.now().isoformat(),
                "script": "main_v1",
                "stack": data.get("stack", STACK) if isinstance(data, dict) else STACK,
                "mode": "individual",
                "module": module,
                "target": data.get("target", SERVER_IP) if isinstance(data, dict) else SERVER_IP,
                "traffic_profile": TRAFFIC_PROFILE,
                "interface": data.get("interface", INTERFACE) if isinstance(data, dict) else INTERFACE,
                "concurrent_users": data.get("concurrent_users") if isinstance(data, dict) else None,
                "attach_mode": None,
                "repeats": data.get("repeats") if isinstance(data, dict) else None,
                "repeats_completed": extra.get("repeats_completed"),
                "status": data.get("status", "ok") if isinstance(data, dict) else "failed",
                "throughput_mbps": extra.get("throughput_mbps"),
                "ping_avg_ms": extra.get("ping_avg_ms") or extra.get("ping_latency_ms"),
                "ping_loss_pct": extra.get("ping_loss_pct") or extra.get("ping_loss_pct_avg"),
                "packet_loss_pct": extra.get("packet_loss_pct"),
                "pps": extra.get("pps") or (extra.get("pps_probe") or {}).get("pps"),
                "cpu_softirq_pct": (data.get("cpu") or {}).get("softirq_pct") if isinstance(data, dict) else None,
                "cpu_context_switches": (data.get("cpu") or {}).get("context_switches") if isinstance(data, dict) else None,
                "ram_used_after_mb": (data.get("ram") or {}).get("ram_used_after_mb") if isinstance(data, dict) else None,
                "ram_used_delta_mb": (data.get("ram") or {}).get("ram_used_delta_mb") if isinstance(data, dict) else None,
                "test_duration_s": extra.get("test_duration_s"),
                "extra_metrics_json": json.dumps(extra, ensure_ascii=False),
            })

        summary_file = RESULTS_DIR / f"summary_{TRAFFIC_PROFILE}_{RUN_ID}.json"
        try:
            summary_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
            print(f"\n[main_v1] Résumé global sauvegardé dans {summary_file}")
        except OSError as e:
            print(f"[main_v1] ATTENTION : échec de l'écriture du résumé global ({e}).")

        run_summary_csv = RESULTS_DIR / f"summary_{TRAFFIC_PROFILE}_{RUN_ID}.csv"
        common_keys = ["stack", "target", "traffic_profile", "repeats", "concurrent_users", "cpu"]
        heavy_keys_to_exclude_from_extra = {
            "http_requests", "ping_stats", "stateful_rules_sample", "capture_files",
            "before_details", "after_details", "tc_qdisc", "json",
        }
        try:
          with run_summary_csv.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=["module", "stack", "target", "traffic_profile",
                                                     "repeats", "concurrent_users", "attach_mode",
                                                     "cpu_softirq_pct", "cpu_context_switches", "status", "extra_metrics_json"])
            writer.writeheader()
            for module in MODULES:
                data = summary.get(module, {})
                if "stack" not in data:
                    writer.writerow({"module": module, "status": data.get("status", "unknown"),
                                      "stack": None, "target": None, "traffic_profile": TRAFFIC_PROFILE,
                                      "repeats": None, "concurrent_users": None, "attach_mode": None,
                                      "cpu_softirq_pct": None, "cpu_context_switches": None,
                                      "extra_metrics_json": ""})
                    continue
                extra = {k: v for k, v in data.items() if k not in common_keys and k not in heavy_keys_to_exclude_from_extra}
                writer.writerow({
                    "module": module,
                    "stack": data.get("stack"),
                    "target": data.get("target"),
                    "traffic_profile": data.get("traffic_profile"),
                    "repeats": data.get("repeats"),
                    "concurrent_users": data.get("concurrent_users"),
                    "attach_mode": None,
                    "cpu_softirq_pct": (data.get("cpu") or {}).get("softirq_pct"),
                    "cpu_context_switches": (data.get("cpu") or {}).get("context_switches"),
                    "status": "ok",
                    "extra_metrics_json": json.dumps(extra, ensure_ascii=False),
                })
        except OSError as e:
            print(f"[main_v1] ATTENTION : échec de l'écriture du CSV consolidé ({e}).")
        else:
            print(f"[main_v1] CSV consolidé (ce run) sauvegardé dans {run_summary_csv}")
            print(f"[main_v1] Master CSV (historique, tous les runs) : {MASTER_CSV}")
        print("\n=== Tous les tests v1 terminés ===")
    except SystemExit:
        raise
    except KeyboardInterrupt:
        _handle_termination_signal(signal.SIGINT, None)
    except Exception as e:
        print(f"\n[main_v1] ERREUR INATTENDUE ET NON GÉRÉE : {e}")
        print("    L'état réseau (iptables/ufw/tc) a été restauré par le mécanisme de nettoyage.")
        sys.exit(1)