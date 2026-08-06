import csv
import json
import os
import re
import subprocess
import shutil
import sys
import signal
import atexit
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Optional

# See firewall_v1.py for the rationale: keep this in sync across all
# modules so a future XDP/eBPF stack can report "stack": "xdp_ebpf" using
# the same schema. Note DPI-by-string-match is an L7/payload technique;
# it does not map cleanly onto XDP (limited loops/memory access in the
# eBPF verifier), so this module may remain a netfilter-only comparison
# point even after XDP is introduced elsewhere in the stack.
STACK = "netfilter_tc"


def _get_server_ip():
    if len(sys.argv) > 1:
        return sys.argv[1]
    return os.environ.get("SERVER_IP", "10.0.0.2")


def _get_interface():
    """BUGFIX : dpi_v1.py ne suit pas d'interface réseau pour son propre
    fonctionnement (DPI par iptables, indépendante de l'interface), mais le
    schéma CSV commun aux 4 modules (voir parameters.md) inclut une colonne
    'interface' -- et le bloc __main__ plus bas lisait déjà results["interface"]
    sans que cette clé n'existe jamais dans results, ce qui faisait planter
    le script (KeyError) juste avant l'écriture du CSV. On l'ajoute donc ici,
    par cohérence avec firewall_v1.py / rate_limiter_v1.py / main_v1.py."""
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
HTTP_PORT = int(os.environ.get("HTTP_PORT", "80"))
# Same env var/default as rate_limiter_v1.py / firewall_v1.py / main_v1.py /
# main_xdp.py -- used below by the standardized throughput/pps probes
# (dpi_v1.py did not previously run any iperf-based measurement).
IPERF_PORT = int(os.environ.get("IPERF_PORT", "5201"))
# Optional: only used by the HTTPS bypass demo below. Requires a TLS
# listener on the remote server (see parameters.md "Requirements for the
# HTTPS bypass demo" for a minimal setup). If unreachable, the demo is
# skipped automatically rather than failing the whole test run.
HTTPS_PORT = int(os.environ.get("HTTPS_PORT", "8443"))
# Number of simulated simultaneous clients. >1 fires benign/malicious
# requests concurrently instead of one after another, which is a much
# closer approximation of real multi-user traffic than a strict sequential
# loop with fixed sleeps.
CONCURRENT_USERS = int(os.environ.get("CONCURRENT_USERS", "1"))
TRAFFIC_PROFILE = _get_profile()
REPEATS = int(os.environ.get("REPEATS", "3"))
CAPTURE_FILE_BASE = "/tmp/dpi_v1_capture"
SIGNATURES = {
    "malicious_payload_test": "malicious_payload_test",
    "sqlmap": "sqlmap",
    "union_select": "union select",
}
RESULTS_FILE = Path(__file__).resolve().with_name("results") / f"dpi_v1_{TRAFFIC_PROFILE}.json"
CSV_FILE = RESULTS_FILE.with_suffix('.csv')
RESULTS_FILE.parent.mkdir(parents=True, exist_ok=True)

_proc: Optional[subprocess.Popen] = None
_fh = None


def _read_proc_stat():
    """See firewall_v1.py's _read_proc_stat for details."""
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
    """See rate_limiter_v1.py's _read_meminfo for the rationale -- same
    source/keys, so RAM is a standardized metric across every module."""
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
    target/port/duration, run identically on the XDP/eBPF side before the
    measured repeats/captures start."""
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
    """See firewall_v1.py's _run_iperf_tcp_probe for the rationale:
    standardized TCP throughput figure, run once per launch (DPI, like
    the firewall module, has no "before/after limit" bracket)."""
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
    """Identical to rate_limiter_v1.py's _run_pps_probe."""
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
    """Same formula everywhere -- see rate_limiter_v1.py / firewall_v1.py."""
    packets = pps_probe.get("packets")
    lost = pps_probe.get("lost_packets")
    if not packets or lost is None:
        return None
    total_sent = packets + lost
    return (lost / total_sent * 100) if total_sent else None


def _run_concurrent(fn, args_list, max_workers):
    """Fire `fn(*args)` for each entry in args_list concurrently instead of
    sequentially. This is what turns "N requests in a strict for-loop" into
    "N simultaneous simulated clients", which is far closer to real traffic
    than a single-threaded loop with fixed sleeps between calls.
    """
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


def _https_reachable(server_ip: str, port: int) -> bool:
    r = subprocess.run(["nc", "-z", "-w", "2", server_ip, str(port)], capture_output=True)
    return r.returncode == 0


def _run_https_bypass_demo(server_ip: str, port: int):
    """Demonstrate the core real-world limitation of string-matching DPI:
    it inspects cleartext bytes, so the exact same attack signature sent
    over TLS is invisible to it. Requires a TLS listener on the remote
    host (see parameters.md); if none is reachable, this is skipped rather
    than failing the test run, since it's a demonstration, not a
    prerequisite for the rest of dpi_v1.py.
    """
    if not _https_reachable(server_ip, port):
        return {"ran": False, "reason": "https_port_unreachable", "port": port}

    requests_result = []
    for sig, payload in SIGNATURES.items():
        proc = subprocess.run(
            ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "-m", "3",
             f"https://{server_ip}:{port}/?probe={payload}"],
            capture_output=True, text=True,
        )
        requests_result.append({
            "signature": sig,
            "http_code": proc.stdout.strip() or None,
            "returncode": proc.returncode,
        })

    # Compare against the plaintext iptables --string counters: a DPI rule
    # matching cleartext payloads should show 0 additional hits caused by
    # these HTTPS requests, because the TLS-encrypted bytes never contain
    # the plaintext signature.
    hits_after = _fetch_iptables_rule_hits()
    return {
        "ran": True,
        "port": port,
        "requests": requests_result,
        "iptables_hits_after_https_probes": hits_after,
        "note": "Ces requetes HTTPS transportent les memes signatures que les tests HTTP en clair. "
                "Si detections_via_https reste a 0 alors que la meme signature est bien detectee en "
                "clair, cela confirme que la DPI par string-matching sur netfilter est aveugle au "
                "trafic chiffre.",
    }


def _run(cmd, critical=True, timeout=15, **kwargs):
    """See firewall_v1.py's _run for the rationale."""
    kwargs.setdefault("capture_output", True)
    kwargs.setdefault("text", True)
    try:
        result = subprocess.run(cmd, timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired:
        print(f"[dpi_v1] ATTENTION : commande expirée après {timeout}s : {' '.join(cmd)}")
        if critical:
            raise
        return None
    if result.returncode != 0:
        msg = f"[dpi_v1] {'ERREUR' if critical else 'Avertissement'} : {' '.join(cmd)} -> code {result.returncode}"
        if result.stderr:
            msg += f" ({result.stderr.strip()[:200]})"
        print(msg)
        if critical:
            result.check_returncode()
    return result


def _check_sudo():
    r = subprocess.run(["sudo", "-n", "true"], capture_output=True)
    if r.returncode != 0:
        print("[dpi_v1] ERREUR : sudo sans mot de passe n'est pas configuré pour cet utilisateur. "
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
        "tcpdump_version": _first_line(["tcpdump", "--version"]),
    }


def clean_previous_results():
    # Capture files in /tmp are per-repeat scratch files (named by repeat
    # index, not by run), safe to clear every launch. RESULTS_FILE is a
    # per-run snapshot, also safe to clear. CSV_FILE is append-only
    # history (see the "a" mode below) and must never be deleted here.
    for cap in Path(CAPTURE_FILE_BASE).parent.glob(f"{Path(CAPTURE_FILE_BASE).name}_{TRAFFIC_PROFILE}_*.txt"):
        if cap.is_file():
            cap.unlink()
    if RESULTS_FILE.exists():
        RESULTS_FILE.unlink()
    print("[dpi_v1] Anciennes captures et snapshot JSON supprimés (l'historique CSV est conservé)")


def setup():
    _run(["sudo", "iptables", "-F", "INPUT"])
    _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT), "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
    for sig, payload in SIGNATURES.items():
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT),
              "-m", "string", "--string", payload, "--algo", "bm", "--to", "256",
              "-j", "LOG", "--log-prefix", f"[DPI:{sig[:8]}] ", "--log-level", "4"])
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT),
              "-m", "string", "--string", payload, "--algo", "bm", "--to", "256",
              "-j", "DROP"])
    _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT), "-j", "ACCEPT"])
    print(f"[dpi_v1] Règles DPI réalistes appliquées pour : {list(SIGNATURES.keys())}")


def _start_capture_to(file_path: str):
    global _proc, _fh
    subprocess.run(["sudo", "rm", "-f", file_path])
    _fh = open(file_path, "w")
    _proc = subprocess.Popen(["sudo", "tcpdump", "-i", "any", "-A", "-s", "256",
                              "-l", f"tcp port {HTTP_PORT}"], stdout=_fh, stderr=subprocess.DEVNULL)


def _stop_capture():
    global _proc, _fh
    if _proc:
        _proc.terminate()
        try:
            _proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            _proc.kill()
        _proc = None
    if _fh:
        _fh.close()
        _fh = None


def _run_curl_latency(url: str, sig: str = None):
    command = ["curl", "-s", "-o", "/dev/null", "-w", "%{time_total} %{http_code}", "-m", "3"]
    if sig:
        command.extend(["-A", sig])
    command.append(url)
    proc = subprocess.run(command, capture_output=True, text=True)
    if proc.returncode != 0:
        return {
            "time_total_s": None,
            "http_code": None,
            "returncode": proc.returncode,
            "stderr": proc.stderr.strip(),
        }
    fields = proc.stdout.strip().split()
    return {
        "time_total_s": float(fields[0]) if len(fields) > 0 else None,
        "http_code": int(fields[1]) if len(fields) > 1 else None,
        "returncode": proc.returncode,
        "stderr": proc.stderr.strip(),
    }


def _fetch_iptables_rule_hits():
    # NOTE: `iptables-save -c` prefixes counters as "[pkts:bytes]" at the
    # start of the line, it does NOT use an inline "-c pkts bytes" option
    # like `iptables -S -c` does. The previous regex targeted the wrong
    # format and always returned 0.
    try:
        res = subprocess.run(["sudo", "iptables-save", "-c"], capture_output=True, text=True, check=True)
    except subprocess.CalledProcessError:
        return {sig: None for sig in SIGNATURES}
    hits = {sig: 0 for sig in SIGNATURES}
    for line in res.stdout.splitlines():
        if "-A INPUT" not in line:
            continue
        counter_match = re.match(r"\[(\d+):(\d+)\]", line.strip())
        if not counter_match:
            continue
        packets = int(counter_match.group(1))
        for sig, payload in SIGNATURES.items():
            if f"--string {payload}" in line and "-j DROP" in line:
                hits[sig] += packets
    return hits


def test():
    test_start = time.monotonic()
    _run_warmup(SERVER_IP, IPERF_PORT, duration=2)

    detections_acc = {sig: 0 for sig in SIGNATURES}
    capture_files = []
    http_requests = []
    http_success = 0
    http_total = 0

    for i in range(REPEATS):
        cap = f"{CAPTURE_FILE_BASE}_{TRAFFIC_PROFILE}_{i}.txt"
        capture_files.append(cap)
        print(f"[dpi_v1] Starting capture {i+1}/{REPEATS} -> {cap}")
        _start_capture_to(cap)
        time.sleep(1)

        benign_count = 2
        malicious_count = 1
        if TRAFFIC_PROFILE == "saturated":
            benign_count = 4
            malicious_count = 2
        elif TRAFFIC_PROFILE == "malicious":
            benign_count = 2
            malicious_count = 4

        print(f"\n--- Trafic légitime ({CONCURRENT_USERS} client(s) simultané(s)) ---")

        # NOTE: fixed delay, deliberately NOT randomized. This traffic is
        # meant to be replayed identically against every packet-filtering
        # stack under comparison (netfilter/tc today, XDP/eBPF later); the
        # only variable that should change between those runs is the stack
        # itself, not the stimulus. Concurrency (CONCURRENT_USERS) is an
        # explicit, controlled independent variable set per run instead.
        def _benign_request():
            time.sleep(0.2)
            return _run_curl_latency(f"http://{SERVER_IP}:{HTTP_PORT}/")

        for result in _run_concurrent(_benign_request, [() for _ in range(benign_count)], CONCURRENT_USERS):
            result["type"] = "benign"
            result["signature"] = None
            http_requests.append(result)
            if result["http_code"] == 200:
                http_success += 1
            http_total += 1

        print(f"--- Trafic malveillant ({CONCURRENT_USERS} client(s) simultané(s)) ---")

        def _malicious_request(sig, payload):
            time.sleep(0.15)
            result = _run_curl_latency(f"http://{SERVER_IP}:{HTTP_PORT}/?probe={payload}", sig=sig)
            result["signature_for_print"] = sig
            return result

        malicious_args = [(sig, payload) for _ in range(malicious_count) for sig, payload in SIGNATURES.items()]
        for result in _run_concurrent(_malicious_request, malicious_args, CONCURRENT_USERS):
            sig = result.pop("signature_for_print")
            result["type"] = "malicious"
            result["signature"] = sig
            http_requests.append(result)
            if result["http_code"] == 200:
                http_success += 1
            http_total += 1
            last = result["stderr"].splitlines()[-1] if result["stderr"] else "(vide)"
            print(f"  '{sig}' -> {last}")

        time.sleep(1)
        _stop_capture()
        print(f"[dpi_v1] Capture stopped {i+1}/{REPEATS}")

    for cap in capture_files:
        try:
            with open(cap) as f:
                content = f.read()
            for sig, payload in SIGNATURES.items():
                if payload in content:
                    detections_acc[sig] += 1
        except FileNotFoundError:
            pass

    iptables_hits = _fetch_iptables_rule_hits()
    https_bypass_demo = _run_https_bypass_demo(SERVER_IP, HTTPS_PORT)
    # NOTE: avoid shell=True with a piped shell string ("dmesg | grep ...").
    # Even though no untrusted input reaches this command today, building
    # commands as shell strings is a bad habit to carry forward; running
    # dmesg directly and filtering the output in Python is just as simple
    # and removes the shell-injection surface entirely.
    try:
        dmesg = subprocess.run(["dmesg"], capture_output=True, text=True, timeout=10)
        dmesg_lines = dmesg.stdout.splitlines()
    except (subprocess.TimeoutExpired, FileNotFoundError):
        dmesg_lines = []
    matching_lines = [line for line in dmesg_lines if "[DPI:" in line or "DPI_HTTP_SIG" in line][-50:]
    kernel_log_count = len(matching_lines)
    detections = {sig: (detections_acc[sig] > 0) for sig in SIGNATURES}

    # Standardized throughput/pps/packet-loss probes (iperf TCP then UDP),
    # against the allowed iperf port -- same tool/parsing as
    # rate_limiter_v1.py / firewall_v1.py, run once per launch so every
    # module reports the same shared metric set.
    print("\n--- Débit iperf TCP (hors chemin HTTP inspecté) ---")
    iperf_tcp = _run_iperf_tcp_probe(SERVER_IP, IPERF_PORT, duration=3)
    print("\n--- Sondage pps iperf UDP (hors chemin HTTP inspecté) ---")
    pps_probe = _run_pps_probe(SERVER_IP, IPERF_PORT, duration=3)

    results = {
        "stack": STACK,
        "target": SERVER_IP,
        "traffic_profile": TRAFFIC_PROFILE,
        "repeats": REPEATS,
        "interface": INTERFACE,
        "port": HTTP_PORT,
        "concurrent_users": CONCURRENT_USERS,
        "capture_files": capture_files,
        "http_requests": http_requests,
        "http_success_rate": http_success / http_total if http_total else None,
        "detections": detections,
        "detected_counts": detections_acc,
        "detected_count": sum(1 for detected in detections.values() if detected),
        "inspection_mode": "payload-signature-and-capture",
        "iptables_hits": iptables_hits,
        "kernel_log_count": kernel_log_count,
        "https_bypass_demo": https_bypass_demo,
        "throughput_mbps": iperf_tcp.get("mbps"),  # standardized alias
        "pps_probe": pps_probe,
        "pps": pps_probe.get("pps"),  # standardized alias
        "packet_loss_pct": _packet_loss_pct(pps_probe),  # standardized alias
        "test_duration_s": round(time.monotonic() - test_start, 3),
    }
    print("\n--- Résultats DPI ---")
    print(json.dumps(results, indent=2))
    return results


def cleanup():
    _run(["sudo", "iptables", "-F", "INPUT"], critical=False)
    print("[dpi_v1] Nettoyage OK")


# ==========================================
# NETTOYAGE GARANTI : Ctrl+C, SIGTERM, ou toute
# sortie inattendue ne doivent jamais laisser les
# règles iptables de la DPI en place.
# ==========================================
_cleanup_done = False


def _safe_cleanup():
    global _cleanup_done
    if _cleanup_done:
        return
    _cleanup_done = True
    try:
        cleanup()
    except Exception as e:
        print(f"[dpi_v1] ATTENTION : échec du nettoyage automatique ({e}).")
        print("    Vérifiez manuellement avec : sudo iptables -F INPUT")


def _handle_termination_signal(signum, frame):
    try:
        name = signal.Signals(signum).name
    except ValueError:
        name = str(signum)
    print(f"\n[dpi_v1] Signal {name} reçu — nettoyage et arrêt en cours...")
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
            print(f"[dpi_v1] Résultats sauvegardés dans {RESULTS_FILE}")
        except OSError as e:
            print(f"[dpi_v1] ATTENTION : échec de l'écriture du JSON de résultats ({e}).")

        csv_row = {
            "stack": results["stack"],
            "module": "dpi_v1",
            "target": results["target"],
            "interface": results["interface"],
            "traffic_profile": results["traffic_profile"],
            "repeats": results["repeats"],
            "concurrent_users": results["concurrent_users"],
            "http_success_rate": results["http_success_rate"],
            "detected_count": results["detected_count"],
            "kernel_log_count": results["kernel_log_count"],
            "https_bypass_ran": results["https_bypass_demo"].get("ran"),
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
            print(f"[dpi_v1] CSV mis à jour : {CSV_FILE}")
        except OSError as e:
            print(f"[dpi_v1] ATTENTION : échec de l'écriture du CSV ({e}). Ligne concernée :")
            print(f"    {json.dumps(csv_row)}")

    except SystemExit:
        raise
    except KeyboardInterrupt:
        _handle_termination_signal(signal.SIGINT, None)
    except Exception as e:
        print(f"\n[dpi_v1] ERREUR INATTENDUE ET NON GÉRÉE : {e}")
        print("    Les règles iptables de la DPI ont été nettoyées par le mécanisme de nettoyage.")
        sys.exit(1)