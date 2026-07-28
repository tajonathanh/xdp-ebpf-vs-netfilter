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
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# See test/firewall_v1.py for the rationale: keep this constant in sync
# across all test modules so a future XDP/eBPF stack can report
# "stack": "xdp_ebpf" against the same result schema.
STACK = "user_space"

# Number of simulated simultaneous clients in combined mode. >1 launches
# the traffic plan concurrently (N independent client "sessions" running
# at once) instead of one strict sequential pass.
CONCURRENT_USERS = int(os.environ.get("CONCURRENT_USERS", "1"))
# Optional TLS endpoint for the HTTPS DPI-bypass demo (see dpi_v1.py and
# parameters.md). Skipped automatically if unreachable.
HTTPS_PORT = int(os.environ.get("HTTPS_PORT", "8443"))


def get_server_ip():
    if len(sys.argv) > 1:
        return sys.argv[1]
    return os.environ.get("SERVER_IP", "10.0.0.2")


def get_profile():
    if len(sys.argv) > 2:
        return sys.argv[2].strip().lower()
    env_profile = os.environ.get("TRAFFIC_PROFILE", "simple").strip().lower()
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
TRAFFIC_PROFILE = get_profile()
IPERF_PORT = os.environ.get("IPERF_PORT", "5201")
HTTP_PORT = os.environ.get("HTTP_PORT", "80")
RESULTS_DIR = Path(__file__).resolve().parent / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)
MODULES = ("firewall_v1", "rate_limiter_v1", "dpi_v1")


def clean_results():
    removed = 0
    for path in RESULTS_DIR.glob("*"):
        if path.is_file():
            path.unlink()
            removed += 1
    print(f"[main_v1] Nettoyé {removed} fichier(s) dans {RESULTS_DIR}")


def _traffic_label(choice: str) -> str:
    return {
        "1": "normal",
        "2": "saturated",
        "3": "malicious",
        "4": "combined",
    }.get(choice, "combined")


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


def _run_pps_probe(server_ip: str, port: int, duration: int = 3, packet_len: int = 64):
    """See test/rate_limiter_v1.py's _run_pps_probe for the rationale:
    small-packet UDP burst to surface achieved packets/second, which is
    where a netfilter/tc vs XDP/eBPF gap is expected to actually show up.
    """
    if not shutil.which("iperf3"):
        return {"packets": None, "pps": None, "error": "iperf3_not_available"}
    proc = subprocess.run(
        ["iperf3", "-c", server_ip, "-p", str(port), "-u", "-b", "0", "-l", str(packet_len), "-t", str(duration), "-J"],
        capture_output=True, text=True,
    )
    try:
        data = json.loads(proc.stdout)
        summary = data.get("end", {}).get("sum") or {}
        packets = summary.get("packets")
        seconds = summary.get("seconds")
        return {
            "packets": packets,
            "seconds": seconds,
            "pps": (packets / seconds) if packets and seconds else None,
        }
    except (json.JSONDecodeError, AttributeError):
        return {"packets": None, "pps": None, "error": "parse_failed"}


DPI_SIGNATURES = {
    "malicious_payload_test": "malicious_payload_test",
    "sqlmap": "sqlmap",
    "union_select": "union select",
}


def _https_reachable(server_ip: str, port: int) -> bool:
    r = subprocess.run(["nc", "-z", "-w", "2", server_ip, str(port)], capture_output=True)
    return r.returncode == 0


def _run_https_bypass_demo(server_ip: str, port: int):
    """See test/dpi_v1.py's _run_https_bypass_demo for the rationale: the
    same attack signatures sent over TLS should be invisible to the
    cleartext string-matching DPI rules, demonstrating a real limitation
    of this approach. Skipped (not failed) if no TLS listener is reachable.
    """
    if not _https_reachable(server_ip, port):
        return {"ran": False, "reason": "https_port_unreachable", "port": port}
    requests_result = []
    for sig, payload in DPI_SIGNATURES.items():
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
    # NOTE: `iptables-save -c` prefixes each rule with "[pkts:bytes]", it
    # does not expose an inline "-c pkts bytes" token (that format only
    # comes from `iptables -S -c` / `-L -v`). The previous regex never
    # matched, so every counter silently stayed at 0.
    counts = {"HTTP_PACKET": 0, "DPI_HTTP_SIG": 0, "DNS_PACKET": 0}
    res = subprocess.run(["sudo", "iptables-save", "-c"], capture_output=True, text=True)
    for line in res.stdout.splitlines():
        if "-A INPUT" not in line:
            continue
        counter_match = re.match(r"\[(\d+):(\d+)\]", line.strip())
        if not counter_match:
            continue
        packets = int(counter_match.group(1))
        for key in counts:
            if key in line:
                counts[key] += packets
    return counts


def _reset_network_state():
    """Remet iptables/ufw/tc dans un état neutre.

    Doit être totalement incapable de lever une exception : cette fonction
    est maintenant aussi appelée depuis le gestionnaire de signal global et
    depuis atexit (voir plus bas), donc une erreur ici ne doit jamais
    empêcher les commandes de nettoyage suivantes de s'exécuter.
    """
    reset_cmds = [
        ["sudo", "iptables", "-F"],
        ["sudo", "ufw", "--force", "reset"],
        ["sudo", "tc", "qdisc", "del", "dev", os.environ.get("INTERFACE", "enp0s8"), "root"],
    ]
    for cmd in reset_cmds:
        try:
            subprocess.run(cmd, capture_output=True, timeout=15)
        except (subprocess.TimeoutExpired, OSError) as e:
            print(f"[main_v1] Avertissement : échec de nettoyage sur '{' '.join(cmd)}' ({e})")


# ==========================================
# NETTOYAGE GARANTI : Ctrl+C, SIGTERM, ou toute
# sortie inattendue ne doivent jamais laisser
# iptables/ufw/tc dans un état modifié par le test.
# ==========================================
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


def _build_traffic_plan(profile: str, choice: str):
    profile = (profile or "simple").strip().lower()
    choice = str(choice or "4")
    plan = []

    # NOTE: delay_s is a FIXED delay, deliberately NOT randomized. This
    # traffic plan is meant to be replayed identically against every
    # packet-filtering stack under comparison (netfilter/tc today, a
    # future XDP/eBPF stack later). Randomizing per-request timing would
    # make the stimulus itself different between comparison runs, which
    # confounds any measured difference with noise in the traffic rather
    # than the implementation under test. CONCURRENT_USERS is the only
    # traffic-shape parameter meant to vary, and it's an explicit,
    # controlled value set once per run rather than per-request jitter.
    if profile == "simple":
        plan.extend([
            {"kind": "http", "cmd": ["curl", "-sS", "-m", "3", f"http://{SERVER_IP}:{HTTP_PORT}/"], "delay_s": 0.2},
            {"kind": "dns", "cmd": ["dig", "google.com"], "delay_s": 0.3},
            {"kind": "http", "cmd": ["curl", "-sS", "-m", "3", f"http://{SERVER_IP}:{HTTP_PORT}/"], "delay_s": 0.4},
            {"kind": "dns", "cmd": ["dig", "google.com"], "delay_s": 0.3},
        ])
    elif profile == "saturated":
        for _ in range(2):
            plan.extend([
                {"kind": "http", "cmd": ["curl", "-sS", "-m", "3", f"http://{SERVER_IP}:{HTTP_PORT}/"], "delay_s": 0.2},
                {"kind": "dns", "cmd": ["dig", "google.com"], "delay_s": 0.2},
                {"kind": "iperf", "cmd": ["iperf3", "-c", SERVER_IP, "-p", str(IPERF_PORT), "-t", "3", "-P", "2"], "delay_s": 0.3},
            ])
    else:
        plan.extend([
            {"kind": "http", "cmd": ["curl", "-sS", "-m", "3", f"http://{SERVER_IP}:{HTTP_PORT}/?probe=malicious_payload_test"], "delay_s": 0.2},
            {"kind": "dns", "cmd": ["dig", "google.com"], "delay_s": 0.2},
            {"kind": "http", "cmd": ["curl", "-sS", "-m", "3", f"http://{SERVER_IP}:{HTTP_PORT}/?probe=sqlmap"], "delay_s": 0.2},
            {"kind": "http", "cmd": ["curl", "-sS", "-m", "3", f"http://{SERVER_IP}:{HTTP_PORT}/"], "delay_s": 0.4},
        ])

    if choice == "4":
        plan.append({"kind": "iperf", "cmd": ["iperf3", "-c", SERVER_IP, "-p", str(IPERF_PORT), "-t", "4", "-P", "2"], "delay_s": 0.3})
    return plan


def _run_traffic_plan_once(plan):
    for step in plan:
        try:
            subprocess.run(step["cmd"], capture_output=True, timeout=15)
        except subprocess.TimeoutExpired:
            print(f"[main_v1] ATTENTION : étape de trafic expirée : {' '.join(step['cmd'])}")
        if step.get("delay_s"):
            time.sleep(step["delay_s"])


def _run_traffic_plan(plan, concurrent_users: int = 1):
    """Run the traffic plan. With concurrent_users > 1, launch that many
    independent copies of the plan at the same time in separate threads,
    simulating several simultaneous real clients instead of one strict
    sequential session. Each copy uses the same fixed delays (see
    _build_traffic_plan) -- only the number of concurrent copies is a
    controlled variable here, not the per-request timing.
    """
    if concurrent_users <= 1:
        _run_traffic_plan_once(plan)
        return
    with ThreadPoolExecutor(max_workers=concurrent_users) as executor:
        futures = [executor.submit(_run_traffic_plan_once, plan) for _ in range(concurrent_users)]
        for future in as_completed(futures):
            future.result()


def run_combined_mode():
    print("\n=== Mode combiné : firewall + DPI + rate limiter ===")
    _reset_network_state()

    try:
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"])
        _run(["sudo", "ufw", "allow", "22/tcp"])
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "udp", "--dport", "53", "-j", "LOG", "--log-prefix", "DNS_PACKET: "])
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "udp", "--dport", "53", "-j", "ACCEPT"])
        _run(["sudo", "ufw", "allow", "53/udp"])
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT), "-j", "LOG", "--log-prefix", "HTTP_PACKET: "])
        # NOTE: DPI signature/DROP rules must be inserted BEFORE the generic
        # HTTP ACCEPT rule. iptables evaluates rules in order and stops at the
        # first match, so a prior unconditional ACCEPT on dport 80 made the
        # DPI DROP rules unreachable dead code. Use the same attack signatures
        # as dpi_v1.py (instead of "GET /", which matches virtually every
        # legitimate request and never dropped anything), so combined-mode
        # detection is comparable to the standalone DPI test.
        for sig in ("malicious_payload_test", "sqlmap", "union select"):
            _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT),
                  "-m", "string", "--string", sig, "--algo", "bm", "--to", "256",
                  "-j", "LOG", "--log-prefix", "DPI_HTTP_SIG: "])
            _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT),
                  "-m", "string", "--string", sig, "--algo", "bm", "--to", "256",
                  "-j", "DROP"])
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT), "-j", "ACCEPT"])
        _run(["sudo", "ufw", "allow", f"{HTTP_PORT}/tcp"])
        _run(["sudo", "tc", "qdisc", "add", "dev", os.environ.get("INTERFACE", "enp0s8"), "root", "handle", "1:", "htb", "default", "30"])
        _run(["sudo", "tc", "class", "add", "dev", os.environ.get("INTERFACE", "enp0s8"), "parent", "1:", "classid", "1:1", "htb", "rate", "1mbit"])
        # NOTE: throughput is measured with iperf3 on IPERF_PORT below, so the
        # tc filter must match that port. Filtering on HTTP_PORT here meant the
        # reported throughput_mbps was never actually throttled.
        _run([
            "sudo", "tc", "filter", "add", "dev", os.environ.get("INTERFACE", "enp0s8"), "protocol", "ip", "parent", "1:0", "prio", "1", "u32",
            "match", "ip", "dport", str(IPERF_PORT), "0xffff", "flowid", "1:1"
        ])

        time.sleep(2)
        print("\n=== Choisis le type de trafic à simuler ===")
        print("1. Normal")
        print("2. Saturé")
        print("3. Malveillant")
        print("4. Combiné")
        choice = input("Select (1-4): ").strip() or "4"

        traffic_plan = _build_traffic_plan(TRAFFIC_PROFILE, choice)
        cpu_before = _read_proc_stat()
        _run_traffic_plan(traffic_plan, concurrent_users=CONCURRENT_USERS)

        try:
            ping = subprocess.run(["ping", "-c", "3", SERVER_IP], capture_output=True, text=True, timeout=15)
        except subprocess.TimeoutExpired:
            print("[main_v1] ATTENTION : ping a expiré")
            ping = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="timeout")
        http = _run_curl_latency(f"http://{SERVER_IP}:{HTTP_PORT}/")
        try:
            iperf = subprocess.run(["iperf3", "-c", SERVER_IP, "-p", str(IPERF_PORT), "-t", "5", "-J"], capture_output=True, text=True, timeout=20)
        except subprocess.TimeoutExpired:
            print("[main_v1] ATTENTION : iperf3 a expiré")
            iperf = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="timeout")
        pps_probe = _run_pps_probe(SERVER_IP, IPERF_PORT, duration=3)
        https_bypass_demo = _run_https_bypass_demo(SERVER_IP, HTTPS_PORT)
        cpu_after = _read_proc_stat()
        # NOTE: avoid shell=True with a piped shell string (see dpi_v1.py for
        # the same fix) -- run dmesg directly and filter in Python instead.
        try:
            dmesg = subprocess.run(["dmesg"], capture_output=True, text=True, timeout=10)
            dmesg_lines = dmesg.stdout.splitlines()
        except (subprocess.TimeoutExpired, FileNotFoundError):
            dmesg_lines = []
        matching_log_lines = [
            line for line in dmesg_lines
            if "[HTTP_PACKET" in line or "[DNS_PACKET" in line or "DPI_HTTP_SIG" in line
        ][-20:]

        ping_stats = _parse_ping_stats(ping.stdout)
        http_summary = "OK" if http["http_code"] == 200 else f"FAIL ({http['returncode']})"
        iperf_stats = _parse_iperf_json(iperf.stdout)
        iptables_hits = _fetch_iptables_hit_counts()
        cpu_stats = _cpu_deltas(cpu_before, cpu_after)
        log_lines = matching_log_lines

        report = {
            "stack": STACK,
            "timestamp": datetime.datetime.now().isoformat(),
            "target": SERVER_IP,
            "interface": os.environ.get("INTERFACE", "enp0s8"),
            "traffic_choice": choice,
            "traffic_label": _traffic_label(choice),
            "traffic_profile": TRAFFIC_PROFILE,
            "concurrent_users": CONCURRENT_USERS,
            "controls": {"firewall": "active", "dpi": "active", "rate_limiter": "1mbit"},
            "metrics": {
                "ping_avg_ms": ping_stats.get("rtt_avg_ms"),
                "ping_loss_pct": ping_stats.get("packet_loss_pct"),
                "http_status": http_summary,
                "http_code": http.get("http_code"),
                "http_time_total_s": http.get("time_total_s"),
                "throughput_mbps": iperf_stats.get("mbps"),
                "throughput_retransmits": iperf_stats.get("retransmits"),
                "throughput_lost_packets": iperf_stats.get("lost_packets"),
                "pps_probe": pps_probe,
                "kernel_log_count": len(log_lines),
                "iptables_hits": iptables_hits,
                "cpu": cpu_stats,
                "https_bypass_demo": https_bypass_demo,
            },
            "environment": _capture_environment(),
        }
        out_file = RESULTS_DIR / f"combined_{TRAFFIC_PROFILE}.json"
        out_file.write_text(json.dumps(report, indent=2), encoding="utf-8")

        # CSV export: one flat row per run, same column-naming convention as
        # firewall_v1.py / dpi_v1.py / rate_limiter_v1.py (see parameters.md),
        # so all 4 modules' CSVs can be concatenated for analysis in
        # Excel/pandas without renaming columns first.
        csv_file = RESULTS_DIR / f"combined_{TRAFFIC_PROFILE}.csv"
        csv_row = {
            "stack": report["stack"],
            "module": "main_v1_combined",
            "target": report["target"],
            "traffic_profile": report["traffic_profile"],
            "concurrent_users": report["concurrent_users"],
            "interface": report["interface"],
            "ping_avg_ms": report["metrics"]["ping_avg_ms"],
            "ping_loss_pct": report["metrics"]["ping_loss_pct"],
            "http_status": report["metrics"]["http_status"],
            "throughput_mbps": report["metrics"]["throughput_mbps"],
            "pps_probe_pps": pps_probe.get("pps"),
            "kernel_log_count": report["metrics"]["kernel_log_count"],
            "https_bypass_ran": https_bypass_demo.get("ran"),
            "cpu_softirq_pct": cpu_stats.get("softirq_pct"),
            "cpu_context_switches": cpu_stats.get("context_switches"),
            "kernel": report["environment"].get("kernel"),
        }
        file_exists = csv_file.exists()
        with csv_file.open("a", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(csv_row.keys()))
            if not file_exists:
                writer.writeheader()
            writer.writerow(csv_row)
        print(f"[main_v1] CSV combiné mis à jour : {csv_file}")

        print("\n=== Résumé des résultats combinés ===")
        print(f"Traffic profile : {TRAFFIC_PROFILE}")
        print(f"Traffic choice  : {choice} ({_traffic_label(choice)})")
        print(f"Concurrent users: {CONCURRENT_USERS}")
        print(f"Firewall        : enabled")
        print(f"DPI             : enabled")
        print(f"Rate limiter    : 1mbit")
        print(f"Ping average    : {ping_stats.get('rtt_avg_ms', 'unknown')} ms")
        print(f"Ping packet loss: {ping_stats.get('packet_loss_pct', 'unknown')} %")
        print(f"HTTP result     : {http_summary}")
        print(f"HTTP latency    : {http.get('time_total_s', 'unknown')} s")
        print(f"Throughput      : {iperf_stats.get('mbps', 'unknown')} Mbps")
        print(f"Throughput retransmits: {iperf_stats.get('retransmits', 'unknown')}")
        print(f"Kernel logs     : {len(log_lines)} matching lines")
        print(f"iptables hits   : {iptables_hits}")
        print(f"pps (UDP probe) : {pps_probe.get('pps', 'unknown')}")
        print(f"HTTPS bypass demo: {'ran' if https_bypass_demo.get('ran') else 'skipped (' + str(https_bypass_demo.get('reason')) + ')'}")
        print(f"CPU softirq %   : {cpu_stats.get('softirq_pct', 'unknown')}")
        print(f"Context switches: {cpu_stats.get('context_switches', 'unknown')}")
        print(f"Report file     : {out_file}\n")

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
            summary_file = RESULTS_DIR / "summary_combined.json"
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
                   "IPERF_PORT": IPERF_PORT, "HTTP_PORT": HTTP_PORT,
                   "TRAFFIC_PROFILE": TRAFFIC_PROFILE, "REPEATS": REPEATS}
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

        summary_file = RESULTS_DIR / f"summary_{TRAFFIC_PROFILE}.json"
        try:
            summary_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
            print(f"\n[main_v1] Résumé global sauvegardé dans {summary_file}")
        except OSError as e:
            print(f"[main_v1] ATTENTION : échec de l'écriture du résumé global ({e}).")

        # Master CSV: one row per module, common columns first (so all 3 rows
        # line up in a spreadsheet), any module-specific metrics compacted
        # into a single "extra_metrics_json" column so nothing is lost while
        # keeping the file simple to open/filter/pivot in Excel or pandas.
        master_csv = RESULTS_DIR / f"summary_{TRAFFIC_PROFILE}.csv"
        common_keys = ["stack", "target", "traffic_profile", "repeats", "concurrent_users", "cpu"]
        heavy_keys_to_exclude_from_extra = {
            "http_requests", "ping_stats", "stateful_rules_sample", "capture_files",
            "before_details", "after_details", "tc_qdisc", "json",
        }
        try:
          with master_csv.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=["module", "stack", "target", "traffic_profile",
                                                     "repeats", "concurrent_users", "cpu_softirq_pct",
                                                     "cpu_context_switches", "status", "extra_metrics_json"])
            writer.writeheader()
            for module in MODULES:
                data = summary.get(module, {})
                if "stack" not in data:
                    writer.writerow({"module": module, "status": data.get("status", "unknown"),
                                      "stack": None, "target": None, "traffic_profile": TRAFFIC_PROFILE,
                                      "repeats": None, "concurrent_users": None,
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
                    "cpu_softirq_pct": (data.get("cpu") or {}).get("softirq_pct"),
                    "cpu_context_switches": (data.get("cpu") or {}).get("context_switches"),
                    "status": "ok",
                    "extra_metrics_json": json.dumps(extra, ensure_ascii=False),
                })
        except OSError as e:
            print(f"[main_v1] ATTENTION : échec de l'écriture du CSV consolidé ({e}).")
        else:
            print(f"[main_v1] CSV consolidé sauvegardé dans {master_csv}")
        print("\n=== Tous les tests v1 terminés ===")
    except SystemExit:
        raise
    except KeyboardInterrupt:
        _handle_termination_signal(signal.SIGINT, None)
    except Exception as e:
        print(f"\n[main_v1] ERREUR INATTENDUE ET NON GÉRÉE : {e}")
        print("    L'état réseau (iptables/ufw/tc) a été restauré par le mécanisme de nettoyage.")
        sys.exit(1)