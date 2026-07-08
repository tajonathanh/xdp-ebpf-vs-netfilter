import csv
import json
import os
import re
import subprocess
import shutil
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

SERVER_IP = os.environ.get("SERVER_IP", "10.0.0.2")
# Number of simulated simultaneous clients probing the firewall. >1 fires
# the port checks concurrently instead of one after another, which is a
# closer approximation of real multi-client traffic than a strict
# sequential loop.
CONCURRENT_USERS = int(os.environ.get("CONCURRENT_USERS", "1"))
TRAFFIC_PROFILE = os.environ.get("TRAFFIC_PROFILE", "simple").strip().lower()
REPEATS = int(os.environ.get("REPEATS", "3"))
DEFAULT_INTERFACE = os.environ.get("INTERFACE", "enp0s8")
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


def _run_pps_flood(server_ip: str, port: int, duration: int = 3, packet_len: int = 64):
    """Generate a small-packet, high-pps flood against a (blocked) TCP port.

    A firewall's ability to cheaply DROP a flood at high packets/second is
    exactly the scenario where XDP/eBPF is expected to outperform netfilter
    (which must traverse the full IP stack before a rule can even be
    evaluated). Prefer hping3 (raw SYN flood) when available; otherwise
    fall back to iperf3 in UDP mode with tiny packets and no bandwidth cap,
    which is already a dependency used elsewhere in this test suite.
    """
    if shutil.which("hping3"):
        proc = subprocess.run(
            ["sudo", "hping3", "-S", "-p", str(port), "--flood", "-c", "20000", server_ip],
            capture_output=True, text=True, timeout=duration + 5,
        )
        sent_match = re.search(r"(\d+)\s+packets transmitted", proc.stdout + proc.stderr)
        return {
            "tool": "hping3",
            "packets_sent": int(sent_match.group(1)) if sent_match else None,
            "duration_s": duration,
        }
    if shutil.which("iperf3"):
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
                "tool": "iperf3_udp",
                "packets_sent": packets,
                "duration_s": seconds,
                "pps": (packets / seconds) if packets and seconds else None,
            }
        except (json.JSONDecodeError, AttributeError):
            return {"tool": "iperf3_udp", "packets_sent": None, "error": "parse_failed"}
    return {"tool": None, "packets_sent": None, "error": "no_flood_tool_available"}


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
    for path in (RESULTS_FILE, CSV_FILE):
        if path.exists():
            path.unlink()
    print("[firewall_v1] Anciennes données supprimées")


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

    print(f"[firewall_v1] Règles stateful appliquées pour le profil {TRAFFIC_PROFILE} sur {DEFAULT_INTERFACE}")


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


def test():
    ping_latencies = []
    ping_stats_list = []
    allowed_counts = 0
    blocked_counts = 0
    stateful_rules = []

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
        "interface": DEFAULT_INTERFACE,
        "policy": "stateful-drop-by-default",
        "concurrent_users": CONCURRENT_USERS,
        "ping_ok": len(ping_latencies) > 0,
        "ping_latency_ms": avg_ping,
        "ping_loss_pct_avg": sum(packet_loss) / len(packet_loss) if packet_loss else None,
        "ping_jitter_ms_avg": sum(jitter) / len(jitter) if jitter else None,
        "ping_stats": ping_stats_list,
        "allowed_port_80_ratio": allowed_counts / REPEATS,
        "blocked_port_23_ratio": blocked_counts / REPEATS,
        "stateful_rules_sample": stateful_rules,
        "pps_flood": pps_flood,
    }
    print("\n--- Résultats firewall ---")
    print(json.dumps(results, indent=2))
    return results


def cleanup():
    _run(["sudo", "iptables", "-F", "INPUT"], critical=False)
    _run(["sudo", "iptables", "-P", "INPUT", "ACCEPT"], critical=False)
    print("[firewall_v1] Nettoyage OK")


if __name__ == "__main__":
    _check_sudo()
    clean_previous_results()
    environment = _capture_environment()
    setup()
    cpu_before = _read_proc_stat()
    try:
        results = test()
    finally:
        cpu_after = _read_proc_stat()
        cleanup()
    results["cpu"] = _cpu_deltas(cpu_before, cpu_after)
    results["environment"] = environment
    RESULTS_FILE.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"[firewall_v1] Résultats sauvegardés dans {RESULTS_FILE}")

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
        "cpu_softirq_pct": results["cpu"].get("softirq_pct"),
        "cpu_context_switches": results["cpu"].get("context_switches"),
        "kernel": environment.get("kernel"),
    }
    file_exists = CSV_FILE.exists()
    with CSV_FILE.open("a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(csv_row.keys()))
        if not file_exists:
            writer.writeheader()
        writer.writerow(csv_row)
    print(f"[firewall_v1] CSV mis à jour : {CSV_FILE}")