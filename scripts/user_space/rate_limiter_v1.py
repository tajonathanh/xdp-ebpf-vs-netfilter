import csv
import json
import os
import re
import subprocess
import shutil
import statistics
import sys
import signal
import atexit
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# See firewall_v1.py for the rationale.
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
IPERF_PORT = int(os.environ.get("IPERF_PORT", "5201"))
INTERFACE = _get_interface()
# Number of independent, simultaneous iperf3 client processes launched
# against the same server:port. This is deliberately separate from
# iperf3's own "-P" parallel-streams flag: "-P" opens multiple TCP streams
# within a SINGLE client process/test, whereas this launches genuinely
# independent client processes, closer to "N real users sharing the same
# limited link at once". Requires the remote `iperf3 -s` to be started
# WITHOUT the `-1`/`--one-off` flag so it can accept concurrent clients
# (see parameters.md).
CONCURRENT_USERS = int(os.environ.get("CONCURRENT_USERS", "1"))
TRAFFIC_PROFILE = _get_profile()
REPEATS = int(os.environ.get("REPEATS", "3"))
RESULTS_FILE = Path(__file__).resolve().with_name("results") / f"rate_limiter_v1_{TRAFFIC_PROFILE}.json"
CSV_FILE = RESULTS_FILE.with_suffix('.csv')
RESULTS_FILE.parent.mkdir(parents=True, exist_ok=True)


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
    """Reads /proc/meminfo (same source as `free`). Snapshot taken before
    and after the benchmark, exactly like _read_proc_stat() for CPU, so
    RAM usage is attributable to this run and comparable across the
    netfilter/tc and XDP/eBPF stacks (see _ram_deltas)."""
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
    """Mirrors _cpu_deltas(): used_mb computed identically at both ends of
    the run, plus the delta and used_pct -- standardized RAM metric shared
    by every module on both stacks."""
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
    """Warm-up pass, discarded from the measured results: short ping burst
    + short iperf3 TCP burst against the same target/port used for the
    real measurements below. Populates ARP/neighbor cache and conntrack
    and lets CPU frequency scaling settle, so the first measured
    repetition isn't penalized relative to later ones. Run identically
    (same target/port/duration) on the XDP/eBPF side (main_xdp.py) so
    warm-up itself is never a source of asymmetry between the two stacks."""
    print(f"\n--- Warm-up ({duration}s, résultats ignorés) ---")
    try:
        subprocess.run(["ping", "-c", "2", "-W", "2", server_ip], capture_output=True, timeout=10)
    except (subprocess.TimeoutExpired, OSError):
        pass
    if shutil.which("iperf3"):
        try:
            subprocess.run(["iperf3", "-c", server_ip, "-p", str(port), "-t", str(duration), "-R", "-J"],
                            capture_output=True, timeout=duration + 10)
        except (subprocess.TimeoutExpired, OSError):
            pass
    time.sleep(1)  # stabilisation post warm-up, identique côté XDP/eBPF


def _run_pps_probe(server_ip: str, port: int, duration: int = 3, packet_len: int = 64):
    """Small-packet UDP burst to measure achieved packets/second under the
    current tc rate limit. Throughput tests (iperf3 TCP, larger segments)
    rarely stress the RX path enough to reveal a netfilter/tc vs XDP/eBPF
    gap; a high-pps small-packet flow is the scenario where that gap
    actually shows up, so this is tracked as a distinct metric from
    before/after_limit_mbps rather than folded into it.
    """
    if not shutil.which("iperf3"):
        return {"packets": None, "pps": None, "error": "iperf3_not_available"}
    proc = subprocess.run(
        ["iperf3", "-c", server_ip, "-p", str(port), "-u", "-b", "0", "-l", str(packet_len), "-t", str(duration), "-R", "-J"],
        capture_output=True, text=True,
    )
    try:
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
    except (json.JSONDecodeError, AttributeError):
        return {"packets": None, "pps": None, "error": "parse_failed"}


def _run_concurrent_clients(server_ip: str, port: int, duration: int, n_clients: int):
    """Launch n_clients independent iperf3 client processes at the same
    time against the same rate-limited link, to see how bandwidth is
    actually shared between simultaneous real users -- a single client
    with "-P streams" cannot show this, since all its streams originate
    from one process/socket set.
    """
    if n_clients <= 1:
        return None

    def _one_client():
        proc = subprocess.run(
            ["iperf3", "-c", server_ip, "-p", str(port), "-t", str(duration), "-R", "-J"],
            capture_output=True, text=True,
        )
        return _parse_iperf_json(proc.stdout)

    per_client_mbps = []
    with ThreadPoolExecutor(max_workers=n_clients) as executor:
        futures = [executor.submit(_one_client) for _ in range(n_clients)]
        for future in as_completed(futures):
            result = future.result()
            if result and result.get("mbps") is not None:
                per_client_mbps.append(result["mbps"])

    return {
        "n_clients": n_clients,
        "per_client_mbps": per_client_mbps,
        "aggregate_mbps": sum(per_client_mbps) if per_client_mbps else None,
        "avg_per_client_mbps": (sum(per_client_mbps) / len(per_client_mbps)) if per_client_mbps else None,
    }


def _run(cmd, critical=True, timeout=15, **kwargs):
    """See firewall_v1.py's _run for the rationale."""
    kwargs.setdefault("capture_output", True)
    kwargs.setdefault("text", True)
    try:
        result = subprocess.run(cmd, timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired:
        print(f"[rate_limiter_v1] ATTENTION : commande expirée après {timeout}s : {' '.join(cmd)}")
        if critical:
            raise
        return None
    if result.returncode != 0:
        msg = f"[rate_limiter_v1] {'ERREUR' if critical else 'Avertissement'} : {' '.join(cmd)} -> code {result.returncode}"
        if result.stderr:
            msg += f" ({result.stderr.strip()[:200]})"
        print(msg)
        if critical:
            result.check_returncode()
    return result


def _check_sudo():
    r = subprocess.run(["sudo", "-n", "true"], capture_output=True)
    if r.returncode != 0:
        print("[rate_limiter_v1] ERREUR : sudo sans mot de passe n'est pas configuré pour cet utilisateur. "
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
        "tc_version": _first_line(["tc", "-V"]),
        "iperf3_version": _first_line(["iperf3", "--version"]),
    }


def clean_previous_results():
    # Same rationale as firewall_v1.py: RESULTS_FILE is a per-run snapshot
    # (safe to clear), CSV_FILE is append-only history (never delete it here).
    if RESULTS_FILE.exists():
        RESULTS_FILE.unlink()
    print("[rate_limiter_v1] Ancien snapshot JSON supprimé (l'historique CSV est conservé)")


def get_interface():
    return INTERFACE


# Nom du device ifb utilisé pour pouvoir appliquer un qdisc classique
# (htb) sur de l'ingress. Un qdisc "root" ne s'applique nativement qu'à
# l'egress ; ifb + une redirection "mirred egress redirect" est la façon
# standard de shaper de l'ingress avec tc. Voir le commentaire dans
# _setup_ifb() ci-dessous pour le rationale complet.
IFB_DEV = os.environ.get("IFB_DEV", "ifb0")


def _setup_ifb():
    """Crée (si besoin) et active le device ifb utilisé pour rediriger
    l'ingress de INTERFACE vers un qdisc classique (htb) attaché en tant
    que root sur ce device ifb.

    ALIGNEMENT AVEC XDP : le programme XDP du rate limiter (rate_limiter.c)
    n'agit que sur l'ingress (SEC("xdp") est toujours accroché en entrée),
    et main_xdp.py utilise iperf3 -R pour que le trafic mesuré arrive bien
    en ingress sur la machine testée. Avant ce correctif, ce script
    limitait au contraire l'EGRESS (qdisc "root" classique + iperf3 sans
    -R, donc trafic sortant) : les deux stacks ne bridaient donc pas le
    même sens de trafic, rendant packet_loss_pct / throughput_mbps non
    comparables entre les deux CSV. Voir aussi test() plus bas (ajout de
    -R sur tous les appels iperf3) qui doit être changé en même temps que
    cette fonction.
    """
    _run(["sudo", "modprobe", "ifb", "numifbs=1"], critical=False)
    # "ip link add" échoue (non-critique) si ifb0 existe déjà d'un run
    # précédent -- c'est attendu et sans conséquence.
    _run(["sudo", "ip", "link", "add", IFB_DEV, "type", "ifb"], critical=False)
    _run(["sudo", "ip", "link", "set", "dev", IFB_DEV, "up"])


def _teardown_ifb():
    _run(["sudo", "ip", "link", "set", "dev", IFB_DEV, "down"], critical=False)
    _run(["sudo", "ip", "link", "del", IFB_DEV], critical=False)


def get_profile_settings(profile: str) -> dict:
    return {
        "simple": {"rate": "8mbit", "burst": "32k", "duration": 4, "streams": 1},
        "saturated": {"rate": "2mbit", "burst": "16k", "duration": 8, "streams": 3},
        "malicious": {"rate": "1mbit", "burst": "8k", "duration": 6, "streams": 2},
    }.get(profile, {"rate": "8mbit", "burst": "32k", "duration": 4, "streams": 1})


def setup(iface):
    profile_settings = get_profile_settings(TRAFFIC_PROFILE)
    _setup_ifb()

    # Non-critical: deleting a qdisc that doesn't exist yet is expected on
    # a fresh run and must not stop the script.
    _run(["sudo", "tc", "qdisc", "del", "dev", iface, "ingress"], critical=False)
    _run(["sudo", "tc", "qdisc", "del", "dev", IFB_DEV, "root"], critical=False)

    # 1) Intercepte l'ingress de iface et redirige une copie vers ifb0,
    #    où elle devient de l'"egress" du point de vue de ifb0 -- c'est ce
    #    qui permet d'appliquer un qdisc classique (htb) dessus, alors
    #    qu'un qdisc "root" seul ne peut jamais shaper que de l'egress.
    _run(["sudo", "tc", "qdisc", "add", "dev", iface, "ingress"])
    _run([
        "sudo", "tc", "filter", "add", "dev", iface, "parent", "ffff:", "protocol", "ip",
        "u32", "match", "u32", "0", "0",
        "action", "mirred", "egress", "redirect", "dev", IFB_DEV,
    ])

    # 2) htb classique sur ifb0, identique dans l'esprit à l'ancien setup
    #    (même rate/burst par profil), simplement déplacé sur le device ifb.
    _run(["sudo", "tc", "qdisc", "add", "dev", IFB_DEV, "root", "handle", "1:", "htb", "default", "30"])
    _run([
        "sudo", "tc", "class", "add", "dev", IFB_DEV, "parent", "1:", "classid", "1:1", "htb",
        "rate", profile_settings["rate"], "ceil", profile_settings["rate"], "burst", profile_settings["burst"], "cburst", profile_settings["burst"]
    ])

    # 3) Filtre sur sport OU dport == IPERF_PORT (deux règles), et pas
    #    seulement dport comme avant : avec iperf3 -R (voir test()), les
    #    données mesurées entrent avec sport == IPERF_PORT (c'est le
    #    serveur, port 5201, qui les envoie) et dport == port éphémère
    #    côté client. Ne filtrer que sur dport aurait laissé passer tout
    #    le trafic de mesure hors classe 1:1, donc non limité -- symétrie
    #    volontaire avec xdp_rate_limiter() dans rate_limiter.c, qui fait
    #    exactement ce dport != wport && sport != wport OR.
    _run([
        "sudo", "tc", "filter", "add", "dev", IFB_DEV, "protocol", "ip", "parent", "1:0", "prio", "1", "u32",
        "match", "ip", "sport", str(IPERF_PORT), "0xffff", "flowid", "1:1"
    ])
    _run([
        "sudo", "tc", "filter", "add", "dev", IFB_DEV, "protocol", "ip", "parent", "1:0", "prio", "2", "u32",
        "match", "ip", "dport", str(IPERF_PORT), "0xffff", "flowid", "1:1"
    ])
    print(f"[rate_limiter_v1] Limitation {profile_settings['rate']} appliquée sur l'ingress de {iface} "
          f"(via {IFB_DEV}) port {IPERF_PORT}")


def _parse_iperf_json(output: str):
    try:
        data = json.loads(output)
        bits_per_second = data["end"]["sum_received"]["bits_per_second"] if "end" in data and "sum_received" in data["end"] else None
        retransmits = data["end"]["sum_sent"]["retransmits"] if "end" in data and "sum_sent" in data["end"] and "retransmits" in data["end"]["sum_sent"] else None
        lost_packets = data["end"]["sum_received"].get("lost_packets") if "end" in data and "sum_received" in data["end"] else None
        return {
            "bits_per_second": bits_per_second,
            "mbps": bits_per_second / 1_000_000 if bits_per_second else None,
            "retransmits": retransmits,
            "lost_packets": lost_packets,
            "json": data,
        }
    except (json.JSONDecodeError, KeyError, TypeError):
        return None


def _aggregate_repeats(runs):
    """Voir firewall_v1.py::_aggregate_repeats pour le rationale complet
    (BUGFIX 2026-08-14, copie conforme de main_xdp.py::_aggregate_repeats)."""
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


def test(iface):
    profile_settings = get_profile_settings(TRAFFIC_PROFILE)
    duration = profile_settings["duration"]
    streams = profile_settings["streams"]
    test_start = time.monotonic()

    _run_warmup(SERVER_IP, IPERF_PORT, duration=2)

    before_list = []
    after_list = []
    qdisc_states = []
    before_details = []
    after_details = []
    runs = []
    for i in range(REPEATS):
        print(f"\n--- Débit sans limite (run {i+1}/{REPEATS}) ---")
        try:
            before = subprocess.run(["iperf3", "-c", SERVER_IP, "-p", str(IPERF_PORT), "-t", str(duration), "-P", str(streams), "-R", "-J"], capture_output=True, text=True, timeout=duration + 15)
        except subprocess.TimeoutExpired:
            print(f"[rate_limiter_v1] ATTENTION : iperf3 (sans limite) a expiré")
            before = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="timeout")
        if before.stdout:
            print(before.stdout)
        if before.stderr:
            print(before.stderr)
        before_json = _parse_iperf_json(before.stdout)
        if before_json and before_json["mbps"] is not None:
            before_list.append(before_json["mbps"])
            before_details.append(before_json)

        try:
            q_iface = subprocess.run(["tc", "qdisc", "show", "dev", iface], capture_output=True, text=True, timeout=10)
            q_ifb = subprocess.run(["tc", "qdisc", "show", "dev", IFB_DEV], capture_output=True, text=True, timeout=10)
            # iface ne porte plus que le qdisc "ingress" + la redirection
            # mirred ; le vrai htb (limite effective) vit sur IFB_DEV --
            # voir setup(). Les deux sont loggués pour l'audit.
            qdisc_states.append(f"{iface}:\n{q_iface.stdout.strip()}\n{IFB_DEV}:\n{q_ifb.stdout.strip()}")
        except (subprocess.TimeoutExpired, Exception):
            qdisc_states.append("")

        print(f"\n--- Débit avec limite {profile_settings['rate']} (run {i+1}/{REPEATS}) ---")
        setup(iface)
        try:
            after = subprocess.run(["iperf3", "-c", SERVER_IP, "-p", str(IPERF_PORT), "-t", str(duration), "-P", str(streams), "-R", "-J"], capture_output=True, text=True, timeout=duration + 15)
        except subprocess.TimeoutExpired:
            print(f"[rate_limiter_v1] ATTENTION : iperf3 (avec limite) a expiré")
            after = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="timeout")
        if after.stdout:
            print(after.stdout)
        if after.stderr:
            print(after.stderr)
        after_json = _parse_iperf_json(after.stdout)
        if after_json and after_json["mbps"] is not None:
            after_list.append(after_json["mbps"])
            after_details.append(after_json)

        runs.append({
            "before_limit_mbps": before_json["mbps"] if before_json else None,
            "after_limit_mbps": after_json["mbps"] if after_json else None,
            "before_limit_retransmits": before_json["retransmits"] if before_json else None,
            "after_limit_retransmits": after_json["retransmits"] if after_json else None,
            "after_limit_lost_packets": after_json["lost_packets"] if after_json else None,
        })

    print("\n--- Sondage pps (UDP, petits paquets, sous limite) ---")
    pps_probe = _run_pps_probe(SERVER_IP, IPERF_PORT, duration=3)

    print(f"\n--- Débit avec {CONCURRENT_USERS} client(s) simultané(s) sous la limite {profile_settings['rate']} ---")
    concurrent_clients = _run_concurrent_clients(SERVER_IP, IPERF_PORT, profile_settings["duration"], CONCURRENT_USERS)

    before_bitrate = sum(before_list) / len(before_list) if before_list else None
    after_bitrate = sum(after_list) / len(after_list) if after_list else None
    # Standardized packet-loss/pps metrics (shared across all modules on
    # both stacks): derived from the UDP pps probe, taken while the limit
    # is still active, same as the "after" throughput measurement.
    packet_loss_pct = None
    if pps_probe.get("packets") and pps_probe.get("lost_packets") is not None:
        total_sent = pps_probe["packets"] + pps_probe["lost_packets"]
        packet_loss_pct = (pps_probe["lost_packets"] / total_sent * 100) if total_sent else None
    results = {
        "stack": STACK,
        "target": SERVER_IP,
        "traffic_profile": TRAFFIC_PROFILE,
        "repeats": REPEATS,
        "interface": iface,
        "rate_limit": profile_settings["rate"],
        "burst": profile_settings["burst"],
        "concurrent_users": CONCURRENT_USERS,
        "before_limit_mbps": before_bitrate,
        "after_limit_mbps": after_bitrate,
        "throughput_mbps": after_bitrate,  # standardized alias (shared across modules/stacks)
        "reduction_mbps": (before_bitrate - after_bitrate) if before_bitrate is not None and after_bitrate is not None else None,
        "tc_qdisc": "\n---\n".join(qdisc_states),
        "before_details": before_details,
        "after_details": after_details,
        "pps_probe": pps_probe,
        "pps": pps_probe.get("pps"),  # standardized alias
        "packet_loss_pct": packet_loss_pct,  # standardized alias
        "concurrent_clients": concurrent_clients,
        "test_duration_s": round(time.monotonic() - test_start, 3),
    }
    results.update(_aggregate_repeats(runs))
    print("\n--- Résultats rate limiter ---")
    print(json.dumps(results, indent=2))
    return results


def cleanup(iface):
    # "root" gardé pour compatibilité si un ancien run (pré-ifb) a laissé
    # un qdisc root en place sur iface ; sans effet sinon (non-critique).
    _run(["sudo", "tc", "qdisc", "del", "dev", iface, "root"], critical=False)
    _run(["sudo", "tc", "qdisc", "del", "dev", iface, "ingress"], critical=False)
    _run(["sudo", "tc", "qdisc", "del", "dev", IFB_DEV, "root"], critical=False)
    _teardown_ifb()
    print(f"[rate_limiter_v1] Nettoyage OK sur {iface} (+ {IFB_DEV})")


# ==========================================
# NETTOYAGE GARANTI : Ctrl+C, SIGTERM, ou toute
# sortie inattendue ne doivent jamais laisser le
# qdisc de limitation de débit en place.
# ==========================================
_cleanup_done = False
_iface_for_cleanup = None  # renseigné dans __main__ dès que l'interface est connue


def _safe_cleanup():
    global _cleanup_done
    if _cleanup_done or _iface_for_cleanup is None:
        return
    _cleanup_done = True
    try:
        cleanup(_iface_for_cleanup)
    except Exception as e:
        print(f"[rate_limiter_v1] ATTENTION : échec du nettoyage automatique ({e}).")
        print(f"    Vérifiez manuellement avec : sudo tc qdisc del dev {_iface_for_cleanup} root")


def _handle_termination_signal(signum, frame):
    try:
        name = signal.Signals(signum).name
    except ValueError:
        name = str(signum)
    print(f"\n[rate_limiter_v1] Signal {name} reçu — nettoyage et arrêt en cours...")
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
        iface = get_interface()
        _iface_for_cleanup = iface
        cpu_before = _read_proc_stat()
        ram_before = _read_meminfo()
        try:
            results = test(iface)
        finally:
            cpu_after = _read_proc_stat()
            ram_after = _read_meminfo()
            _safe_cleanup()
        results["cpu"] = _cpu_deltas(cpu_before, cpu_after)
        results["ram"] = _ram_deltas(ram_before, ram_after)
        results["environment"] = environment

        try:
            RESULTS_FILE.write_text(json.dumps(results, indent=2), encoding="utf-8")
            print(f"[rate_limiter_v1] Résultats sauvegardés dans {RESULTS_FILE}")
        except OSError as e:
            print(f"[rate_limiter_v1] ATTENTION : échec de l'écriture du JSON de résultats ({e}).")

        csv_row = {
            "stack": results["stack"],
            "module": "rate_limiter_v1",
            "target": results["target"],
            "traffic_profile": results["traffic_profile"],
            "repeats": results["repeats"],
            "concurrent_users": results["concurrent_users"],
            "interface": results["interface"],
            "rate_limit": results["rate_limit"],
            "before_limit_mbps": results["before_limit_mbps"],
            "after_limit_mbps": results["after_limit_mbps"],
            "throughput_mbps": results["throughput_mbps"],
            "reduction_mbps": results["reduction_mbps"],
            "pps_probe_pps": results["pps_probe"].get("pps"),
            "packet_loss_pct": results["packet_loss_pct"],
            "concurrent_aggregate_mbps": (results["concurrent_clients"] or {}).get("aggregate_mbps"),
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
            print(f"[rate_limiter_v1] CSV mis à jour : {CSV_FILE}")
        except OSError as e:
            print(f"[rate_limiter_v1] ATTENTION : échec de l'écriture du CSV ({e}). Ligne concernée :")
            print(f"    {json.dumps(csv_row)}")

    except SystemExit:
        raise
    except KeyboardInterrupt:
        _handle_termination_signal(signal.SIGINT, None)
    except Exception as e:
        print(f"\n[rate_limiter_v1] ERREUR INATTENDUE ET NON GÉRÉE : {e}")
        print("    Le qdisc de limitation a été nettoyé par le mécanisme de nettoyage.")
        sys.exit(1)