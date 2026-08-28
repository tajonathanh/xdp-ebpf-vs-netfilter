import csv
import json
import os
import re
import shlex
import subprocess
import shutil
import statistics
import sys
import signal
import atexit
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Optional
from urllib.parse import quote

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
# SSH_USER : si renseigné, active le déclenchement à distance du test DPI
# (voir _run_curl_latency_via_peer) -- les requêtes HTTP malveillantes sont
# alors émises DEPUIS SSH_HOST (par défaut SERVER_IP) VERS ce DUT, au lieu
# de l'inverse. AVANT ce correctif, dpi_v1.py envoyait toujours ses
# requêtes localement vers SERVER_IP (egress depuis ce DUT), alors que
# main_xdp.py (stack XDP/eBPF) utilise déjà systématiquement ce mode pair
# dès que SSH_USER est configuré, car un hook XDP natif ne peut inspecter
# que de l'ingress -- voir le commentaire de _run_curl() dans
# main_xdp.py pour le rationale complet. Sans ce correctif, les deux
# stacks testaient deux scénarios de sécurité différents (filtrage
# sortant type DLP côté netfilter/tc, filtrage entrant type WAF côté
# XDP/eBPF) et n'étaient pas comparables. Laisser SSH_USER vide conserve
# l'ancien comportement (requête locale -> SERVER_IP).
SSH_USER = os.environ.get("SSH_USER", "")
SSH_HOST = os.environ.get("SSH_HOST", SERVER_IP)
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
             f"https://{server_ip}:{port}/?probe={quote(payload)}"],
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
    # BUGFIX (2026-08-12): les regles DPI n'etaient appliquees qu'a
    # INPUT. Or curl tourne localement sur cette machine et envoie ses
    # requetes (payload dans l'URL) EN SORTANT vers SERVER_IP -- ce
    # trafic traverse OUTPUT, jamais INPUT. INPUT ne voit que la
    # reponse HTTP renvoyee par SERVER_IP, qui ne contient jamais la
    # signature. Consequence : la regle DROP ne matchait jamais,
    # iptables_hits restait a 0, et chaque requete malveillante
    # recevait quand meme un 200 -- alors que la capture tcpdump
    # (-i any, qui voit les deux sens) rapportait correctement la
    # signature comme "detectee". On reproduit les memes regles sur
    # OUTPUT (toujours limitees a --dport HTTP_PORT) pour que le DPI
    # bloque reellement ce qu'il est cense bloquer.
    _run(["sudo", "iptables", "-F", "INPUT"])
    _run(["sudo", "iptables", "-F", "OUTPUT"])
    _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT), "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
    _run(["sudo", "iptables", "-A", "OUTPUT", "-p", "tcp", "--sport", str(HTTP_PORT), "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
    for sig, payload in SIGNATURES.items():
        # BUGFIX (2026-08-14) : le payload est envoyé dans la query string
        # via quote(payload) (voir _malicious_request plus bas), qui encode
        # les caractères spéciaux -- l'espace de "union select" devient
        # "%20" sur le fil. `-m string` compare des octets BRUTS du
        # paquet : matcher "payload" tel quel ne trouvait donc jamais
        # "union select" (avec un vrai espace), qui n'apparaît jamais sur
        # le réseau. "malicious_payload_test"/"sqlmap" n'ont aucun
        # caractère à encoder, donc quote() ne les change pas -- seul
        # "union_select" était concerné, avec 0 détection dans tous les
        # runs. On matche désormais la même forme encodée que celle
        # réellement envoyée, pour les 3 signatures indifféremment (no-op
        # pour les deux qui n'ont rien à encoder).
        wire_payload = quote(payload)
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT),
              "-m", "string", "--string", wire_payload, "--algo", "bm", "--to", "256",
              "-j", "LOG", "--log-prefix", f"[DPI:{sig[:8]}] ", "--log-level", "4"])
        _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT),
              "-m", "string", "--string", wire_payload, "--algo", "bm", "--to", "256",
              "-j", "DROP"])
        _run(["sudo", "iptables", "-A", "OUTPUT", "-p", "tcp", "--dport", str(HTTP_PORT),
              "-m", "string", "--string", wire_payload, "--algo", "bm", "--to", "256",
              "-j", "LOG", "--log-prefix", f"[DPI:{sig[:8]}] ", "--log-level", "4"])
        _run(["sudo", "iptables", "-A", "OUTPUT", "-p", "tcp", "--dport", str(HTTP_PORT),
              "-m", "string", "--string", wire_payload, "--algo", "bm", "--to", "256",
              "-j", "DROP"])
    _run(["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(HTTP_PORT), "-j", "ACCEPT"])
    _run(["sudo", "iptables", "-A", "OUTPUT", "-p", "tcp", "--dport", str(HTTP_PORT), "-j", "ACCEPT"])
    print(f"[dpi_v1] Regles DPI appliquees (INPUT + OUTPUT) pour : {list(SIGNATURES.keys())}")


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


def _get_local_ip(iface: str):
    """Adresse IPv4 locale sur `iface`. Portée depuis main_xdp.py --
    utilisée par _run_curl_latency_via_peer() pour indiquer à SSH_HOST
    quelle IP cibler quand on lui demande d'envoyer le trafic DPI vers
    CE DUT."""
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


_local_http_server_proc = None
LOCAL_IP = None  # résolu paresseusement par _ensure_local_http_server()
_USE_SSH_PEER = False  # résolu une fois en tête de test()


def _ensure_local_http_server(port: int):
    """Démarre un serveur HTTP local (python3 -m http.server) sur ce DUT.
    Nécessaire UNIQUEMENT pour _run_curl_latency_via_peer() : les autres
    requêtes (mode local historique, repli si SSH_USER n'est pas
    configuré) continuent de cibler le serveur HTTP tournant sur
    SERVER_IP, inchangé. Idempotent : ne relance rien si un service
    écoute déjà en local sur ce port. Portée depuis main_xdp.py."""
    global _local_http_server_proc, LOCAL_IP
    LOCAL_IP = _get_local_ip(INTERFACE)
    if _local_http_server_proc is not None and _local_http_server_proc.poll() is None:
        return
    try:
        r = subprocess.run(["nc", "-z", "-w", "1", "127.0.0.1", str(port)], capture_output=True, timeout=5)
        if r.returncode == 0:
            print(f"[*] Un service écoute déjà localement sur le port {port} -- on ne relance rien.")
            return
    except (subprocess.TimeoutExpired, OSError):
        pass
    try:
        _local_http_server_proc = subprocess.Popen(
            ["python3", "-m", "http.server", str(port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        time.sleep(1)
        print(f"[*] Serveur HTTP local démarré sur le port {port} (IP {LOCAL_IP}) "
              f"pour le test DPI déclenché depuis {SSH_HOST}.")
    except OSError as e:
        print(f"[!] Impossible de démarrer le serveur HTTP local ({e}) -- "
              f"_run_curl_latency_via_peer échouera.")


def _stop_local_http_server():
    global _local_http_server_proc
    if _local_http_server_proc is not None and _local_http_server_proc.poll() is None:
        _local_http_server_proc.terminate()
        try:
            _local_http_server_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _local_http_server_proc.kill()
    _local_http_server_proc = None


atexit.register(_stop_local_http_server)


def _run_curl_latency_via_peer(path_and_query: str, sig: str = None):
    """Équivalent de _run_curl_latency(), même format de retour (dict
    time_total_s/http_code/returncode/stderr), MAIS déclenché DEPUIS
    SSH_HOST (par défaut SERVER_IP) VERS l'IP locale de ce DUT sur
    INTERFACE, via SSH -- pour que la charge utile malveillante arrive en
    ingress sur ce DUT, symétrique de _run_curl_via_peer() dans
    main_xdp.py. Nécessite SSH_USER renseigné, un accès SSH sans mot de
    passe DUT -> SSH_HOST déjà en place, et _ensure_local_http_server()
    déjà appelée (voir test())."""
    if not SSH_USER or not LOCAL_IP:
        return {"time_total_s": None, "http_code": None, "returncode": 1,
                "stderr": "ssh_peer_unavailable (SSH_USER ou LOCAL_IP manquant)"}
    url = f"http://{LOCAL_IP}:{HTTP_PORT}{path_and_query}"
    remote_cmd = (f"curl -s -o /dev/null -w '%{{time_total}} %{{http_code}}' -m 3 "
                  f"{('-A ' + shlex.quote(sig) + ' ') if sig else ''}{shlex.quote(url)}")
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new",
           f"{SSH_USER}@{SSH_HOST}", remote_cmd]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    except (subprocess.TimeoutExpired, OSError) as e:
        return {"time_total_s": None, "http_code": None, "returncode": 1, "stderr": str(e)}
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


def _dpi_request(path_and_query: str, sig: str = None):
    """Point d'entrée unique utilisé par _benign_request/_malicious_request
    dans test() : bascule vers le mode pair (SSH_HOST -> ce DUT, ingress)
    si disponible, sinon repli sur le mode local historique (ce DUT ->
    SERVER_IP, egress) -- voir _USE_SSH_PEER, résolu en tête de test()."""
    if _USE_SSH_PEER:
        return _run_curl_latency_via_peer(path_and_query, sig=sig)
    return _run_curl_latency(f"http://{SERVER_IP}:{HTTP_PORT}{path_and_query}", sig=sig)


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
        # BUGFIX (2026-08-14) : les backends nf_tables d'iptables (voir
        # extra_metrics["environment"]["iptables_version"], ex: "iptables
        # v1.8.11 (nf_tables)") entourent la valeur de guillemets dans
        # `iptables-save` ("--string \"malicious_payload_test\""), contrairement
        # au backend legacy ("--string malicious_payload_test" sans
        # guillemets). La comparaison ne tenait compte que de la forme sans
        # guillemets -- hits restait à 0 pour LES 3 signatures sur un
        # backend nf_tables, quel que soit leur encodage (pas seulement
        # union_select). On retire les guillemets de la ligne avant de
        # comparer, ce qui reste un no-op sur le format legacy.
        line_unquoted = line.replace('"', '')
        # BUGFIX (2026-08-12): les regles DROP qui bloquent reellement
        # le trafic vivent maintenant aussi sur OUTPUT (voir setup()).
        if "-A INPUT" not in line_unquoted and "-A OUTPUT" not in line_unquoted:
            continue
        counter_match = re.match(r"\[(\d+):(\d+)\]", line_unquoted.strip())
        if not counter_match:
            continue
        packets = int(counter_match.group(1))
        for sig, payload in SIGNATURES.items():
            # BUGFIX (2026-08-14) : setup() installe désormais les règles
            # avec quote(payload) (voir sa note) -- il faut chercher la
            # même forme ici, sinon la règle "union_select" (désormais
            # "--string union%20select" dans iptables-save) ne matche
            # plus jamais cette recherche sur le "payload" brut.
            if f"--string {quote(payload)}" in line_unquoted and "-j DROP" in line_unquoted:
                hits[sig] += packets
    return hits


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


def test():
    global _USE_SSH_PEER
    test_start = time.monotonic()
    _run_warmup(SERVER_IP, IPERF_PORT, duration=2)

    if SSH_USER:
        _ensure_local_http_server(HTTP_PORT)
        _USE_SSH_PEER = LOCAL_IP is not None
        if not _USE_SSH_PEER:
            print(f"[!] SSH_USER configuré mais impossible de déterminer l'IP locale sur "
                  f"{INTERFACE} -- repli sur une requête locale -> SERVER_IP (egress).")
    else:
        _USE_SSH_PEER = False
        print("[!] SSH_USER non configuré : le test DPI utilise une requête locale -> "
              "SERVER_IP (egress). Voir SSH_USER/SSH_HOST pour déclencher les requêtes "
              "depuis SSH_HOST vers ce DUT (ingress) et obtenir une mesure comparable "
              "à main_xdp.py.")

    detections_acc = {sig: 0 for sig in SIGNATURES}
    capture_files = []
    http_requests = []
    http_success = 0
    http_total = 0
    runs = []

    for i in range(REPEATS):
        cap = f"{CAPTURE_FILE_BASE}_{TRAFFIC_PROFILE}_{i}.txt"
        capture_files.append(cap)
        print(f"[dpi_v1] Starting capture {i+1}/{REPEATS} -> {cap}")
        _start_capture_to(cap)
        time.sleep(1)

        # BUGFIX (2026-08-14) : point de départ pour calculer le taux de
        # succès HTTP PROPRE à cette répétition (http_success/http_total
        # ci-dessous restent des compteurs cumulés sur tout le run, comme
        # avant -- voir _aggregate_repeats() pour le rationale complet).
        http_success_before, http_total_before = http_success, http_total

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
            return _dpi_request("/")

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
            result = _dpi_request(f"/?probe={quote(payload)}", sig=sig)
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

        # BUGFIX (2026-08-22) : throughput/pps/packet_loss_pct n'étaient
        # mesurés qu'UNE FOIS, après la boucle REPEATS -- voir le rationale
        # complet dans firewall_v1.py (même correctif). Déplacé ici, à
        # chaque répétition, avec les scalaires de premier niveau qui
        # restent égaux à la dernière répétition (même convention que
        # rate_limiter_v1.py).
        print(f"\n--- Débit iperf TCP (hors chemin HTTP inspecté, run {i+1}/{REPEATS}) ---")
        iperf_tcp = _run_iperf_tcp_probe(SERVER_IP, IPERF_PORT, duration=3)
        print(f"\n--- Sondage pps iperf UDP (hors chemin HTTP inspecté, run {i+1}/{REPEATS}) ---")
        pps_probe = _run_pps_probe(SERVER_IP, IPERF_PORT, duration=3)

        run_total = http_total - http_total_before
        run_success = http_success - http_success_before
        runs.append({
            "http_success_rate": run_success / run_total if run_total else None,
            "benign_count": benign_count,
            "malicious_count": malicious_count,
            "throughput_mbps": iperf_tcp.get("mbps"),
            "pps": pps_probe.get("pps"),
            "packet_loss_pct": _packet_loss_pct(pps_probe),
        })

    for cap in capture_files:
        try:
            with open(cap) as f:
                content = f.read()
            for sig, payload in SIGNATURES.items():
                # BUGFIX (2026-08-14) : le payload transite dans l'URL via
                # quote(payload) (voir _malicious_request) -- même raison
                # que dans setup()/_fetch_iptables_rule_hits() : chercher
                # la forme brute ne trouve jamais "union select" (avec un
                # vrai espace) dans une capture qui ne contient jamais que
                # "union%20select" sur le fil.
                if quote(payload) in content:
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
        "http_via_ssh_peer": _USE_SSH_PEER,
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
    results.update(_aggregate_repeats(runs))
    print("\n--- Résultats DPI ---")
    print(json.dumps(results, indent=2))
    return results


def cleanup():
    # BUGFIX (2026-08-12): setup() ecrit desormais aussi sur OUTPUT --
    # a nettoyer ici aussi, sinon une regle DROP residuelle bloquerait
    # silencieusement tout futur trafic HTTP sortant contenant une de
    # ces sous-chaines, bien apres la fin de ce test.
    _run(["sudo", "iptables", "-F", "INPUT"], critical=False)
    _run(["sudo", "iptables", "-F", "OUTPUT"], critical=False)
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