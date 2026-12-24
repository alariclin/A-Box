#!/usr/bin/env python3
"""cn-block live traffic leg for the three-machine matrix scaffold.

Usage: live_cn.py on|off
  on : google204 must be 204; baidu/qq must be rejected (000 + 'rejected')
  off: google204 204; baidu/qq must be reachable again (non-000)

The phase argument is REQUIRED. Earlier per-machine copies ignored it
(S1/Osaka variants always judged as "on"), which made the off leg fail
even when the product behaved correctly. Do not reintroduce a default.

Environment (all paths/ports parameterised; no machine-specific literals):
  ABOX_MATRIX_BASE  uploaded matrix package dir (required)
  ABOX_MATRIX_SS_PORT    sandbox sing-box SS port   (default 46464)
  ABOX_MATRIX_SOCKS_PORT xray socks client port     (default 46131)
  ABOX_MATRIX_XRAY       xray binary   (default /usr/local/bin/xray)
  ABOX_MATRIX_SING_BOX   sing-box binary (default $ABOX_MATRIX_BASE/sing-box)

Expects $ABOX_MATRIX_BASE/sb-root/etc/sing-box/config.json (sandbox root
from setup-cn) with an "ss-in" inbound. No secrets are printed.
"""
import json
import os
import signal
import socket
import subprocess
import sys
import time


def parse_phase(argv):
    if len(argv) != 2 or argv[1] not in ("on", "off"):
        print("usage: live_cn.py on|off", file=sys.stderr)
        return None
    return argv[1]


def wait_port(port, tries=40):
    for _ in range(tries):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.3)
    return False


def port_in_use(port):
    """True if something already accepts on 127.0.0.1:port.

    Checked before launching our own server/client so wait_port cannot
    mistake a stale process from an earlier leg for readiness.
    """
    with socket.socket() as sock:
        sock.settimeout(1)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def terminate(proc, timeout=5):
    """Stop a start_new_session child group; never raise.

    The leader may already have exited and been reaped by poll(), in
    which case killpg raises ProcessLookupError; a child ignoring
    SIGTERM must be SIGKILLed instead of letting wait() raise
    TimeoutExpired and mask the leg's FAIL verdict.
    """
    if proc is None:
        return
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.wait(timeout=timeout)
            return
        except subprocess.TimeoutExpired:
            continue


# String values under these keys are credentials/identifiers, never
# filesystem paths, so an "/etc/..."-looking value must stay verbatim.
NON_PATH_KEYS = frozenset({
    "action", "address", "default_domain_resolver", "detour",
    "domain", "domain_keyword", "domain_suffix", "download_detour",
    "final", "flow", "format", "host", "id", "inbound", "ip_version",
    "level", "method", "mode", "name", "network", "outbound",
    "password", "private_key", "protocol", "public_key", "query_type",
    "record_type", "secret", "server", "server_name", "short_id",
    "strategy", "tag", "token", "type", "user", "username", "uuid",
    "version",
})


def relocate_etc(obj, sbroot, key=None):
    """Prefix "/etc/..." path values with the sandbox root.

    Operates on the parsed JSON tree (not raw text) so a sbroot
    containing quotes/backslashes is escaped correctly by json.dump
    instead of corrupting the document. Keys are never rewritten.
    Coverage stays as broad as the old text replace (any path-valued
    field, incl. ones not enumerated here) except NON_PATH_KEYS.
    """
    if isinstance(obj, dict):
        return {k: relocate_etc(v, sbroot, k) for k, v in obj.items()}
    if isinstance(obj, list):
        return [relocate_etc(v, sbroot, key) for v in obj]
    if (isinstance(obj, str) and key not in NON_PATH_KEYS
            and obj.startswith("/etc/")):
        return sbroot.rstrip("/") + obj
    return obj


def judge(phase, check_ok, results, rejected):
    """Final PASS/FAIL for a leg; phase selects the baidu/qq rule."""
    ok = check_ok and results.get("google204", (1, ""))[1] == "204"
    if phase == "on":
        ok = (ok and results.get("baidu", (0, ""))[1] == "000"
              and results.get("qq", (0, ""))[1] == "000"
              and rejected >= 2)
    else:
        ok = (ok and results.get("baidu", (1, "000"))[1] != "000"
              and results.get("qq", (1, "000"))[1] != "000")
    return ok


def main(argv):
    phase = parse_phase(argv)
    if phase is None:
        return 2
    base = os.environ.get("ABOX_MATRIX_BASE", "")
    if not base:
        print("ABOX_MATRIX_BASE is required", file=sys.stderr)
        return 2
    ss_port = int(os.environ.get("ABOX_MATRIX_SS_PORT", "46464"))
    socks_port = int(os.environ.get("ABOX_MATRIX_SOCKS_PORT", "46131"))
    xray = os.environ.get("ABOX_MATRIX_XRAY", "/usr/local/bin/xray")
    sing_box = os.environ.get(
        "ABOX_MATRIX_SING_BOX", os.path.join(base, "sing-box"))
    sbroot = os.path.join(base, "sb-root")
    work = os.path.join(base, "live-work")
    os.makedirs(work, exist_ok=True)

    with open(os.path.join(sbroot, "etc/sing-box/config.json")) as f:
        cfg = relocate_etc(json.load(f), sbroot)
    srv_cfg = os.path.join(work, f"sb-server-cn-{phase}.json")
    with open(srv_cfg, "w") as f:
        json.dump(cfg, f)
    r = subprocess.run([sing_box, "check", "-c", srv_cfg],
                       capture_output=True, text=True)
    print(f"[{phase}] sing-box check rc={r.returncode} "
          f"{(r.stdout + r.stderr)[-400:]}")
    check_ok = r.returncode == 0
    if not check_ok:
        print(f"CN-LEG[{phase}] FAIL sing-box check failed; not launching")
        return 1
    for label, port in (("ss", ss_port), ("socks", socks_port)):
        if port_in_use(port):
            print(f"CN-LEG[{phase}] FAIL {label} port {port} already "
                  f"in use; refusing to test against a stale process")
            return 1

    srv_log_path = os.path.join(work, f"sb-server-cn-{phase}.log")
    srv_log = open(srv_log_path, "wb")
    srv = subprocess.Popen([sing_box, "run", "-c", srv_cfg],
                           stdout=srv_log, stderr=subprocess.STDOUT,
                           start_new_session=True)
    results = {}
    try:
        ss_ready = wait_port(ss_port)
        srv_rc = srv.poll()
        print(f"[{phase}] wait ss {ss_port}", ss_ready, "poll", srv_rc)
        if not ss_ready or srv_rc is not None:
            print(f"[{phase}] server not ready "
                  f"(ready={ss_ready} rc={srv_rc}); not launching client")
        else:
            ss_in = [i for i in cfg["inbounds"] if i["tag"] == "ss-in"][0]
            outbound = {"tag": "proxy", "protocol": "shadowsocks",
                        "settings": {"servers": [{
                            "address": "127.0.0.1", "port": ss_port,
                            "method": ss_in["method"],
                            "password": ss_in["password"]}]}}
            client_cfg = os.path.join(work, f"client-cn-ss-{phase}.json")
            with open(client_cfg, "w") as f:
                json.dump({"log": {"loglevel": "warning"},
                           "inbounds": [{"tag": "socks-in",
                                         "port": socks_port,
                                         "listen": "127.0.0.1",
                                         "protocol": "socks",
                                         "settings": {"udp": True}}],
                           "outbounds": [outbound]}, f)
            client_log = open(
                os.path.join(work, f"client-cn-ss-{phase}.log"), "wb")
            client = subprocess.Popen([xray, "run", "-config", client_cfg],
                                      stdout=client_log,
                                      stderr=subprocess.STDOUT,
                                      start_new_session=True)
            try:
                socks_ready = wait_port(socks_port)
                client_rc = client.poll()
                print(f"[{phase}] client socks wait", socks_ready,
                      "poll", client_rc)
                if not socks_ready or client_rc is not None:
                    print(f"[{phase}] client not ready "
                          f"(ready={socks_ready} rc={client_rc}); "
                          f"not sending traffic")
                else:
                    for label, url in [
                            ("google204",
                             "https://www.google.com/generate_204"),
                            ("baidu", "https://www.baidu.com/"),
                            ("qq", "https://www.qq.com/")]:
                        r = subprocess.run(
                            ["curl", "-sS", "-o", "/dev/null", "-w",
                             "%{http_code} %{time_total}", "--max-time", "15",
                             "--socks5-hostname",
                             f"127.0.0.1:{socks_port}", url],
                            capture_output=True, text=True)
                        code = (r.stdout.strip().split()[0]
                                if r.stdout.strip() else "?")
                        results[label] = (r.returncode, code)
                        print(f"CNTEST[{phase}] {label} {url} "
                              f"rc={r.returncode} out={r.stdout.strip()} "
                              f"err={r.stderr.strip()[:200]}")
            finally:
                terminate(client)
                client_log.close()
    finally:
        terminate(srv)
        srv_log.close()
    with open(srv_log_path, errors="replace") as f:
        log = f.read()
    rejected = log.count("rejected")
    print(f"[{phase}] server log rejected-count={rejected}")
    print(f"[{phase}] server log tail:", log[-800:])

    ok = judge(phase, check_ok, results, rejected)
    print(f"CN-LEG[{phase}] {'PASS' if ok else 'FAIL'} results={results}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
