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
  ABOX_MATRIX_SS_PORT    sandbox sing-box SS port   (default 26464)
  ABOX_MATRIX_SOCKS_PORT xray socks client port     (default 26131)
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


def main(argv):
    phase = parse_phase(argv)
    if phase is None:
        return 2
    base = os.environ.get("ABOX_MATRIX_BASE", "")
    if not base:
        print("ABOX_MATRIX_BASE is required", file=sys.stderr)
        return 2
    ss_port = int(os.environ.get("ABOX_MATRIX_SS_PORT", "26464"))
    socks_port = int(os.environ.get("ABOX_MATRIX_SOCKS_PORT", "26131"))
    xray = os.environ.get("ABOX_MATRIX_XRAY", "/usr/local/bin/xray")
    sing_box = os.environ.get(
        "ABOX_MATRIX_SING_BOX", os.path.join(base, "sing-box"))
    sbroot = os.path.join(base, "sb-root")
    work = os.path.join(base, "live-work")
    os.makedirs(work, exist_ok=True)

    raw = open(os.path.join(sbroot, "etc/sing-box/config.json")).read()
    cfg = json.loads(raw.replace('"/etc/', f'"{sbroot}/etc/'))
    srv_cfg = os.path.join(work, f"sb-server-cn-{phase}.json")
    json.dump(cfg, open(srv_cfg, "w"))
    r = subprocess.run([sing_box, "check", "-c", srv_cfg],
                       capture_output=True, text=True)
    print(f"[{phase}] sing-box check rc={r.returncode} "
          f"{(r.stdout + r.stderr)[-400:]}")
    check_ok = r.returncode == 0

    srv_log_path = os.path.join(work, f"sb-server-cn-{phase}.log")
    srv_log = open(srv_log_path, "wb")
    srv = subprocess.Popen([sing_box, "run", "-c", srv_cfg],
                           stdout=srv_log, stderr=subprocess.STDOUT,
                           start_new_session=True)
    results = {}
    try:
        print(f"[{phase}] wait ss {ss_port}", wait_port(ss_port),
              "poll", srv.poll())
        ss_in = [i for i in cfg["inbounds"] if i["tag"] == "ss-in"][0]
        outbound = {"tag": "proxy", "protocol": "shadowsocks",
                    "settings": {"servers": [{
                        "address": "127.0.0.1", "port": ss_port,
                        "method": ss_in["method"],
                        "password": ss_in["password"]}]}}
        client_cfg = os.path.join(work, f"client-cn-ss-{phase}.json")
        json.dump({"log": {"loglevel": "warning"},
                   "inbounds": [{"tag": "socks-in", "port": socks_port,
                                 "listen": "127.0.0.1",
                                 "protocol": "socks",
                                 "settings": {"udp": True}}],
                   "outbounds": [outbound]}, open(client_cfg, "w"))
        client_log = open(
            os.path.join(work, f"client-cn-ss-{phase}.log"), "wb")
        client = subprocess.Popen([xray, "run", "-config", client_cfg],
                                  stdout=client_log,
                                  stderr=subprocess.STDOUT,
                                  start_new_session=True)
        try:
            print(f"[{phase}] client socks wait", wait_port(socks_port))
            for label, url in [
                    ("google204", "https://www.google.com/generate_204"),
                    ("baidu", "https://www.baidu.com/"),
                    ("qq", "https://www.qq.com/")]:
                r = subprocess.run(
                    ["curl", "-sS", "-o", "/dev/null", "-w",
                     "%{http_code} %{time_total}", "--max-time", "15",
                     "--socks5-hostname", f"127.0.0.1:{socks_port}", url],
                    capture_output=True, text=True)
                code = r.stdout.strip().split()[0] if r.stdout.strip() else "?"
                results[label] = (r.returncode, code)
                print(f"CNTEST[{phase}] {label} {url} rc={r.returncode} "
                      f"out={r.stdout.strip()} err={r.stderr.strip()[:200]}")
        finally:
            os.killpg(client.pid, signal.SIGTERM)
            client.wait(timeout=5)
    finally:
        os.killpg(srv.pid, signal.SIGTERM)
        srv.wait(timeout=5)
        srv_log.close()
    log = open(srv_log_path, errors="replace").read()
    rejected = log.count("rejected")
    print(f"[{phase}] server log rejected-count={rejected}")
    print(f"[{phase}] server log tail:", log[-800:])

    ok = check_ok and results.get("google204", (1, ""))[1] == "204"
    if phase == "on":
        ok = (ok and results.get("baidu", (0, ""))[1] == "000"
              and results.get("qq", (0, ""))[1] == "000"
              and rejected >= 2)
    else:
        ok = (ok and results.get("baidu", (1, "000"))[1] != "000"
              and results.get("qq", (1, "000"))[1] != "000")
    print(f"CN-LEG[{phase}] {'PASS' if ok else 'FAIL'} results={results}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
