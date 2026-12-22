#!/usr/bin/env python3
"""Regression fixture: live_cn.py phase argument handling.

Guards the 2026-12-17 scaffold bug where S1/Osaka copies ignored the
on|off argument and always judged as "on", failing the off leg.
The arg cases alone cannot catch that (they all exit 2 before the
judgement), so this also unit-tests judge()/relocate_etc()/terminate()
and runs the whole leg against fake sing-box/xray/curl binaries:
with baidu/qq reachable, "off" must PASS and "on" must FAIL.
Run: python3 tools/matrix/test_live_cn_args.py
"""
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "live_cn.py")

_spec = importlib.util.spec_from_file_location("live_cn", SCRIPT)
live_cn = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(live_cn)

FAILED = 0


def check(note, cond):
    global FAILED
    print(f"{'PASS' if cond else 'FAIL'} {note}")
    FAILED += 0 if cond else 1


def run(args, env_extra=None):
    env = dict(os.environ)
    env.pop("ABOX_MATRIX_BASE", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run([sys.executable, SCRIPT] + args,
                          capture_output=True, text=True, env=env)


def arg_cases():
    cases = [
        # (args, env, expected_rc, note)
        ([], None, 2, "missing phase must not default to on"),
        (["bogus"], None, 2, "invalid phase rejected"),
        (["on", "extra"], None, 2, "extra args rejected"),
        (["on"], None, 2, "on without ABOX_MATRIX_BASE rejected"),
        (["off"], None, 2, "off without ABOX_MATRIX_BASE rejected"),
    ]
    for args, env, want, note in cases:
        r = run(args, env)
        check(f"args={args} rc={r.returncode} want={want} ({note})",
              r.returncode == want)


def judge_cases():
    reach = {"google204": (0, "204"), "baidu": (0, "200"),
             "qq": (0, "200")}
    blocked = {"google204": (0, "204"), "baidu": (7, "000"),
               "qq": (7, "000")}
    check("judge off + reachable = PASS",
          live_cn.judge("off", True, reach, 0))
    check("judge on + reachable = FAIL",
          not live_cn.judge("on", True, reach, 0))
    check("judge on + blocked/rejected = PASS",
          live_cn.judge("on", True, blocked, 2))
    check("judge off + blocked = FAIL",
          not live_cn.judge("off", True, blocked, 2))
    check("judge on + blocked but no rejected log = FAIL",
          not live_cn.judge("on", True, blocked, 0))
    check("judge check_ok=False = FAIL both phases",
          not live_cn.judge("on", False, blocked, 2)
          and not live_cn.judge("off", False, reach, 0))
    check("judge empty results = FAIL both phases",
          not live_cn.judge("on", True, {}, 0)
          and not live_cn.judge("off", True, {}, 0))


def relocate_cases():
    sbroot = '/tmp/ba"se\\dir/sb-root'
    cfg = {"inbounds": [{"tag": "ss-in", "password": "/etc/not-a-path",
                         "tls": {"certificate_path": "/etc/hysteria/s.crt",
                                 "key_path": "/etc/hysteria/s.key"}}],
           "route": {"rule_set": [{"type": "local",
                                   "path": "/etc/ddr/cn-block/abox-cn.srs"}]},
           "data_directory": "/etc/sing-box/acme"}
    out = live_cn.relocate_etc(cfg, sbroot)
    # json round-trip must survive quote/backslash in sbroot
    out = json.loads(json.dumps(out))
    check("relocate certificate_path",
          out["inbounds"][0]["tls"]["certificate_path"]
          == sbroot + "/etc/hysteria/s.crt")
    check("relocate nested rule_set path",
          out["route"]["rule_set"][0]["path"]
          == sbroot + "/etc/ddr/cn-block/abox-cn.srs")
    check("relocate data_directory",
          out["data_directory"] == sbroot + "/etc/sing-box/acme")
    check("relocate leaves password verbatim",
          out["inbounds"][0]["password"] == "/etc/not-a-path")


def terminate_cases():
    # already exited + reaped by poll(): killpg would raise
    # ProcessLookupError; terminate must swallow it.
    p = subprocess.Popen([sys.executable, "-c", ""],
                         start_new_session=True)
    p.wait()
    try:
        live_cn.terminate(p, timeout=1)
        check("terminate already-reaped child does not raise", True)
    except Exception as exc:  # noqa: BLE001 - fixture reports any raise
        check(f"terminate already-reaped child raised {exc!r}", False)
    # ignores SIGTERM: must escalate to SIGKILL, not raise TimeoutExpired
    p = subprocess.Popen(
        [sys.executable, "-c",
         "import signal,time; signal.signal(signal.SIGTERM,"
         "signal.SIG_IGN); time.sleep(30)"],
        start_new_session=True)
    time.sleep(0.5)
    t0 = time.time()
    try:
        live_cn.terminate(p, timeout=0.5)
        check("terminate SIGTERM-ignoring child kills it",
              p.poll() is not None and time.time() - t0 < 5)
    except Exception as exc:  # noqa: BLE001
        check(f"terminate SIGTERM-ignoring child raised {exc!r}", False)
        p.kill()


FAKE_LISTEN = """#!/usr/bin/env python3
import os, socket, sys, time
{extra}
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(os.environ["{port_env}"]))); s.listen(5)
s.settimeout(0.5)
end = time.time() + 30
while time.time() < end:
    try:
        c, _ = s.accept(); c.close()
    except socket.timeout:
        pass
"""

FAKE_SING_BOX = FAKE_LISTEN.format(
    port_env="ABOX_MATRIX_SS_PORT",
    extra='''marker = os.environ.get("FAKE_MARKER", "")
if sys.argv[1] == "check":
    sys.exit(1 if os.environ.get("FAKE_CHECK_FAIL") else 0)
if marker:
    open(os.path.join(marker, "srv-started"), "w").write("1")''')

FAKE_XRAY = FAKE_LISTEN.format(port_env="ABOX_MATRIX_SOCKS_PORT", extra="")

FAKE_CURL = """#!/usr/bin/env python3
import sys
url = sys.argv[-1]
print("204 0.01" if "generate_204" in url else "200 0.01")
"""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_fake_base(root):
    base = os.path.join(root, "base")
    cfgdir = os.path.join(base, "sb-root/etc/sing-box")
    os.makedirs(cfgdir)
    marker = os.path.join(base, "marker")
    os.makedirs(marker)
    cfg = {"inbounds": [{"tag": "ss-in", "method": "aes-128-gcm",
                         "password": "fixture-only"}]}
    with open(os.path.join(cfgdir, "config.json"), "w") as f:
        json.dump(cfg, f)
    for name, body in (("sing-box", FAKE_SING_BOX), ("xray", FAKE_XRAY)):
        path = os.path.join(base, name)
        with open(path, "w") as f:
            f.write(body)
        os.chmod(path, 0o755)
    shim = os.path.join(root, "shim")
    os.makedirs(shim)
    curl = os.path.join(shim, "curl")
    with open(curl, "w") as f:
        f.write(FAKE_CURL)
    os.chmod(curl, 0o755)
    return base, marker, shim


def leg_env(base, marker, shim, ss_port, socks_port, extra=None):
    env = dict(os.environ)
    env.update({"ABOX_MATRIX_BASE": base,
                "ABOX_MATRIX_SS_PORT": str(ss_port),
                "ABOX_MATRIX_SOCKS_PORT": str(socks_port),
                "ABOX_MATRIX_XRAY": os.path.join(base, "xray"),
                "FAKE_MARKER": marker,
                "PATH": shim + os.pathsep + env.get("PATH", "")})
    if extra:
        env.update(extra)
    return env


def integration_cases():
    with tempfile.TemporaryDirectory() as root:
        base, marker, shim = make_fake_base(root)
        # baidu/qq reachable via fake curl: off PASSes, on FAILs.
        # An always-"on" regression flips the off result to FAIL.
        for phase, want_rc in (("off", 0), ("on", 1)):
            env = leg_env(base, marker, shim, free_port(), free_port())
            r = subprocess.run([sys.executable, SCRIPT, phase],
                               capture_output=True, text=True, env=env,
                               timeout=60)
            check(f"fake leg {phase} rc={r.returncode} want={want_rc}",
                  r.returncode == want_rc
                  and f"CN-LEG[{phase}]" in r.stdout)
        # sing-box check failure: must not launch the server at all
        started = os.path.join(marker, "srv-started")
        if os.path.exists(started):
            os.remove(started)
        env = leg_env(base, marker, shim, free_port(), free_port(),
                      {"FAKE_CHECK_FAIL": "1"})
        r = subprocess.run([sys.executable, SCRIPT, "on"],
                           capture_output=True, text=True, env=env,
                           timeout=60)
        check("check failure -> FAIL rc=1, server not launched",
              r.returncode == 1 and not os.path.exists(started))
        # ss port already occupied by a stale process: refuse to test
        ss_port = free_port()
        with socket.socket() as dummy:
            dummy.bind(("127.0.0.1", ss_port))
            dummy.listen(1)
            env = leg_env(base, marker, shim, ss_port, free_port())
            r = subprocess.run([sys.executable, SCRIPT, "on"],
                               capture_output=True, text=True, env=env,
                               timeout=60)
        check("occupied ss port -> FAIL rc=1, server not launched",
              r.returncode == 1 and not os.path.exists(started)
              and "already in use" in r.stdout)


def main():
    arg_cases()
    judge_cases()
    relocate_cases()
    terminate_cases()
    integration_cases()
    print("MATRIX_ARGS_OK" if FAILED == 0
          else f"MATRIX_ARGS_FAIL {FAILED}")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
