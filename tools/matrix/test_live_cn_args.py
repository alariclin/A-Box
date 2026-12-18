#!/usr/bin/env python3
"""Regression fixture: live_cn.py phase argument handling.

Guards the 2026-12-17 scaffold bug where S1/Osaka copies ignored the
on|off argument and always judged as "on", failing the off leg.
Run: python3 tools/matrix/test_live_cn_args.py
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "live_cn.py")


def run(args, env_extra=None):
    env = dict(os.environ)
    env.pop("ABOX_MATRIX_BASE", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run([sys.executable, SCRIPT] + args,
                          capture_output=True, text=True, env=env)


def main():
    cases = [
        # (args, env, expected_rc, note)
        ([], None, 2, "missing phase must not default to on"),
        (["bogus"], None, 2, "invalid phase rejected"),
        (["on", "extra"], None, 2, "extra args rejected"),
        (["on"], None, 2, "on without ABOX_MATRIX_BASE rejected"),
        (["off"], None, 2, "off without ABOX_MATRIX_BASE rejected"),
    ]
    failed = 0
    for args, env, want, note in cases:
        r = run(args, env)
        ok = r.returncode == want
        print(f"{'PASS' if ok else 'FAIL'} args={args} rc={r.returncode} "
              f"want={want} ({note})")
        failed += 0 if ok else 1
    print("MATRIX_ARGS_OK" if failed == 0 else f"MATRIX_ARGS_FAIL {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
