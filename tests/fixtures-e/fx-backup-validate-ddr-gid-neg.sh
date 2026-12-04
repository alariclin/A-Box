#!/usr/bin/env bash
# FIX2 reverse fixture (20261204): fail-closed pins for the
# validate_backup_archive dedicated-branch fix. Every case below MUST
# still be rejected (rc != 0) after the fix: a genuinely foreign
# non-root-gid file under /etc/ddr, a group/other-writable desired
# file, a symlink member, a non-root uid, and a desired file whose gid
# disagrees with the live xray config it claims to mirror.
# Uses the REAL validate_backup_archive extracted from the built
# install.sh. Run standalone after `bash build.sh`.
# Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/fx-ddr-gid-neg.XXXXXX)"; chmod 755 "$T"
export T
trap 'command rm -rf -- "$T"' EXIT

fx_extract_func "$INSTALL_SH" validate_backup_archive "$T/fn-validate.sh" || exit 1
# shellcheck disable=SC1091
source "$T/fn-validate.sh"

# mktar.py <out> <case>: case table below; all share the FIX2 repro
# base members (REQ_ROOT, meta/*, xray dir+config root:988).
cat > "$T/mktar.py" <<'PY_MKTAR'
import sys, tarfile, io
out, case = sys.argv[1], sys.argv[2]
cfg = b'{"inbounds":[],"outbounds":[]}'
cfg = cfg + b' ' * (2682 - len(cfg))
def add(tf, name, kind, mode, uid, gid, data=b'', link=''):
    ti = tarfile.TarInfo(name)
    ti.mode = mode; ti.uid = uid; ti.gid = gid
    ti.mtime = 1700000000
    if kind == 'dir':
        ti.type = tarfile.DIRTYPE
        tf.addfile(ti)
    elif kind == 'sym':
        ti.type = tarfile.SYMTYPE; ti.linkname = link
        tf.addfile(ti)
    else:
        ti.type = tarfile.REGTYPE
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
# (desired uid, gid, mode, kind) and (xray gid) per case.
d_uid, d_gid, d_mode, d_kind, x_gid = 0, 988, 0o600, 'file', 988
extra = None  # (name, kind, mode, uid, gid) or None
if case == 'foreign-gid':
    extra = ('root/etc/ddr/.foreign', 'file', 0o600, 0, 1000)
elif case == 'desired-group-writable':
    d_mode = 0o620
elif case == 'desired-other-readable':
    d_mode = 0o604
elif case == 'desired-symlink':
    d_kind = 'sym'
elif case == 'desired-uid-nonzero':
    d_uid = 1000
elif case == 'desired-gid-mismatch':
    d_gid = 999
elif case == 'xray-gid-mismatch':
    x_gid = 999  # xray dir+config disagree with nothing else; see below
    # keep desired at 988 so only the xray pair is inconsistent w/ desired
elif case == 'foreign-gid-env':
    extra = ('root/etc/ddr/.env2', 'file', 0o600, 0, 1000)
else:
    raise SystemExit('unknown case %s' % case)
with tarfile.open(out, 'w:gz', format=tarfile.GNU_FORMAT) as tf:
    for d in ('root', 'root/etc', 'root/usr', 'root/usr/local', 'root/usr/local/etc'):
        add(tf, d, 'dir', 0o755, 0, 0)
    add(tf, 'root/etc/ddr', 'dir', 0o755, 0, 0)
    add(tf, 'root/etc/ddr/.env', 'file', 0o600, 0, 0, b'ABOX_DIR=/etc/ddr\n')
    if d_kind == 'sym':
        add(tf, 'root/etc/ddr/.xray-desired-config.json', 'sym', 0o777, d_uid, d_gid, link='root/usr/local/etc/xray/config.json')
    else:
        add(tf, 'root/etc/ddr/.xray-desired-config.json', 'file', d_mode, d_uid, d_gid, cfg)
    if extra is not None:
        add(tf, extra[0], extra[1], extra[2], extra[3], extra[4], b'evil\n')
    add(tf, 'root/usr/local/etc/xray', 'dir', 0o750, 0, x_gid)
    add(tf, 'root/usr/local/etc/xray/config.json', 'file', 0o640, 0, x_gid, cfg)
    add(tf, 'meta', 'dir', 0o755, 0, 0)
    for m in ('meta/manifest.version', 'meta/manifest.sha256', 'meta/managed-paths.txt',
              'meta/services.state', 'meta/firewall.backend', 'meta/iptables.snapshot',
              'meta/ip6tables.snapshot', 'meta/cron.abox.txt'):
        add(tf, m, 'file', 0o600, 0, 0, b'x\n')
PY_MKTAR

failures=0
check_reject() { # $1=label $2=case
    python3 -I "$T/mktar.py" "$T/$2.tar.gz" "$2" || { fx_fail "$1 (mktar failed)"; failures=$((failures + 1)); return; }
    if validate_backup_archive "$T/$2.tar.gz" /etc/ddr; then
        fx_fail "$1 (validated, want reject)"; failures=$((failures + 1))
    else
        fx_pass "$1"
    fi
}

check_reject 'foreign non-root gid file under /etc/ddr rejected' foreign-gid
check_reject 'foreign non-root gid second ddr file rejected' foreign-gid-env
check_reject 'group-writable desired file rejected' desired-group-writable
check_reject 'other-readable desired file rejected' desired-other-readable
check_reject 'symlink desired member rejected' desired-symlink
check_reject 'non-root uid desired file rejected' desired-uid-nonzero
check_reject 'desired gid disagreeing with live xray gid rejected' desired-gid-mismatch
check_reject 'xray gid disagreeing with desired gid rejected' xray-gid-mismatch

printf 'RESULT: PASS=%s FAIL=%s\n' "$((8 - failures))" "$failures"
exit "$failures"
