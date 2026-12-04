#!/usr/bin/env bash
# FIX2 repro (20261204): backup validator rejects A-Box's own
# /etc/ddr/.xray-desired-config.json (root:abox-xray 0600) because it
# falls into the catch-all else branch (gid must be 0), so every menu
# deploy dies at pre-deploy backup on a host carrying that file.
# Asserts FIXED behaviour of the REAL validate_backup_archive extracted
# from the built install.sh: an S1-shaped tarball (desired file
# root:988 0600, byte-identical to live xray config.json root:988 0640)
# must validate. On unmodified code the S1 case FAILS (defect evidence);
# the root:root control passes on both old and fixed code, proving the
# gid is the sole offender.
# Run standalone after `bash build.sh`. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/fx-ddr-gid.XXXXXX)"; chmod 755 "$T"
export T
trap 'command rm -rf -- "$T"' EXIT

# ---- extract the REAL validator from the built install.sh ----
fx_extract_func "$INSTALL_SH" validate_backup_archive "$T/fn-validate.sh" || exit 1
# shellcheck disable=SC1091
source "$T/fn-validate.sh"

# ---- tarball builder (exact uid/gid/mode via python tarfile) ----
cat > "$T/mktar.py" <<'PY_MKTAR'
import sys, tarfile, io
out, d_uid, d_gid, d_mode, x_gid = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4], 8), int(sys.argv[5])
# 2682-byte desired content, byte-identical to the live config (S1 shape).
cfg = b'{"inbounds":[],"outbounds":[]}'
cfg = cfg + b' ' * (2682 - len(cfg))
def add(tf, name, kind, mode, uid, gid, data=b''):
    ti = tarfile.TarInfo(name)
    ti.mode = mode; ti.uid = uid; ti.gid = gid
    ti.mtime = 1700000000
    if kind == 'dir':
        ti.type = tarfile.DIRTYPE
        tf.addfile(ti)
    else:
        ti.type = tarfile.REGTYPE
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
with tarfile.open(out, 'w:gz', format=tarfile.GNU_FORMAT) as tf:
    for d in ('root', 'root/etc', 'root/usr', 'root/usr/local', 'root/usr/local/etc'):
        add(tf, d, 'dir', 0o755, 0, 0)
    add(tf, 'root/etc/ddr', 'dir', 0o755, 0, 0)
    add(tf, 'root/etc/ddr/.env', 'file', 0o600, 0, 0, b'ABOX_DIR=/etc/ddr\n')
    add(tf, 'root/etc/ddr/.xray-desired-config.json', 'file', d_mode, d_uid, d_gid, cfg)
    add(tf, 'root/usr/local/etc/xray', 'dir', 0o750, 0, x_gid)
    add(tf, 'root/usr/local/etc/xray/config.json', 'file', 0o640, 0, x_gid, cfg)
    add(tf, 'meta', 'dir', 0o755, 0, 0)
    for m in ('meta/manifest.version', 'meta/manifest.sha256', 'meta/managed-paths.txt',
              'meta/services.state', 'meta/firewall.backend', 'meta/iptables.snapshot',
              'meta/ip6tables.snapshot', 'meta/cron.abox.txt'):
        add(tf, m, 'file', 0o600, 0, 0, b'x\n')
PY_MKTAR

failures=0
check() { # $1=label $2=want-rc $3=got-rc
    if [[ "$2" == "$3" ]]; then fx_pass "$1"; else fx_fail "$1 (want rc=$2 got rc=$3)"; failures=$((failures + 1)); fi
}

# S1 shape: desired file root:abox-xray(gid 988) 0600, live config same gid.
python3 -I "$T/mktar.py" "$T/s1.tar.gz" 0 988 600 988 || exit 1
validate_backup_archive "$T/s1.tar.gz" /etc/ddr; _rc=$?
check 'S1-shape tarball validates (desired root:988 0600)' 0 "$_rc"

# Control: same file as root:root passes even on unmodified code.
python3 -I "$T/mktar.py" "$T/root.tar.gz" 0 0 600 988 || exit 1
validate_backup_archive "$T/root.tar.gz" /etc/ddr; _rc=$?
check 'control tarball validates (desired root:root 0600)' 0 "$_rc"

printf 'RESULT: PASS=%s FAIL=%s\n' "$((2 - failures))" "$failures"
exit "$failures"
