#!/usr/bin/env bash
# FIX3 repro (20261204): backup validator rejects A-Box's own
# /etc/sing-box directory (root:root 0755, S1 live state) because the
# in_sb branch applies mode & 0o077 to directories as well as files,
# while in_xray / in_xl only ban write bits on directories. Any menu
# deploy dies at pre-deploy backup on a host carrying that directory.
# Asserts FIXED behaviour of the REAL validate_backup_archive extracted
# from the built install.sh. On unmodified code the S1 case FAILS
# (defect evidence); the 0700 control and the in_xray 0755 control pass
# on both old and fixed code, proving the directory mode is the sole
# offender and the criteria are inconsistent across branches.
# The S1-shape tarball mirrors the third-round full scan (xray +
# sing-box + hysteria + xray-latest + desired-config, all otherwise
# legal): after the fix it must scan with ZERO violations.
# Run standalone after `bash build.sh`. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/fx-sb-dir.XXXXXX)"; chmod 755 "$T"
export T
trap 'command rm -rf -- "$T"' EXIT

# ---- extract the REAL validator from the built install.sh ----
fx_extract_func "$INSTALL_SH" validate_backup_archive "$T/fn-validate.sh" || exit 1
# shellcheck disable=SC1091
source "$T/fn-validate.sh"

# ---- tarball builder: mktar.py <out> <case> ----
# case table (sb_dir_mode, sb_dir_uid, sb_dir_gid, xray_dir_mode,
# xray_dir_gid, hy_dir_mode, hy_dir_gid, extra):
#   s1      SB_DIR root:root 0755 (live S1 state; sole offender on old code)
#   sb0700  SB_DIR root:root 0700 (control: passes on old code too)
#   xray755 XRAY_DIR root:root 0755, SB_DIR 0700 (control: in_xray passes)
#   hy755   HY_DIR root:root 0755, SB_DIR 0700 (in_hy same-class positive)
#   sbsub   SB_DIR 0700 + nested root/etc/sing-box/certs root:root 0755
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
        ti.type = tarfile.SYMTYPE
        ti.linkname = link
        tf.addfile(ti)
    else:
        ti.type = tarfile.REGTYPE
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
sb_dir_mode, sb_dir_uid, sb_dir_gid = 0o700, 0, 0
xray_dir_mode, xray_dir_gid = 0o750, 988
hy_dir_mode, hy_dir_gid = 0o750, 990
extra = False
if case == 's1':
    sb_dir_mode = 0o755
elif case == 'xray755':
    xray_dir_mode, xray_dir_gid = 0o755, 0
elif case == 'hy755':
    hy_dir_mode, hy_dir_gid = 0o755, 0
elif case == 'sbsub':
    extra = True
elif case == 'sb0700':
    pass
else:
    raise SystemExit(2)
with tarfile.open(out, 'w:gz', format=tarfile.GNU_FORMAT) as tf:
    for d in ('root', 'root/etc', 'root/usr', 'root/usr/local', 'root/usr/local/etc'):
        add(tf, d, 'dir', 0o755, 0, 0)
    add(tf, 'root/etc/ddr', 'dir', 0o755, 0, 0)
    add(tf, 'root/etc/ddr/.env', 'file', 0o600, 0, 0, b'ABOX_DIR=/etc/ddr\n')
    add(tf, 'root/etc/ddr/.xray-desired-config.json', 'file', 0o600, 0, 988, cfg)
    add(tf, 'root/usr/local/etc/xray', 'dir', xray_dir_mode, 0, xray_dir_gid)
    add(tf, 'root/usr/local/etc/xray/config.json', 'file', 0o640, 0, 988, cfg)
    add(tf, 'root/etc/sing-box', 'dir', sb_dir_mode, sb_dir_uid, sb_dir_gid)
    add(tf, 'root/etc/sing-box/config.json', 'file', 0o640, 0, 989, cfg)
    if extra:
        add(tf, 'root/etc/sing-box/certs', 'dir', 0o755, 0, 0)
    add(tf, 'root/etc/hysteria', 'dir', hy_dir_mode, 0, hy_dir_gid)
    add(tf, 'root/etc/hysteria/config.yaml', 'file', 0o640, 0, 990, b'listen: :443\n')
    add(tf, 'root/etc/ddr/xray-latest', 'dir', 0o750, 0, 988)
    add(tf, 'root/etc/ddr/xray-latest/config.json', 'file', 0o640, 0, 988, cfg)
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

python3 -I "$T/mktar.py" "$T/s1.tar.gz" s1 || exit 1
validate_backup_archive "$T/s1.tar.gz" /etc/ddr; _rc=$?
check 'S1-shape tarball validates (SB_DIR root:root 0755, full scan zero violations)' 0 "$_rc"

python3 -I "$T/mktar.py" "$T/sb0700.tar.gz" sb0700 || exit 1
validate_backup_archive "$T/sb0700.tar.gz" /etc/ddr; _rc=$?
check 'control validates (SB_DIR root:root 0700)' 0 "$_rc"

python3 -I "$T/mktar.py" "$T/xray755.tar.gz" xray755 || exit 1
validate_backup_archive "$T/xray755.tar.gz" /etc/ddr; _rc=$?
check 'control validates (XRAY_DIR root:root 0755, in_xray dir rule)' 0 "$_rc"

python3 -I "$T/mktar.py" "$T/hy755.tar.gz" hy755 || exit 1
validate_backup_archive "$T/hy755.tar.gz" /etc/ddr; _rc=$?
check 'HY_DIR root:root 0755 validates (in_hy same-class fix)' 0 "$_rc"

python3 -I "$T/mktar.py" "$T/sbsub.tar.gz" sbsub || exit 1
validate_backup_archive "$T/sbsub.tar.gz" /etc/ddr; _rc=$?
check 'nested SB subdir root:root 0755 validates (dir/file rule is subtree-wide)' 0 "$_rc"

printf 'RESULT: PASS=%s FAIL=%s\n' "$((5 - failures))" "$failures"
exit "$failures"
