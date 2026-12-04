#!/usr/bin/env bash
# FIX3 reverse fixture (20261204): fail-closed pins for the
# validate_backup_archive in_sb / in_hy dir-vs-file fix. Every case
# below MUST still be rejected (rc != 0) after the fix: a group-writable
# sing-box / hysteria directory, a group-writable config file, a
# gid==0 file that is group/other-readable, a non-root uid, and a
# symlink member. Uses the REAL validate_backup_archive extracted from
# the built install.sh. Run standalone after `bash build.sh`.
# Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/fx-sb-dir-neg.XXXXXX)"; chmod 755 "$T"
export T
trap 'command rm -rf -- "$T"' EXIT

fx_extract_func "$INSTALL_SH" validate_backup_archive "$T/fn-validate.sh" || exit 1
# shellcheck disable=SC1091
source "$T/fn-validate.sh"

# mktar.py <out> <case>: base members are the FIX3 S1-shape tarball
# with SB_DIR root:root 0700 (legal after the fix); each case mutates
# exactly one member into a must-reject shape.
#   sb-dir-775   SB_DIR root:root 0775 (group-writable dir)
#   sb-dir-777   SB_DIR root:root 0777 (group+other-writable dir)
#   sb-file-660  SB config.json root:989 0660 (group-writable file)
#   sb-file-644  SB config.json root:root 0644 (gid==0 readable file)
#   sb-uid       SB_DIR uid 1000 root:root 0755 (non-root uid)
#   sb-symlink   SB config.json replaced by a symlink member
#   hy-dir-775   HY_DIR root:root 0775 (group-writable dir)
#   hy-file-644  HY config.yaml root:root 0644 (gid==0 readable file)
#   hy-uid       HY_DIR uid 1000 root:root 0755 (non-root uid)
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
sb_dir_mode, sb_dir_uid = 0o700, 0
sb_file_mode, sb_file_gid, sb_file_kind = 0o640, 989, 'file'
hy_dir_mode, hy_dir_uid, hy_dir_gid = 0o750, 0, 990
hy_file_mode, hy_file_gid = 0o640, 990
if case == 'sb-dir-775':
    sb_dir_mode = 0o775
elif case == 'sb-dir-777':
    sb_dir_mode = 0o777
elif case == 'sb-file-660':
    sb_file_mode = 0o660
elif case == 'sb-file-644':
    sb_file_mode, sb_file_gid = 0o644, 0
elif case == 'sb-uid':
    sb_dir_uid, sb_dir_mode = 1000, 0o755
elif case == 'sb-symlink':
    sb_file_kind = 'sym'
elif case == 'hy-dir-775':
    hy_dir_mode, hy_dir_uid = 0o775, 0
    hy_dir_gid = 0
elif case == 'hy-file-644':
    hy_file_mode, hy_file_gid = 0o644, 0
elif case == 'hy-uid':
    hy_dir_uid, hy_dir_mode = 1000, 0o755
else:
    raise SystemExit(2)
with tarfile.open(out, 'w:gz', format=tarfile.GNU_FORMAT) as tf:
    for d in ('root', 'root/etc', 'root/usr', 'root/usr/local', 'root/usr/local/etc'):
        add(tf, d, 'dir', 0o755, 0, 0)
    add(tf, 'root/etc/ddr', 'dir', 0o755, 0, 0)
    add(tf, 'root/etc/ddr/.env', 'file', 0o600, 0, 0, b'ABOX_DIR=/etc/ddr\n')
    add(tf, 'root/etc/ddr/.xray-desired-config.json', 'file', 0o600, 0, 988, cfg)
    add(tf, 'root/usr/local/etc/xray', 'dir', 0o750, 0, 988)
    add(tf, 'root/usr/local/etc/xray/config.json', 'file', 0o640, 0, 988, cfg)
    add(tf, 'root/etc/sing-box', 'dir', sb_dir_mode, sb_dir_uid, 0)
    if sb_file_kind == 'sym':
        add(tf, 'root/etc/sing-box/config.json', 'sym', 0o777, 0, 0, link='/etc/passwd')
    else:
        add(tf, 'root/etc/sing-box/config.json', 'file', sb_file_mode, 0, sb_file_gid, cfg)
    add(tf, 'root/etc/hysteria', 'dir', hy_dir_mode, hy_dir_uid, hy_dir_gid)
    add(tf, 'root/etc/hysteria/config.yaml', 'file', hy_file_mode, 0, hy_file_gid, b'listen: :443\n')
    add(tf, 'root/etc/ddr/xray-latest', 'dir', 0o750, 0, 988)
    add(tf, 'root/etc/ddr/xray-latest/config.json', 'file', 0o640, 0, 988, cfg)
    add(tf, 'meta', 'dir', 0o755, 0, 0)
    for m in ('meta/manifest.version', 'meta/manifest.sha256', 'meta/managed-paths.txt',
              'meta/services.state', 'meta/firewall.backend', 'meta/iptables.snapshot',
              'meta/ip6tables.snapshot', 'meta/cron.abox.txt'):
        add(tf, m, 'file', 0o600, 0, 0, b'x\n')
PY_MKTAR

failures=0
check_reject() { # $1=label $2=case
    python3 -I "$T/mktar.py" "$T/$2.tar.gz" "$2" || { fx_fail "$1 (mktar failed)"; failures=$((failures + 1)); return; }
    validate_backup_archive "$T/$2.tar.gz" /etc/ddr; _rc=$?
    if [[ "$_rc" != 0 ]]; then fx_pass "$1 (rejected rc=$_rc)"; else fx_fail "$1 (ACCEPTED, want reject)"; failures=$((failures + 1)); fi
}

check_reject 'SB_DIR 0775 root:root rejected (group-writable dir)' sb-dir-775
check_reject 'SB_DIR 0777 root:root rejected (group+other-writable dir)' sb-dir-777
check_reject 'SB config.json root:989 0660 rejected (group-writable file)' sb-file-660
check_reject 'SB config.json root:root 0644 rejected (gid==0 readable file)' sb-file-644
check_reject 'SB_DIR uid 1000 rejected (non-root uid)' sb-uid
check_reject 'SB config.json symlink member rejected' sb-symlink
check_reject 'HY_DIR 0775 root:root rejected (group-writable dir)' hy-dir-775
check_reject 'HY config.yaml root:root 0644 rejected (gid==0 readable file)' hy-file-644
check_reject 'HY_DIR uid 1000 rejected (non-root uid)' hy-uid

printf 'RESULT: PASS=%s FAIL=%s\n' "$((9 - failures))" "$failures"
exit "$failures"
