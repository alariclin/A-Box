# ABOX-MODULE-BEGIN 14-selftest-main run_self_tests, main
#   Source: install.sh lines 69270-72525 @ baseline 800a419bab03e7448533eb99072b3f07c8abba18
#   NOTE: this header is stripped by build.sh; it is NOT part of install.sh.
# ABOX-MODULE-END
# a21-N4 (audit-20261201): kill a C-1 fake core AND its children. The
# fake core runs `-c 'sleep 120; :'`, which forks a `sleep 120` child
# that inherits fd 9 (the runtime lock); killing only the fake bash
# leaves the sleep alive holding the lock until it exits. pgrep -P
# lists children by parent pid (no -f pattern, so no self-match
# hazard -- see AGENTS.md pgrep note).
# q16-N1 (audit-20261201): $2 is the expected exe path of the fake
# core (its private copy under the C-1 temp dir). Verify it with
# pid_exe_matches before killing anything: a PID waited on earlier
# may have been reused by an unrelated process, and killing by bare
# PID would SIGKILL that process's children. An identity that cannot
# be proven (process gone, zombie, or exe mismatch) fails closed:
# kill nothing. Same P1-4b rule as kill_managed_residual_pids: a
# stored PID alone is not an identity.
_c1_kill_tree() {
    local _c1_pid="${1:-}" _c1_exe="${2:-}" _c1_child=''
    [[ -n "$_c1_pid" && -n "$_c1_exe" ]] || return 0
    pid_exe_matches "$_c1_pid" "$_c1_exe" || return 0
    for _c1_child in $(pgrep -P "$_c1_pid" 2>/dev/null); do
        kill -KILL "$_c1_child" 2>/dev/null || true
    done
    kill -KILL "$_c1_pid" 2>/dev/null || true
    wait "$_c1_pid" 2>/dev/null || true
}
run_self_tests() {
    # E-2-FIX: Disable Xray binary version probe for all self-tests.
    # effective_xray_version() prefers installed /usr/local/bin/xray over ABOX_XRAY_VERSION,
    # which made ML-KEM tests environment-dependent (fail on hosts with Xray installed).
    # PERF accounting note (M5): on the S2 reference run the 30.6 s self-test
    # decomposed as herestring guards ~18.6 s + fetch fixtures ~3.6 s +
    # python ~0.8 s + `bash -n` ~0.16 s; the ~7.0 s remainder is misc
    # builtins plus ~99,550 lines of xtrace overhead (~70 us/line) when
    # tracing -- a reporting gap, not a performance defect.
    local saved_probe_skip="${ABOX_XRAY_VERSION_PROBE_SKIP:-}"
    export ABOX_XRAY_VERSION_PROBE_SKIP=1
    local tmp failures=0 real_abox_sig='' real_abox_exists=0 selftest_prev_exit_trap selftest_prev_umask selftest_sni_seed='' selftest_script_dir=''
    selftest_prev_umask=$(umask)
    umask 077
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/A-Box-selftest.XXXXXX") || { umask "$selftest_prev_umask"; exit 1; }
    selftest_prev_exit_trap=$(trap -p EXIT || true)
    # Capture the absolute temp path in the EXIT trap itself. Bash function-local
    # variables may be out of scope when an unexpected exit reaches a trap.
    local selftest_tmp_quoted
    printf -v selftest_tmp_quoted '%q' "$tmp"
    # shellcheck disable=SC2064 # expand the %q-quoted absolute path when the trap is registered
    trap "rm -rf -- $selftest_tmp_quoted" EXIT
    selftest_cleanup() {
        # G10b-8: a failed temp-dir removal must be reported, not
        # swallowed: the dir can hold test private-key material.
        local _cleanup_rc=0
        rm -rf -- "$tmp" || _cleanup_rc=1
        trap - EXIT
        if [[ -n "$selftest_prev_exit_trap" ]]; then
            eval "$selftest_prev_exit_trap" || true
        fi
        umask "$selftest_prev_umask"
        # E-2-FIX: Restore PROBE_SKIP to previous value.
        if [[ -n "$saved_probe_skip" ]]; then
            export ABOX_XRAY_VERSION_PROBE_SKIP="$saved_probe_skip"
        else
            unset ABOX_XRAY_VERSION_PROBE_SKIP
        fi
        return "$_cleanup_rc"
    }
    selftest_abox_signature() {
        if [[ ! -e /etc/ddr && ! -L /etc/ddr ]]; then
            printf 'ABSENT\nABSENT\n'
            return 0
        fi
        [[ -d /etc/ddr && ! -L /etc/ddr ]] || return 1
        # D-07: BusyBox find (Alpine) lacks -printf; python3 is already a hard
        # dependency. S168: recursive walk (no symlink following); each
        # record is relpath + type + uid/gid/mode/size/mtime, plus a
        # chunked content sha256 for regular files ('ERR' when unreadable)
        # and the readlink target for symlinks; records sorted,
        # NUL-joined, sha256. A nested same-size content change or a
        # symlink retarget now changes the signature.
        # SELFTEST-ISOLATION (leftover 20261126): the users.d subtree is
        # NOT part of the content/mtime signature. The 5-minute USERGUARD
        # tick (user_guard_tick -> users_guard_eval -> users_reg_write ->
        # users_reg_write_path) rewrites EVERY registry file on every
        # tick with an unconditional `mv -f` of a fresh temp file -- no
        # identical-content skip -- so a tick landing inside the
        # self-test window flips mtime (and the dir mtime) even with
        # zero traffic and no transition. That write is background
        # activity, not a self-test side effect, so the first hash line
        # excludes users.d content/mtime entirely; the second hash line
        # covers only the sorted users.d relative-path set, which still
        # catches the self-test creating or deleting a registry. The
        # users.d directory itself stays in the first hash with
        # identity+mode only (no mtime/size). Residual race: a tick
        # that fires a real transition (quota/expiry) mid-run can still
        # touch .env/desired/subscription via users_sync; that is rare
        # and only on hosts with an active transition, and is left as a
        # known limitation (see the post-test comparison below).
        python3 -I - <<'PY_ABOX_SIG' 2>/dev/null || return 1
import os, stat, sys, hashlib
def _ftype(m):
    if stat.S_ISREG(m): return 'f'
    if stat.S_ISDIR(m): return 'd'
    if stat.S_ISLNK(m): return 'l'
    if stat.S_ISFIFO(m): return 'p'
    if stat.S_ISSOCK(m): return 's'
    if stat.S_ISCHR(m): return 'c'
    if stat.S_ISBLK(m): return 'b'
    return '?'
def _sha256_file(p):
    try:
        _h = hashlib.sha256()
        with open(p, 'rb') as _fh:
            while True:
                _chunk = _fh.read(65536)
                if not _chunk:
                    break
                _h.update(_chunk)
        return _h.hexdigest()
    except OSError:
        return 'ERR'
_records = []
_users_names = []
for _dirpath, _dirnames, _filenames in os.walk('/etc/ddr', topdown=True, followlinks=False):
    for _name in _dirnames + _filenames:
        _p = os.path.join(_dirpath, _name)
        _rel = os.path.relpath(_p, '/etc/ddr')
        try:
            _st = os.lstat(_p)
        except OSError:
            continue
        _t = _ftype(_st.st_mode)
        if _rel == 'users.d':
            # users.d dir itself: identity + mode only, no mtime/size
            # (a guard tick rewriting a child registry flips the dir
            # mtime via the temp-file replace).
            _records.append(repr((_rel, _t, _st.st_uid, _st.st_gid, oct(stat.S_IMODE(_st.st_mode))[2:], '', '', '')))
            continue
        if _rel.startswith('users.d/'):
            # Registry files: names only (see D-07 note above).
            _users_names.append(_rel)
            continue
        _extra = ''
        if _t == 'f':
            _extra = _sha256_file(_p)
        elif _t == 'l':
            try:
                _extra = os.readlink(_p)
            except OSError:
                _extra = 'ERR'
        _records.append(repr((_rel, _t, _st.st_uid, _st.st_gid, oct(stat.S_IMODE(_st.st_mode))[2:], _st.st_size, repr(_st.st_mtime), _extra)))
try:
    _st = os.lstat('/etc/ddr')
    _records.append(repr(('.', 'd', _st.st_uid, _st.st_gid, oct(stat.S_IMODE(_st.st_mode))[2:], _st.st_size, repr(_st.st_mtime), '')))
except OSError:
    sys.exit(1)
_records.sort()
_blob = (chr(0).join(_records) + chr(0)) if _records else ''
sys.stdout.write(hashlib.sha256(_blob.encode()).hexdigest() + chr(10))
_users_names.sort()
_ub = (chr(0).join(_users_names) + chr(0)) if _users_names else ''
sys.stdout.write(hashlib.sha256(_ub.encode()).hexdigest() + chr(10))
PY_ABOX_SIG
    }
    if (( EUID == 0 )); then
        if [[ -e /etc/ddr || -L /etc/ddr ]]; then real_abox_exists=1; fi
        real_abox_sig=$(selftest_abox_signature) || { echo 'FAIL: live /etc/ddr baseline signature unavailable'; failures=$((failures + 1)); }
    fi
    # ST-10: live /etc/ddr side-effect comparison, shared by the
    # mid-test failure checkpoint and the final verdict: a test that
    # fails AND mutates live state must report the mutation, not just
    # the failure count. (The two call sites are mutually exclusive:
    # the checkpoint returns, so the final call never double-reports.)
    _selftest_check_live_abox_sig() {
        if (( EUID != 0 )); then return 0; fi
        local post_abox_sig='' post_abox_exists=0
        if [[ -e /etc/ddr || -L /etc/ddr ]]; then post_abox_exists=1; fi
        post_abox_sig=$(selftest_abox_signature) || { echo 'FAIL: live /etc/ddr post-test signature unavailable'; failures=$((failures + 1)); return 0; }
        # The signature is two lines: the whole-tree hash (users.d
        # content/mtime excluded, see selftest_abox_signature) plus
        # the users.d relative-path-set hash. Known residual race: a
        # USERGUARD tick firing a real quota/expiry transition mid-run
        # can still rewrite .env/desired/subscription via users_sync;
        # the steady-state tick (registry rewrite only) is excluded.
        if (( post_abox_exists != real_abox_exists )); then
            echo 'FAIL: --self-test changed /etc/ddr existence state'; failures=$((failures + 1))
        elif [[ "$post_abox_sig" != "$real_abox_sig" ]]; then
            echo 'FAIL: --self-test changed live /etc/ddr directory state'; failures=$((failures + 1))
        fi
    }
    assert_ok() { "$@" >/dev/null 2>&1 || { echo "FAIL: $*"; failures=$((failures + 1)); }; }
    assert_bad() { "$@" >/dev/null 2>&1 && { echo "FAIL expected bad: $*"; failures=$((failures + 1)); } || true; }
    selftest_has() { command -v "$1" >/dev/null 2>&1; }
    selftest_note() { printf 'SELF_TEST_NOTE: %s\n' "$*"; }
    # PERF (2026-11-25): the 215 static guards below used to grep a 4.5 MB
    # in-memory copy via `<<< "$source_body"`, and bash materialised a fresh
    # 4.5 MB here-string for every assertion (~51 ms each in the sandbox,
    # ~14 s per self-test run). The filtered source is now snapshotted once
    # to a file inside $tmp (removed by selftest_cleanup / the EXIT trap on
    # every exit path) and every guard greps the file instead (~3-5 ms each).
    # The snapshot keeps the same sed filter: lines from `run_self_tests() {`
    # through `main() {` are excluded, so an assertion can never match its own
    # assertion line; never grep "$0" directly for these guards. Consistency
    # is checked below (non-empty, no self-test-region marker).
    local source_body_file=""
    source_body_file="$tmp/source-body.txt"
    if ! sed -n '/^run_self_tests() {$/,/^main() {$/!p' "$0" > "$source_body_file"; then
        echo 'FAIL: static source extraction for regression guards'; failures=$((failures + 1))
    elif [[ ! -s "$source_body_file" ]] || grep -q '^run_self_tests() {$' "$source_body_file"; then
        echo 'FAIL: static source snapshot inconsistent (empty or contains self-test region)'; failures=$((failures + 1))
    elif ! grep -Fxq -- "$(tail -n 1 "$0")" "$source_body_file"; then
        # Truncated snapshot (e.g. ENOSPC mid-sed on a full tmpfs):
        # the last line of $0 sits after the excluded self-test
        # region, so its absence proves the snapshot is incomplete
        # and every later guard would report a misleading missing
        # needle. Fail once, clearly, instead of hundreds of times.
        echo 'FAIL: static source snapshot truncated (tail sentinel missing)'; failures=$((failures + 1))
    fi
    # ENOSPC preflight: the snapshot plus fixtures need tens of MB
    # under $tmp. On a nearly-full shared tmpfs the run otherwise
    # degrades into hundreds of misleading guard failures (fixture
    # writes fail, grep then reports existing needles as missing).
    # Abort once with the real cause. Unparseable df output does
    # not block the run (the guards themselves still fail closed).
    local _st_avail_kb=''
    _st_avail_kb=$(df -Pk "$tmp" 2>/dev/null | awk 'NR == 2 {print $4}')
    if [[ "$_st_avail_kb" =~ ^[0-9]+$ ]] && (( _st_avail_kb < 32768 )); then
        echo "FAIL: insufficient free space for self-test temp dir ($tmp: ${_st_avail_kb}KB free, need >=32768KB); free space or point TMPDIR elsewhere and re-run"
        failures=$((failures + 1))
        selftest_cleanup
        return 1
    fi
    # Core-family completeness guard: every core family must be mapped
    # at every dispatch site below. shadowsocks was missing from all
    # of them (remove-all, binary, residue, user registries, status
    # label, firewall Before=, and the four _tx_family mappings) while
    # the other families were present, so a shadowsocks stack survived
    # the uninstall/rollback paths keyed off these tables. Enumerate
    # the full family set and fail once per missing mapping. Pure
    # mapping functions are called for real; destructive or
    # environment-dependent sites are checked in the source snapshot
    # above, which excludes this self-test region, so an assertion can
    # never match itself. Comment lines are stripped from extracted
    # bodies so a mention in a comment cannot fake a mapping.
    local _cf_fam='' _cf_out='' _cf_rc=0 _cf_dir='' _cf_body='' _cf_archive=''
    # Heredoc-aware body extraction: a bare } inside a heredoc (e.g.
    # an OpenRC start_pre() in a unit heredoc) must not truncate the
    # body, or every needle after it reports missing. Heredoc bodies
    # are skipped entirely, so a needle inside one cannot fake a hit.
    _corefam_body() {
        awk -v fn="$1" '
            $0 == fn "() {" { in_fn = 1; next }
            in_fn && hd != "" { t = $0; sub(/^[[:space:]]+/, "", t); if (t == hd) hd = ""; next }
            in_fn && $0 == "}" { exit }
            in_fn && $0 ~ /^[[:space:]]*#/ { next }
            in_fn { line = $0; sub(/[[:space:]]#.*$/, "", line)
                    if (match(line, /<<-?[^A-Za-z_[:space:]]?[A-Za-z_][A-Za-z0-9_]*/)) { d = substr(line, RSTART, RLENGTH); gsub(/[^A-Za-z0-9_]/, "", d); hd = d }
                    print line }
        ' "$source_body_file"
    }
    _cf_archive="$tmp/corefam-empty.tar.gz"
    if selftest_has python3; then
        python3 -I -c 'import sys, tarfile; tarfile.open(sys.argv[1], "w:gz").close()' "$_cf_archive" 2>/dev/null || _cf_archive=''
    else
        _cf_archive=''
    fi
    for _cf_fam in xray sing-box hysteria shadowsocks xray-latest; do
        # remove_all_owned_core_families is destructive: static check
        # for the per-family removal call.
        _cf_body=$(_corefam_body remove_all_owned_core_families)
        grep -Fq "remove_owned_core_family $_cf_fam " <<< "$_cf_body" || { echo "FAIL: core family $_cf_fam missing from remove_all_owned_core_families"; failures=$((failures + 1)); }
        # core_family_binary_of: pure mapping, call it.
        _cf_out=$(core_family_binary_of "$_cf_fam" 2>/dev/null) && [[ -n "$_cf_out" ]] || { echo "FAIL: core family $_cf_fam missing from core_family_binary_of"; failures=$((failures + 1)); }
        # core_family_residue_paths: pure mapping, call it; a mapping
        # yields at least the binary and the config dir (two lines).
        _cf_out=$(core_family_residue_paths "$_cf_fam" 2>/dev/null) && [[ "$_cf_out" == *$'\n'* ]] || { echo "FAIL: core family $_cf_fam missing from core_family_residue_paths"; failures=$((failures + 1)); }
        # users_registries_remove_core: behavioral fixture in $tmp.
        # Hysteria registries carry both hy2 and hysteria prefixes;
        # every other family uses its own name as the prefix. A
        # missing mapping is a silent no-op (rc 0, file left behind),
        # so assert the fixture files are actually gone.
        _cf_dir="$tmp/corefam-users-$_cf_fam"
        mkdir -p "$_cf_dir"
        if [[ "$_cf_fam" == 'hysteria' ]]; then
            printf '%s' '{}' > "$_cf_dir/hy2__corefam.json"
            printf '%s' '{}' > "$_cf_dir/hysteria__corefam.json"
        else
            printf '%s' '{}' > "$_cf_dir/${_cf_fam}__corefam.json"
        fi
        ( ABOX_USERS_DIR="$_cf_dir" users_registries_remove_core "$_cf_fam" ) >/dev/null 2>&1; _cf_rc=$?
        if (( _cf_rc != 0 )) || [[ -n "$(ls -A "$_cf_dir" 2>/dev/null)" ]]; then
            echo "FAIL: core family $_cf_fam missing from users_registries_remove_core"; failures=$((failures + 1))
        fi
        # build_status_str needs owned live services: static check
        # that the family is both iterated and has a display label.
        _cf_body=$(_corefam_body build_status_str)
        { grep -Eq "^[[:space:]]*for srv in (.*[[:space:]])?${_cf_fam}([[:space:]]|;)" <<< "$_cf_body" && grep -Fq "${_cf_fam})" <<< "$_cf_body"; } || { echo "FAIL: core family $_cf_fam missing from build_status_str"; failures=$((failures + 1)); }
        # Firewall unit Before= ordering (heredoc in the snapshot).
        grep -Eq "^Before=(.*[[:space:]])?${_cf_fam}\\.service([[:space:]]|\$)" "$source_body_file" || { echo "FAIL: core family $_cf_fam missing from firewall unit Before="; failures=$((failures + 1)); }
        # The four _tx_family mappings.
        _cf_out=$(_tx_family_config_path "$_cf_fam" 2>/dev/null) && [[ -n "$_cf_out" ]] || { echo "FAIL: core family $_cf_fam missing from _tx_family_config_path"; failures=$((failures + 1)); }
        _cf_out=$(_tx_family_config_archive_member "$_cf_fam" 2>/dev/null) && [[ -n "$_cf_out" ]] || { echo "FAIL: core family $_cf_fam missing from _tx_family_config_archive_member"; failures=$((failures + 1)); }
        { _cf_out=$( effective_init_system() { printf '%s\n' systemd; }; _tx_family_unit_path "$_cf_fam" 2>/dev/null ) && [[ -n "$_cf_out" ]] && _cf_out=$( effective_init_system() { printf '%s\n' openrc; }; _tx_family_unit_path "$_cf_fam" 2>/dev/null ) && [[ -n "$_cf_out" ]]; } || { echo "FAIL: core family $_cf_fam missing from _tx_family_unit_path"; failures=$((failures + 1)); }
        # _tx_family_binary_matches_backup: rc 2 means unknown family
        # (fail closed); against an empty archive a mapped family
        # returns 0 or 1 depending on whether a live binary exists.
        # Without python3 for the archive fixture, fall back to the
        # case-label check in the snapshot.
        if [[ -n "$_cf_archive" ]]; then
            _tx_family_binary_matches_backup "$_cf_fam" "$_cf_archive" >/dev/null 2>&1; _cf_rc=$?
            (( _cf_rc != 2 )) || { echo "FAIL: core family $_cf_fam missing from _tx_family_binary_matches_backup"; failures=$((failures + 1)); }
        else
            _cf_body=$(_corefam_body _tx_family_binary_matches_backup)
            grep -Eq "^[[:space:]]*${_cf_fam}\)" <<< "$_cf_body" || { echo "FAIL: core family $_cf_fam missing from _tx_family_binary_matches_backup"; failures=$((failures + 1)); }
        fi
    done
    # BusyBox tar rejects GNU --owner/--group; prefer GNU flags, else python, else plain tar.
    # Third arg force_root=1 rewrites members to uid/gid 0 (good/bad fixtures). Default preserves
    # on-disk ownership (needed for ACME runtime-owned backup acceptance tests).
    selftest_pack_tar_gz() {
        local src_dir="$1" out="$2" force_root="${3:-0}"
        if tar --help 2>&1 | grep -Fq -- '--owner='; then
            if [[ "$force_root" == '1' ]]; then
                tar -C "$src_dir" --owner=0 --group=0 --numeric-owner -czf "$out" root meta || return 1
            else
                tar -C "$src_dir" --numeric-owner -czf "$out" root meta || return 1
            fi
        elif selftest_has python3; then
            python3 -I - "$src_dir" "$out" "$force_root" <<'PY_SELFTEST_TAR' || return 1
import os, sys, tarfile
src, out, force_root = sys.argv[1], sys.argv[2], sys.argv[3]
with tarfile.open(out, 'w:gz') as tf:
    for name in ('root', 'meta'):
        path = os.path.join(src, name)
        def filt(m, force=force_root):
            if force == '1':
                m.uid = 0
                m.gid = 0
                m.uname = 'root'
                m.gname = 'root'
            return m
        tf.add(path, arcname=name, filter=filt)
PY_SELFTEST_TAR
        else
            tar -C "$src_dir" -czf "$out" root meta || return 1
        fi
    }

    assert_ok valid_port 1
    assert_ok valid_port 65535
    assert_ok valid_port 00065535
    assert_bad valid_port 0
    assert_bad valid_port 000000
    assert_bad valid_port 65536
    assert_bad valid_port 08x
    assert_bad valid_port 999999999999999999999999999999999999
    assert_ok valid_positive_int 999999999999999999
    assert_bad valid_positive_int 1000000000000000000
    if selftest_has openssl; then
        _rand4096=$(rand_alnum 4096 2>/dev/null) || { echo 'FAIL: rand_alnum maximum length'; failures=$((failures + 1)); }
        [[ ${#_rand4096} -eq 4096 && "$_rand4096" =~ ^[A-Za-z0-9]+$ ]] || { echo 'FAIL: rand_alnum maximum-length output'; failures=$((failures + 1)); }
    else
        selftest_note 'rand_alnum maximum-length test skipped (openssl missing)'
    fi
    assert_ok valid_traffic_limit_gb 8589934591
    assert_bad valid_traffic_limit_gb 8589934592
    assert_bad valid_traffic_limit_gb 999999999999999999
    assert_ok valid_hy2_bandwidth_mbps 8589934591
    assert_bad valid_hy2_bandwidth_mbps 8589934592
    assert_bad valid_hy2_bandwidth_mbps 1000000000000000000
    assert_ok valid_backup_retention_count 0
    assert_ok valid_backup_retention_count 1000
    assert_bad valid_backup_retention_count -1
    assert_bad valid_backup_retention_count abc
    assert_bad valid_backup_retention_count 1001
    assert_bad valid_single_line_secret $'secret\tvalue'
    assert_bad valid_single_line_secret $'secret\nvalue'
    assert_ok valid_single_line_secret 'normal-secret'
    assert_ok valid_interface_name abcdefghijklmno
    assert_bad valid_interface_name abcdefghijklmnop
    assert_ok valid_port_range 20000:25000
    assert_ok valid_port_range 20000-25000
    assert_bad valid_port_range 25000:20000
    assert_ok valid_canonical_port 443
    assert_bad valid_canonical_port 000443
    assert_ok valid_canonical_port_range 20000-25000
    assert_bad valid_canonical_port_range 020000-025000
    assert_ok valid_domain example.com
    assert_bad valid_domain -bad.example.com
    [[ "$(sni_raw_score 0.055769 0.064025 0.064121 -340)" == '-266' ]] || { echo 'FAIL: SNI raw scoring must preserve negative values'; failures=$((failures + 1)); }
    [[ "$(sni_adjust_score -266 -1500)" == '-1766' ]] || { echo 'FAIL: SNI adjusted scoring must preserve signed values'; failures=$((failures + 1)); }
    if ! (
        command() {
            if [[ "${1:-}" == '-v' && "${2:-}" == 'python3' ]]; then return 1; fi
            builtin command "$@"
        }
        _fallback_notice='[ABOX REDACTED DOCUMENT OMITTED: python3 is unavailable; diagnostic redaction cannot be verified. This document was suppressed in full and no original content is included.]'
        _fallback_out=$(printf '%s\n' '{"message":"Authorization: Bearer <redacted>", "api_key":"fallback-api-secret", "safe":"visible"}' | redact_secrets_stream 2>/dev/null); _fallback_rc=$?
        [[ "$_fallback_rc" == 2 && "$_fallback_out" == "$_fallback_notice" && "$_fallback_out" != *fallback-api-secret* && "$_fallback_out" != *visible* ]]
    ); then echo 'FAIL: no-Python diagnostic document suppression'; failures=$((failures + 1)); fi
    # R19 (Scheme A): no-Python diagnostic documents are suppressed whole.
    # The cases below keep every historical input and case ID, but the
    # expectation is now uniform: with python3 hidden,
    # redact_secrets_stream returns rc=2 and writes exactly the fixed
    # OMITTED notice (one line + LF); no input byte survives. The old
    # sed-only rules are deleted, not bypassed. _fb_expect_omitted checks
    # rc=2 plus byte-exact notice output via a file (command substitution
    # strips trailing newlines and cannot pin empty-input / NUL bytes).
    # Boundary cases (1 MiB, canary, NUL, /dev/full, stub tripwires) and
    # negative mutations (rc 2->0, one prefix byte, passthrough) live in
    # the same block; write_redacted_file / SIGPIPE / failing-python3
    # integration checks follow it. Python-path assertions below are
    # untouched.
    _fb_bad=$( (
        command() {
            if [[ "${1:-}" == '-v' && "${2:-}" == 'python3' ]]; then return 1; fi
            builtin command "$@"
        }
        _fb_notice='[ABOX REDACTED DOCUMENT OMITTED: python3 is unavailable; diagnostic redaction cannot be verified. This document was suppressed in full and no original content is included.]'
        _fb_expect_omitted() {
            local label="$1" input="$2" rc
            printf '%s' "$input" | redact_secrets_stream > "$tmp/fb-out" 2>/dev/null; rc=$?
            if [[ $rc != 2 ]] || ! {
                if command -v cmp >/dev/null 2>&1; then
                    printf '%s\n' "$_fb_notice" | cmp -s - "$tmp/fb-out"
                else
                    (
                        set -o pipefail
                        _r20_expect_hex=$(printf '%s\n' "$_fb_notice" | LC_ALL=C od -An -v -tx1) || exit 2
                        _r20_actual_hex=$(LC_ALL=C od -An -v -tx1 < "$tmp/fb-out") || exit 2
                        [[ "$_r20_actual_hex" == "$_r20_expect_hex" ]]
                    )
                fi
            }; then printf 'FAIL-SED %s\n' "$label"; fi
        }
        _fb_expect_omitted $'r01-env-quote' $'UUID=ab"cd-01\n'
        _fb_expect_omitted $'r03-mid-sq' $'xx Authorization: \'bare-secret-03\', tail\n'
        _fb_expect_omitted $'r04-mid-sq-cookie' $'xx Cookie: \'sid=cookie-secret-04\', tail\n'
        _fb_expect_omitted $'r05-line-auth-dq' $'Authorization: "Bearer token-05"\n'
        _fb_expect_omitted $'r06-line-cookie-space' $'Cookie: "sid=cookie-06"\n'
        _fb_expect_omitted $'r06-line-cookie-nospace' $'Cookie:"sid=cookie-06"\n'
        _fb_expect_omitted $'r08-dq-comma' $'{"token": "a,b", "safe":"visible"}\n'
        _fb_expect_omitted $'r09-sq-tail' $'\'token\': \'sq-head,sq-tail-secret\' visible\n'
        _fb_expect_omitted $'r10-nested-dq' $'id: "id: \'inner" tail \' visible\n'
        _fb_expect_omitted $'r11-nested-comment-dq' $'xx id: /* id: "comment-secret" */ "outer-secret" visible\n'
        _fb_expect_omitted $'r12-nested-sq' $'id: \'id: /* note */ "inner\' tail " visible\n'
        _fb_expect_omitted $'r13-nested-comment-sq' $'xx id: /* id: \'comment-secret\' */ \'outer-secret\' visible\n'
        _fb_expect_omitted $'r14-line-id-gap-dq' $'id: /* note */ "dq-secret-14" visible\n'
        _fb_expect_omitted $'r15-mid-id-gap-dq' $'xx "id": /* note */ "dq-secret-15" visible\n'
        _fb_expect_omitted $'r16-line-id-gap-sq' $'id: /* note */ \'sq-secret-16\' visible\n'
        _fb_expect_omitted $'r17-mid-id-gap-sq' $'xx \'id\': /* note */ \'sq-secret-17\' visible\n'
        _fb_expect_omitted $'r19-nested-id-gap-bare' $'id: abc-id:/* note */ 456-secret visible\n'
        _fb_expect_omitted $'r20-line-id-gap-bare' $'id: /* note */ 123abc-20 visible\n'
        _fb_expect_omitted $'r21-mid-id-gap-bare' $'xx "id": /* note */ 123abc-21 visible\n'
        _fb_expect_omitted $'r23-nested-num' $'xx id: /* id: 123-secret */ 456-secret visible\n'
        _fb_expect_omitted $'r25-nested-bare' $'xx id: /* id: 123abc */ outerabc visible\n'
        _fb_expect_omitted $'r26-unquoted' $'token: unquoted-secret-26 visible\n'
        _fb_expect_omitted $'r27-unterm-dq' $'token: "unterm-secret-27\n'
        _fb_expect_omitted $'r28-link' $'see vless://link-secret-28@example.test visible\n'
        _fb_expect_omitted $'r29-userinfo' $'see https://user:pw-secret-29@example.test/path visible\n'
        _fb_expect_omitted $'r08-api-key' $'{"api_key": "head,api-tail-secret", "safe":"visible"}\n'
        _fb_expect_omitted $'r08-cert-key' $'{"HY2_CERT_PUBKEY_SHA256_B64": "head,cert-tail-secret", "safe":"visible"}\n'
        _fb_expect_omitted $'r05-proxy-basic' $'Proxy-Authorization: "Basic proxy-secret"\n'
        _fb_expect_omitted $'r06-set-cookie-nospace' $'Set-Cookie:"sid=setcookie-06"\n'
        _fb_expect_omitted $'r01-ss-pass-env' $'SS_PASS=ab"env-tail-secret\n'
        _fb_expect_omitted $'r28-hy2-link' $'see hy2://link-tail-secret@example.test visible\n'
        _fb_expect_omitted $'d2-pem' $'-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n'
        _fb_expect_omitted $'d2-blockscalar' $'token: |\n  scalar-secret\n'
        _fb_expect_omitted $'d2-blockscalar-folded' $'token: >-\n  scalar-tail-secret\n'
        _fb_expect_omitted $'d2-userpass' $'userpass:\n  alice: pass-secret\n'
        _fb_expect_omitted $'d2-array' $'token: ["aaa", "bbb"]\n'
        _fb_expect_omitted $'d2-array-cert-key' $'HY2_CERT_SHA256_FP: ["cert-array-secret"]\n'
        _fb_expect_omitted $'d2-id-gap-eol-comment' $'id: /* note */\n"dq-secret"\n'
        _fb_expect_omitted $'d2-id-gap-slash' $'id: // note\n"dq-secret"\n'
        _fb_expect_omitted $'d2-id-gap-key-sep' $'id /* note */ : "dq-secret"\n'
        _fb_expect_omitted $'d2-id-gap-unterm-block' $'id: /* open\n"id-gap-tail-secret"\n'
        _fb_expect_omitted $'d2-id-gap-slash-key-sep' $'id // note\n"id-gap-tail-secret"\n'
        _fb_expect_omitted $'d2-nonid-gap-key-sep' $'token /* note */ : "gap-secret"\n'
        _fb_expect_omitted $'d2-nonid-gap-after-sep' $'token: /* note */\n"gap-secret"\n'
        _fb_expect_omitted $'d2-nonid-gap-after-sep-slash' $'token: // note\n"gap-secret"\n'
        _fb_expect_omitted $'d2-nonid-gap-slash-key-sep' $'token // note : "gap-tail-secret"\n'
        _fb_expect_omitted $'d2-nonid-gap-cert-key' $'HY2_CERT_PUBKEY_SHA256_B64 /* note */ : "cert-gap-secret"\n'
        _fb_expect_omitted $'d2-nonid-gap-env-eq' $'SS_PASS /* note */ = "env-gap-secret"\n'
        _fb_expect_omitted $'d2-nonid-gap-crlf' $'token: /* note */\r\n"gap-tail-secret"\r\n'
        _fb_expect_omitted $'d2-auth-gap-key-sep' $'Authorization /* note */ : Bearer auth-gap-secret\n'
        _fb_expect_omitted $'d2-auth-gap-slash' $'Authorization: // note\nBearer auth-gap-secret\n'
        _fb_expect_omitted $'d2-auth-gap-proxy-basic' $'Proxy-Authorization // note : Basic proxy-gap-secret\n'
        _fb_expect_omitted $'d2-cookie-gap-key-sep' $'Cookie /* note */ : sid=x\n'
        _fb_expect_omitted $'d2neg-url-value' $'token: "https://example.test"\n'
        _fb_expect_omitted $'d2neg-trailing-comment' $'token: "x" // note\n'
        _fb_expect_omitted $'d2neg-id-trailing-comment' $'id: "x" // note\n'
        _fb_expect_omitted $'d2neg-id-sameline-gap' $'id: /* note */ "dq-secret"\n'
        _fb_expect_omitted $'d2neg-plain' $'name: "visible"\n'
        _fb_expect_omitted $'keep-id-int' $'id: 123\n'
        _fb_expect_omitted $'keep-id-negint' $'id: -123\n'
        _fb_expect_omitted $'keep-id-zero' $'id: 0\n'
        _fb_expect_omitted $'edge-empty' $''
        _fb_expect_omitted $'edge-no-trailing-lf' $'token: "notrail-secret"'
        _fb_expect_omitted $'edge-only-lf' $'\n'
        _fb_expect_omitted $'edge-crlf' $'token: "crlf-secret"\r\n'
        _fb_expect_omitted $'edge-multiline' $'safe one\nsafe two\n'
        _fb_expect_omitted $'edge-safe-then-d2' $'name: "visible"\ntoken: /* note */\n"gap-secret"\n'
        _fb_expect_omitted $'edge-d2-then-safe' $'token: /* note */\n"gap-secret"\nname: "visible"\n'
        # R19 boundary cases (Scheme A): size, canary, NUL, write failure.
        _fb_big_start=$( { printf '%s' 'token: "big-secret-start" '; head -c 1048570 /dev/zero | tr '\0' 'x'; } )
        _fb_expect_omitted $'big-1m-secret-start' "$_fb_big_start"
        _fb_big_end=$( { head -c 1048570 /dev/zero | tr '\0' 'x'; printf '%s' ' token: "big-secret-end"'; } )
        _fb_expect_omitted $'big-1m-secret-end' "$_fb_big_end"
        _fb_expect_omitted $'canary-random' "canary-$RANDOM-$RANDOM-no-python-marker"
        _fb_expect_omitted $'plain-visible' $'normal: visible\n'
        _fb_expect_omitted $'empty' $''
        # NUL bytes cannot travel in a shell variable: direct byte check.
        printf 'token: "nul-secret"\0tail' | redact_secrets_stream > "$tmp/fb-out" 2>/dev/null
        if [[ $? != 2 ]] || ! {
            if command -v cmp >/dev/null 2>&1; then
                printf '%s\n' "$_fb_notice" | cmp -s - "$tmp/fb-out"
            else
                (
                    set -o pipefail
                    _r20_expect_hex=$(printf '%s\n' "$_fb_notice" | LC_ALL=C od -An -v -tx1) || exit 2
                    _r20_actual_hex=$(LC_ALL=C od -An -v -tx1 < "$tmp/fb-out") || exit 2
                    [[ "$_r20_actual_hex" == "$_r20_expect_hex" ]]
                )
            fi
        }; then printf 'FAIL-SED nul-bytes\n'; fi
        # Notice write failure must be rc=1, never masked as 2.
        if [[ -c /dev/full ]]; then
            printf 'token: "x"' | redact_secrets_stream > /dev/full 2>/dev/null
            [[ $? == 1 ]] || printf 'FAIL-SED notice-write-fail\n'
        else
            printf 'FAIL-SED no-dev-full\n'
        fi
        # No-Python path must never invoke sed/grep/cat (stub tripwires).
        sed() { : > "$tmp/sed-called"; return 1; }
        grep() { : > "$tmp/grep-called"; return 1; }
        cat() { : > "$tmp/cat-called"; return 1; }
        _fb_expect_omitted $'no-sed-grep-cat' $'token: "stub-secret"\n'
        [[ ! -e "$tmp/sed-called" && ! -e "$tmp/grep-called" && ! -e "$tmp/cat-called" ]] || printf 'FAIL-SED stub-called\n'
        unset -f sed grep cat
        # Negative mutations: the helper must catch each broken behaviour.
        _fb_neg() {
            local label="$1" got
            got=$(_fb_expect_omitted "$label" $'token: "neg-secret"\n' 2>/dev/null)
            [[ "$got" == FAIL-SED* ]] || printf 'FAIL-SED neg-%s-not-caught\n' "$label"
        }
        redact_secrets_stream() { printf '%s\n' "$_fb_notice"; return 0; }
        _fb_neg $'neg-rc0'
        redact_secrets_stream() { printf 'x%s\n' "$_fb_notice"; return 2; }
        _fb_neg $'neg-prefix-byte'
        redact_secrets_stream() { cat; return 0; }
        _fb_neg $'neg-passthrough'
    ) )
    if [[ -n "$_fb_bad" ]]; then printf '%s\n' "$_fb_bad"; failures=$((failures + $(printf '%s\n' "$_fb_bad" | grep -c '^FAIL-SED'))); fi
    # R19 integration: write_redacted_file() status sequence must not
    # carry state across calls (redacted -> omitted -> failed).
    if ! (
        printf '%s\n' '{"token": "integ-secret", "safe": "visible"}' > "$tmp/integ-redacted-src" &&
        write_redacted_file "$tmp/integ-redacted-src" "$tmp/integ-redacted-dst" &&
        [[ "$WRITE_REDACTED_FILE_STATUS" == 'redacted' ]] &&
        printf '%s\n' '{"token": "integ-secret2"}' > "$tmp/integ-omitted-src" &&
        command() {
            if [[ "${1:-}" == '-v' && "${2:-}" == 'python3' ]]; then return 1; fi
            builtin command "$@"
        } &&
        write_redacted_file "$tmp/integ-omitted-src" "$tmp/integ-omitted-dst" &&
        [[ "$WRITE_REDACTED_FILE_STATUS" == 'omitted' ]] &&
        grep -q 'python3 is unavailable' "$tmp/integ-omitted-dst" &&
        ! grep -q 'integ-secret2' "$tmp/integ-omitted-dst" &&
        printf 'x' > "$tmp/integ-blocker" &&
        ! write_redacted_file "$tmp/integ-omitted-src" "$tmp/integ-blocker/dst" 2>/dev/null &&
        [[ "$WRITE_REDACTED_FILE_STATUS" == 'failed' ]] &&
        [[ ! -e "$tmp/integ-blocker/dst" ]] &&
        unset -f command &&
        [[ "$WRITE_REDACTED_FILE_STATUS" == 'failed' ]]
    ); then echo 'FAIL: write_redacted_file omitted status sequence'; failures=$((failures + 1)); fi
    # R19 integration: a producer dying with SIGPIPE (reader closed
    # without reading) must not break the omitted path: rc=2, notice
    # only, no retry of the original.
    if ! (
        command() {
            if [[ "${1:-}" == '-v' && "${2:-}" == 'python3' ]]; then return 1; fi
            builtin command "$@"
        }
        seq 1 100000 2>/dev/null | redact_secrets_stream > "$tmp/sigpipe-out" 2>/dev/null
        _sp_rcs=("${PIPESTATUS[@]}")
        [[ "${_sp_rcs[1]:-1}" == 2 && "${_sp_rcs[0]:-1}" == 141 ]] &&
        {
            if command -v cmp >/dev/null 2>&1; then
                printf '%s\n' '[ABOX REDACTED DOCUMENT OMITTED: python3 is unavailable; diagnostic redaction cannot be verified. This document was suppressed in full and no original content is included.]' | cmp -s - "$tmp/sigpipe-out"
            else
                (
                    set -o pipefail
                    _r20_expect_hex=$(printf '%s\n' '[ABOX REDACTED DOCUMENT OMITTED: python3 is unavailable; diagnostic redaction cannot be verified. This document was suppressed in full and no original content is included.]' | LC_ALL=C od -An -v -tx1) || exit 2
                    _r20_actual_hex=$(LC_ALL=C od -An -v -tx1 < "$tmp/sigpipe-out") || exit 2
                    [[ "$_r20_actual_hex" == "$_r20_expect_hex" ]]
                )
            fi
        } &&
        unset -f command
    ); then echo 'FAIL: SIGPIPE producer must not break omitted path'; failures=$((failures + 1)); fi
    # R19 integration: python3 present but failing to start must fail
    # closed (rc=1, no output) -- never sed, never a verbatim copy.
    if ! (
        python3() { return 1; }
        _pyfail_out=$(printf '%s\n' '{"token": "pyfail-secret"}' | redact_secrets_stream 2>/dev/null); _pyfail_rc=$?
        [[ "$_pyfail_rc" == 1 && -z "$_pyfail_out" ]]
    ); then echo 'FAIL: failing python3 must fail closed without sed or copy'; failures=$((failures + 1)); fi
    if ! (
        get_public_ip() { printf '1.1.1.9\n'; }
        asn_lookup_ip() {
            case "${1:-}" in
                1.1.1.9) printf 'asn=AS13335\tcountry=US\torg=Test VPS' ;;
                1.1.1.1) printf 'asn=AS13335\tcountry=US\torg=Test target' ;;
                *) printf 'asn=unknown\tcountry=unknown\torg=unknown' ;;
            esac
        }
        sni_openssl_check() { printf '%s\n' "${3:-EMPTY}" >> "$tmp/sni-openssl-ip-capture"; printf 'tls13=1\talpn=h2\tsan=1'; }
        msg() { :; }
        printf '%s\n' $'00001000\texample.org\tapp=0.04s\tttfb=0.1s\ttotal=0.11s\thttp=2\tcode=200\tip=1.1.1.1' > "$tmp/sni-stage1-valid.tsv"
        sni_verify_raw_report "$tmp/sni-stage1-valid.tsv" "$tmp/sni-stage2-valid.tsv" 1 2 >/dev/null 2>&1
        [[ "$(cat "$tmp/sni-openssl-ip-capture")" == '1.1.1.1' ]] &&
        grep -Fq 'tls13=1' "$tmp/sni-stage2-valid.tsv" &&
        printf '%s\n' $'00001000\texample.org\tapp=0.04s\tttfb=0.1s\ttotal=0.11s\thttp=2\tcode=200\tip=127.0.0.1' > "$tmp/sni-stage1-private.tsv" &&
        rm -f -- "$tmp/sni-openssl-ip-capture" &&
        sni_verify_raw_report "$tmp/sni-stage1-private.tsv" "$tmp/sni-stage2-private.tsv" 1 2 >/dev/null 2>&1 &&
        [[ ! -e "$tmp/sni-openssl-ip-capture" ]] &&
        grep -Fq 'tls13=0' "$tmp/sni-stage2-private.tsv"
    ); then echo 'FAIL: SNI stage-2 must pin to validated IP and reject non-public IP'; failures=$((failures + 1)); fi
    assert_ok valid_url_https https://example.com/path
    assert_ok valid_url_https https://example.com:443/path
    assert_bad valid_url_https http://example.com/
    assert_bad valid_url_https 'https://bad example.com/'
    [[ "$(normalize_https_url_input www.microsoft.com)" == 'https://www.microsoft.com/' ]] || { echo 'FAIL: normalize HTTPS URL'; failures=$((failures + 1)); }
    [[ "$(normalize_https_url_input https://www.microsoft.com)" == 'https://www.microsoft.com/' ]] || { echo 'FAIL: normalize HTTPS URL trailing slash'; failures=$((failures + 1)); }
    [[ "$(build_ss2022_uri 203.0.113.10 2053 'abc+/=')" == 'ss://2022-blake3-aes-128-gcm:abc%2B%2F%3D@203.0.113.10:2053#SS' ]] || { echo 'FAIL: SS-2022 SIP002/SIP022 URI percent encoding'; failures=$((failures + 1)); }
    # i18n parity guard: every tr_msg key needs all six language arms.
    # U234: an empty enumeration must fail, not silently pass.
    # Negative samples below prove the guard catches all six failure
    # classes (empty enum, missing arm, duplicate arm, bad pattern,
    # missing-plus-duplicate cancellation, unreadable source) instead
    # of only passing on clean input.
    _i18n_rc=0
    check_i18n_parity_file "$0" || _i18n_rc=$?
    failures=$((failures + _i18n_rc))
    _i18n_syn=$(mktemp -d /tmp/A-Box-i18n-neg.XXXXXX) || { echo 'FAIL: i18n negative sample setup'; failures=$((failures + 1)); }
    if [[ -n "$_i18n_syn" && -d "$_i18n_syn" ]]; then
        # R64-01: a failed sample write must not pass vacuously (the
        # loop below only counts a failure when the checker returns 0,
        # so an empty/missing file -- checker returns 1 -- would be
        # misread as "correctly caught"). Track write failures and
        # verify the files afterwards: a mid-stream printf failure
        # inside a { for ...; } group can be masked by the last
        # printf, so the rc alone is not sufficient evidence.
        local _i18n_gen_failed=0
        : > "$_i18n_syn/empty.txt" || _i18n_gen_failed=1
        printf '%s\n' "_TR_MSG['zh:synkey']='x'" "_TR_MSG['en:synkey']='x'" "_TR_MSG['ru:synkey']='x'" "_TR_MSG['fa:synkey']='x'" "_TR_MSG['zh-tw:synkey']='x'" > "$_i18n_syn/missing.txt" || _i18n_gen_failed=1
        { for _l in zh en ru fa zh-tw ja; do printf "_TR_MSG['%s:synkey']='x'\n" "$_l"; done; printf "_TR_MSG['zh:synkey']='x'\n"; } > "$_i18n_syn/dup.txt" || _i18n_gen_failed=1
        { for _l in en ru fa zh-tw ja; do printf "_TR_MSG['%s:synkey']='x'\n" "$_l"; done; printf "_TR_MSG['zh:synkey'] 'x'\n"; } > "$_i18n_syn/badpat.txt" || _i18n_gen_failed=1
        # S167: cancellation sample: zh twice, ja missing, total still
        # 6 -- the old total-count guard passed this; per-language
        # counting must fail it (on ja with 0 arms and zh with 2).
        { for _l in zh en ru fa zh-tw; do printf "_TR_MSG['%s:synkey']='x'\n" "$_l"; done; printf "_TR_MSG['zh:synkey']='x'\n"; } > "$_i18n_syn/cancel.txt" || _i18n_gen_failed=1
        for _s in missing dup badpat cancel; do [[ -s "$_i18n_syn/$_s.txt" ]] || _i18n_gen_failed=1; done
        [[ -e "$_i18n_syn/empty.txt" ]] || _i18n_gen_failed=1
        if (( _i18n_gen_failed == 1 )); then
            echo 'FAIL: i18n negative sample generation failed'
            failures=$((failures + 1))
        else
            for _s in empty missing dup badpat cancel; do
                check_i18n_parity_file "$_i18n_syn/$_s.txt" >/dev/null 2>&1 && { echo "FAIL: i18n negative sample $_s not caught"; failures=$((failures + 1)); }
            done
        fi
        check_i18n_parity_file "$_i18n_syn/nofile.txt" >/dev/null 2>&1 && { echo 'FAIL: i18n negative sample nofile not caught'; failures=$((failures + 1)); }
        # O6-02: call-side negative sample -- a file whose table is
        # complete but whose code calls a key with no arms must fail
        # the guard; a file that also uses a valid key must pass.
        # The dangling key is built dynamically so the guard scan of
        # $0 never sees a literal "tr_msg <dangling-key>" here.
        local _o6_dangle_key='nosuch_key_xyz'
        { for _l in zh en ru fa zh-tw ja; do printf "_TR_MSG['%s:synkey']='x'\n" "$_l"; done; printf '    msg "$(tr_msg %s)"\n' "$_o6_dangle_key"; } > "$_i18n_syn/dangle.txt" || _i18n_gen_failed=1
        { for _l in zh en ru fa zh-tw ja; do printf "_TR_MSG['%s:synkey']='x'\n" "$_l"; done; printf '    msg "$(tr_msg %s)"\n' 'synkey'; } > "$_i18n_syn/validuse.txt" || _i18n_gen_failed=1
        [[ -s "$_i18n_syn/dangle.txt" && -s "$_i18n_syn/validuse.txt" ]] || { echo 'FAIL: O6-02 i18n call-side sample generation failed'; failures=$((failures + 1)); }
        check_i18n_parity_file "$_i18n_syn/dangle.txt" >/dev/null 2>&1 && { echo 'FAIL: O6-02 i18n guard must catch a dangling tr_msg key usage'; failures=$((failures + 1)); }
        check_i18n_parity_file "$_i18n_syn/validuse.txt" >/dev/null 2>&1 || { echo 'FAIL: O6-02 i18n guard must pass a file whose tr_msg key is in the table'; failures=$((failures + 1)); }
        # O6-02: tr_msg must warn on stderr for an unknown key while
        # still returning the raw key (callers are unchanged).
        local _o6_warn_file="$tmp/o6-trmsg-warn.txt"
        [[ "$(tr_msg "$_o6_dangle_key" 2>"$_o6_warn_file")" == "$_o6_dangle_key" ]] || { echo 'FAIL: O6-02 tr_msg must still return an unknown key verbatim'; failures=$((failures + 1)); }
        grep -Fq "unknown key '$_o6_dangle_key'" "$_o6_warn_file" || { echo 'FAIL: O6-02 tr_msg must warn on stderr for an unknown key'; failures=$((failures + 1)); }
        : > "$_o6_warn_file"
        local _o6_known_out=''
        _o6_known_out=$(tr_msg main_command 2>"$_o6_warn_file")
        [[ -n "$_o6_known_out" && "$_o6_known_out" != 'main_command' ]] || { echo 'FAIL: O6-02 tr_msg must translate a known key'; failures=$((failures + 1)); }
        [[ ! -s "$_o6_warn_file" ]] || { echo 'FAIL: O6-02 tr_msg must stay silent for a known key'; failures=$((failures + 1)); }
        unset _o6_dangle_key _o6_warn_file _o6_known_out
        rm -rf -- "$_i18n_syn"
    fi
    unset _i18n_syn

    selftest_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" 2>/dev/null && pwd -P) || selftest_script_dir=''
    if [[ -n "${ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE:-}" && -f "$ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE" && ! -L "$ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE" ]]; then
        selftest_sni_seed="$ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE"
    elif [[ -n "$selftest_script_dir" && -f "$selftest_script_dir/data/sni-candidates.txt" && ! -L "$selftest_script_dir/data/sni-candidates.txt" ]]; then
        selftest_sni_seed="$selftest_script_dir/data/sni-candidates.txt"
    elif [[ -f "$ABOX_DIR/A-Box-sni-candidates.txt" && ! -L "$ABOX_DIR/A-Box-sni-candidates.txt" ]]; then
        selftest_sni_seed="$ABOX_DIR/A-Box-sni-candidates.txt"
    fi
    grep -Fq 'ABOX_SNI_HARD_MAX=16384' "$source_body_file" || { echo 'FAIL: SNI hard ceiling missing'; failures=$((failures + 1)); }
    ! sed -n '/^write_sni_candidate_library() {$/,/^sni_domain_penalty() {$/p' "$0" | grep -Fq 'cat > "$raw" <<' || { echo 'FAIL: SNI candidates must live outside install.sh'; failures=$((failures + 1)); }
    grep -Fq 'data/sni-candidates.txt' "$source_body_file" || { echo 'FAIL: SNI database URL/path missing'; failures=$((failures + 1)); }
    grep -Fq 'sni_store_candidate_cache' "$source_body_file" || { echo 'FAIL: SNI cache synchronization helper missing'; failures=$((failures + 1)); }
    grep -Fq 'remove_sni_candidate_cache' "$source_body_file" || { echo 'FAIL: SNI cache uninstall cleanup helper missing'; failures=$((failures + 1)); }
    grep -Fq 'sni_normalize_candidate_file() {' "$source_body_file" || { echo 'FAIL: SNI database validator missing'; failures=$((failures + 1)); }
    assert_ok sni_san_matches_domain api.example.org $'X509v3 Subject Alternative Name:\n DNS:api.example.org, DNS:*.other.example'
    assert_ok sni_san_matches_domain api.example.org $'X509v3 Subject Alternative Name:\n DNS:*.example.org'
    assert_bad sni_san_matches_domain deep.api.example.org $'X509v3 Subject Alternative Name:\n DNS:*.example.org'
    assert_bad sni_san_matches_domain api.example.org $'X509v3 Subject Alternative Name:\n DNS:apiXexampleXorg'
    if [[ -z "$selftest_sni_seed" ]]; then
        # B-leg cleanup (2026-11-26): a standalone install.sh has no
        # adjacent data/sni-candidates.txt and no validated cache, so
        # this integration test used to skip on every single-file run
        # (including S1 sudo runs). Generate a self-contained synthetic
        # seed in $tmp instead: 2 real apexes (variant generation must
        # yield www.apache.org / www.confluent.io) + 2500 synthetic
        # candidateNNNN.example.org rows. The assertions below run
        # unchanged with the same thresholds (>= 2500 rows, mini == full,
        # blocked-domain scan), exercising load / normalize / variant /
        # filter end to end with no network and no real host data. A real
        # adjacent database/cache still wins when present (see above).
        if {
            printf '%s\n' '# synthetic SNI seed (self-test fixture only; no network, no real host data)'
            printf '%s\n' 'apache.org' 'confluent.io'
            for ((i = 1; i <= 2500; i++)); do printf 'candidate%04d.example.org\n' "$i"; done
        } > "$tmp/sni-synthetic-seed.txt"; then
            if sni_normalize_candidate_file "$tmp/sni-synthetic-seed.txt" "$tmp/sni-synthetic-normalized.txt"; then
                selftest_sni_seed="$tmp/sni-synthetic-seed.txt"
                echo 'SELF_TEST_NOTE: SNI candidate integration test using self-contained synthetic seed (no adjacent database/cache; no network)' >&2
            else
                echo 'FAIL: synthetic SNI seed failed validation'; failures=$((failures + 1))
            fi
        else
            echo 'FAIL: synthetic SNI seed generation failed'; failures=$((failures + 1))
        fi
    fi
    if [[ -n "$selftest_sni_seed" ]]; then
        ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$selftest_sni_seed" ABOX_SNI_FULL_MAX=0 write_sni_candidate_library full "$tmp/sni-full.txt"
        sni_count=$(wc -l < "$tmp/sni-full.txt" | tr -d ' ')
        [[ "$sni_count" =~ ^[0-9]+$ && "$sni_count" -ge 2500 ]] || { echo "FAIL: SNI library size < 2500 ($sni_count)"; failures=$((failures + 1)); }
        grep -qx 'www.confluent.io' "$tmp/sni-full.txt" || { echo 'FAIL: SNI library missing www.confluent.io'; failures=$((failures + 1)); }
        grep -qx 'www.apache.org' "$tmp/sni-full.txt" || { echo 'FAIL: SNI library missing www.apache.org'; failures=$((failures + 1)); }
        if [[ "$selftest_sni_seed" == */data/sni-candidates.txt ]]; then
            grep -qx 'www.jetbrains.com' "$tmp/sni-full.txt" || { echo 'FAIL: SNI library missing www.jetbrains.com'; failures=$((failures + 1)); }
            grep -qx 'www.ti.com' "$tmp/sni-full.txt" || { echo 'FAIL: SNI library missing www.ti.com'; failures=$((failures + 1)); }
            grep -qx 'slack.com' "$tmp/sni-full.txt" || { echo 'FAIL: SNI library missing slack.com'; failures=$((failures + 1)); }
            ! grep -Eq '(^|\.)(microsoft|bing)\.com$' "$tmp/sni-full.txt" || { echo 'FAIL: SNI library must not contain microsoft/bing'; failures=$((failures + 1)); }
            ! grep -Eq '^(api|status|cdn|assets|static|img|images|auth|login|mail|smtp|metrics|telemetry|edge|mobile|support|help|download|downloads|registry|acme-v02)\.' "$tmp/sni-full.txt" || { echo 'FAIL: SNI library must not manufacture infrastructure prefixes'; failures=$((failures + 1)); }
            ! grep -qx 'ftp.osuosl.org' "$tmp/sni-full.txt" || { echo 'FAIL: SNI library must not contain TLS1.2-only ftp.osuosl.org'; failures=$((failures + 1)); }
            # Freshness is a warning, never a failure.
            sni_seed_freshness_warning "$selftest_sni_seed" || true
        fi
        if grep -Eiq '(^|\.)(google|gstatic|googleapis|googleusercontent|youtube|facebook|instagram|twitter|x|tiktok|telegram|whatsapp|wikipedia|wikimedia|openai|anthropic|huggingface|torproject|apple|icloud|nist|cisa|github)\.' "$tmp/sni-full.txt"; then
            echo 'FAIL: SNI library contains high-risk blocked/sanction-sensitive domains'
            failures=$((failures + 1))
        fi
        printf '%s\n' '# malformed candidate fixture' 'valid.example.org' 'bad host.example.org' > "$tmp/sni-invalid-source.txt"
        if sni_normalize_candidate_file "$tmp/sni-invalid-source.txt" "$tmp/sni-invalid-normalized.txt"; then
            echo 'FAIL: SNI database validator accepted an invalid hostname'; failures=$((failures + 1))
        fi
        ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$selftest_sni_seed" ABOX_SNI_MINI_MAX=0 write_sni_candidate_library mini "$tmp/sni-mini.txt"
        mini_count=$(wc -l < "$tmp/sni-mini.txt" | tr -d ' ')
        [[ "$mini_count" =~ ^[0-9]+$ && "$mini_count" -eq "$sni_count" ]] || { echo "FAIL: SNI mini library does not match full library ($mini_count vs $sni_count)"; failures=$((failures + 1)); }
    fi
    declare -f asn_lookup_ip >/dev/null || { echo 'FAIL: ASN lookup function missing'; failures=$((failures + 1)); }
    declare -f sni_org_cdn_penalty >/dev/null || { echo 'FAIL: ASN/CDN scoring function missing'; failures=$((failures + 1)); }
    [[ "$(tr_msg confirm_local_sni_full)" != *'远程执行第三方脚本'* ]] || { echo 'FAIL: local SNI prompt still says remote third-party'; failures=$((failures + 1)); }
    grep -Fq "en:reality_non443_warn']" "$source_body_file" || { echo 'FAIL: English non-443 SNI warning translation missing'; failures=$((failures + 1)); }
    grep -Fq "en:apple_sni_warn']" "$source_body_file" || { echo 'FAIL: English Apple/iCloud SNI warning translation missing'; failures=$((failures + 1)); }
    grep -Fq "en:reality_mlkem_notice_title']" "$source_body_file" || { echo 'FAIL: English REALITY notice reality_mlkem_notice_title translation missing'; failures=$((failures + 1)); }
    grep -Fq "en:reality_mlkem_notice_cannot']" "$source_body_file" || { echo 'FAIL: English REALITY notice reality_mlkem_notice_cannot translation missing'; failures=$((failures + 1)); }
    grep -Fq "en:reality_mlkem_notice_mihomo']" "$source_body_file" || { echo 'FAIL: English REALITY notice reality_mlkem_notice_mihomo translation missing'; failures=$((failures + 1)); }
    grep -Fq "en:reality_mlkem_notice_ok']" "$source_body_file" || { echo 'FAIL: English REALITY notice reality_mlkem_notice_ok translation missing'; failures=$((failures + 1)); }
    grep -Fq "en:reality_mlkem_notice_xhttp']" "$source_body_file" || { echo 'FAIL: English REALITY notice reality_mlkem_notice_xhttp translation missing'; failures=$((failures + 1)); }
    grep -Fq "en:reality_mlkem_notice_unverified']" "$source_body_file" || { echo 'FAIL: English REALITY notice reality_mlkem_notice_unverified translation missing'; failures=$((failures + 1)); }
    grep -Fq "en:reality_mlkem_notice_mihomo_trojan']" "$source_body_file" || { echo 'FAIL: English REALITY notice reality_mlkem_notice_mihomo_trojan translation missing'; failures=$((failures + 1)); }
    grep -Fq "en:we_old_quota']" "$source_body_file" || { echo 'FAIL: English write_env we_old_quota translation missing'; failures=$((failures + 1)); }
    declare -F sni_domain_public_dns >/dev/null 2>&1 || { echo 'FAIL: SNI public-DNS guard missing'; failures=$((failures + 1)); }
    grep -Fq '__abox_missing_pkg_for "$release" groupadd passwd shadow-utils shadow' "$source_body_file" || { echo 'FAIL: group management dependency mapping missing'; failures=$((failures + 1)); }
    grep -Fq '__abox_missing_pkg_for "$release" useradd passwd shadow-utils shadow' "$source_body_file" || { echo 'FAIL: user management dependency mapping missing'; failures=$((failures + 1)); }
    grep -Fq 'addgroup -S "$group"' "$source_body_file" || { echo 'FAIL: Alpine BusyBox addgroup fallback missing'; failures=$((failures + 1)); }
    grep -Fq 'adduser -S -D -H -s /sbin/nologin -G "$group" "$user"' "$source_body_file" || { echo 'FAIL: Alpine BusyBox adduser fallback missing'; failures=$((failures + 1)); }
    assert_ok valid_ipv4_cidr 192.0.2.1/24
    assert_bad valid_ipv4_cidr 001.002.003.004/24
    assert_bad valid_ip_address 001.002.003.004
    assert_bad valid_ipv4_cidr 999.0.2.1/24
    assert_bad valid_ipv4_cidr 192.0.2.1/999999999999999999999999999
    assert_bad valid_ipv4_cidr 192.0.2.999999999999999999999999/24
    assert_bad valid_ipv4_cidr '192.0.2.1/'
    # O1-1: zero-padded masks read as their decimal value (/00 is /0).
    assert_bad valid_ipv4_cidr 192.0.2.1/00
    assert_bad valid_ipv4_cidr 192.0.2.1/01
    assert_ok valid_ipv4_cidr 192.0.2.1/0
    assert_ok valid_ip_address 192.0.2.1
    assert_bad valid_ip_address 192.0.2.1/24
    if selftest_has python3; then
        getent() { printf '%s\n' '1.1.1.1 STREAM example.com'; }
        # N-05: resolve_domain_addresses wraps getent in `timeout`; mock timeout as passthrough.
        timeout() { shift; "$@"; }
        assert_ok sni_domain_public_dns example.com
        getent() { printf '%s\n' '10.0.0.1 STREAM example.com'; }
        assert_bad sni_domain_public_dns example.com
        getent() {
            case "${1:-}" in
                ahosts) return 2 ;;
                hosts) printf '%s\n' '1.1.1.1 example.com' ;;
                *) return 1 ;;
            esac
        }
        [[ "$(resolve_domain_addresses example.com)" == '1.1.1.1' ]] || { echo 'FAIL: DNS resolver must fall back from getent ahosts to getent hosts'; failures=$((failures + 1)); }
        unset -f getent timeout
        assert_ok valid_public_ip 1.1.1.1
        assert_bad valid_public_ip 224.0.0.1
        assert_bad valid_public_ip 239.255.255.255
        assert_bad valid_public_ip 192.88.99.1
        assert_bad valid_public_ip 64:ff9b::8.8.8.8
        assert_bad valid_public_ip ::ffff:8.8.8.8
        assert_ok valid_public_ip 2606:4700:4700::1111
        assert_bad valid_public_ip 10.0.0.1
        assert_bad valid_public_ip 192.168.1.1
        assert_bad valid_public_ip 172.16.0.1
        assert_bad valid_public_ip 100.64.0.1
        assert_bad valid_public_ip 127.0.0.1
        assert_bad valid_public_ip 169.254.1.1
        assert_bad valid_public_ip 198.51.100.1
        assert_bad valid_public_ip fc00::1
        assert_bad valid_public_ip fe80::1
        assert_bad valid_public_ip ::1
        assert_bad valid_public_ip 2001:db8::1
        assert_ok valid_ipv6_cidr 2001:db8::1/64
        assert_bad valid_ipv6_cidr 2001:::1/64
        assert_bad valid_ipv6_cidr 2001:db8::1/999999999999999999999999999
        assert_bad valid_ipv6_cidr '2001:db8::1/'
        # R12C5-02: /0 is a legal prefix (WireGuard itself uses ::/0
        # as allow-all); the old assert_bad encoded the rejected behavior.
        assert_ok valid_ipv6_cidr ::/0
        assert_ok valid_ipv6_cidr 2001:db8::/0
        # O1-1: zero-padded masks (v6).
        assert_bad valid_ipv6_cidr 2001:db8::/00
        assert_bad valid_ipv6_cidr 2001:db8::/01
        assert_ok valid_ip_address 2001:db8::1
        assert_bad valid_ip_address 2001:db8::1/64
    else
        selftest_note 'public-IP / IPv6 / SNI DNS validator tests skipped (python3 missing)'
    fi
    declare -F backup_current_config >/dev/null 2>&1 || { echo 'FAIL: backup_current_config missing'; failures=$((failures + 1)); }
    declare -F export_diagnostic_bundle >/dev/null 2>&1 || { echo 'FAIL: export_diagnostic_bundle missing'; failures=$((failures + 1)); }
    grep -Fq 'refusing to report a false Saved state' "$source_body_file" || { echo 'FAIL: SNI persistence must fail closed'; failures=$((failures + 1)); }
    grep -Fq 'Diagnostic bundle checksum generation failed' "$source_body_file" || { echo 'FAIL: diagnostic checksum failures must be blocking'; failures=$((failures + 1)); }
    declare -F write_diagnostic_checksum >/dev/null 2>&1 || { echo 'FAIL: diagnostic checksum helper missing'; failures=$((failures + 1)); }
    bash -n "$0" >/dev/null 2>&1 || { echo 'FAIL: installer source must pass bash -n'; failures=$((failures + 1)); }
    declare -F confirm_remote_script_hash >/dev/null 2>&1 || { echo 'FAIL: remote script hash gate missing'; failures=$((failures + 1)); }
    declare -F confirm_ota_script_hash >/dev/null 2>&1 || { echo 'FAIL: OTA hash gate missing'; failures=$((failures + 1)); }
    declare -F validate_ota_version_direction >/dev/null 2>&1 || { echo 'FAIL: OTA anti-downgrade gate missing'; failures=$((failures + 1)); }
    declare -F install_deployment_transaction_traps >/dev/null 2>&1 || { echo 'FAIL: deployment signal traps missing'; failures=$((failures + 1)); }
    declare -F install_core_upgrade_transaction_traps >/dev/null 2>&1 || { echo 'FAIL: core-upgrade signal traps missing'; failures=$((failures + 1)); }
    declare -F convert_legacy_backup_archive >/dev/null 2>&1 || { echo 'FAIL: legacy backup converter missing'; failures=$((failures + 1)); }
    declare -F record_core_family_ownership >/dev/null 2>&1 || { echo 'FAIL: per-file core ownership missing'; failures=$((failures + 1)); }
    declare -F refresh_dynamic_core_subtree_ownership >/dev/null 2>&1 || { echo 'FAIL: dynamic ACME ownership refresh missing'; failures=$((failures + 1)); }
    declare -F prepare_hysteria_acme_dir_ownership >/dev/null 2>&1 || { echo 'FAIL: Hysteria ACME ownership preparation missing'; failures=$((failures + 1)); }
    grep -q 'refresh_dynamic_core_subtree_ownership hysteria /etc/hysteria/acme' "$source_body_file" || { echo 'FAIL: Hysteria cleanup does not refresh dynamic ACME ownership'; failures=$((failures + 1)); }
    grep -q 'A-Box managed Hysteria ACME directory v1' "$source_body_file" || { echo 'FAIL: Hysteria ACME ownership marker missing'; failures=$((failures + 1)); }
    grep -q 'prepare_hysteria_acme_dir_ownership' "$source_body_file" || { echo 'FAIL: Hysteria ACME ownership gate missing'; failures=$((failures + 1)); }
    grep -q 'prepare_hysteria_acme_dir_ownership || return 1' "$source_body_file" || { echo 'FAIL: Hysteria cleanup legacy ownership migration gate missing'; failures=$((failures + 1)); }
    declare -F validate_abox_cron_file >/dev/null 2>&1 || { echo 'FAIL: cron semantic validator missing'; failures=$((failures + 1)); }
    _managed_paths_fixture="$tmp/all-managed-paths.txt"
    _saved_init_for_paths="${INIT_SYS:-}"
    INIT_SYS=systemd
    { managed_auxiliary_paths; for _srv in xray sing-box hysteria; do core_family_paths "$_srv" || exit 1; done; } | awk 'NF && !seen[$0]++' > "$_managed_paths_fixture" || { echo 'FAIL: authoritative managed-path enumeration'; failures=$((failures + 1)); }
    if selftest_has python3; then
        validate_managed_paths_file "$_managed_paths_fixture" || { echo 'FAIL: full managed-path set must pass recovery whitelist validation'; failures=$((failures + 1)); }
        grep -Fxq '/etc/modules-load.d/A-Box-bbr.conf' "$_managed_paths_fixture" || { echo 'FAIL: BBR managed path missing from authoritative test set'; failures=$((failures + 1)); }
        printf '%s\n' '/etc/A-Box-selftest-unmanaged-path' >> "$_managed_paths_fixture"
        if validate_managed_paths_file "$_managed_paths_fixture"; then echo 'FAIL: unmanaged recovery path accepted'; failures=$((failures + 1)); fi
    else
        selftest_note 'managed-path whitelist validation skipped (python3 missing)'
        grep -Fxq '/etc/modules-load.d/A-Box-bbr.conf' "$_managed_paths_fixture" || { echo 'FAIL: BBR managed path missing from authoritative test set'; failures=$((failures + 1)); }
    fi
    INIT_SYS="$_saved_init_for_paths"
    unset _saved_init_for_paths
    [[ "$ABOX_BUILD_EPOCH" =~ ^[0-9]+$ ]] || { echo 'FAIL: numeric build epoch missing'; failures=$((failures + 1)); }
    declare -F remove_ss_open_accept_rules >/dev/null 2>&1 || { echo 'FAIL: SS open ACCEPT cleanup missing'; failures=$((failures + 1)); }
    declare -F show_sni_preference_records >/dev/null 2>&1 || { echo 'FAIL: SNI record viewer missing'; failures=$((failures + 1)); }
    declare -F validate_abox_script_file >/dev/null 2>&1 || { echo 'FAIL: local script validation gate missing'; failures=$((failures + 1)); }
    # d-7/item1: restore must validate the persisted script, never $0,
    # and must return (never terminate the driver) on failure.
    declare -F restore_shortcut_from_restored_script >/dev/null 2>&1 || { echo 'FAIL: d-7/item1 restore-only shortcut repair missing'; failures=$((failures + 1)); }
    grep -Fq 'restore_shortcut_from_restored_script || return 1' "$source_body_file" || { echo 'FAIL: d-7/item1 regenerate must call the restore-only shortcut repair'; failures=$((failures + 1)); }
    ! sed -n '/^regenerate_runtime_assets_after_restore() {/,/^}$/p' "$source_body_file" | grep -q 'setup_shortcut' || { echo 'FAIL: d-7/item1 regenerate must not call setup_shortcut on the restore path'; failures=$((failures + 1)); }
    ! sed -n '/^restore_shortcut_from_restored_script() {/,/^}$/p' "$source_body_file" | grep -qE '(^|[^[:alnum:]_])die([^[:alnum:]_]|$)|install_binary_atomically|\$0' || { echo 'FAIL: d-7/item1 restore shortcut repair must be return-based and never read the invoker or persist it'; failures=$((failures + 1)); }
    # §8/A: ensure_abox_dir_owned and its two helpers are return-based;
    # every call site must carry a guard (|| die / || return 1 / || {),
    # or a failure is silently ignored. The snapshot excludes the
    # run_self_tests region, so the self-test call site itself is
    # checked against $0 with a needle built from parts: the full
    # literal never appears on one line here, so this assertion cannot
    # match itself.
    local _ensure_unguarded=''
    _ensure_unguarded=$(grep -F 'ensure_abox_dir_owned "' "$source_body_file" | grep -vE '\|\| (die|return 1|\{)' || true)
    [[ -z "$_ensure_unguarded" ]] || { echo 'FAIL: ensure_abox_dir_owned call site lacks a guard (|| die / || return 1 / || {)'; failures=$((failures + 1)); }
    ! sed -n '/^ensure_abox_dir_owned() {/,/^}$/p' "$source_body_file" | grep -qE '(^|[^[:alnum:]_])die([^[:alnum:]_]|$)' || { echo 'FAIL: ensure_abox_dir_owned must be return-based and never die'; failures=$((failures + 1)); }
    ! sed -n '/^assert_default_abox_parent_chain_trusted() {/,/^}$/p' "$source_body_file" | grep -qE '(^|[^[:alnum:]_])die([^[:alnum:]_]|$)' || { echo 'FAIL: assert_default_abox_parent_chain_trusted must be return-based and never die'; failures=$((failures + 1)); }
    ! sed -n '/^abox_dir_tighten_secrets() {/,/^}$/p' "$source_body_file" | grep -qE '(^|[^[:alnum:]_])die([^[:alnum:]_]|$)' || { echo 'FAIL: abox_dir_tighten_secrets must be return-based and never die'; failures=$((failures + 1)); }
    local _ensure_selftest_needle='ensure_abox_dir_owned "$clash_dir" ||'
    grep -Fq "${_ensure_selftest_needle} {" "$0" || { echo 'FAIL: ensure_abox_dir_owned self-test call site lacks a guard (|| die / || return 1 / || {)'; failures=$((failures + 1)); }
    declare -F install_remote_abox_script_guarded >/dev/null 2>&1 || { echo 'FAIL: guarded remote shortcut installer missing'; failures=$((failures + 1)); }
    declare -F validate_fail2ban_config >/dev/null 2>&1 || { echo 'FAIL: fail2ban validation gate missing'; failures=$((failures + 1)); }
    declare -F ensure_vnstat_runtime >/dev/null 2>&1 || { echo 'FAIL: vnStat runtime gate missing'; failures=$((failures + 1)); }
    declare -F validate_abox_env_file_for_write >/dev/null 2>&1 || { echo 'FAIL: A-Box env ownership validator missing'; failures=$((failures + 1)); }
    declare -F remove_owned_runtime_helper >/dev/null 2>&1 || { echo 'FAIL: runtime helper ownership remover missing'; failures=$((failures + 1)); }
    grep -Fxq '# Managed by A-Box' <(printf '%s\n' '# Managed by A-Box') || { echo 'FAIL: self-test process substitution'; failures=$((failures + 1)); }
    printf '%s\n' '# Managed by A-Box' 'TRAFFIC_LIMIT_GB' 'month_bytes() {}' > "$tmp/traffic_monitor.sh"
    auxiliary_content_is_abox_managed "$tmp/traffic_monitor.sh" /etc/ddr/traffic_monitor.sh || { echo 'FAIL: managed traffic helper ownership'; failures=$((failures + 1)); }
    printf '%s\n' '# foreign' 'TRAFFIC_LIMIT_GB' 'month_bytes() {}' > "$tmp/foreign-traffic.sh"
    ! auxiliary_content_is_abox_managed "$tmp/foreign-traffic.sh" /etc/ddr/traffic_monitor.sh || { echo 'FAIL: foreign traffic helper accepted as managed'; failures=$((failures + 1)); }
    if (( EUID == 0 )); then
        printf '%s\n' '# Managed by A-Box' > "$tmp/A-Box-firewall.service"
        auxiliary_content_is_abox_managed "$tmp/A-Box-firewall.service" /etc/systemd/system/A-Box-firewall.service || { echo 'FAIL: A-Box firewall service ownership marker'; failures=$((failures + 1)); }
        printf '%s\n' '# foreign' > "$tmp/foreign-firewall.service"
        ! auxiliary_content_is_abox_managed "$tmp/foreign-firewall.service" /etc/systemd/system/A-Box-firewall.service || { echo 'FAIL: foreign firewall service accepted as managed'; failures=$((failures + 1)); }
    fi
    grep -Fq 'User=abox-xray' "$source_body_file" || { echo 'FAIL: Xray systemd unit must drop root UID'; failures=$((failures + 1)); }
    grep -Fq 'command_user="abox-xray:abox-xray"' "$source_body_file" || { echo 'FAIL: Xray OpenRC service must drop root UID'; failures=$((failures + 1)); }
    grep -Fq 'capabilities="${HY2_RC_CAPS}"' "$source_body_file" || { echo 'FAIL: Hysteria OpenRC capabilities missing'; failures=$((failures + 1)); }
    grep -Fq 'write_file_atomically_from_stdin /etc/init.d/hysteria 755 <<EOF_SVC' "$source_body_file" || { echo 'FAIL: Hysteria OpenRC capabilities heredoc must expand deployment-time value'; failures=$((failures + 1)); }
    # 11 real sites (U35 fix; C2: was 13, the retired xray-latest block
    # held 2); source snapshot excludes this assertion line itself.
    [[ "$(grep -Fc 'capabilities="^cap_net_bind_service"' "$source_body_file")" -ge 11 ]] || { echo 'FAIL: Xray/sing-box OpenRC capabilities missing'; failures=$((failures + 1)); }
    grep -Fq 'User=abox-singbox' "$source_body_file" || { echo 'FAIL: sing-box systemd unit must drop root UID'; failures=$((failures + 1)); }
    grep -Fq 'command_user="abox-singbox:abox-singbox"' "$source_body_file" || { echo 'FAIL: sing-box OpenRC service must drop root UID'; failures=$((failures + 1)); }
    grep -Fq 'User=abox-hysteria' "$source_body_file" || { echo 'FAIL: Hysteria systemd unit must drop root UID'; failures=$((failures + 1)); }
    grep -Fq 'command_user="abox-hysteria:abox-hysteria"' "$source_body_file" || { echo 'FAIL: Hysteria OpenRC service must drop root UID'; failures=$((failures + 1)); }
    grep -Fq "ABOX_HYSTERIA_DEFAULT_VERSION='app/v2.14.0'" "$source_body_file" || { echo 'FAIL: Hysteria compatibility pin missing'; failures=$((failures + 1)); }
    grep -Fq 'ABOX_TRY_LATEST_CORE_STABLE:-0' "$source_body_file" || { echo 'FAIL: try-latest danger path must stay opt-in (pinned-policy latest override)'; failures=$((failures + 1)); }
    grep -Fq 'sni_probe_candidate_tier() {' "$source_body_file" || { echo 'FAIL: custom REALITY SNI probe helper missing'; failures=$((failures + 1)); }
    grep -Fq 'custom_tier=$(sni_probe_candidate_tier "$input"' "$source_body_file" || { echo 'FAIL: custom REALITY SNI must be re-probed before acceptance'; failures=$((failures + 1)); }
    grep -Fq 'core_latest_stable_release_ref() {' "$source_body_file" || { echo 'FAIL: dynamic stable Release resolver missing'; failures=$((failures + 1)); }
    grep -Fq "ABOX_SINGBOX_DEFAULT_VERSION='v1.14.8'" "$source_body_file" || { echo 'FAIL: sing-box stable pin missing'; failures=$((failures + 1)); }
    grep -Fq 'core_fetch_upstream_release_asset() {' "$source_body_file" || { echo 'FAIL: upstream-first fetch state machine missing'; failures=$((failures + 1)); }
    [[ "$(awk '/^# Operations helpers$/ { exit } /^core_fetch_upstream_release_asset\(\) \{/ { count++ } END { print count+0 }' "$0")" == '1' ]] || { echo 'FAIL: core asset fetcher must have exactly one live implementation'; failures=$((failures + 1)); }
    # F-06 fix: default-value assertions must not fail when the user legally
    # overrides via environment. Isolate in a subshell with overrides unset.
    # E-2: PROBE_SKIP=1 prevents failure when host has newer Xray installed.
    # C2 (Q7): the effective version is a fallback value when the version
    # is unparsed/unprobed, not a policy default. Fixed inputs only.
    ( unset ABOX_XRAY_VERSION ABOX_RESOLVED_XRAY_VERSION; ABOX_XRAY_VERSION_PROBE_SKIP=1
      [[ "$(effective_xray_version)" == "$ABOX_XRAY_DEFAULT_VERSION" ]] ) || { echo 'FAIL: effective Xray version fallback value when unparsed/unprobed'; failures=$((failures + 1)); }
    ( ABOX_XRAY_VERSION=v26.7.28 ABOX_XRAY_VERSION_PROBE_SKIP=1
      [[ "$(effective_xray_version)" == 'v26.7.28' ]] ) || { echo 'FAIL: explicit Xray version must be honored by effective_xray_version'; failures=$((failures + 1)); }
    (
        unset ABOX_XRAY_VERSION ABOX_TRY_LATEST_CORE_STABLE ABOX_XRAY_UPDATE_POLICY
        ABOX_RESOLVED_XRAY_VERSION=''; ABOX_RESOLVED_XRAY_SOURCE=''
        core_latest_stable_release_ref() { printf '%s\n' 'v26.11.9'; }
        core_latest_mirror_release_ref() { printf '%s\n' 'v26.7.28'; }
        resolve_core_release_target XTLS/Xray-core || exit 1
        [[ "$ABOX_RESOLVED_XRAY_VERSION|$ABOX_RESOLVED_XRAY_SOURCE" == 'v26.11.9|upstream' ]]
    ) || { echo 'FAIL: routine core resolver must follow the latest stable Xray release'; failures=$((failures + 1)); }
    (
        unset ABOX_SINGBOX_VERSION ABOX_SINGBOX_UPDATE_POLICY ABOX_TRY_LATEST_CORE_STABLE
        ABOX_RESOLVED_SINGBOX_VERSION=''; ABOX_RESOLVED_SINGBOX_SOURCE=''
        core_latest_stable_release_ref() { return 3; }
        core_latest_mirror_release_ref() { printf '%s\n' 'v1.14.8'; }
        resolve_core_release_target SagerNet/sing-box || exit 1
        [[ "$ABOX_RESOLVED_SINGBOX_VERSION|$ABOX_RESOLVED_SINGBOX_SOURCE" == 'v1.14.8|mirror-latest' ]]
    ) || { echo 'FAIL: ordinary no-candidate path must fall back to mirror-latest'; failures=$((failures + 1)); }
    (
        unset ABOX_HYSTERIA_APP_VERSION
        ABOX_TRY_LATEST_CORE_STABLE=1
        ABOX_HYSTERIA_UPDATE_POLICY='pinned'
        ABOX_RESOLVED_HYSTERIA_VERSION=''; ABOX_RESOLVED_HYSTERIA_SOURCE=''
        core_latest_stable_release_ref() { printf '%s\n' 'app/v2.14.0'; }
        core_latest_mirror_release_ref() { printf '%s\n' 'app/v2.14.0'; }
        resolve_core_release_target HyNetworks/hysteria || exit 1
        [[ "$ABOX_RESOLVED_HYSTERIA_VERSION|$ABOX_RESOLVED_HYSTERIA_SOURCE" == 'app/v2.14.0|upstream' ]]
    ) || { echo 'FAIL: TRY_LATEST must override pinned policy'; failures=$((failures + 1)); }
    (
        ABOX_SINGBOX_VERSION='v1.14.2'
        ABOX_TRY_LATEST_CORE_STABLE=1
        ABOX_RESOLVED_SINGBOX_VERSION=''; ABOX_RESOLVED_SINGBOX_SOURCE=''
        resolve_core_release_target SagerNet/sing-box || exit 1
        [[ "$ABOX_RESOLVED_SINGBOX_VERSION|$ABOX_RESOLVED_SINGBOX_SOURCE" == 'v1.14.2|explicit' ]]
    ) || { echo 'FAIL: explicit version must win over TRY_LATEST'; failures=$((failures + 1)); }
    (
        unset ABOX_XRAY_VERSION ABOX_TRY_LATEST_CORE_STABLE
        ABOX_XRAY_UPDATE_POLICY='pinned'
        ABOX_RESOLVED_XRAY_VERSION=''; ABOX_RESOLVED_XRAY_SOURCE=''
        resolve_core_release_target XTLS/Xray-core || exit 1
        [[ "$ABOX_RESOLVED_XRAY_VERSION|$ABOX_RESOLVED_XRAY_SOURCE" == 'v26.11.9|pinned' ]]
    ) || { echo 'FAIL: pinned policy without TRY_LATEST must use the pin'; failures=$((failures + 1)); }
    (
        unset ABOX_SINGBOX_VERSION ABOX_SINGBOX_UPDATE_POLICY ABOX_TRY_LATEST_CORE_STABLE
        ABOX_RESOLVED_SINGBOX_VERSION=''; ABOX_RESOLVED_SINGBOX_SOURCE=''
        core_latest_stable_release_ref() { return 2; }
        core_latest_mirror_release_ref() { printf '%s\n' 'v9.9.9-rc.1'; }
        ! resolve_core_release_target SagerNet/sing-box
    ) || { echo 'FAIL: invalid mirror candidate must fail the resolve'; failures=$((failures + 1)); }
    (
        unset ABOX_SINGBOX_VERSION
        ABOX_TRY_LATEST_CORE_STABLE=1
        ABOX_RESOLVED_SINGBOX_VERSION=''; ABOX_RESOLVED_SINGBOX_SOURCE=''
        core_latest_stable_release_ref() { printf '%s\n' 'v1.14.8'; }
        resolve_core_release_target SagerNet/sing-box || exit 1
        [[ "$ABOX_RESOLVED_SINGBOX_VERSION|$ABOX_RESOLVED_SINGBOX_SOURCE" == 'v1.14.8|upstream' ]]
    ) || { echo 'FAIL: explicit latest action must select stable upstream candidate'; failures=$((failures + 1)); }
    local mock_release_json=''
    mock_release_json='[{"tag_name":"v1.17.0-rc.1","draft":false,"prerelease":true,"published_at":"2026-10-12T06:13:25Z"},{"tag_name":"v1.14.2","draft":false,"prerelease":false,"published_at":"2026-10-10T11:47:08Z"},{"tag_name":"v1.14.3","draft":false,"prerelease":false,"published_at":"2026-10-09T05:35:00Z"},{"tag_name":"v1.15.0","draft":false,"prerelease":false,"published_at":"2026-09-01T00:00:00Z"},{"tag_name":"v1.16.0","draft":true,"prerelease":false,"published_at":"2026-10-13T00:00:00Z"}]'
    [[ "$(core_latest_stable_tag_from_json SagerNet/sing-box "$mock_release_json")" == 'v1.15.0' ]] || { echo 'FAIL: stable resolver must use semantic version order and exclude prerelease/draft'; failures=$((failures + 1)); }
    mock_release_json='[{"tag_name":"app/v2.14.0-rc.1","draft":false,"prerelease":true,"published_at":"2026-10-12T00:00:00Z"},{"tag_name":"app/v2.13.0","draft":false,"prerelease":false,"published_at":"2026-10-05T00:00:00Z"},{"tag_name":"app/v2.12.5","draft":false,"prerelease":false,"published_at":"2026-10-11T00:00:00Z"}]'
    [[ "$(core_latest_stable_tag_from_json HyNetworks/hysteria "$mock_release_json")" == 'app/v2.13.0' ]] || { echo 'FAIL: Hysteria stable resolver must use semantic version order'; failures=$((failures + 1)); }
    core_binary_matches_release_ref 'v26.7.28' 'Xray 26.7.28 (Xray, Penetrates Everything.)' || { echo 'FAIL: Xray binary/tag identity'; failures=$((failures + 1)); }
    core_binary_matches_release_ref 'v1.14.3' 'sing-box version 1.14.3' || { echo 'FAIL: sing-box binary/tag identity'; failures=$((failures + 1)); }
    core_binary_matches_release_ref 'app/v2.13.0' 'Hysteria version v2.13.0' || { echo 'FAIL: Hysteria binary/tag identity'; failures=$((failures + 1)); }
    core_binary_matches_release_ref 'v1.14.3' 'sing-box version 1.14.2' && { echo 'FAIL: mismatched binary/tag identity accepted'; failures=$((failures + 1)); }
    [[ "$(core_release_mirror_version SagerNet/sing-box)" == "$ABOX_SINGBOX_MIRROR_VERSION" ]] || { echo 'FAIL: recovery pin resolver'; failures=$((failures + 1)); }
    [[ "$(core_release_mirror_version XTLS/Xray-core)" == 'v26.11.9' ]] || { echo 'FAIL: Xray mirror pin value must be v26.11.9'; failures=$((failures + 1)); }
    local mock_core_versions=$'schema=1\nXray=v26.3.27\nsing-box=v1.14.3\nHysteria=app/v2.13.0'
    [[ "$(core_latest_mirror_tag_from_text XTLS/Xray-core "$mock_core_versions")" == 'v26.3.27' ]] || { echo 'FAIL: latest Xray mirror metadata parser'; failures=$((failures + 1)); }
    awk '/^run_self_tests\(\) \{/ { exit } /curl -fLsS --proto =https --proto-redir =https --retry 2 --retry-delay 2 --connect-timeout 8 -m 30 "\$mirror_sum" -o "\$sum_file"/ { found=1 } END { exit !found }' "$0" || { echo 'FAIL: mirror checksum download must follow GitHub release redirects'; failures=$((failures + 1)); }
    [[ "$(core_latest_mirror_tag_from_text SagerNet/sing-box "$mock_core_versions")" == 'v1.14.3' ]] || { echo 'FAIL: latest sing-box mirror metadata parser'; failures=$((failures + 1)); }
    [[ "$(core_latest_mirror_tag_from_text HyNetworks/hysteria "$mock_core_versions")" == 'app/v2.13.0' ]] || { echo 'FAIL: latest Hysteria mirror metadata parser'; failures=$((failures + 1)); }
    if core_latest_mirror_tag_from_text XTLS/Xray-core $'Xray=v26.7.28-rc.1'; then echo 'FAIL: prerelease mirror metadata accepted as latest stable'; failures=$((failures + 1)); fi
    ( XRAY_ARCH=64; [[ "$(core_mirror_asset_leaf XTLS/Xray-core xray_core.zip v26.3.27)" == 'Xray-v26.3.27-linux-64.zip' ]] ) || { echo 'FAIL: versioned Xray mirror asset naming'; failures=$((failures + 1)); }
    ( XRAY_ARCH=64; [[ "$(core_mirror_asset_leaf XTLS/Xray-core xray_core.zip v26.7.28 1)" == 'Xray-v26.7.28-linux-64.zip' ]] ) || { echo 'FAIL: non-pin Xray mirror should use versioned asset name with prefer set to 1'; failures=$((failures + 1)); }
    ( XRAY_ARCH=64; [[ "$(core_mirror_asset_leaf XTLS/Xray-core xray_core.zip "$ABOX_XRAY_MIRROR_VERSION" 1)" == "Xray-$ABOX_XRAY_MIRROR_VERSION-linux-64.zip" ]] ) || { echo 'FAIL: pinned Xray mirror should prefer versioned asset even when tag matches pin'; failures=$((failures + 1)); }
    ( XRAY_ARCH=64; [[ "$(core_mirror_asset_leaf XTLS/Xray-core xray_core.zip "$ABOX_XRAY_MIRROR_VERSION")" == 'Xray-linux-64.zip' ]] ) || { echo 'FAIL: pinned Xray mirror should use fixed asset name when version matches pin'; failures=$((failures + 1)); }
    ( XRAY_ARCH=64; [[ "$(core_mirror_asset_leaf XTLS/Xray-core xray_core.zip "$ABOX_XRAY_MIRROR_VERSION" 0)" == 'Xray-linux-64.zip' ]] ) || { echo 'FAIL: pinned Xray mirror should use fixed asset name when prefer is 0'; failures=$((failures + 1)); }
    ( release=alpine; SB_ARCH=amd64; [[ "$(core_mirror_asset_leaf SagerNet/sing-box singbox_core.tar.gz v1.14.3)" == 'sing-box-1.14.3-linux-amd64-musl.tar.gz' ]] ) || { echo 'FAIL: versioned sing-box musl mirror asset naming'; failures=$((failures + 1)); }
    ( HY2_ARCH=arm64; [[ "$(core_mirror_asset_leaf HyNetworks/hysteria hysteria_core "$ABOX_HYSTERIA_MIRROR_VERSION" 1)" == 'hysteria-app-v2.14.0-linux-arm64' ]] ) || { echo 'FAIL: pinned Hysteria mirror should prefer versioned asset even when tag matches pin'; failures=$((failures + 1)); }
    ( HY2_ARCH=arm64; [[ "$(core_mirror_asset_leaf HyNetworks/hysteria hysteria_core "$ABOX_HYSTERIA_MIRROR_VERSION")" == 'hysteria-linux-arm64' ]] ) || { echo 'FAIL: pinned Hysteria mirror should use fixed asset name when version matches pin'; failures=$((failures + 1)); }
    ( HY2_ARCH=arm64; [[ "$(core_mirror_asset_leaf HyNetworks/hysteria hysteria_core "$ABOX_HYSTERIA_MIRROR_VERSION" 0)" == 'hysteria-linux-arm64' ]] ) || { echo 'FAIL: pinned Hysteria mirror should use fixed asset name when prefer is 0'; failures=$((failures + 1)); }
    ( HY2_ARCH=arm64; [[ "$(core_mirror_asset_leaf HyNetworks/hysteria hysteria_core app/v2.12.5)" == 'hysteria-app-v2.12.5-linux-arm64' ]] ) || { echo 'FAIL: non-pin Hysteria mirror should use versioned asset name when version does not match pin'; failures=$((failures + 1)); }
    ( HY2_ARCH=arm64; [[ "$(core_mirror_asset_leaf HyNetworks/hysteria hysteria_core app/v2.12.5 1)" == 'hysteria-app-v2.12.5-linux-arm64' ]] ) || { echo 'FAIL: non-pin Hysteria mirror should use versioned asset name with prefer set to 1'; failures=$((failures + 1)); }
    ( ABOX_RESOLVED_XRAY_VERSION=''; ABOX_RESOLVED_XRAY_SOURCE=''; core_set_resolved_target XTLS/Xray-core v26.3.27 mirror-exact && [[ "$ABOX_RESOLVED_XRAY_VERSION|$ABOX_RESOLVED_XRAY_SOURCE" == 'v26.3.27|mirror-exact' ]] ) || { echo 'FAIL: exact-tag mirror source must preserve the requested version'; failures=$((failures + 1)); }
    ( unset ABOX_SINGBOX_VERSION; ABOX_TRY_LATEST_CORE_STABLE=1; ABOX_RESOLVED_SINGBOX_VERSION=''; ABOX_RESOLVED_SINGBOX_SOURCE=''; core_latest_stable_release_ref() { return 2; }; core_latest_mirror_release_ref() { printf '%s\n' 'v1.14.8'; }; resolve_core_release_target SagerNet/sing-box || exit 1; [[ "$ABOX_RESOLVED_SINGBOX_VERSION|$ABOX_RESOLVED_SINGBOX_SOURCE" == 'v1.14.8|mirror-latest' ]] ) || { echo 'FAIL: latest mirror metadata must be used when upstream API fails'; failures=$((failures + 1)); }
    ( ABOX_XRAY_VERSION=v26.9.8 xray_reality_requires_mlkem ) || { echo 'FAIL: Xray 26.9.8 must require REALITY ML-KEM'; failures=$((failures + 1)); }
    ( ABOX_XRAY_VERSION=v26.7.28 xray_reality_requires_mlkem ) && { echo 'FAIL: Xray 26.7.28 must not require REALITY ML-KEM'; failures=$((failures + 1)); }
    ( ABOX_XRAY_VERSION=v26.9.8-rc.1 xray_reality_requires_mlkem ) && { echo 'FAIL: Xray 26.9.8 prerelease must not require REALITY ML-KEM'; failures=$((failures + 1)); }
    ( ABOX_XRAY_VERSION=v26.9.9-rc.1 xray_reality_requires_mlkem ) || { echo 'FAIL: Xray 26.9.9 prerelease must require REALITY ML-KEM'; failures=$((failures + 1)); }
    ( ABOX_XRAY_VERSION=v26.9 xray_reality_requires_mlkem ) >/dev/null 2>&1 && { echo 'FAIL: malformed Xray version accepted'; failures=$((failures + 1)); }
    grep -Fq 'support-x25519mlkem768: $clash_mlkem' "$source_body_file" || { echo 'FAIL: Clash REALITY ML-KEM flag must be version-aware'; failures=$((failures + 1)); }
    grep -Fq 'HyNetworks/hysteria) override="${ABOX_HYSTERIA_APP_VERSION:-}"; default_ref="$ABOX_HYSTERIA_DEFAULT_VERSION"' "$source_body_file" || { echo 'FAIL: Hysteria v2.14.0 compatibility pin missing'; failures=$((failures + 1)); }
    # F-06 fix: isolate policy default assertions from user env overrides.
    ( unset ABOX_XRAY_UPDATE_POLICY ABOX_SINGBOX_UPDATE_POLICY ABOX_HYSTERIA_UPDATE_POLICY
      [[ "$(core_update_policy XTLS/Xray-core)" == 'auto-stable' ]] ) || { echo 'FAIL: Xray update policy must default to auto-stable'; failures=$((failures + 1)); }
    ( unset ABOX_XRAY_UPDATE_POLICY ABOX_SINGBOX_UPDATE_POLICY ABOX_HYSTERIA_UPDATE_POLICY
      [[ "$(core_update_policy SagerNet/sing-box)" == 'auto-stable' ]] ) || { echo 'FAIL: sing-box update policy must default to auto-stable'; failures=$((failures + 1)); }
    ( unset ABOX_XRAY_UPDATE_POLICY ABOX_SINGBOX_UPDATE_POLICY ABOX_HYSTERIA_UPDATE_POLICY
      [[ "$(core_update_policy HyNetworks/hysteria)" == 'auto-stable' ]] ) || { echo 'FAIL: Hysteria update policy must default to auto-stable'; failures=$((failures + 1)); }
    ( ABOX_XRAY_UPDATE_POLICY='auto-stable'; [[ "$(core_update_policy XTLS/Xray-core)" == 'auto-stable' ]] ) || { echo 'FAIL: Xray policy override not honored'; failures=$((failures + 1)); }
    ( ABOX_XRAY_UPDATE_POLICY='pinned'; [[ "$(core_update_policy XTLS/Xray-core)" == 'pinned' ]] ) || { echo 'FAIL: Xray pinned policy override not honored'; failures=$((failures + 1)); }
    grep -Fq 'ABOX_XRAY_UPDATE_POLICY="${ABOX_XRAY_UPDATE_POLICY:-auto-stable}"' "$source_body_file" || { echo 'FAIL: Xray update policy init must default to auto-stable'; failures=$((failures + 1)); }
    # C4 (2026-11-10, no-cooling policy): the cooldown helpers are retired;
    # the resolver must no longer define them, and no cooldown variable
    # may remain in the source.
    ! declare -F core_cooldown_allows_age >/dev/null 2>&1 || { echo 'FAIL: retired cooldown helper still exists'; failures=$((failures + 1)); }
    ! declare -F core_stable_release_age_days >/dev/null 2>&1 || { echo 'FAIL: retired release-age helper still exists'; failures=$((failures + 1)); }
    ! grep -Fq 'ABOX_STABLE_COOLDOWN_DAYS' "$source_body_file" || { echo 'FAIL: retired cooldown variable still present'; failures=$((failures + 1)); }

    (
        [[ "$ABOX_BUILD" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}-[A-Za-z0-9][A-Za-z0-9-]*-v[0-9]+$ ]] || exit 1
        _build_date="${ABOX_BUILD:0:10}"
        _build_date="${_build_date//-/}"
        _build_revision="${ABOX_BUILD##*-v}"
        [[ "$ABOX_BUILD_EPOCH" =~ ^[0-9]+$ ]] || exit 1
        [[ "$ABOX_BUILD_EPOCH" == "${_build_date}${_build_revision}" ]]
    ) || {
        echo 'FAIL: build metadata format or epoch mismatch'
        failures=$((failures + 1))
    }
    grep -Fq 'IP_PREF_FILE=' "$source_body_file" || { echo 'FAIL: IP preference state file missing'; failures=$((failures + 1)); }
    grep -Fq 'ip_preference_menu()' "$source_body_file" || { echo 'FAIL: IP preference menu missing'; failures=$((failures + 1)); }
    grep -Fq 'dns_menu()' "$source_body_file" || { echo 'FAIL: DNS menu missing'; failures=$((failures + 1)); }
    grep -Fq 'dns_auto_prefer()' "$source_body_file" || { echo 'FAIL: DNS auto benchmark missing'; failures=$((failures + 1)); }
    # RES-LEG0: v4/v6 measured preference -- the paired-IPv6 probe and
    # its per-language report must exist, and all three prefer paths
    # must call the probe (a prefer function that never measures v6
    # is the pre-fix shape).
    grep -Fq 'dns_measure_v6_pair()' "$source_body_file" || { echo 'FAIL: DNS v6 pair measurement missing'; failures=$((failures + 1)); }
    grep -Fq 'dns_report_v6_pair()' "$source_body_file" || { echo 'FAIL: DNS v6 pair report missing'; failures=$((failures + 1)); }
    grep -Fq 'dns_measure_v6_pair dns_probe_once' "$source_body_file" || { echo 'FAIL: plain DNS prefer does not measure its IPv6 pair'; failures=$((failures + 1)); }
    grep -Fq 'dns_measure_v6_pair dns_dot_probe_once' "$source_body_file" || { echo 'FAIL: DoT prefer does not measure its IPv6 pair'; failures=$((failures + 1)); }
    grep -Fq 'dns_measure_v6_pair dns_doh_probe_once' "$source_body_file" || { echo 'FAIL: DoH prefer does not measure its IPv6 endpoint'; failures=$((failures + 1)); }
    grep -Fq 'dns_enable_doh()' "$source_body_file" || { echo 'FAIL: DoH implementation missing'; failures=$((failures + 1)); }
    grep -Fq 'timezone_choose_from_list()' "$source_body_file" || { echo 'FAIL: numbered timezone selector missing'; failures=$((failures + 1)); }
    grep -Fq 'run_mirrored_test_script()' "$source_body_file" || { echo 'FAIL: test-script disaster fallback missing'; failures=$((failures + 1)); }
    grep -Fq 'wallos_install_or_update()' "$source_body_file" || { echo 'FAIL: Wallos installer missing'; failures=$((failures + 1)); }
    grep -Fq 'timezone_menu()' "$source_body_file" || { echo 'FAIL: timezone menu missing'; failures=$((failures + 1)); }
    grep -Fq 'ABOX_CORE_MIRROR_BASE_DEFAULT=' "$source_body_file" || { echo 'FAIL: core disaster mirror base missing'; failures=$((failures + 1)); }
    grep -Fq "ABOX_CORE_MIRROR_RELEASE='core-binaries'" "$source_body_file" || { echo 'FAIL: stable core mirror tag missing'; failures=$((failures + 1)); }
    grep -Fq "ABOX_CORE_MIRROR_BASE_DEFAULT='https://github.com/alariclin/A-Box/releases/download/core-binaries'" "$source_body_file" || { echo 'FAIL: stable core mirror URL missing'; failures=$((failures + 1)); }
    declare -F fetch_util_mirror_asset >/dev/null 2>&1 || { echo 'FAIL: pinned-utility mirror fetch missing'; failures=$((failures + 1)); }
    # wgcf latest-tracking: the resolver binds one release (version + digest).
    _wgcf_api_json='{"tag_name":"v2.3.1","draft":false,"prerelease":false,"assets":[{"name":"wgcf_2.3.1_linux_amd64","digest":"sha256:4fb7a136aa470ece11d17949c7db07b040ec9c604742dc8680bcf1889f85d0c8"},{"name":"wgcf_2.3.1_linux_arm64","digest":"sha256:710ab2d8ac145d81a4cf0c11bdb0e05914f77ae2a45f67b87e718d84b4cb7301"},{"name":"checksums.txt","digest":"sha256:15ab012ba30009ca2183483b246fc3b805318a91be9f35db89dfd85e7ca635ad"}]}'
    _wgcf_sums='4fb7a136aa470ece11d17949c7db07b040ec9c604742dc8680bcf1889f85d0c8  wgcf_2.3.1_linux_amd64
710ab2d8ac145d81a4cf0c11bdb0e05914f77ae2a45f67b87e718d84b4cb7301  wgcf_2.3.1_linux_arm64'
    ( github_api_get() { printf '%s' "$_wgcf_api_json"; }
      [[ "$(wgcf_resolve_latest amd64)" == '2.3.1 sha256:4fb7a136aa470ece11d17949c7db07b040ec9c604742dc8680bcf1889f85d0c8' ]] ) || { echo 'FAIL: wgcf resolver API-digest path'; failures=$((failures + 1)); }
    ( github_api_get() { printf '%s' '{"tag_name":"v2.3.1","draft":false,"prerelease":false,"assets":[{"name":"wgcf_2.3.1_linux_amd64","digest":null}]}'; }
      curl() { local a u='' o='' prev=''; for a in "$@"; do [[ "$prev" == '-o' ]] && o="$a"; [[ "$a" == *checksums.txt ]] && u="$a"; prev="$a"; done; [[ -n "$u" && -n "$o" ]] || return 1; printf '%s\n' "$_wgcf_sums" > "$o"; }
      [[ "$(wgcf_resolve_latest amd64)" == '2.3.1 sha256:4fb7a136aa470ece11d17949c7db07b040ec9c604742dc8680bcf1889f85d0c8' ]] ) || { echo 'FAIL: wgcf resolver checksums fallback path'; failures=$((failures + 1)); }
    ( github_api_get() { return 1; }
      ! wgcf_resolve_latest amd64 >/dev/null 2>&1 ) || { echo 'FAIL: wgcf resolver must fail closed on API failure'; failures=$((failures + 1)); }
    ( github_api_get() { printf '%s' '{"tag_name":"v2.3.1","draft":true,"prerelease":false,"assets":[]}'; }
      ! wgcf_resolve_latest amd64 >/dev/null 2>&1 ) || { echo 'FAIL: wgcf resolver must reject draft releases'; failures=$((failures + 1)); }
    # Final batch: Caddy latest/fallback + ownership, wgcf update, WARP explicit enable.
    [[ "$WALLOS_CADDY_VERSION" == '2.11.9' ]] || { echo 'FAIL: Caddy fallback floor must be 2.11.9'; failures=$((failures + 1)); }
    ( github_api_get() { return 1; }; ! _wallos_caddy_resolve_latest amd64 >/dev/null 2>&1 ) || { echo 'FAIL: Caddy resolver must fail closed on API failure'; failures=$((failures + 1)); }
    ( _caddy_dir="$tmp/caddy-unit"; mkdir -p "$_caddy_dir"
      ABOX_CADDY_BIN="$_caddy_dir/caddy"; ABOX_CADDY_OWNED_FILE="$_caddy_dir/.owned"
      printf '%s\n' '#!/bin/sh' 'echo "v2.11.8 h1:fake"' > "$ABOX_CADDY_BIN"; chmod 755 "$ABOX_CADDY_BIN"
      _wallos_caddy_resolve_latest() { printf '%s %s %s' '2.11.10' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'; }
      _wallos_caddy_install_candidate() { echo called > "$_caddy_dir/called"; return 0; }
      ! install_wallos_caddy >/dev/null 2>&1 && [[ ! -e "$_caddy_dir/called" ]] ) || { echo 'FAIL: Caddy foreign older binary must not be overwritten'; failures=$((failures + 1)); }
    ( _caddy_dir="$tmp/caddy-unit2"; mkdir -p "$_caddy_dir"
      ABOX_CADDY_BIN="$_caddy_dir/caddy"; ABOX_CADDY_OWNED_FILE="$_caddy_dir/.owned"; : > "$ABOX_CADDY_OWNED_FILE"
      printf '%s\n' '#!/bin/sh' 'echo "v2.11.8 h1:fake"' > "$ABOX_CADDY_BIN"; chmod 755 "$ABOX_CADDY_BIN"
      _wallos_caddy_resolve_latest() { return 1; }
      _wallos_caddy_install_candidate() { [[ "$1" == '2.11.9' ]] || return 1; echo "$1" > "$_caddy_dir/called"; return 0; }
      install_wallos_caddy >/dev/null 2>&1 && [[ "$(cat "$_caddy_dir/called")" == '2.11.9' ]] ) || { echo 'FAIL: Caddy owned older binary must fall back to verified floor when latest fails'; failures=$((failures + 1)); }
    ( _wgcf_dir="$tmp/wgcf-unit"; mkdir -p "$_wgcf_dir"
      WGCF_BIN="$_wgcf_dir/wgcf"; ABOX_WGCF_VERSION_FILE="$_wgcf_dir/.version"; ABOX_WGCF_OWNED_FILE="$_wgcf_dir/.owned"; ABOX_WARP_STATE_DIR="$_wgcf_dir/warp"; mkdir -p "$ABOX_WARP_STATE_DIR"
      printf 'old-binary' > "$WGCF_BIN"; chmod 755 "$WGCF_BIN"; printf '2.3.0\n' > "$ABOX_WGCF_VERSION_FILE"; printf 'account-keep' > "$ABOX_WARP_STATE_DIR/wgcf-account.toml"
      printf '\177ELFnew-wgcf' > "$_wgcf_dir/new"; _wgcf_new_sha=$(command sha256sum "$_wgcf_dir/new" | awk '{print $1}')
      _wgcf_old_sha=$(command sha256sum "$WGCF_BIN" | awk '{print $1}')
      wgcf_resolve_version() { printf 'sha256:%s\n' "$_wgcf_old_sha"; }
      wgcf_resolve_latest() { printf '2.3.1 sha256:%s\n' "$_wgcf_new_sha"; }
      fetch_util_mirror_asset() { cp -- "$_wgcf_dir/new" "$2"; }
      warp_fetch_wgcf && [[ "$(wgcf_installed_version)" == '2.3.1' ]] && [[ "$(sha256sum "$WGCF_BIN" | awk '{print $1}')" == "$(sha256sum "$_wgcf_dir/new" | awk '{print $1}')" ]] && [[ "$(cat "$ABOX_WARP_STATE_DIR/wgcf-account.toml")" == 'account-keep' ]] && _wgcf_is_owned ) || { echo 'FAIL: wgcf legacy binary must adopt by exact-version digest, update, record ownership, keep account'; failures=$((failures + 1)); }
    ( ABOX_WARP_ENABLE='' warp_confirm_explicit_enable </dev/null >/dev/null 2>&1; [[ "$?" != 0 ]] ) || { echo 'FAIL: WARP non-interactive registration must require explicit enable'; failures=$((failures + 1)); }
    ( ABOX_WARP_ENABLE=1 warp_confirm_explicit_enable </dev/null ) || { echo 'FAIL: WARP explicit enable must pass'; failures=$((failures + 1)); }
    ( ABOX_WARP_ENABLE=yes warp_confirm_explicit_enable </dev/null >/dev/null 2>&1; [[ "$?" != 0 ]] ) || { echo 'FAIL: WARP invalid explicit enable must fail'; failures=$((failures + 1)); }
    ( _warp_dir="$tmp/warp-unit"; mkdir -p "$_warp_dir/work" "$_warp_dir/state"
      ABOX_WARP_STATE_DIR="$_warp_dir/state"; ABOX_WARP_ENABLE=''; WGCF_BIN="$_warp_dir/wgcf"
      printf 'account' > "$ABOX_WARP_STATE_DIR/wgcf-account.toml"
      { printf '%s\n' '#!/bin/sh' 'if [ "$1" = register ]; then echo registered >> "'$_warp_dir'/log"; exit 9; fi' 'printf "PrivateKey = fake\n" > wgcf-profile.conf'; } > "$WGCF_BIN"; chmod 755 "$WGCF_BIN"
      warp_fetch_wgcf() { return 0; }
      [[ "$(warp_register_profile "$_warp_dir/work")" == 'OK' && ! -e "$_warp_dir/log" && -f "$_warp_dir/work/wgcf-profile.conf" ]] ) || { echo 'FAIL: WARP existing account must not re-register'; failures=$((failures + 1)); }
    grep -Fq 'pi_acme_cf_token_scope' "$source_body_file" || { echo 'FAIL: Hy2 DNS-01 least-privilege guide missing'; failures=$((failures + 1)); }
    grep -Fq 'Cloudflare Access' "$source_body_file" || { echo 'FAIL: Wallos Cloudflare Access guide missing'; failures=$((failures + 1)); }
    # C2 (Q3/Q8): xray-latest is retired -- the menu/install/deploy
    # functions must NOT exist; the legacy layer must exist instead.
    declare -F xray_latest_menu >/dev/null 2>&1 && { echo 'FAIL: retired xray-latest menu still exists'; failures=$((failures + 1)); } || true
    declare -F xray_latest_install_core >/dev/null 2>&1 && { echo 'FAIL: retired xray-latest core installer still exists'; failures=$((failures + 1)); } || true
    declare -F xray_latest_deploy >/dev/null 2>&1 && { echo 'FAIL: retired xray-latest deployer still exists'; failures=$((failures + 1)); } || true
    declare -F xray_latest_deploy_trio >/dev/null 2>&1 && { echo 'FAIL: retired xray-latest trio deployer still exists'; failures=$((failures + 1)); } || true
    declare -F xray_latest_deploy_quad >/dev/null 2>&1 && { echo 'FAIL: retired xray-latest quad deployer still exists'; failures=$((failures + 1)); } || true
    declare -F xray_latest_ensure_core >/dev/null 2>&1 && { echo 'FAIL: retired xray-latest core ensure still exists'; failures=$((failures + 1)); } || true
    declare -F xray_latest_legacy_detect >/dev/null 2>&1 || { echo 'FAIL: retired xray-latest legacy detector missing'; failures=$((failures + 1)); }
    declare -F xray_latest_legacy_retire >/dev/null 2>&1 || { echo 'FAIL: retired xray-latest legacy handler missing'; failures=$((failures + 1)); }
    declare -F shortcut_migrate_legacy_xray_latest >/dev/null 2>&1 || { echo 'FAIL: shortcut legacy migration missing'; failures=$((failures + 1)); }
    declare -F is_systemd >/dev/null 2>&1 || { echo 'FAIL: is_systemd missing'; failures=$((failures + 1)); }
    declare -F xray_owned >/dev/null 2>&1 || { echo 'FAIL: xray_owned missing'; failures=$((failures + 1)); }
    ( INIT_SYS_EXPECTED='' INIT_SYS='' is_systemd ) && { echo 'FAIL: is_systemd true with neither variable set'; failures=$((failures + 1)); } || true
    ( INIT_SYS=systemd is_systemd ) || { echo 'FAIL: is_systemd false with INIT_SYS=systemd'; failures=$((failures + 1)); }
    ( INIT_SYS_EXPECTED=systemd is_systemd ) || { echo 'FAIL: is_systemd false with INIT_SYS_EXPECTED=systemd'; failures=$((failures + 1)); }
    declare -F cleanup_protocols_menu >/dev/null 2>&1 || { echo 'FAIL: cleanup protocols menu missing'; failures=$((failures + 1)); }
    declare -F remove_single_protocol_menu >/dev/null 2>&1 || { echo 'FAIL: single protocol remover missing'; failures=$((failures + 1)); }
    declare -F clear_all_protocols >/dev/null 2>&1 || { echo 'FAIL: clear all protocols missing'; failures=$((failures + 1)); }
    grep -Fq "XRAY_LATEST_BIN='/usr/local/bin/xray-latest'" "$source_body_file" && { echo 'FAIL: retired xray-latest binary path constant still defined'; failures=$((failures + 1)); } || true
    grep -Fq '每月流量管控 / Monthly Traffic' "$source_body_file" || { echo 'FAIL: traffic up-to-now banner missing'; failures=$((failures + 1)); }
    grep -Fq 'one_click_reality_deploy()' "$source_body_file" || { echo 'FAIL: one-click Reality missing'; failures=$((failures + 1)); }
    # W2-FAIL-2 (matrix4-C): one-click auto-select failure must offer one
    # manual retry on a TTY (same live validation as the wizard) and must
    # return -- never die -- so the deploy aborts back to the menu;
    # unattended runs keep the fail-closed die().
    grep -Fq 'ABOX_AUTO_SNI_SELECTED=$(prompt_reality_sni' "$source_body_file" || { echo 'FAIL: one-click SNI manual retry missing'; failures=$((failures + 1)); }
    grep -Fq 'die "$(tr_msg pi_oneclick_sni_fail)"' "$source_body_file" || { echo 'FAIL: one-click SNI fail-closed die missing'; failures=$((failures + 1)); }
    grep -Fq 'abox_is_fast()' "$source_body_file" || { echo 'FAIL: fast mode helper missing'; failures=$((failures + 1)); }
    grep -Fq 'try_latest_cores_danger()' "$source_body_file" || { echo 'FAIL: try-latest cores missing'; failures=$((failures + 1)); }
    grep -Fq 'xray_ensure_stats()' "$source_body_file" || { echo 'FAIL: xray_ensure_stats missing'; failures=$((failures + 1)); }
    grep -Fq 'multi_user_menu()' "$source_body_file" || { echo 'FAIL: multi_user_menu missing'; failures=$((failures + 1)); }
    grep -Fq 'users_sync()' "$source_body_file" || { echo 'FAIL: users_sync missing'; failures=$((failures + 1)); }
    grep -Fq 'user_guard_tick()' "$source_body_file" || { echo 'FAIL: user_guard_tick missing'; failures=$((failures + 1)); }
    grep -Fq 'setup_user_guard()' "$source_body_file" || { echo 'FAIL: setup_user_guard missing'; failures=$((failures + 1)); }
    grep -Fq 'users_hot_remove()' "$source_body_file" || { echo 'FAIL: users_hot_remove missing'; failures=$((failures + 1)); }
    grep -Fq 'deploy_with_instance_choice()' "$source_body_file" || { echo 'FAIL: deploy_with_instance_choice missing'; failures=$((failures + 1)); }
    grep -Fq 'get_public_ip_swr()' "$source_body_file" || { echo 'FAIL: get_public_ip_swr missing'; failures=$((failures + 1)); }
    # M2: the fresh-probe round must respect the total budget. Fake clock
    # (file-backed so it survives command substitution) advances 5 s per
    # curl call; with a 12 s budget the round must stop after the 3 v4
    # attempts (caps 6, 6, 2) and never try v6.
    if ! (
        _ip_clock="$tmp/ip-fake-clock"
        _ip_calls="$tmp/ip-calls"
        _ip_caps="$tmp/ip-caps"
        printf '1700000000\n' > "$_ip_clock"
        : > "$_ip_calls"; : > "$_ip_caps"
        date() {
            if [[ "${1:-}" == '+%s' ]]; then cat "$_ip_clock"; else command date "$@"; fi
        }
        curl() {
            local _m='' _prev='' _a _n
            for _a in "$@"; do
                [[ "$_prev" == '-m' ]] && _m="$_a"
                _prev="$_a"
            done
            printf 'x\n' >> "$_ip_calls"
            printf '%s\n' "$_m" >> "$_ip_caps"
            _n=$(cat "$_ip_clock"); printf '%s\n' $(( _n + 5 )) > "$_ip_clock"
            return 1
        }
        PUBLIC_IP_TOTAL_BUDGET=12
        ! get_public_ip_fresh >/dev/null 2>&1
        [[ "$(wc -l < "$_ip_calls" | tr -d ' ')" == '3' ]] || exit 1
        [[ "$(tr '\n' ' ' < "$_ip_caps")" == '6 6 2 ' ]] || exit 1
    ); then echo 'FAIL: public-IP fresh probe must stop at the total budget (3 v4 attempts, caps 6/6/2, no v6)'; failures=$((failures + 1)); fi
    grep -Fq '_ip_geo_fetch_now()' "$source_body_file" || { echo 'FAIL: _ip_geo_fetch_now missing'; failures=$((failures + 1)); }
    grep -Fq '_MI_SNI_LIST' "$source_body_file" || { echo 'FAIL: SNI list missing'; failures=$((failures + 1)); }
    grep -Fq '_MI_USER_RECS' "$source_body_file" || { echo 'FAIL: user records missing'; failures=$((failures + 1)); }
    grep -Fq 'mi_u_blocked' "$source_body_file" || { echo 'FAIL: mi_u_blocked missing'; failures=$((failures + 1)); }
    grep -Fq 'mi_users_none' "$source_body_file" || { echo 'FAIL: mi_users_none missing'; failures=$((failures + 1)); }
    grep -Fq 'mi_u_days' "$source_body_file" || { echo 'FAIL: mi_u_days missing'; failures=$((failures + 1)); }
    grep -Fq 'node_sni_menu' "$source_body_file" || { echo 'FAIL: node_sni_menu missing'; failures=$((failures + 1)); }
    grep -Fq 'sni_prompt_or_auto' "$source_body_file" || { echo 'FAIL: sni_prompt_or_auto missing'; failures=$((failures + 1)); }
    grep -Fq 'statsUserUplink' "$source_body_file" || { echo 'FAIL: per-user stats policy missing'; failures=$((failures + 1)); }
    grep -Fq 'write_full_uuid_list_to_file' "$source_body_file" || { echo 'FAIL: extra-UUID full-list writer missing (server-side revocation path)'; failures=$((failures + 1)); }
    # Exercise multi-UUID validation/deduplication on a temporary fixture; never touch /etc/ddr.
    _saved_extra_uuid_file="$EXTRA_UUID_FILE"
    _saved_uuid_set="${UUID+x}"
    _saved_uuid_value="${UUID:-}"
    EXTRA_UUID_FILE="$tmp/extra-uuids-fixture"
    UUID='11111111-1111-1111-1111-111111111111'
    printf '%s\n' \
        '11111111-1111-1111-1111-111111111111' \
        'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' \
        'AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA' \
        'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb' \
        'aaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' \
        'zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz' > "$EXTRA_UUID_FILE"
    # TRAP-7: explicit failure check (fail-closed in self-test).
    if ! _extra_uuid_actual=$(list_extra_uuids); then
        echo 'FAIL: list_extra_uuids failed on a readable file'; failures=$((failures + 1))
    fi
    _extra_uuid_expected=$'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\nbbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
    [[ "$_extra_uuid_actual" == "$_extra_uuid_expected" ]] || { echo 'FAIL: multi-UUID format validation, primary exclusion, or case-insensitive deduplication'; failures=$((failures + 1)); }
    EXTRA_UUID_FILE="$_saved_extra_uuid_file"
    if [[ "$_saved_uuid_set" == x ]]; then UUID="$_saved_uuid_value"; else unset UUID; fi
    unset _saved_extra_uuid_file _saved_uuid_set _saved_uuid_value _extra_uuid_actual _extra_uuid_expected
    grep -Fq 'XHTTP-$client_uuid' "$source_body_file" || { echo 'FAIL: Clash extra UUID XHTTP entries missing'; failures=$((failures + 1)); }
    grep -Fq 'probe_core_sources_banner()' "$source_body_file" || { echo 'FAIL: download source probe missing'; failures=$((failures + 1)); }
    grep -Fq 'abox_fetch_guard_start()' "$source_body_file" || { echo 'FAIL: fetch budget guard missing'; failures=$((failures + 1)); }
    grep -Fq 'abox_deploy_watchdog_loop()' "$source_body_file" || { echo 'FAIL: fetch watchdog missing'; failures=$((failures + 1)); }
    grep -Fq 'preserve_uninstall_transaction_backup()' "$source_body_file" || { echo 'FAIL: uninstall backup preserve missing'; failures=$((failures + 1)); }
    grep -Fq 'restore_user_guard_cron_block()' "$source_body_file" || { echo 'FAIL: restore USERGUARD reinstall missing'; failures=$((failures + 1)); }
    grep -Fq 'report_restore_cron_status()' "$source_body_file" || { echo 'FAIL: restore cron status report missing'; failures=$((failures + 1)); }
    grep -Fq 'fetch_abox_mirror_asset()' "$source_body_file" || { echo 'FAIL: mirror asset helper missing'; failures=$((failures + 1)); }

    assert_ok valid_ip_pref ipv4
    assert_ok valid_ip_pref ipv6
    assert_ok valid_ip_pref dual
    assert_bad valid_ip_pref both
    assert_ok valid_timezone_name UTC
    assert_bad valid_timezone_name '../etc/passwd'
    [[ "$(timezone_for_country CN)" == 'Asia/Shanghai' ]] || { echo 'FAIL: CN timezone heuristic'; failures=$((failures + 1)); }
    [[ "$(timezone_for_country US)" == 'America/New_York' ]] || { echo 'FAIL: US timezone heuristic'; failures=$((failures + 1)); }
    grep -Fq 'ABOX_SNI_DEFAULT_MAX=8192' "$source_body_file" || { echo 'FAIL: SNI default max missing'; failures=$((failures + 1)); }
    [[ "$(xray_version_compare v26.7.28 v26.3.27)" == '1' ]] || { echo 'FAIL: Xray version comparison'; failures=$((failures + 1)); }
    [[ "$(xray_version_compare v26.7.28 v26.7.28)" == '0' ]] || { echo 'FAIL: Xray compatibility pin comparison'; failures=$((failures + 1)); }
    [[ "$(xray_version_compare v26.3.27 v26.3.27)" == '0' ]] || { echo 'FAIL: Xray equal version comparison'; failures=$((failures + 1)); }
    [[ "$(xray_version_compare v26.3.27 v26.7.28)" == '-1' ]] || { echo 'FAIL: Xray reverse version comparison'; failures=$((failures + 1)); }
    [[ "$(core_version_compare v26.7.28 v26.3.27)" == '1' ]] || { echo 'FAIL: Xray prerelease-tag target should not downgrade a newer core'; failures=$((failures + 1)); }
    [[ "$(core_version_compare app/v2.13.0 v2.12.3)" == '1' ]] || { echo 'FAIL: Hysteria app/ release tag comparison'; failures=$((failures + 1)); }
    [[ "$(core_version_from_output 'sing-box version 1.14.4')" == '1.14.4' ]] || { echo 'FAIL: sing-box version extraction'; failures=$((failures + 1)); }
    [[ "$(core_version_compare 1.14.4 v1.14.0)" == '1' ]] || { echo 'FAIL: sing-box 1.14.4 must clear the Snell v6 minimum'; failures=$((failures + 1)); }
    [[ "$(core_version_compare 1.13.9 v1.14.0)" == '-1' ]] || { echo 'FAIL: sing-box 1.13.9 must fail the Snell v6 minimum'; failures=$((failures + 1)); }
    # D-leg (cloudflared protocol switch): the getter defaults to
    # http2 and falls back on illegal values; the unit args builder
    # carries the persisted protocol. Temp file paths keep the test
    # off the live /etc/ddr state.
    local _cf_old_proto_file="${ABOX_CF_PROTOCOL_FILE:-}" _cf_old_state="${ARGO_STATE_FILE:-}"
    ABOX_CF_PROTOCOL_FILE="$tmp/cf-protocol"
    ARGO_STATE_FILE="$tmp/argo-state"
    printf '%s\n' 'vmess_port=28080' 'vless_port=28081' > "$ARGO_STATE_FILE"
    [[ "$(_cf_protocol_get)" == 'http2' ]] || { echo 'FAIL: cf protocol must default to http2'; failures=$((failures + 1)); }
    _cf_protocol_set quic || { echo 'FAIL: cf protocol set quic'; failures=$((failures + 1)); }
    [[ "$(_cf_protocol_get)" == 'quic' ]] || { echo 'FAIL: cf protocol must read back quic'; failures=$((failures + 1)); }
    [[ "$(argo_unit_args argo-vmess)" == 'tunnel --no-autoupdate --edge-ip-version auto --protocol quic --url http://127.0.0.1:28080' ]] || { echo 'FAIL: argo vmess unit args must carry the quic protocol'; failures=$((failures + 1)); }
    [[ "$(argo_unit_args argo-vless)" == 'tunnel --no-autoupdate --edge-ip-version auto --protocol quic --url http://127.0.0.1:28081' ]] || { echo 'FAIL: argo vless unit args must carry the quic protocol'; failures=$((failures + 1)); }
    [[ "$(argo_unit_args argo)" == 'tunnel --no-autoupdate --edge-ip-version auto --protocol quic run' ]] || { echo 'FAIL: argo fixed unit args must carry the quic protocol'; failures=$((failures + 1)); }
    printf '%s\n' 'bogus' > "$ABOX_CF_PROTOCOL_FILE"
    [[ "$(_cf_protocol_get)" == 'http2' ]] || { echo 'FAIL: cf protocol must fall back to http2 on illegal value'; failures=$((failures + 1)); }
    { _cf_protocol_set bogus; [[ "$?" == 1 ]]; } || { echo 'FAIL: cf protocol set must reject illegal value'; failures=$((failures + 1)); }
    ABOX_CF_PROTOCOL_FILE="$_cf_old_proto_file"
    ARGO_STATE_FILE="$_cf_old_state"
    grep -Fq 'upa) prepare_noninteractive_service_control; argo_update_cloudflared' "$source_body_file" || { echo 'FAIL: upa CLI dispatch missing'; failures=$((failures + 1)); }
    grep -Fq 'bash install.sh upa' "$source_body_file" || { echo 'FAIL: upa help text missing'; failures=$((failures + 1)); }
    grep -Fq -- '--vless-enc)' "$source_body_file" || { echo 'FAIL: --vless-enc CLI dispatch missing'; failures=$((failures + 1)); }
    grep -Fq 'bash install.sh --vless-enc' "$source_body_file" || { echo 'FAIL: --vless-enc help text missing'; failures=$((failures + 1)); }
    grep -Fq -- '--protocol ${_proto}' "$source_body_file" || { echo 'FAIL: wallos cftunnel unit must carry the persisted protocol'; failures=$((failures + 1)); }
    [[ "$(core_version_compare v1.15.0-alpha.12 v1.15.0)" == '-1' ]] || { echo 'FAIL: SemVer prerelease must sort below final release'; failures=$((failures + 1)); }
    [[ "$(core_version_compare v1.15.0-alpha.12 v1.14.3)" == '1' ]] || { echo 'FAIL: newer SemVer prerelease major/minor/patch ordering'; failures=$((failures + 1)); }
    [[ "$(core_version_compare v1.15.0-alpha.12 v1.15.0-alpha.2)" == '1' ]] || { echo 'FAIL: numeric SemVer prerelease identifier ordering'; failures=$((failures + 1)); }
    # Item 3 (Argo gate 3): cloudflared override target + upa + downgrade
    # guard. All state is redirected into $tmp; the live /etc/ddr and
    # /usr/local/bin paths are never touched. Network is stubbed: curl
    # serves fixture binaries, fetch_util_mirror_asset fails fast unless
    # told to serve, and sha256sum is faked ONLY while _CF_STUB_SHA is
    # set (the mismatch gate always runs the real sha256sum). Every
    # install/upa/register call that can die() runs in a subshell so a
    # failure cannot kill the self-test process.
    local _cf_old_version_file="${ABOX_CF_VERSION_FILE:-}" _cf_old_bin="${ABOX_CF_BIN:-}" _cf_old_owned="${ABOX_CF_OWNED_FILE:-}" _cf_old_arch="${SB_ARCH:-}" _cf_old_xray_arch="${XRAY_ARCH:-}" _cf_old_hy2_arch="${HY2_ARCH:-}" _cf_old_unit_dir="${ABOX_CF_UNIT_DIR:-}" _cf_old_init="${INIT_SYS:-}"
    local _cf_ddr="$tmp/cf-ddr" _cf_bin_dir="$tmp/cf-bin" _cf_units="$tmp/cf-units" _cf_log="$tmp/cf-curl.log" _cf_restart_log="$tmp/cf-restarts.log"
    local _cf_pin_sha='' _cf_112_sha='' _cf_eff_out='' _cf_rc=0 _cf_out='' _cf_n=0 _cf_hash_before='' _cf_holder='' _cf_saved_fetch='' _cf_fixture_a_sha='' _cf_saved_trusted=''
    mkdir -p "$_cf_ddr" "$_cf_bin_dir" "$_cf_units" || { echo 'FAIL: cf test dirs'; failures=$((failures + 1)); }
    : > "$_cf_log"; : > "$_cf_restart_log"
    ABOX_CF_VERSION_FILE="$_cf_ddr/.abox-cloudflared-version"
    ABOX_CF_BIN="$_cf_bin_dir/cloudflared"
    ABOX_CF_OWNED_FILE="$_cf_ddr/.abox-cloudflared-owned"
    ABOX_CF_UNIT_DIR="$_cf_units"
    INIT_SYS='systemd'
    get_architecture
    case "$SB_ARCH" in
        amd64) _cf_pin_sha="$CLOUDFLARED_SHA256_AMD64"; _cf_112_sha='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' ;;
        arm64) _cf_pin_sha="$CLOUDFLARED_SHA256_ARM64"; _cf_112_sha='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' ;;
        *) echo 'FAIL: cf test arch unsupported'; failures=$((failures + 1)) ;;
    esac
    _CF_STUB_LATEST='2026.12.0' _CF_STUB_API_SHA='' _CF_STUB_API_FAIL='' _CF_STUB_API_MISMATCH='' _CF_STUB_SERVE='' _CF_STUB_SHA='' _CF_STUB_MIRROR_SERVE='' _CF_STUB_ACTIVE='' _CF_STUB_SHA_PATHS='' _CF_STUB_FIXTURE_DIR="$tmp"
    _cf_make_fake_bin() { # $1=path $2=version
        { printf '%s\n' '#!/usr/bin/env bash' 'if [[ "${1:-}" == "--version" ]]; then' "    printf 'cloudflared version $2 (built fake)\\n'" '    exit 0' 'fi' 'exit 0'; } > "$1" || return 1
        chmod 755 "$1" || return 1
    }
    _cf_make_unparsable_bin() { # $1=path
        { printf '%s\n' '#!/usr/bin/env bash' 'if [[ "${1:-}" == "--version" ]]; then' "    printf 'not a version string\\n'" '    exit 0' 'fi' 'exit 0'; } > "$1" || return 1
        chmod 755 "$1" || return 1
    }
    curl() {
        local _a='' _prev='' _dest='' _url=''
        for _a in "$@"; do
            case "$_a" in
                https://github.com/cloudflare/cloudflared/releases/latest)
                    printf '%s' "https://github.com/cloudflare/cloudflared/releases/tag/${_CF_STUB_LATEST:-2026.12.0}"
                    return 0 ;;
            esac
        done
        for _a in "$@"; do
            if [[ "$_prev" == '-o' ]]; then _dest="$_a"; fi
            _prev="$_a"
        done
        _url="$_a"
        printf '%s -> %s\n' "$_url" "$_dest" >> "$_cf_log"
        if [[ -n "${_CF_STUB_SERVE:-}" && -f "$_CF_STUB_SERVE" && -n "$_dest" ]]; then
            cp -- "$_CF_STUB_SERVE" "$_dest" || return 1
            return 0
        fi
        return 1
    }
    local _cf_saved_github_api=''
    _cf_saved_github_api=$(declare -f github_api_get)
    github_api_get() {
        local _url="${1:-}" _ver="${_CF_STUB_LATEST:-2026.12.0}" _sha="${_CF_STUB_API_SHA:-}" _body_sha=''
        [[ -z "${_CF_STUB_API_FAIL:-}" ]] || return 1
        case "$_url" in
            */releases/latest) ;;
            */releases/tags/*)
                _ver="${_url##*/tags/}"
                if [[ "$_ver" != '2026.12.1' && "$_ver" != "${_CF_STUB_LATEST:-}" ]]; then
                    _sha=$(_cf_trusted_sha256 "$_ver" "$SB_ARCH" 2>/dev/null) || return 1
                fi
                ;;
            *) return 1 ;;
        esac
        if [[ -z "$_sha" ]]; then
            if [[ "$_ver" == '2026.12.1' ]]; then _sha="$_cf_112_sha";
            elif [[ "$_ver" == '2026.12.2' ]]; then _sha='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
            else _sha=$(_cf_trusted_sha256 "$_ver" "$SB_ARCH" 2>/dev/null) || return 1; fi
        fi
        _body_sha="$_sha"
        [[ -z "${_CF_STUB_API_MISMATCH:-}" ]] || _body_sha='cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'
        jq -nc --arg tag "$_ver" --arg arch "$SB_ARCH" --arg sha "$_sha" --arg body_sha "$_body_sha" '{tag_name:$tag,draft:false,prerelease:false,body:("SHA256 Checksums\ncloudflared-linux-"+$arch+": "+$body_sha+"\n"),assets:[{name:("cloudflared-linux-"+$arch),digest:("sha256:"+$sha),browser_download_url:("https://github.com/cloudflare/cloudflared/releases/download/"+$tag+"/cloudflared-linux-"+$arch)}]}'
    }
    _cf_saved_fetch=$(declare -f fetch_util_mirror_asset)
    fetch_util_mirror_asset() { # $1=leaf $2=dest
        printf 'mirror:%s -> %s\n' "$1" "$2" >> "$_cf_log"
        if [[ -n "${_CF_STUB_MIRROR_SERVE:-}" && -f "$_CF_STUB_MIRROR_SERVE" ]]; then
            cp -- "$_CF_STUB_MIRROR_SERVE" "$2" || return 1
            return 0
        fi
        return 1
    }
    # G4-01 (arb-B): the sha stub is CONTENT-AWARE. The old stub
    # returned _CF_STUB_SHA for EVERY file, so an unidentified
    # binary identified as whatever version the stub stood for --
    # exactly the confusion digest-first identification must end.
    # Now a file is faked only when its bytes are the release
    # _CF_STUB_SHA stands for: the served/mirror fixture, a
    # known-version fixture (its version's trusted digest), or a
    # path listed in _CF_STUB_SHA_PATHS (Q4-4 round-3 test: a
    # logging binary whose bytes match no fixture but must identify
    # as the stubbed version). Anything else hashes for real, so
    # tampered/unknown bytes stay unidentified.
    sha256sum() {
        if [[ -n "${_CF_STUB_SHA_FAIL:-}" ]]; then return 1; fi
        if [[ -n "${_CF_STUB_SHA:-}" && -n "${1:-}" && -f "${1:-}" ]]; then
            if [[ " ${_CF_STUB_SHA_PATHS:-} " == *" ${1:-} "* ]]; then
                printf '%s  %s\n' "$_CF_STUB_SHA" "$1"
                return 0
            fi
            local _cf_real='' _cf_serve='' _cf_ver='' _cf_fx='' _cf_t=''
            _cf_real=$(command sha256sum "$1" 2>/dev/null | awk '{print $1}') || return 1
            for _cf_serve in "${_CF_STUB_SERVE:-}" "${_CF_STUB_MIRROR_SERVE:-}"; do
                [[ -n "$_cf_serve" ]] || continue
                if [[ -f "$_cf_serve" ]] && [[ "$(command sha256sum "$_cf_serve" 2>/dev/null | awk '{print $1}')" == "$_cf_real" ]]; then
                    printf '%s  %s\n' "$_CF_STUB_SHA" "$1"
                    return 0
                fi
            done
            for _cf_ver in $CLOUDFLARED_KNOWN_VERSIONS; do
                # NOTE: the fixture dir comes from _CF_STUB_FIXTURE_DIR,
                # NOT $tmp: install_cloudflared declares a `tmp` local
                # (its staging dir), which shadows the self-test $tmp
                # under dynamic scoping and would make every fixture
                # path resolve to /cf-fixture-<ver> (never a match).
                _cf_fx="${_CF_STUB_FIXTURE_DIR:-}/cf-fixture-$_cf_ver"
                if [[ -f "$_cf_fx" ]] && [[ "$(command sha256sum "$_cf_fx" 2>/dev/null | awk '{print $1}')" == "$_cf_real" ]]; then
                    _cf_t=$(_cf_trusted_sha256 "$_cf_ver" "$SB_ARCH" 2>/dev/null || true)
                    if [[ -n "$_cf_t" ]]; then
                        printf '%s  %s\n' "$_cf_t" "$1"
                        return 0
                    fi
                fi
            done
        fi
        command sha256sum "$@"
    }
    # Q4-5: a controllable comparator failure for the fail-closed tests.
    local _cf_saved_cmp=''
    _cf_saved_cmp=$(declare -f core_version_compare)
    eval "$(declare -f core_version_compare | sed '1s/^core_version_compare/_core_version_compare_real/')"
    core_version_compare() { if [[ -n "${_CF_STUB_CMP_FAIL:-}" ]]; then return 2; fi; _core_version_compare_real "$@"; }
    systemctl() {
        printf 'systemctl %s\n' "$*" >> "$_cf_restart_log"
        if [[ "$1" == 'is-active' ]]; then
            local _n="${@: -1}"
            [[ " ${_CF_STUB_ACTIVE:-} " == *" $_n "* ]] && return 0 || return 1
        fi
        if [[ "$1" == 'is-failed' ]]; then
            local _n="${@: -1}"
            [[ " ${_CF_STUB_FAILED:-} " == *" $_n "* ]] && return 0 || return 1
        fi
        if [[ "$1" == 'restart' && " ${_CF_STUB_RESTART_FAIL:-} " == *" $2 "* ]]; then return 1; fi
        return 0
    }
    # S1: the trusted-digest lookup maps version+arch to the vetted value.
    [[ "$(_cf_trusted_sha256 2026.12.0 amd64)" == "$CLOUDFLARED_SHA256_AMD64" ]] || { echo 'FAIL: cf trusted sha must return the pin amd64 digest'; failures=$((failures + 1)); }
    [[ "$(_cf_trusted_sha256 2026.12.0 arm64)" == "$CLOUDFLARED_SHA256_ARM64" ]] || { echo 'FAIL: cf trusted sha must return the pin arm64 digest'; failures=$((failures + 1)); }
    [[ "$(_cf_trusted_sha256 2026.12.0 amd64)" != "$CLOUDFLARED_SHA256_ARM64" ]] || { echo 'FAIL: cf trusted sha must not mix architectures'; failures=$((failures + 1)); }
    [[ "$(_cf_trusted_sha256 2026.11.2 "$SB_ARCH")" =~ ^[0-9a-f]{64}$ ]] || { echo 'FAIL: cf trusted sha must retain the vetted 2026.11.2 digest for this arch'; failures=$((failures + 1)); }
    { _cf_trusted_sha256 2026.12.1 amd64 >/dev/null 2>&1; [[ "$?" == 1 ]]; } || { echo 'FAIL: cf trusted sha must refuse a dynamic latest with no vetted digest'; failures=$((failures + 1)); }
    # Round 2 (Q4-4): the digest-identified version list must stay in
    # sync with the trusted table -- every listed version needs a
    # non-empty trusted digest for both architectures, or the next pin
    # change silently drops a version from identification.
    # Round 3: also check the reverse direction cannot go vacuously
    # wrong -- the list must be non-empty, contain the pin, and every
    # digest must be a well-formed 64-hex value.
    [[ -n "$CLOUDFLARED_KNOWN_VERSIONS" ]] || { echo 'FAIL: cf known version list must not be empty'; failures=$((failures + 1)); }
    [[ " $CLOUDFLARED_KNOWN_VERSIONS " == *" $CLOUDFLARED_VERSION "* ]] || { echo 'FAIL: cf known version list must contain the pin'; failures=$((failures + 1)); }
    for _cf_kv in $CLOUDFLARED_KNOWN_VERSIONS; do
        [[ -n "$(_cf_trusted_sha256 "$_cf_kv" amd64 2>/dev/null)" ]] || { echo "FAIL: cf known version $_cf_kv must have a trusted amd64 digest"; failures=$((failures + 1)); }
        [[ -n "$(_cf_trusted_sha256 "$_cf_kv" arm64 2>/dev/null)" ]] || { echo "FAIL: cf known version $_cf_kv must have a trusted arm64 digest"; failures=$((failures + 1)); }
        [[ "$(_cf_trusted_sha256 "$_cf_kv" amd64 2>/dev/null)" =~ ^[0-9a-f]{64}$ ]] || { echo "FAIL: cf known version $_cf_kv amd64 digest must be 64 hex"; failures=$((failures + 1)); }
        [[ "$(_cf_trusted_sha256 "$_cf_kv" arm64 2>/dev/null)" =~ ^[0-9a-f]{64}$ ]] || { echo "FAIL: cf known version $_cf_kv arm64 digest must be 64 hex"; failures=$((failures + 1)); }
    done
    # Round 4 (GPT round 3): the table is a source of truth too -- a
    # version with a vetted digest that is missing from
    # CLOUDFLARED_KNOWN_VERSIONS would be unidentifiable, and the
    # list->table loop above cannot see it.
    _cf_table_vers=$(awk '/^_cf_trusted_sha256\(\) \{/{f=1; next} f && /^}/{f=0} f' "$source_body_file" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | sort -u)
    [[ -n "$_cf_table_vers" ]] || { echo 'FAIL: cf trusted table must list at least one version'; failures=$((failures + 1)); }
    for _cf_tv in $_cf_table_vers; do
        [[ " $CLOUDFLARED_KNOWN_VERSIONS " == *" $_cf_tv "* ]] || { echo "FAIL: cf trusted-table version $_cf_tv must be listed in CLOUDFLARED_KNOWN_VERSIONS"; failures=$((failures + 1)); }
    done
    # S2: the target file is parsed strictly: one X.Y.Z line, nothing else.
    rm -f "$ABOX_CF_VERSION_FILE"
    { _cf_read_target >/dev/null 2>&1; [[ "$?" == 1 ]]; } || { echo 'FAIL: cf read target must report absent (rc 1) with no file'; failures=$((failures + 1)); }
    printf '%s\n' '2026.12.1' > "$ABOX_CF_VERSION_FILE"
    [[ "$(_cf_read_target)" == '2026.12.1' ]] || { echo 'FAIL: cf read target must return the single-line version'; failures=$((failures + 1)); }
    printf '%s' '2026.12.1' > "$ABOX_CF_VERSION_FILE"
    [[ "$(_cf_read_target)" == '2026.12.1' ]] || { echo 'FAIL: cf read target must accept a version without trailing newline'; failures=$((failures + 1)); }
    printf '%s\n%s\n' '2026.12.1' '2026.12.0' > "$ABOX_CF_VERSION_FILE"
    { _cf_read_target >/dev/null 2>&1; [[ "$?" == 2 ]]; } || { echo 'FAIL: cf read target must reject a multi-line file (rc 2)'; failures=$((failures + 1)); }
    printf '%s\n' ' 2026.12.1 ' > "$ABOX_CF_VERSION_FILE"
    { _cf_read_target >/dev/null 2>&1; [[ "$?" == 2 ]]; } || { echo 'FAIL: cf read target must reject padded whitespace (rc 2)'; failures=$((failures + 1)); }
    : > "$ABOX_CF_VERSION_FILE"
    { _cf_read_target >/dev/null 2>&1; [[ "$?" == 2 ]]; } || { echo 'FAIL: cf read target must reject an empty file (rc 2)'; failures=$((failures + 1)); }
    rm -f "$ABOX_CF_VERSION_FILE"
    ln -s "$_cf_ddr/nope" "$ABOX_CF_VERSION_FILE"
    { _cf_read_target >/dev/null 2>&1; [[ "$?" == 2 ]]; } || { echo 'FAIL: cf read target must reject a symlink (rc 2)'; failures=$((failures + 1)); }
    rm -f "$ABOX_CF_VERSION_FILE"
    # Q4-9: the reader validates file bytes, not Bash's decoded string
    # (read -r drops NULs, so a NUL-padded file used to decode clean).
    printf '2026.12.1\0\n' > "$ABOX_CF_VERSION_FILE"
    { _cf_read_target >/dev/null 2>&1; [[ "$?" == 2 ]]; } || { echo 'FAIL: cf read target must reject a NUL-containing file (rc 2)'; failures=$((failures + 1)); }
    # Round 4 (GPT round 3): the 1 KiB bound is enforced on the bytes
    # actually read, not on a separate size check -- a 1025-byte
    # grammatically valid version is refused, a 1024-byte one reads.
    { head -c 1020 /dev/zero | tr '\0' '9'; printf '.1.1\n'; } > "$ABOX_CF_VERSION_FILE"
    { _cf_read_target >/dev/null 2>&1; [[ "$?" == 2 ]]; } || { echo 'FAIL: cf read target must reject an oversized valid version (rc 2)'; failures=$((failures + 1)); }
    { head -c 1019 /dev/zero | tr '\0' '9'; printf '.1.1\n'; } > "$ABOX_CF_VERSION_FILE"
    _cf_v=$(_cf_read_target 2>/dev/null); _cf_rc=$?
    [[ "$_cf_rc" == 0 && "${#_cf_v}" == 1023 ]] || { echo 'FAIL: cf read target must accept a 1024-byte valid version'; failures=$((failures + 1)); }
    rm -f "$ABOX_CF_VERSION_FILE"
    # S3: the state dir is prepared safely and the target is written atomically 0600.
    local _cf_missing_dir="$tmp/cf-no-such-dir"
    ABOX_CF_VERSION_FILE="$_cf_missing_dir/.abox-cloudflared-version"
    { _cf_state_dir_prepare; } || { echo 'FAIL: cf state dir prepare must create a missing dir'; failures=$((failures + 1)); }
    [[ -d "$_cf_missing_dir" ]] || { echo 'FAIL: cf state dir must exist after prepare'; failures=$((failures + 1)); }
    rm -rf "$_cf_missing_dir"
    { _cf_target_set 2026.12.1; } || { echo 'FAIL: cf target set must create a missing state dir'; failures=$((failures + 1)); }
    [[ "$(cat "$ABOX_CF_VERSION_FILE")" == '2026.12.1' && "$(wc -l < "$ABOX_CF_VERSION_FILE")" == '1' ]] || { echo 'FAIL: cf target file must hold exactly one version line'; failures=$((failures + 1)); }
    [[ "$(stat -c %a "$ABOX_CF_VERSION_FILE")" == '600' ]] || { echo 'FAIL: cf target file must be 0600'; failures=$((failures + 1)); }
    { _cf_target_set bogus; [[ "$?" == 1 ]]; } || { echo 'FAIL: cf target set must reject a malformed version'; failures=$((failures + 1)); }
    rm -f "$ABOX_CF_VERSION_FILE"
    ln -s "$_cf_ddr/nope" "$ABOX_CF_VERSION_FILE"
    { _cf_target_set 2026.12.1; [[ "$?" == 1 ]]; } || { echo 'FAIL: cf target set must refuse a symlinked target file'; failures=$((failures + 1)); }
    [[ -L "$ABOX_CF_VERSION_FILE" ]] || { echo 'FAIL: cf target set must leave a refused symlink alone'; failures=$((failures + 1)); }
    rm -f "$ABOX_CF_VERSION_FILE"
    ln -s "$_cf_ddr" "$tmp/cf-ddr-link"
    ABOX_CF_VERSION_FILE="$tmp/cf-ddr-link/.abox-cloudflared-version"
    { _cf_state_dir_prepare; [[ "$?" == 1 ]]; } || { echo 'FAIL: cf state dir prepare must refuse a symlinked dir'; failures=$((failures + 1)); }
    ABOX_CF_VERSION_FILE="$_cf_ddr/.abox-cloudflared-version"
    # Q4-3: the lock and clear paths honour the state-dir safety checks.
    printf 'ORIGINAL-CONTENT' > "$tmp/cf-victim.txt"
    rm -f "$_cf_ddr/.abox-cloudflared.lock"
    ln -s "$tmp/cf-victim.txt" "$_cf_ddr/.abox-cloudflared.lock"
    ( _cf_lock_acquire >/dev/null 2>&1; [[ "$?" == 1 ]] ) || { echo 'FAIL: cf lock acquire must refuse a symlinked lock leaf'; failures=$((failures + 1)); }
    [[ "$(cat "$tmp/cf-victim.txt" 2>/dev/null)" == 'ORIGINAL-CONTENT' ]] || { echo 'FAIL: cf lock acquire must not truncate a symlinked victim'; failures=$((failures + 1)); }
    ( _cf_lock_release ) >/dev/null 2>&1 || true
    rm -f "$_cf_ddr/.abox-cloudflared.lock"
    mkdir -p "$tmp/cf-realdir"
    printf '%s\n' '2026.12.1' > "$tmp/cf-realdir/.abox-cloudflared-version"
    ln -sfn "$tmp/cf-realdir" "$tmp/cf-linkdir"
    ABOX_CF_VERSION_FILE="$tmp/cf-linkdir/.abox-cloudflared-version"
    ( _cf_target_clear >/dev/null 2>&1; [[ "$?" == 1 ]] ) || { echo 'FAIL: cf target clear must refuse a symlinked state dir'; failures=$((failures + 1)); }
    [[ -e "$tmp/cf-realdir/.abox-cloudflared-version" ]] || { echo 'FAIL: cf target clear must not unlink through a symlinked dir'; failures=$((failures + 1)); }
    ABOX_CF_VERSION_FILE="$_cf_ddr/.abox-cloudflared-version"
    # S4: effective-target resolution (override wins; stale override falls back to pin).
    rm -f "$ABOX_CF_VERSION_FILE"
    [[ "$(_cf_effective_target 2>/dev/null)" == '2026.12.0 pin' ]] || { echo 'FAIL: cf effective target must be the pin with no override'; failures=$((failures + 1)); }
    printf '%s\n' '2026.12.1' > "$ABOX_CF_VERSION_FILE"
    [[ "$(_cf_effective_target 2>/dev/null)" == '2026.12.1 override' ]] || { echo 'FAIL: cf effective target must prefer a valid override'; failures=$((failures + 1)); }
    printf '%s\n' '2026.9.9' > "$ABOX_CF_VERSION_FILE"
    _cf_eff_out="$(_cf_effective_target 2>/dev/null)"
    [[ "$_cf_eff_out" == '2026.12.0 pin' ]] || { echo 'FAIL: cf effective target must fall back to the pin for an override below the pin'; failures=$((failures + 1)); }
    _cf_eff_out="$(_cf_effective_target 2>&1 >/dev/null)"
    [[ "$_cf_eff_out" == *'2026.9.9'* ]] || { echo 'FAIL: cf effective target must warn about an override below the pin'; failures=$((failures + 1)); }
    printf '%s\n%s\n' '2026.12.1' '2026.12.0' > "$ABOX_CF_VERSION_FILE"
    { _cf_effective_target >/dev/null 2>&1; [[ "$?" == 1 ]]; } || { echo 'FAIL: cf effective target must fail on a malformed file'; failures=$((failures + 1)); }
    rm -f "$ABOX_CF_VERSION_FILE"
    _CF_STUB_LATEST='2026.12.1'; _CF_STUB_API_MISMATCH=1
    [[ "$(_cf_candidate_for_install 2026.12.0 pin "$SB_ARCH" 2>/dev/null)" == "2026.12.0 $_cf_pin_sha pin" ]] || { echo 'FAIL: cf digest mismatch must fall back to the verified floor'; failures=$((failures + 1)); }
    _CF_STUB_API_MISMATCH=''; _CF_STUB_API_FAIL=1
    [[ "$(_cf_candidate_for_install 2026.12.0 pin "$SB_ARCH" 2>/dev/null)" == "2026.12.0 $_cf_pin_sha pin" ]] || { echo 'FAIL: cf API failure must fall back to the verified floor'; failures=$((failures + 1)); }
    _CF_STUB_API_FAIL=''; _CF_STUB_LATEST='2026.11.2'
    [[ "$(_cf_candidate_for_install 2026.12.0 pin "$SB_ARCH" 2>/dev/null)" == "2026.12.0 $_cf_pin_sha pin" ]] || { echo 'FAIL: cf latest below floor must not downgrade'; failures=$((failures + 1)); }
    _CF_STUB_LATEST='2026.12.0'
    # S5: no override -> install the pin; a plain install records the verified candidate.
    # Q6-S5: the install must prove byte integrity, not just plumbing.
    # The trust entry is fixture A's REAL digest (computed with the real
    # sha256sum), the sha stub is unset so the real sha256sum runs, and a
    # second fixture B printing the same version must then fail at cf_sha
    # without touching the installed binary or target.
    rm -f "$ABOX_CF_BIN" "$ABOX_CF_VERSION_FILE" "$ABOX_CF_OWNED_FILE"
    _cf_make_fake_bin "$tmp/cf-fixture-2026.12.0" '2026.12.0' || { echo 'FAIL: cf fixture 2026.12.0'; failures=$((failures + 1)); }
    _cf_fixture_a_sha=$(command sha256sum "$tmp/cf-fixture-2026.12.0" | awk '{print $1}')
    [[ "$_cf_fixture_a_sha" =~ ^[0-9a-f]{64}$ ]] || { echo 'FAIL: cf fixture A digest must be a 64-hex sha256'; failures=$((failures + 1)); }
    _cf_saved_trusted=$(declare -f _cf_trusted_sha256)
    eval "${_cf_saved_trusted/#_cf_trusted_sha256/_cf_trusted_sha256_prod}"
    _cf_trusted_sha256() {
        if [[ "${1:-}:${2:-}" == "2026.12.0:${SB_ARCH}" ]]; then printf '%s' "$_cf_fixture_a_sha"; return 0; fi
        _cf_trusted_sha256_prod "$1" "$2"
    }
    _CF_STUB_SERVE="$tmp/cf-fixture-2026.12.0"; _CF_STUB_SHA=''; _CF_STUB_API_SHA="$_cf_fixture_a_sha"; _CF_STUB_MIRROR_SERVE=''
    : > "$_cf_log"
    ( install_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf install of the pin must succeed'; failures=$((failures + 1)); }
    [[ "$("$ABOX_CF_BIN" --version 2>/dev/null)" == *'2026.12.0'* ]] || { echo 'FAIL: cf install must place the pin binary'; failures=$((failures + 1)); }
    [[ "$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)" == '2026.12.0' ]] || { echo 'FAIL: cf plain install must record the verified candidate target'; failures=$((failures + 1)); }
    [[ -f "$ABOX_CF_OWNED_FILE" ]] || { echo 'FAIL: cf install must record the ownership marker'; failures=$((failures + 1)); }
    grep -Fq '2026.12.0' "$_cf_log" || { echo 'FAIL: cf install must request the pin version'; failures=$((failures + 1)); }
    _cf_n=$(wc -l < "$_cf_log")
    ( install_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf reinstall at the pin must succeed'; failures=$((failures + 1)); }
    [[ "$(wc -l < "$_cf_log")" == "$_cf_n" ]] || { echo 'FAIL: cf reinstall at the pin must not download'; failures=$((failures + 1)); }
    # S5c: a different fixture printing the same version must fail at
    # cf_sha and leave the installed binary and target untouched: the
    # gate compares REAL bytes against the trust entry, not a stub.
    # (An older binary is staged first so the install actually
    # downloads B: with the pin already installed, install_cloudflared
    # early-returns and B would never reach the sha gate.)
    _cf_make_fake_bin "$tmp/cf-fixture-2026.12.0-B" '2026.12.0' || { echo 'FAIL: cf fixture B 2026.12.0'; failures=$((failures + 1)); }
    printf '%s\n' '# fixture B: same reported version, different bytes' >> "$tmp/cf-fixture-2026.12.0-B"
    _cf_make_fake_bin "$ABOX_CF_BIN" '2026.9.9' || { echo 'FAIL: cf older binary fixture for B'; failures=$((failures + 1)); }
    _cf_hash_before=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
    [[ "$_cf_hash_before" =~ ^[0-9a-f]{64}$ ]] || { echo 'FAIL: cf pre-B binary digest must be a 64-hex sha256'; failures=$((failures + 1)); }
    : > "$_cf_log"
    _CF_STUB_SERVE="$tmp/cf-fixture-2026.12.0-B"
    _cf_out=$( ( ABOX_LANG='en'; install_cloudflared ) 2>&1 ); _cf_rc=$?
    [[ "$_cf_rc" != 0 ]] || { echo 'FAIL: cf install must refuse fixture B (same version, different bytes)'; failures=$((failures + 1)); }
    [[ "$_cf_out" == *'SHA256 verification failed'* ]] || { echo 'FAIL: cf fixture B refusal must name the cf_sha diagnostic'; failures=$((failures + 1)); }
    grep -Fq 'download/2026.12.0/cloudflared-linux-' "$_cf_log" || { echo 'FAIL: cf fixture B must have been fetched before the refusal'; failures=$((failures + 1)); }
    [[ "$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')" == "$_cf_hash_before" ]] || { echo 'FAIL: cf refused fixture B install must leave the binary untouched'; failures=$((failures + 1)); }
    [[ "$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)" == '2026.12.0' ]] || { echo 'FAIL: cf refused fixture B install must keep the prior target'; failures=$((failures + 1)); }
    # Restore the production trust table before the mirror/upgrade tests
    # below, which rely on the vetted pin/112 digests.
    eval "$_cf_saved_trusted"
    unset -f _cf_trusted_sha256_prod
    _CF_STUB_SHA="$_cf_pin_sha"; _CF_STUB_API_SHA=''
    # S5b: a mirror asset that passes the SHA gate is used without a direct download.
    rm -f "$ABOX_CF_BIN"
    _CF_STUB_MIRROR_SERVE="$tmp/cf-fixture-2026.12.0"; _CF_STUB_SERVE=''
    : > "$_cf_log"
    ( install_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf install from the mirror must succeed'; failures=$((failures + 1)); }
    [[ "$("$ABOX_CF_BIN" --version 2>/dev/null)" == *'2026.12.0'* ]] || { echo 'FAIL: cf mirror install must place the pin binary'; failures=$((failures + 1)); }
    grep -Fq 'mirror:cloudflared-2026.12.0-linux-' "$_cf_log" || { echo 'FAIL: cf mirror install must use the mirror asset'; failures=$((failures + 1)); }
    grep -Fq 'download/' "$_cf_log" && { echo 'FAIL: cf mirror install must not fall back to a direct download'; failures=$((failures + 1)); } || true
    _CF_STUB_MIRROR_SERVE=''
    # S6: upa upgrades from the pin, records the target, restarts managed tunnels.
    _cf_make_fake_bin "$tmp/cf-fixture-2026.12.1" '2026.12.1' || { echo 'FAIL: cf fixture 2026.12.1'; failures=$((failures + 1)); }
    printf '# Managed by A-Box\n' > "$_cf_units/argo-vmess"
    printf '# Managed by A-Box\n' > "$_cf_units/argo-vless"
    _CF_STUB_ACTIVE='argo-vmess argo-vless argo'
    _CF_STUB_SERVE="$tmp/cf-fixture-2026.12.1"; _CF_STUB_SHA="$_cf_112_sha"; _CF_STUB_LATEST='2026.12.1'
    : > "$_cf_log"; : > "$_cf_restart_log"
    ( argo_update_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf upa from the pin must succeed'; failures=$((failures + 1)); }
    [[ "$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)" == '2026.12.1' && "$(wc -l < "$ABOX_CF_VERSION_FILE")" == '1' ]] || { echo 'FAIL: cf upa must record the target as one line'; failures=$((failures + 1)); }
    [[ "$(stat -c %a "$ABOX_CF_VERSION_FILE")" == '600' ]] || { echo 'FAIL: cf upa must record the target 0600'; failures=$((failures + 1)); }
    [[ "$("$ABOX_CF_BIN" --version 2>/dev/null)" == *'2026.12.1'* ]] || { echo 'FAIL: cf upa must install the new binary'; failures=$((failures + 1)); }
    grep -Fxq 'systemctl restart argo-vmess' "$_cf_restart_log" || { echo 'FAIL: cf upa must restart the managed vmess tunnel'; failures=$((failures + 1)); }
    grep -Fxq 'systemctl restart argo-vless' "$_cf_restart_log" || { echo 'FAIL: cf upa must restart the managed vless tunnel'; failures=$((failures + 1)); }
    grep -Fxq 'systemctl restart argo' "$_cf_restart_log" && { echo 'FAIL: cf upa must not restart a tunnel with no unit file'; failures=$((failures + 1)); } || true
    _cf_hash_before=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
    _cf_n=$(wc -l < "$_cf_log")
    ( install_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf reinstall after upa must succeed'; failures=$((failures + 1)); }
    [[ "$(wc -l < "$_cf_log")" == "$_cf_n" ]] || { echo 'FAIL: cf reinstall after upa must not download'; failures=$((failures + 1)); }
    [[ "$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')" == "$_cf_hash_before" ]] || { echo 'FAIL: cf reinstall after upa must not replace the binary'; failures=$((failures + 1)); }
    ( argo_update_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf upa already at latest must succeed'; failures=$((failures + 1)); }
    [[ "$(wc -l < "$_cf_log")" == "$_cf_n" ]] || { echo 'FAIL: cf upa already at latest must not download'; failures=$((failures + 1)); }
    # Q4-6: a failed restart must not block the later units.
    _CF_STUB_RESTART_FAIL='argo-vmess'
    : > "$_cf_restart_log"
    ( _cf_restart_managed_units ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 1 ]] || { echo 'FAIL: cf restart loop must report a partial restart failure (rc 1)'; failures=$((failures + 1)); }
    grep -Fxq 'systemctl restart argo-vless' "$_cf_restart_log" || { echo 'FAIL: cf restart loop must still attempt the second unit after the first fails'; failures=$((failures + 1)); }
    # Q4-6 (round 3): a restart failure is RECORDED; the next
    # already-current upa retries exactly the pending units, and a
    # retry with nothing pending restarts nothing at all.
    _cf_make_fake_bin "$ABOX_CF_BIN" '2026.12.0' || { echo 'FAIL: cf older binary fixture for retry'; failures=$((failures + 1)); }
    rm -f "$ABOX_CF_VERSION_FILE"
    _CF_STUB_SERVE="$tmp/cf-fixture-2026.12.1"; _CF_STUB_SHA="$_cf_112_sha"; _CF_STUB_LATEST='2026.12.1'
    : > "$_cf_restart_log"
    ( argo_update_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf upa with a failing restart must still succeed'; failures=$((failures + 1)); }
    grep -Fxq 'systemctl restart argo-vmess' "$_cf_restart_log" || { echo 'FAIL: cf upa must attempt the vmess restart'; failures=$((failures + 1)); }
    [[ "$(cat "$_cf_ddr/.abox-cf-restart-pending" 2>/dev/null)" == 'argo-vmess' ]] || { echo 'FAIL: cf upa must record the failed vmess restart as pending'; failures=$((failures + 1)); }
    _CF_STUB_RESTART_FAIL=''
    : > "$_cf_restart_log"; : > "$_cf_log"
    ( argo_update_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf upa retry with a pending restart must succeed'; failures=$((failures + 1)); }
    grep -Fxq 'systemctl restart argo-vmess' "$_cf_restart_log" || { echo 'FAIL: cf upa retry must attempt the pending vmess restart'; failures=$((failures + 1)); }
    grep -Fxq 'systemctl restart argo-vless' "$_cf_restart_log" && { echo 'FAIL: cf upa retry must not restart a unit with no pending restart'; failures=$((failures + 1)); } || true
    [[ ! -s "$_cf_log" ]] || { echo 'FAIL: cf upa retry must not download'; failures=$((failures + 1)); }
    [[ ! -e "$_cf_ddr/.abox-cf-restart-pending" ]] || { echo 'FAIL: cf upa retry must clear the pending record after success'; failures=$((failures + 1)); }
    : > "$_cf_restart_log"
    ( argo_update_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf upa with nothing pending must succeed'; failures=$((failures + 1)); }
    [[ ! -s "$_cf_restart_log" ]] || { echo 'FAIL: cf upa with nothing pending must not restart any tunnel'; failures=$((failures + 1)); }
    # Q4-6 (round 3): a pending restart for a binary that cannot be
    # verified against the trusted table is refused, not restarted,
    # and the update fails visibly (rc 1).
    _cf_make_fake_bin "$ABOX_CF_BIN" '2026.12.2' || { echo 'FAIL: cf unverified binary fixture'; failures=$((failures + 1)); }
    printf '%s\n' '2026.12.2' > "$ABOX_CF_VERSION_FILE"
    printf '%s\n' 'argo-vmess' > "$_cf_ddr/.abox-cf-restart-pending"
    _CF_STUB_LATEST='2026.12.2'
    : > "$_cf_restart_log"
    ( argo_update_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" != 0 ]] || { echo 'FAIL: cf upa must fail a pending restart it cannot verify'; failures=$((failures + 1)); }
    [[ ! -s "$_cf_restart_log" ]] || { echo 'FAIL: cf unverified pending restart must not restart any tunnel'; failures=$((failures + 1)); }
    [[ "$(cat "$_cf_ddr/.abox-cf-restart-pending" 2>/dev/null)" == 'argo-vmess' ]] || { echo 'FAIL: cf failed verification must keep the pending restart'; failures=$((failures + 1)); }
    rm -f "$_cf_ddr/.abox-cf-restart-pending"
    _CF_STUB_LATEST='2026.12.1'
    # Q4-6 (round 4, GPT round 3): a malformed pending record (here 9
    # lines) fails visibly -- no restarts are attempted and the record
    # is kept, instead of silently restarting the first eight names.
    _cf_make_fake_bin "$ABOX_CF_BIN" '2026.12.1' || { echo 'FAIL: cf malformed-record binary fixture'; failures=$((failures + 1)); }
    printf '%s\n' '2026.12.1' > "$ABOX_CF_VERSION_FILE"
    printf '%s\n' 'argo-vmess' 'argo-vmess' 'argo-vmess' 'argo-vmess' 'argo-vmess' 'argo-vmess' 'argo-vmess' 'argo-vmess' 'argo-vmess' > "$_cf_ddr/.abox-cf-restart-pending"
    _CF_STUB_SERVE="$tmp/cf-fixture-2026.12.1"; _CF_STUB_SHA="$_cf_112_sha"; _CF_STUB_LATEST='2026.12.1'
    : > "$_cf_restart_log"
    ( argo_update_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" != 0 ]] || { echo 'FAIL: cf upa must fail a malformed pending restart record'; failures=$((failures + 1)); }
    [[ ! -s "$_cf_restart_log" ]] || { echo 'FAIL: cf malformed pending restart must not restart any tunnel'; failures=$((failures + 1)); }
    [[ "$(wc -l < "$_cf_ddr/.abox-cf-restart-pending" 2>/dev/null)" == '9' ]] || { echo 'FAIL: cf malformed pending restart must keep the record'; failures=$((failures + 1)); }
    rm -f "$_cf_ddr/.abox-cf-restart-pending"
    # Q4-6 (round 2): a unit that FAILED mid-restart stays
    # restart-eligible on retry; a deliberately stopped unit is
    # still never started.
    _CF_STUB_ACTIVE='argo-vless argo'
    _CF_STUB_FAILED='argo-vmess'
    : > "$_cf_restart_log"
    ( _cf_restart_managed_units ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf restart must succeed when the failed unit recovers'; failures=$((failures + 1)); }
    grep -Fxq 'systemctl restart argo-vmess' "$_cf_restart_log" || { echo 'FAIL: cf restart must attempt a failed unit'; failures=$((failures + 1)); }
    grep -Fxq 'systemctl restart argo-vless' "$_cf_restart_log" || { echo 'FAIL: cf restart must still attempt an active unit'; failures=$((failures + 1)); }
    _CF_STUB_ACTIVE='argo-vmess argo-vless argo'
    _CF_STUB_FAILED=''
    # Q4-7: a unit-dir override holding real .service files restarts them.
    mkdir -p "$tmp/cf-units2"
    printf '# Managed by A-Box\n' > "$tmp/cf-units2/argo-vmess.service"
    printf '# Managed by A-Box\n' > "$tmp/cf-units2/argo-vless.service"
    ABOX_CF_UNIT_DIR="$tmp/cf-units2"
    : > "$_cf_restart_log"
    ( _cf_restart_managed_units ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf restart with .service files in the override dir must succeed'; failures=$((failures + 1)); }
    grep -Fxq 'systemctl restart argo-vmess' "$_cf_restart_log" || { echo 'FAIL: cf restart must find argo-vmess.service in the override dir'; failures=$((failures + 1)); }
    grep -Fxq 'systemctl restart argo-vless' "$_cf_restart_log" || { echo 'FAIL: cf restart must find argo-vless.service in the override dir'; failures=$((failures + 1)); }
    ABOX_CF_UNIT_DIR="$_cf_units"
    # S7: a kept override drives reinstall; missing digest, bad digest
    # and a lying staging binary all refuse without installing.
    rm -f "$ABOX_CF_BIN"
    printf '%s\n' '2026.12.1' > "$ABOX_CF_VERSION_FILE"
    _CF_STUB_SERVE="$tmp/cf-fixture-2026.12.1"; _CF_STUB_SHA="$_cf_112_sha"
    : > "$_cf_log"
    ( install_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf reinstall with a valid override must succeed'; failures=$((failures + 1)); }
    grep -Fq 'download/2026.12.1/cloudflared-linux-' "$_cf_log" || { echo 'FAIL: cf reinstall must request the override version'; failures=$((failures + 1)); }
    grep -Fq 'download/2026.12.0/' "$_cf_log" && { echo 'FAIL: cf reinstall must not request the pin when an override stands'; failures=$((failures + 1)); } || true
    [[ "$("$ABOX_CF_BIN" --version 2>/dev/null)" == *'2026.12.1'* ]] || { echo 'FAIL: cf reinstall must install the override binary'; failures=$((failures + 1)); }
    # no trusted digest for the override
    rm -f "$ABOX_CF_BIN"
    printf '%s\n' '2026.12.2' > "$ABOX_CF_VERSION_FILE"
    _cf_out=$( ( ABOX_LANG='en'; install_cloudflared ) 2>&1 ); _cf_rc=$?
    [[ "$_cf_rc" != 0 ]] || { echo 'FAIL: cf install must refuse an override with no trusted digest'; failures=$((failures + 1)); }
    [[ ! -e "$ABOX_CF_BIN" ]] || { echo 'FAIL: cf refused install must leave no binary'; failures=$((failures + 1)); }
    [[ "$_cf_out" == *'2026.12.2'* ]] || { echo 'FAIL: cf no-digest refusal must name the version'; failures=$((failures + 1)); }
    # digest mismatch (real sha256sum: the fixture bytes are not the release)
    printf '%s\n' '2026.12.1' > "$ABOX_CF_VERSION_FILE"
    _CF_STUB_SHA=''
    _cf_out=$( ( ABOX_LANG='en'; install_cloudflared ) 2>&1 ); _cf_rc=$?
    [[ "$_cf_rc" != 0 ]] || { echo 'FAIL: cf install must refuse a digest mismatch'; failures=$((failures + 1)); }
    [[ ! -e "$ABOX_CF_BIN" ]] || { echo 'FAIL: cf digest refusal must leave no binary'; failures=$((failures + 1)); }
    [[ "$_cf_out" == *'SHA256'* ]] || { echo 'FAIL: cf digest refusal must name the check'; failures=$((failures + 1)); }
    # staging self-report mismatch (digest faked through, version lies)
    _cf_make_fake_bin "$tmp/cf-fixture-lying" '2026.12.0' || { echo 'FAIL: cf lying fixture'; failures=$((failures + 1)); }
    _CF_STUB_SERVE="$tmp/cf-fixture-lying"; _CF_STUB_SHA="$_cf_112_sha"
    _cf_out=$( ( ABOX_LANG='en'; install_cloudflared ) 2>&1 ); _cf_rc=$?
    [[ "$_cf_rc" != 0 ]] || { echo 'FAIL: cf install must refuse a staging binary that misreports its version'; failures=$((failures + 1)); }
    [[ ! -e "$ABOX_CF_BIN" ]] || { echo 'FAIL: cf version-mismatch refusal must leave no binary'; failures=$((failures + 1)); }
    # S8: a committed target with the old binary still installed resumes
    # toward the new target; unsafe state paths fail before any swap.
    _cf_make_fake_bin "$ABOX_CF_BIN" '2026.12.0' || { echo 'FAIL: cf old binary fixture'; failures=$((failures + 1)); }
    { _cf_target_set 2026.12.1; } || { echo 'FAIL: cf target set for the resume case'; failures=$((failures + 1)); }
    _CF_STUB_SERVE="$tmp/cf-fixture-2026.12.1"; _CF_STUB_SHA="$_cf_112_sha"
    ( install_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf reinstall must resume toward a committed target'; failures=$((failures + 1)); }
    [[ "$("$ABOX_CF_BIN" --version 2>/dev/null)" == *'2026.12.1'* ]] || { echo 'FAIL: cf resume must install the committed target'; failures=$((failures + 1)); }
    # unsafe state dir (symlink): install must fail with the binary untouched
    _cf_make_fake_bin "$ABOX_CF_BIN" '2026.12.0' || { echo 'FAIL: cf old binary fixture 2'; failures=$((failures + 1)); }
    _cf_hash_before=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
    ABOX_CF_VERSION_FILE="$tmp/cf-ddr-link/.abox-cloudflared-version"
    ( install_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" != 0 ]] || { echo 'FAIL: cf install must refuse a symlinked state dir'; failures=$((failures + 1)); }
    [[ "$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')" == "$_cf_hash_before" ]] || { echo 'FAIL: cf refused install must leave the binary untouched'; failures=$((failures + 1)); }
    ABOX_CF_VERSION_FILE="$_cf_ddr/.abox-cloudflared-version"
    # commit failure inside upa: version file is a symlink, so the target
    # cannot be recorded; the binary must not be swapped and nothing restarts.
    rm -f "$ABOX_CF_VERSION_FILE"
    ln -s "$_cf_ddr/nope" "$ABOX_CF_VERSION_FILE"
    : > "$_cf_restart_log"
    ( argo_update_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" != 0 ]] || { echo 'FAIL: cf upa must fail when the target cannot be recorded'; failures=$((failures + 1)); }
    [[ "$("$ABOX_CF_BIN" --version 2>/dev/null)" == *'2026.12.0'* ]] || { echo 'FAIL: cf failed upa must keep the old binary'; failures=$((failures + 1)); }
    [[ ! -s "$_cf_restart_log" ]] || { echo 'FAIL: cf failed upa must not restart tunnels'; failures=$((failures + 1)); }
    rm -f "$ABOX_CF_VERSION_FILE"
    # S9: an override below the pin cannot hold the pin back; a newer
    # installed binary is never silently downgraded.
    rm -f "$ABOX_CF_BIN"
    _CF_STUB_LATEST='2026.12.0'
    printf '%s\n' '2026.9.9' > "$ABOX_CF_VERSION_FILE"
    _CF_STUB_SERVE="$tmp/cf-fixture-2026.12.0"; _CF_STUB_SHA="$_cf_pin_sha"
    : > "$_cf_log"
    _cf_out=$( ( ABOX_LANG='en'; install_cloudflared ) 2>&1 ); _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf install with an override below the pin must succeed'; failures=$((failures + 1)); }
    [[ "$_cf_out" == *'2026.9.9'* ]] || { echo 'FAIL: cf install must warn about an override below the pin'; failures=$((failures + 1)); }
    grep -Fq 'download/2026.12.0/cloudflared-linux-' "$_cf_log" || { echo 'FAIL: cf install must fall back to the pin for a stale override'; failures=$((failures + 1)); }
    [[ "$("$ABOX_CF_BIN" --version 2>/dev/null)" == *'2026.12.0'* ]] || { echo 'FAIL: cf install must place the pin binary for a stale override'; failures=$((failures + 1)); }
    # installed newer than the target: refuse, change nothing
    _cf_make_fake_bin "$ABOX_CF_BIN" '2026.12.1' || { echo 'FAIL: cf newer binary fixture'; failures=$((failures + 1)); }
    _CF_STUB_SHA="$_cf_pin_sha"; _CF_STUB_SHA_PATHS=''; _CF_STUB_SERVE="$tmp/cf-fixture-2026.12.0"
    rm -f "$ABOX_CF_VERSION_FILE"
    _cf_out=$( ( ABOX_LANG='en'; install_cloudflared ) 2>&1 ); _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf install must replace an unregistered dynamic binary it cannot authenticate'; failures=$((failures + 1)); }
    [[ "$_cf_out" == *'could not be authenticated'* ]] || { echo 'FAIL: cf unregistered dynamic replacement must warn loudly'; failures=$((failures + 1)); }
    [[ "$("$ABOX_CF_BIN" --version 2>/dev/null)" == *'2026.12.0'* ]] || { echo 'FAIL: cf unregistered dynamic replacement must place the verified floor binary'; failures=$((failures + 1)); }
    # G4-01 (arb-B): an unauthenticated installed binary is NEVER
    # executed; it is replaced by the verified pin release, loudly.
    # Q4-5's refusal is superseded -- no execution can distinguish
    # "old release" from "unparsable", and the arbitration fixture
    # requires the unidentified case to reach the download path.
    # (Behaviour change for coordinator adjudication: see G4-01.)
    _CF_STUB_SHA="$_cf_pin_sha"; _CF_STUB_SHA_PATHS=''
    _cf_make_unparsable_bin "$ABOX_CF_BIN" || { echo 'FAIL: cf unparsable fixture'; failures=$((failures + 1)); }
    _cf_out=$( ( ABOX_LANG='en'; install_cloudflared ) 2>&1 ); _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf install must replace an unauthenticated installed binary with the verified pin'; failures=$((failures + 1)); }
    [[ "$_cf_out" == *'could not be authenticated'* ]] || { echo 'FAIL: cf install must warn loudly when replacing an unauthenticated binary'; failures=$((failures + 1)); }
    [[ "$("$ABOX_CF_BIN" --version 2>/dev/null)" == *'2026.12.0'* ]] || { echo 'FAIL: cf install must place the verified pin binary after replacing an unauthenticated one'; failures=$((failures + 1)); }
    # Q4-5: a comparator error must fail closed, never install over
    # the newer binary (the old `|| _cmp=''` read every error as
    # "not a downgrade").
    _cf_make_fake_bin "$ABOX_CF_BIN" '2026.11.2' || { echo 'FAIL: cf newer binary fixture 2'; failures=$((failures + 1)); }
    _CF_STUB_SHA=$(_cf_trusted_sha256 2026.11.2 "$SB_ARCH"); _CF_STUB_SHA_PATHS="$ABOX_CF_BIN"; _CF_STUB_API_FAIL=1
    rm -f "$ABOX_CF_VERSION_FILE"
    _cf_hash_before=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
    _CF_STUB_CMP_FAIL=1
    ( install_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" != 0 ]] || { echo 'FAIL: cf install must refuse when the version comparison fails'; failures=$((failures + 1)); }
    [[ "$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')" == "$_cf_hash_before" ]] || { echo 'FAIL: cf comparator-failure refusal must leave the binary untouched'; failures=$((failures + 1)); }
    _CF_STUB_CMP_FAIL=''; _CF_STUB_SHA_PATHS=''; _CF_STUB_API_FAIL=''
    # S10: explicit registration only writes state; upa registers an
    # already-current binary instead of reinstalling it.
    _CF_STUB_LATEST='2026.12.1'
    _cf_make_fake_bin "$ABOX_CF_BIN" '2026.12.1' || { echo 'FAIL: cf register fixture'; failures=$((failures + 1)); }
    rm -f "$ABOX_CF_VERSION_FILE"
    _CF_STUB_SHA="$_cf_112_sha"; _CF_STUB_SHA_PATHS="$ABOX_CF_BIN"
    : > "$_cf_log"; : > "$_cf_restart_log"
    ( argo_register_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf register of the installed version must succeed'; failures=$((failures + 1)); }
    [[ "$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)" == '2026.12.1' && "$(stat -c %a "$ABOX_CF_VERSION_FILE")" == '600' ]] || { echo 'FAIL: cf register must write the target 0600'; failures=$((failures + 1)); }
    [[ ! -s "$_cf_log" ]] || { echo 'FAIL: cf register must not download'; failures=$((failures + 1)); }
    [[ ! -s "$_cf_restart_log" ]] || { echo 'FAIL: cf register must not restart tunnels'; failures=$((failures + 1)); }
    # digest mismatch: the installed bytes are not the trusted release
    rm -f "$ABOX_CF_VERSION_FILE"
    _CF_STUB_SHA=''; _CF_STUB_SHA_PATHS=''
    ( argo_register_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" != 0 ]] || { echo 'FAIL: cf register must refuse a digest mismatch'; failures=$((failures + 1)); }
    [[ ! -e "$ABOX_CF_VERSION_FILE" ]] || { echo 'FAIL: cf refused register must write no target'; failures=$((failures + 1)); }
    # no trusted digest for the installed version
    _cf_make_fake_bin "$ABOX_CF_BIN" '2026.12.2' || { echo 'FAIL: cf register fixture 2'; failures=$((failures + 1)); }
    ( argo_register_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" != 0 ]] || { echo 'FAIL: cf register must refuse a version with no trusted digest'; failures=$((failures + 1)); }
    [[ ! -e "$ABOX_CF_VERSION_FILE" ]] || { echo 'FAIL: cf refused register must write no target (2)'; failures=$((failures + 1)); }
    # Q4-4: registration authenticates before executing: a candidate
    # whose bytes match no trusted digest must never be executed, even
    # though its --version output looks plausible.
    : > "$tmp/cf-exec.log"
    { printf '%s\n' '#!/usr/bin/env bash' "echo \"EXECUTED:\$*\" >> \"$tmp/cf-exec.log\"" 'if [[ "${1:-}" == "--version" ]]; then' "    printf 'cloudflared version 2026.12.1 (built fake)\\n'" '    exit 0' 'fi' 'exit 0'; } > "$ABOX_CF_BIN"
    chmod 755 "$ABOX_CF_BIN" || { echo 'FAIL: cf register exec-log fixture'; failures=$((failures + 1)); }
    rm -f "$ABOX_CF_VERSION_FILE"
    _CF_STUB_SHA=''
    ( argo_register_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" != 0 ]] || { echo 'FAIL: cf register must refuse an unauthenticated binary'; failures=$((failures + 1)); }
    [[ ! -s "$tmp/cf-exec.log" ]] || { echo 'FAIL: cf register must not execute an unauthenticated binary'; failures=$((failures + 1)); }
    [[ ! -e "$ABOX_CF_VERSION_FILE" ]] || { echo 'FAIL: cf refused register must write no target (3)'; failures=$((failures + 1)); }
    # Q4-4 (round 3): registration NEVER executes the candidate, even
    # when its bytes ARE authenticated -- the version comes from the
    # digest table alone. A digest-matching binary whose --version
    # lies is still registered, and the exec log stays empty.
    : > "$tmp/cf-exec.log"
    { printf '%s\n' '#!/usr/bin/env bash' "echo \"EXECUTED:\$*\" >> \"$tmp/cf-exec.log\"" 'if [[ "${1:-}" == "--version" ]]; then' "    printf 'cloudflared version 2026.12.0 (built fake)\\n'" '    exit 0' 'fi' 'exit 0'; } > "$ABOX_CF_BIN"
    chmod 755 "$ABOX_CF_BIN" || { echo 'FAIL: cf register exec-log fixture 2'; failures=$((failures + 1)); }
    rm -f "$ABOX_CF_VERSION_FILE"
    _CF_STUB_SHA="$_cf_112_sha"
    # G4-01 (arb-B): this logging binary's bytes match no fixture,
    # so the content-aware sha stub needs the explicit path
    # designation to fake its digest as the 2026.12.1 release.
    _CF_STUB_SHA_PATHS="$ABOX_CF_BIN"
    ( argo_register_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf register of a digest-matching binary must succeed without executing it'; failures=$((failures + 1)); }
    [[ "$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)" == '2026.12.1' ]] || { echo 'FAIL: cf register must record the digest-identified version'; failures=$((failures + 1)); }
    [[ ! -s "$tmp/cf-exec.log" ]] || { echo 'FAIL: cf register must never execute the candidate'; failures=$((failures + 1)); }
    _CF_STUB_SHA_PATHS=''
    # Q4-10: an empty trusted digest never equals anything, even when
    # the digest computation itself fails with no output.
    _cf_make_fake_bin "$ABOX_CF_BIN" '2026.12.1' || { echo 'FAIL: cf empty-digest fixture'; failures=$((failures + 1)); }
    rm -f "$ABOX_CF_VERSION_FILE"
    case "$SB_ARCH" in
        amd64) CLOUDFLARED_OVERRIDE_SHA256_2026_12_1_AMD64='' ;;
        arm64) CLOUDFLARED_OVERRIDE_SHA256_2026_12_1_ARM64='' ;;
    esac
    _CF_STUB_SHA_FAIL=1
    ( _cf_register_current 2026.12.1 "$SB_ARCH" ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" != 0 ]] || { echo 'FAIL: cf register must refuse an empty trusted digest with a failing sha256sum'; failures=$((failures + 1)); }
    [[ ! -e "$ABOX_CF_VERSION_FILE" ]] || { echo 'FAIL: cf empty-digest refusal must write no target'; failures=$((failures + 1)); }
    _CF_STUB_SHA_FAIL=''
    case "$SB_ARCH" in
        amd64) CLOUDFLARED_OVERRIDE_SHA256_2026_12_1_AMD64="$_cf_112_sha" ;;
        arm64) CLOUDFLARED_OVERRIDE_SHA256_2026_12_1_ARM64="$_cf_112_sha" ;;
    esac
    # upa, already at latest but unregistered: register in place, no download/restart
    _cf_make_fake_bin "$ABOX_CF_BIN" '2026.12.1' || { echo 'FAIL: cf register fixture 3'; failures=$((failures + 1)); }
    _CF_STUB_SHA="$_cf_112_sha"; _CF_STUB_SHA_PATHS="$ABOX_CF_BIN"; _CF_STUB_LATEST='2026.12.1'
    : > "$_cf_log"; : > "$_cf_restart_log"
    ( argo_update_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" == 0 ]] || { echo 'FAIL: cf upa already current and unregistered must succeed'; failures=$((failures + 1)); }
    [[ "$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)" == '2026.12.1' ]] || { echo 'FAIL: cf upa already current must register the target'; failures=$((failures + 1)); }
    [[ ! -s "$_cf_log" ]] || { echo 'FAIL: cf upa already current must not download'; failures=$((failures + 1)); }
    [[ ! -s "$_cf_restart_log" ]] || { echo 'FAIL: cf upa already current must not restart tunnels'; failures=$((failures + 1)); }
    _CF_STUB_SHA_PATHS=''
    # S11: a held state lock blocks install/upa/cleanup from interleaving.
    rm -f "$ABOX_CF_VERSION_FILE"
    _cf_make_fake_bin "$ABOX_CF_BIN" '2026.12.0' || { echo 'FAIL: cf lock fixture'; failures=$((failures + 1)); }
    # The sleep child must not inherit the lock fd (8<&-): on bash <= 5.1
    # killing the holder orphans the sleep, and an inherited fd 8 keeps
    # the flock alive after the holder is dead, so the acquire-after-
    # release check below fails (Debian 10/11, Ubuntu 20.04/22.04, Rocky
    # and AlmaLinux 8/9 all failed with exactly this one assertion;
    # bash 5.2 reaps the child, which is why it passed there). Closing
    # fd 8 in the sleep child makes the release deterministic everywhere.
    ( exec 8>"$_cf_ddr/.abox-cloudflared.lock"; flock 8; sleep 20 8<&- ) &
    _cf_holder=$!
    sleep 1
    { _cf_lock_acquire; [[ "$?" == 1 ]]; } || { echo 'FAIL: cf lock acquire must fail while held'; failures=$((failures + 1)); }
    _cf_hash_before=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
    ( install_cloudflared ) >/dev/null 2>&1; _cf_rc=$?
    [[ "$_cf_rc" != 0 ]] || { echo 'FAIL: cf install must fail while the state lock is held'; failures=$((failures + 1)); }
    [[ "$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')" == "$_cf_hash_before" ]] || { echo 'FAIL: cf locked install must leave the binary untouched'; failures=$((failures + 1)); }
    [[ ! -e "$ABOX_CF_VERSION_FILE" ]] || { echo 'FAIL: cf locked install must write no target'; failures=$((failures + 1)); }
    kill "$_cf_holder" 2>/dev/null || true
    wait "$_cf_holder" 2>/dev/null || true
    { _cf_lock_acquire; } || { echo 'FAIL: cf lock acquire must succeed after release'; failures=$((failures + 1)); }
    { _cf_lock_release; } || { echo 'FAIL: cf lock release must succeed'; failures=$((failures + 1)); }
    # Q4-1: releasing the lock must not redirect the shell's stderr.
    ( _cf_lock_acquire && _cf_lock_release; echo 'cf-stderr-mark' >&2 ) 2>"$tmp/cf-stderr.txt"
    grep -q 'cf-stderr-mark' "$tmp/cf-stderr.txt" || { echo 'FAIL: cf lock release must not redirect the shell stderr to /dev/null'; failures=$((failures + 1)); }
    # S12: entry points and cleanup ownership (static guards).
    grep -Fq 'upa) prepare_noninteractive_service_control; argo_update_cloudflared' "$source_body_file" || { echo 'FAIL: cf upa CLI dispatch missing'; failures=$((failures + 1)); }
    grep -Fq 'cf-register) prepare_noninteractive_service_control; argo_register_cloudflared' "$source_body_file" || { echo 'FAIL: cf register CLI dispatch missing'; failures=$((failures + 1)); }
    # B6: temp-tunnel domain refresh entry points.
    grep -Fq 'argo-refresh-temp-domains) prepare_argo_refresh; _ARGO_REFRESH_QUIET=1 argo_refresh_temp_domains' "$source_body_file" || { echo 'FAIL: cf argo refresh CLI dispatch missing'; failures=$((failures + 1)); }
    grep -Fq 'bash install.sh argo-refresh-temp-domains' "$source_body_file" || { echo 'FAIL: cf argo refresh help text missing'; failures=$((failures + 1)); }
    grep -Fq '_b6_drift' "$source_body_file" || { echo 'FAIL: cf argo refresh probe drift check missing'; failures=$((failures + 1)); }
    grep -Fq 'argo_refresh_temp_domains || true' "$source_body_file" || { echo 'FAIL: cf argo refresh upa/protocol-switch call missing'; failures=$((failures + 1)); }
    grep -Fq 'bash install.sh upa' "$source_body_file" || { echo 'FAIL: cf upa help text missing'; failures=$((failures + 1)); }
    grep -Fq 'bash install.sh cf-register' "$source_body_file" || { echo 'FAIL: cf register help text missing'; failures=$((failures + 1)); }
    grep -Fq '6) argo_update_cloudflared; pause_return' "$source_body_file" || { echo 'FAIL: cf upa menu item missing'; failures=$((failures + 1)); }
    grep -Fq '_cf_target_clear' "$source_body_file" || { echo 'FAIL: cf target clear helper missing'; failures=$((failures + 1)); }
    if awk '/^argo_remove_unit\(\) \{/{f=1; next} f && /^}/{f=0} f && /ABOX_CF_VERSION_FILE/{found=1} END{exit !found}' "$source_body_file"; then echo 'FAIL: cf single-unit removal must not touch the shared target'; failures=$((failures + 1)); fi
    if awk '/^argo_uninstall\(\) \{/{f=1; next} f && /^}/{f=0} f && /_cf_target_clear|_cf_remove_owned_binary/{found=1} END{exit !found}' "$source_body_file"; then :; else echo 'FAIL: cf argo_uninstall must clear the target on full uninstall'; failures=$((failures + 1)); fi
    # FU-Q4-1: the nail must match the call in COMMAND position only
    # (leading whitespace, then the command name). A flat substring
    # match also matched a commented-out call, so commenting the
    # prune out left the self-test green while the cleanup no longer
    # ran. FU2-Q2-3: this nail is a FIXED-LAYOUT check only -- it
    # matches the one-line command-position spelling and misses
    # one-line `if <call>; then`, trailing-semicolon, and
    # backslash-continued spellings, so it is NOT proof the call
    # executes. Call counts, order, and failure paths are asserted
    # by stub behaviour in tests/fixtures-e/fx-q4-1-argo-uninstall.sh.
    # The runtime behaviour (called once, after the rewrite,
    # never with zero managed units or a failed gate, warning but
    # completing when the prune fails) is covered by
    # tests/fixtures-e/fx-q4-1-argo-uninstall.sh.
    if awk '/^argo_uninstall\(\) \{/{f=1; next} f && /^}/{f=0} f && /^[ \t]*users_reg_prune_stale_after_deploy sing-box([ \t]|$)/{found=1} END{exit !found}' "$source_body_file"; then :; else echo 'FAIL: S1-O1 argo_uninstall must prune stale sing-box registries'; failures=$((failures + 1)); fi
    if awk '/^do_cleanup\(\) \{/{f=1; next} f && /^}/{f=0} f && /_cf_target_clear|_cf_remove_owned_binary/{found=1} END{exit !found}' "$source_body_file"; then :; else echo 'FAIL: cf do_cleanup must clear the target on full cleanup'; failures=$((failures + 1)); fi
    if awk '/^check_virgin_state\(\) \{/{f=1; next} f && /^}/{f=0} f && /_cf_target_clear|_cf_remove_owned_binary/{found=1} END{exit !found}' "$source_body_file"; then :; else echo 'FAIL: cf check_virgin_state must clear the target on full reset'; failures=$((failures + 1)); fi
    eval "$_cf_saved_fetch"
    eval "$_cf_saved_github_api"
    eval "$_cf_saved_cmp"
    unset -f curl sha256sum systemctl _cf_make_fake_bin _cf_make_unparsable_bin _core_version_compare_real
    ABOX_CF_VERSION_FILE="$_cf_old_version_file"
    ABOX_CF_BIN="$_cf_old_bin"
    ABOX_CF_OWNED_FILE="$_cf_old_owned"
    ABOX_CF_UNIT_DIR="$_cf_old_unit_dir"
    SB_ARCH="$_cf_old_arch"; XRAY_ARCH="$_cf_old_xray_arch"; HY2_ARCH="$_cf_old_hy2_arch"
    INIT_SYS="$_cf_old_init"
    unset _CF_STUB_LATEST _CF_STUB_API_SHA _CF_STUB_API_FAIL _CF_STUB_API_MISMATCH _CF_STUB_SERVE _CF_STUB_SHA _CF_STUB_MIRROR_SERVE _CF_STUB_ACTIVE _CF_STUB_CMP_FAIL _CF_STUB_RESTART_FAIL _CF_STUB_SHA_FAIL _CF_STUB_SHA_PATHS _CF_STUB_FIXTURE_DIR
    assert_ok core_version_from_output 'sing-box version 1.14.3 (go1.25.2 linux/amd64)'
    assert_bad core_version_from_output 'no version string here at all'
    [[ "$(core_version_from_output 'sing-box version 1.14.3 (go1.25.2 linux/amd64)')" == '1.14.3' ]] || { echo 'FAIL: sing-box version parser'; failures=$((failures + 1)); }
    assert_ok core_version_downgrade_allowed v1.14.2 v1.14.3 0
    assert_bad core_version_downgrade_allowed v1.14.3 v1.14.2 0
    assert_ok core_version_downgrade_allowed v1.14.3 v1.14.2 1
    assert_ok core_version_upgrade_decision v1.14.2 v1.14.3 0 0
    assert_bad core_version_upgrade_decision v1.14.3 v1.14.2 1 0
    assert_ok core_version_upgrade_decision v1.14.3 v1.14.2 1 1
    assert_bad core_version_upgrade_decision v1.14.3 invalid 1 1
    assert_bad core_version_compare v1.15
    assert_ok core_version_probe_safe "$tmp/absent-version-probe" '' 0
    : > "$tmp/present-version-probe"
    assert_bad core_version_probe_safe "$tmp/present-version-probe" '' 0
    assert_ok core_version_probe_safe "$tmp/present-version-probe" '' 1
    assert_ok core_version_probe_safe "$tmp/present-version-probe" 'sing-box version 1.14.3' 0
    assert_bad core_version_probe_safe "$tmp/present-version-probe" '' invalid
    if ! ( docker() { return 0; }; wallos_resume_after_backup 1 "$tmp/wallos-test-backup.tar.gz" >/dev/null 2>&1 ); then
        echo 'FAIL: Wallos backup restart success path'; failures=$((failures + 1))
    fi
    if ( docker() { return 1; }; wallos_resume_after_backup 1 "$tmp/wallos-test-backup.tar.gz" >/dev/null 2>&1 ); then
        echo 'FAIL: Wallos backup must report a container restart failure'; failures=$((failures + 1))
    fi
    if ! ( docker() { return 1; }; wallos_resume_after_backup 0 '' >/dev/null 2>&1 ); then
        echo 'FAIL: Wallos backup should not start a container that was originally stopped'; failures=$((failures + 1))
    fi
    assert_bad wallos_resume_after_backup invalid ''
    assert_ok wallos_resume_after_backup 0 ''
    # H7 (R58b-M1): resume by pinned container ID, not by name. The
    # recording stub proves the restart addresses the ID; the
    # failing-stub case proves an unstartable pinned container is
    # reported, not silently replaced by whatever holds the name.
    # H7-ID: a sha256: spelling is normalized -- the recorded docker
    # call must carry the bare hex Docker actually accepts.
    if ! ( docker() { printf '%s\n' "$*" >> "$tmp/wallos-id-calls"; return 0; }; wallos_resume_after_backup 1 "$tmp/wallos-test-backup.tar.gz" 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' >/dev/null 2>&1 && grep -qx 'start aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' "$tmp/wallos-id-calls" ); then
        echo 'FAIL: Wallos backup restart did not address the pinned container ID'; failures=$((failures + 1))
    fi
    if ( docker() { return 1; }; wallos_resume_after_backup 1 "$tmp/wallos-test-backup.tar.gz" 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' >/dev/null 2>&1 ); then
        echo 'FAIL: Wallos backup restart by ID must report an unstartable pinned container'; failures=$((failures + 1))
    fi
    assert_bad wallos_resume_after_backup 1 '' 'not-a-container-id'
    # H7rest: the upgrade journal carries the pinned container ID
    # (10th line) and the created container ID (11th line, H7-F1); an
    # invalid ID is refused; old 7-arg writes keep working with empty
    # container IDs.
    # a16-N2: the journal is 11 lines now (old_bind6 inserted 6th,
    # right after old_bind; empty when the live publication was
    # v4-only); readers are key-based (wallos_txn_value), so old
    # journals without the line keep working.
    # H7-ID: the journal stores IDs bare-hex; a sha256: input is
    # normalized on write, never stored.
    # H7-F3: an uppercase new ID (even SHA256:-prefixed) normalizes
    # to bare lowercase on write.
    if ! (
        WALLOS_DIR="$tmp/wallos-h7rest-journal"
        mkdir -p "$WALLOS_DIR/backups" || exit 40
        printf 'x' > "$WALLOS_DIR/backups/wallos-1.2.3.tar.gz" || exit 41
        wallos_upgrade_journal_write active 'bellamy/wallos:1.2.3' 8282 UTC 127.0.0.1 "$WALLOS_DIR/backups/wallos-1.2.3.tar.gz" 1 '' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' || exit 42
        [[ "$(wallos_txn_value "$WALLOS_DIR/.upgrade-transaction" old_container_id)" == 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' ]] || exit 43
        [[ "$(wallos_txn_value "$WALLOS_DIR/.upgrade-transaction" new_container_id)" == 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' ]] || exit 49
        [[ "$(wc -l < "$WALLOS_DIR/.upgrade-transaction" | tr -d '[:space:]')" == 11 ]] || exit 44
        wallos_upgrade_journal_write active 'bellamy/wallos:1.2.3' 8282 UTC 127.0.0.1 "$WALLOS_DIR/backups/wallos-1.2.3.tar.gz" 1 '' 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' || exit 47
        [[ "$(wallos_txn_value "$WALLOS_DIR/.upgrade-transaction" old_container_id)" == 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' ]] || exit 48
        [[ "$(wallos_txn_value "$WALLOS_DIR/.upgrade-transaction" new_container_id)" == 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' ]] || exit 50
        # a16-N2: the preserved v6 bind round-trips through the journal.
        wallos_upgrade_journal_write active 'bellamy/wallos:1.2.3' 8282 UTC 0.0.0.0 "$WALLOS_DIR/backups/wallos-1.2.3.tar.gz" 1 '' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' '::' || exit 53
        [[ "$(wallos_txn_value "$WALLOS_DIR/.upgrade-transaction" old_bind6)" == '::' ]] || exit 54
        [[ "$(wallos_txn_value "$WALLOS_DIR/.upgrade-transaction" old_bind)" == '0.0.0.0' ]] || exit 55
        wallos_upgrade_journal_write active 'bellamy/wallos:1.2.3' 8282 UTC 127.0.0.1 "$WALLOS_DIR/backups/wallos-1.2.3.tar.gz" 1 '' 'not-a-container-id' && exit 45
        wallos_upgrade_journal_write active 'bellamy/wallos:1.2.3' 8282 UTC 127.0.0.1 "$WALLOS_DIR/backups/wallos-1.2.3.tar.gz" 1 '' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'not-a-container-id' && exit 51
        wallos_upgrade_journal_write active 'bellamy/wallos:1.2.3' 8282 UTC 127.0.0.1 "$WALLOS_DIR/backups/wallos-1.2.3.tar.gz" 1 || exit 46
        [[ "$(wallos_txn_value "$WALLOS_DIR/.upgrade-transaction" new_container_id)" == '' ]] || exit 52
    ); then
        echo 'FAIL: Wallos upgrade journal must carry the pinned container ID'; failures=$((failures + 1))
    fi
    # H7rest: _wallos_rm_named_id removes by ID (gone expected ID plus
    # no live holder is a no-op success) and refuses a foreign holder.
    # H7-ID: inspect returns bare hex; rm is addressed by bare hex.
    # H7-F2: the gone case needs real evidence -- Docker's own
    # "No such container" wording on inspect stderr, plus an empty
    # `docker ps -a` listing. A bare inspect failure with no wording
    # is "state unknown", not "gone".
    if ! ( docker() { case "$*" in 'container inspect wallos') printf 'Error: No such container: wallos\n' >&2; return 1 ;; *'{{.Id}}'*) printf 'Error: No such container: wallos\n' >&2; return 1 ;; *'ps -a'*) return 0 ;; 'rm -f '*) return 1 ;; *) return 0 ;; esac; }; _wallos_rm_named_id 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' >/dev/null 2>&1 ); then
        echo 'FAIL: Wallos named-container removal must succeed when nothing holds the name'; failures=$((failures + 1))
    fi
    if ( docker() { case "$*" in *'{{.Id}}'*) printf '%s\n' 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'; return 0 ;; *'Config.Labels'*) printf '\n'; return 0 ;; *) return 0 ;; esac; }; _wallos_rm_named_id 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' >/dev/null 2>&1 ); then
        echo 'FAIL: Wallos named-container removal must refuse a foreign holder'; failures=$((failures + 1))
    fi
    if ! ( : > "$tmp/wallos-rm-calls"; printf '%s\n' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' > "$tmp/wallos-live-id"
        docker() { printf '%s\n' "$*" >> "$tmp/wallos-rm-calls"; case "$*" in
            'container inspect wallos') if [[ -s "$tmp/wallos-live-id" ]]; then return 0; fi; printf 'Error: No such container: wallos\n' >&2; return 1 ;;
            *'{{.Id}}'*) if [[ -s "$tmp/wallos-live-id" ]]; then cat "$tmp/wallos-live-id"; return 0; fi; printf 'Error: No such container: wallos\n' >&2; return 1 ;;
            'rm -f '*) if [[ "${3:-}" == "$(cat "$tmp/wallos-live-id" 2>/dev/null)" ]]; then : > "$tmp/wallos-live-id"; return 0; fi; return 1 ;;
            *'Config.Labels'*) printf 'true\n'; return 0 ;;
            *) return 0 ;; esac; }
        _wallos_rm_named_id 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' >/dev/null 2>&1 && grep -qx 'rm -f aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' "$tmp/wallos-rm-calls" ); then
        echo 'FAIL: Wallos named-container removal did not address the pinned container ID'; failures=$((failures + 1))
    fi
    # H7-F2: a Docker daemon error is "state unknown" (refuse), not
    # "name free"; an illegal live .Id refuses too; only a proven
    # "No such container" (plus an empty ps listing) is "gone".
    if ( docker() { case "$*" in 'container inspect wallos') printf 'Error: Cannot connect to the Docker daemon\n' >&2; return 1 ;; *'{{.Id}}'*) printf 'Error: Cannot connect to the Docker daemon\n' >&2; return 1 ;; 'rm -f '*) return 1 ;; *) return 0 ;; esac; }; _wallos_rm_named_id 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' >/dev/null 2>&1 ); then
        echo 'FAIL: Wallos named-container removal must refuse on a Docker daemon error'; failures=$((failures + 1))
    fi
    if ( docker() { case "$*" in *'{{.Id}}'*) printf '%s\n' 'ZZZ-not-a-container-id'; return 0 ;; *) return 0 ;; esac; }; _wallos_rm_named_id '' >/dev/null 2>&1 ); then
        echo 'FAIL: Wallos named-container removal must refuse an illegal live container ID'; failures=$((failures + 1))
    fi
    # H7-F3: a non-empty expected ID that does not normalize refuses;
    # only an empty expectation means "no expectation".
    if ( docker() { return 0; }; _wallos_rm_named_id 'not-a-container-id' >/dev/null 2>&1 ); then
        echo 'FAIL: Wallos named-container removal must refuse an illegal expected container ID'; failures=$((failures + 1))
    fi
    # H7-C: a run/create that fails after creating the container must
    # not strand it: the failed-create cleanup removes only the
    # --cidfile container (label-checked, by ID), so a retry rebuilds
    # instead of wedging on a stale journal new_container_id.
    if ! ( : > "$tmp/wallos-h7c-calls"; printf '%s' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' > "$tmp/wallos-h7c-cid"
        docker() { printf '%s\n' "$*" >> "$tmp/wallos-h7c-calls"; case "$*" in *'Config.Labels'*) printf 'true\n'; return 0 ;; 'rm -f '*) return 0 ;; *) return 0 ;; esac; }
        _wallos_cleanup_failed_create "$tmp/wallos-h7c-cid" >/dev/null 2>&1 && [[ ! -e "$tmp/wallos-h7c-cid" ]] && grep -qx 'rm -f aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' "$tmp/wallos-h7c-calls" ); then
        echo 'FAIL: Wallos failed-create cleanup did not remove the cidfile container by ID'; failures=$((failures + 1))
    fi
    if ! ( : > "$tmp/wallos-h7c-calls"
        docker() { printf '%s\n' "$*" >> "$tmp/wallos-h7c-calls"; case "$*" in *'Config.Labels'*) printf '\n'; return 0 ;; *) return 0 ;; esac; }
        printf '%s' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' > "$tmp/wallos-h7c-cid2"
        _wallos_cleanup_failed_create "$tmp/wallos-h7c-cid2" >/dev/null 2>&1 && [[ -e "$tmp/wallos-h7c-cid2" ]] && ! grep -q 'rm -f ' "$tmp/wallos-h7c-calls" ); then
        echo 'FAIL: Wallos failed-create cleanup must leave a non-managed cidfile container alone'; failures=$((failures + 1))
    fi
    if ! ( : > "$tmp/wallos-h7c-calls"; docker() { printf '%s\n' "$*" >> "$tmp/wallos-h7c-calls"; return 0; }
        _wallos_cleanup_failed_create "$tmp/wallos-h7c-missing" >/dev/null 2>&1 && ! grep -q 'rm -f ' "$tmp/wallos-h7c-calls" ); then
        echo 'FAIL: Wallos failed-create cleanup must be a no-op without a cidfile'; failures=$((failures + 1))
    fi
    # H7rest: the php version probe execs the pinned container ID.
    if ! ( docker() { printf '%s\n' "$*" >> "$tmp/wallos-php-calls"; case "$*" in *'{{.Id}}'*) printf '%s\n' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; return 0 ;; 'exec '*) printf 'PHP 8.3.10 (cli)\n'; return 0 ;; *) return 1 ;; esac; }; [[ "$(wallos_container_php_version 2>/dev/null)" == '8.3.10' ]] && grep -qx 'exec aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa php -v' "$tmp/wallos-php-calls" ); then
        echo 'FAIL: Wallos php version did not address the pinned container ID'; failures=$((failures + 1))
    fi
    # H7-ID: Docker reports a container .Id as bare hex, and a sha256:
    # form addresses no container (inspect/stop/start fail; rm -f exits
    # 0 without removing). The ID helpers must accept the bare hex
    # inspect returns, and must never pass a sha256: form to docker --
    # the recording stub below fails any docker call carrying one.
    if ! ( : > "$tmp/wallos-h7id-calls"
        docker() { printf '%s\n' "$*" >> "$tmp/wallos-h7id-calls"; case "$*" in
            *'sha256:'*) return 1 ;;
            *'{{.Id}}'*) printf '%s\n' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; return 0 ;;
            *) return 0 ;; esac; }
        [[ "$(_wallos_container_id 2>/dev/null)" == 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' ]] || exit 51
        _wallos_stop_id 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' >/dev/null 2>&1 || exit 52
        _wallos_start_id 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' >/dev/null 2>&1 || exit 53
        _wallos_rm_id 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' >/dev/null 2>&1 || exit 54
        grep -qx 'stop aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' "$tmp/wallos-h7id-calls" || exit 55
        grep -qx 'start aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' "$tmp/wallos-h7id-calls" || exit 56
        grep -qx 'rm -f aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' "$tmp/wallos-h7id-calls" || exit 57
        ! grep -q 'sha256:' "$tmp/wallos-h7id-calls" || exit 58
    ); then
        echo 'FAIL: Wallos container ID must be bare hex and never reach docker as sha256:'; failures=$((failures + 1))
    fi
    # H7-F3: normalize canonicalizes to bare lowercase hex: bare
    # uppercase, sha256: uppercase and SHA256: uppercase all map to
    # the same bare lowercase ID; an illegal value still refuses.
    if ! (
        [[ "$(_wallos_normalize_container_id 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' 2>/dev/null)" == 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' ]] || exit 61
        [[ "$(_wallos_normalize_container_id 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' 2>/dev/null)" == 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' ]] || exit 62
        [[ "$(_wallos_normalize_container_id 'sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' 2>/dev/null)" == 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' ]] || exit 63
        ! _wallos_normalize_container_id 'not-a-container-id' >/dev/null 2>&1 || exit 64
        ! _wallos_normalize_container_id '' >/dev/null 2>&1 || exit 65
    ); then
        echo 'FAIL: Wallos container ID normalization must canonicalize to bare lowercase hex'; failures=$((failures + 1))
    fi
    # N-11: versioned history — SHA256SUMS append/sort/prune logic.
    {
        local n11_tmp n11_versions
        n11_tmp=$(umask 077; mktemp -d) || exit 40
        # Simulate a cumulative SHA256SUMS with 4 versions (unsorted).
        cat > "$n11_tmp/SHA256SUMS" <<'N11EOF'
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  wallos-linux-amd64-v2.5.3.tar.gz
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  wallos-linux-amd64-v2.5.1.tar.gz
cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc  wallos-linux-amd64-v2.5.2.tar.gz
dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd  wallos-linux-amd64-v2.5.0.tar.gz
N11EOF
        # Parse versions (same pattern as workflow).
        # X-12: POSIX field-numeric sort instead of GNU sort -V.
        mapfile -t n11_versions < <(awk '{print $2}' "$n11_tmp/SHA256SUMS" | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | sed 's/^v//' | LC_ALL=C sort -t. -k1,1n -k2,2n -k3,3n -u | sed 's/^/v/')
        [[ "${#n11_versions[@]}" == 4 ]] || { echo 'FAIL: N-11 version parse count'; failures=$((failures + 1)); }
        [[ "${n11_versions[3]}" == 'v2.5.3' ]] || { echo 'FAIL: N-11 version sort order'; failures=$((failures + 1)); }
        # Prune to newest 3 (same logic as workflow).
        if ((${#n11_versions[@]} > 3)); then
            local _pv
            for _pv in "${n11_versions[@]:0:$((${#n11_versions[@]} - 3))}"; do
                grep -vF -- "$_pv" "$n11_tmp/SHA256SUMS" > "$n11_tmp/SHA256SUMS.tmp" || true
                mv -f "$n11_tmp/SHA256SUMS.tmp" "$n11_tmp/SHA256SUMS"
            done
        fi
        # v2.5.0 must be gone, others retained.
        grep -q 'v2.5.0' "$n11_tmp/SHA256SUMS" && { echo 'FAIL: N-11 prune did not remove oldest'; failures=$((failures + 1)); }
        grep -q 'v2.5.1' "$n11_tmp/SHA256SUMS" || { echo 'FAIL: N-11 prune removed wrong version'; failures=$((failures + 1)); }
        # Sort stability: sort -k2,2 keeps filename order.
        sort -k2,2 -u "$n11_tmp/SHA256SUMS" -o "$n11_tmp/SHA256SUMS"
        [[ "$(head -n 1 "$n11_tmp/SHA256SUMS" | awk '{print $2}')" == 'wallos-linux-amd64-v2.5.1.tar.gz' ]] || {
            echo 'FAIL: N-11 SHA256SUMS sort order'; failures=$((failures + 1)); }
        rm -rf -- "$n11_tmp"
        # S169: the N-11 version lookup must go through the production
        # path, not a fixed-input sed check. 07e-01: the old blind N-1
        # fallback (2nd line of the list) is removed, so build two
        # 0:0/600 8-line journals and stub docker + version list +
        # backup ops in subshells (stubs do not leak): (a) an old tag
        # absent from the stub list must refuse without pulling
        # anything, keeping the journal; (b) an old tag present in
        # the stub list must pull exactly that tag and recover.
        if (( EUID == 0 )); then
            ( _n1_tmp=$(mktemp -d /tmp/A-Box-n1.XXXXXX) || exit 1
              trap 'rm -rf -- "$_n1_tmp"' EXIT
              WALLOS_DIR="$_n1_tmp"
              mkdir -p "$WALLOS_DIR/backups"
              echo 'backup' > "$WALLOS_DIR/backups/wallos-test.tar.gz"
              { echo 'phase=active'
                echo 'old_image=bellamy/wallos:9.9.9'
                echo 'old_port=8080'
                echo 'old_tz=UTC'
                echo 'old_bind='
                echo "backup=$WALLOS_DIR/backups/wallos-test.tar.gz"
                echo 'was_running=0'
                echo 'old_image_id='; } > "$WALLOS_DIR/.upgrade-transaction"
              chmod 600 "$WALLOS_DIR/.upgrade-transaction"
              _n1_log="$_n1_tmp/pulled"
              # R16-F15-03: the stub must emit the signal real Docker
              # emits for a missing container; a bare rc=1 with empty
              # stderr is "state unknown" under the tri-state rule,
              # not proof of absence.
              docker() { case "$1" in image) return 1 ;; container) printf 'Error: No such container: wallos\n' >&2; return 1 ;; *) return 0 ;; esac; }
              wallos_mirror_version_list() { echo 'v9.9.1'; echo 'v9.9.0'; echo 'v8.8.8'; }
              wallos_validate_backup() { return 0; }
              wallos_restore_backup() { return 0; }
              _wallos_pull_versioned_image() { echo "$1" > "$_n1_log"; WALLOS_IMAGE_RESULT='sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; return 0; }
              # R14-F15-04: the front teardowns now require a confirmed
              # stopped state (a failed state query no longer reads as
              # stopped). This sandbox's init system cannot answer the
              # query, and the scenario has no fronts installed, so stub
              # the state query to stopped; the tag assertions below
              # are what this block actually tests.
              service_active_state_value() { printf '0\n'; return 0; }
              wallos_recover_interrupted_upgrade >/dev/null 2>&1 && exit 1
              [[ ! -e "$_n1_log" ]] || exit 1
              [[ -f "$WALLOS_DIR/.upgrade-transaction" ]] || exit 1
            ) || { echo 'FAIL: N-11 recovery must refuse when the old tag is absent from the version list'; failures=$((failures + 1)); }
            ( _n1_tmp=$(mktemp -d /tmp/A-Box-n1.XXXXXX) || exit 1
              trap 'rm -rf -- "$_n1_tmp"' EXIT
              WALLOS_DIR="$_n1_tmp"
              mkdir -p "$WALLOS_DIR/backups"
              echo 'backup' > "$WALLOS_DIR/backups/wallos-test.tar.gz"
              { echo 'phase=active'
                echo 'old_image=bellamy/wallos:9.9.0'
                echo 'old_port=8080'
                echo 'old_tz=UTC'
                echo 'old_bind='
                echo "backup=$WALLOS_DIR/backups/wallos-test.tar.gz"
                echo 'was_running=0'
                echo 'old_image_id='; } > "$WALLOS_DIR/.upgrade-transaction"
              chmod 600 "$WALLOS_DIR/.upgrade-transaction"
              _n1_log="$_n1_tmp/pulled"
              docker() { case "$1" in
                  image) return 1 ;;
                  container) printf 'Error: No such container: wallos\n' >&2; return 1 ;;
                  # H7-F1: recovery records the rebuilt container via
                  # --cidfile, so the stub must write it (real docker
                  # behavior) and answer the post-create pin.
                  create|run)
                      _n1_created=1
                      local _cidfile='' _prev='' _a=''
                      for _a in "$@"; do
                          if [[ "$_prev" == --cidfile ]]; then _cidfile="$_a"; fi
                          _prev="$_a"
                      done
                      [[ -n "$_cidfile" ]] && printf '%s' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' > "$_cidfile" 2>/dev/null || true
                      return 0 ;;
                  inspect)
                      [[ -n "${_n1_created:-}" ]] && { printf '%s\n' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; return 0; }
                      return 1 ;;
                  *) return 0 ;;
              esac; }
              wallos_mirror_version_list() { echo 'v9.9.1'; echo 'v9.9.0'; echo 'v8.8.8'; }
              wallos_validate_backup() { return 0; }
              wallos_restore_backup() { return 0; }
              _wallos_pull_versioned_image() { echo "$1" > "$_n1_log"; WALLOS_IMAGE_RESULT='sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; return 0; }
              service_active_state_value() { printf '0\n'; return 0; }
              wallos_recover_interrupted_upgrade || exit 1
              [[ "$(cat "$_n1_log")" == 'v9.9.0' ]] || exit 1
            ) || { echo 'FAIL: N-11 recovery must pull the exact old tag via production path'; failures=$((failures + 1)); }
        # R16-F15-03: an inspect failure WITHOUT Docker's "No such
        # container" text is "state unknown", not "absent": the
        # same journal must refuse instead of restoring data.
        if (( EUID == 0 )); then
            ( _n1u_tmp=$(mktemp -d /tmp/A-Box-n1u.XXXXXX) || exit 1
              trap 'rm -rf -- "$_n1u_tmp"' EXIT
              WALLOS_DIR="$_n1u_tmp"
              mkdir -p "$WALLOS_DIR/backups"
              echo 'backup' > "$WALLOS_DIR/backups/wallos-test.tar.gz"
              { echo 'phase=active'
                echo 'old_image=bellamy/wallos:9.9.9'
                echo 'old_port=8080'
                echo 'old_tz=UTC'
                echo 'old_bind='
                echo "backup=$WALLOS_DIR/backups/wallos-test.tar.gz"
                echo 'was_running=0'
                echo 'old_image_id='; } > "$WALLOS_DIR/.upgrade-transaction"
              chmod 600 "$WALLOS_DIR/.upgrade-transaction"
              docker() { case "$1" in image) return 1 ;; container) printf 'Cannot connect to the Docker daemon\n' >&2; return 1 ;; *) return 0 ;; esac; }
              # M1: the recovery path looks the journal tag up in the
              # mirror version list; without this mock it fetched the
              # real list (the one real-network call left in self-test
              # besides the Cloudflare trace probes). 9.9.9 stays absent
              # from the mocked list, so the refuse path is unchanged.
              wallos_mirror_version_list() { echo 'v9.9.1'; echo 'v9.9.0'; echo 'v8.8.8'; }
              wallos_validate_backup() { return 0; }
              wallos_restore_backup() { echo 'RESTORED' > "$_n1u_tmp/restored"; return 0; }
              wallos_recover_interrupted_upgrade >/dev/null 2>&1 && exit 1
              [[ ! -e "$_n1u_tmp/restored" ]] || exit 1
            ) || { echo 'FAIL: N-11 recovery must refuse on unknown container state'; failures=$((failures + 1)); }
        fi
        else
            selftest_note 'N-11 N-1 auto-select production-path test skipped for non-root execution'
        fi
        # N-11: rollback rejects invalid versions.
        assert_bad wallos_rollback_to_version 'not-a-version'
        assert_bad wallos_rollback_to_version 'v2.5'
        # N-11: required functions exist.
        declare -F wallos_mirror_version_list >/dev/null || { echo 'FAIL: N-11 wallos_mirror_version_list missing'; failures=$((failures + 1)); }
        declare -F wallos_prune_local_images >/dev/null || { echo 'FAIL: N-11 wallos_prune_local_images missing'; failures=$((failures + 1)); }
        declare -F wallos_rollback_to_version >/dev/null || { echo 'FAIL: N-11 wallos_rollback_to_version missing'; failures=$((failures + 1)); }
        declare -F _wallos_pull_versioned_image >/dev/null || { echo 'FAIL: N-11 _wallos_pull_versioned_image missing'; failures=$((failures + 1)); }
        declare -F _wallos_manual_rollback >/dev/null || { echo 'FAIL: N-11 _wallos_manual_rollback missing'; failures=$((failures + 1)); }
    }
    [[ "$(xray_version_compare v9223372036854775808.0.0 v26.9.8)" == '1' ]] || { echo 'FAIL: Xray huge-version comparison overflow regression'; failures=$((failures + 1)); }
    [[ "$(xray_version_compare v18446744073709551616.0.0 v26.9.8)" == '1' ]] || { echo 'FAIL: Xray extra-large version comparison regression'; failures=$((failures + 1)); }
    grep -Fq "ABOX_XRAY_REALITY_MLKEM_MIN_VERSION='v26.9.8'" "$source_body_file" || { echo 'FAIL: Xray REALITY ML-KEM threshold constant missing'; failures=$((failures + 1)); }
    # 3 real sites each; source snapshot excludes these assertion lines themselves.
    runtime_guard_impl_count=$(grep -Fc '( umask 077; set -C; : > "$RUNTIME_LOCK" )' "$source_body_file" || true)
    [[ "$runtime_guard_impl_count" =~ ^[0-9]+$ && "$runtime_guard_impl_count" -ge 3 ]] || { echo 'FAIL: all background helpers must recreate the runtime lock after /run recreation'; failures=$((failures + 1)); }
    runtime_guard_count=$(grep -Fc 'RUNTIME_LOCK=/run/A-Box.lock' "$source_body_file" || true)
    [[ "$runtime_guard_count" =~ ^[0-9]+$ && "$runtime_guard_count" -ge 3 ]] || { echo 'FAIL: all background helpers must honor the global A-Box runtime lock'; failures=$((failures + 1)); }
    grep -Fq 'systemctl disable "$srv"' "$source_body_file" || { echo 'FAIL: traffic quota stop path must disable systemd autostart'; failures=$((failures + 1)); }
    grep -Fq 'rc-update del "$srv" default' "$source_body_file" || { echo 'FAIL: traffic quota stop path must remove OpenRC autostart'; failures=$((failures + 1)); }
    grep -Fq 'start-stop-daemon --stop --pidfile "$pidfile" --exec "$exe" --retry TERM/5/KILL/1' "$source_body_file" || { echo 'FAIL: OpenRC stop fallback must bind PID to expected executable'; failures=$((failures + 1)); }
    ( verify_github_asset_digest /dev/null '' ) >/dev/null 2>&1 && { echo 'FAIL: missing GitHub digest must be rejected'; failures=$((failures + 1)); }
    grep -Fq '[[ "$digest" == sha256:* && "${digest#sha256:}" =~ ^[A-Fa-f0-9]{64}$ ]]' "$source_body_file" || { echo 'FAIL: fetch helper must prevalidate GitHub digest before mirror retry'; failures=$((failures + 1)); }
    ( ABOX_ASSUME_YES_OTA=1 confirm_ota_script_hash 0000000000000000000000000000000000000000000000000000000000000000 https://example.com/script.sh ) >/dev/null 2>&1 && { echo 'FAIL: ABOX_ASSUME_YES_OTA must be rejected without allowlist'; failures=$((failures + 1)); }
    # N-05: assert the REAL env -i call site (not a self-matching pattern).
    grep -Fq 'env -i PATH="$PATH"' "$source_body_file" || { echo 'FAIL: remote third-party scripts must not inherit GITHUB_TOKEN'; failures=$((failures + 1)); }

    [[ "$(normalize_port_spec 020000-025000)" == '20000:25000' ]] || { echo 'FAIL: normalize port range'; failures=$((failures + 1)); }
    HY2_DOMAIN=example.com HY2_ACME_TYPE=http CORE_IN=hysteria MODE_IN=HY2 VLESS_PORT=8443 XHTTP_PORT=9443 SS_PORT=2053 HY2_BASE_PORT=443 HY2_HOP=false HY2_HOP_IMPL=none
    [[ "$(selected_port_pairs | grep -Fx 'tcp/80')" == 'tcp/80' ]] || { echo 'FAIL: Hysteria HTTP-01 must reserve TCP/80'; failures=$((failures + 1)); }
    CORE_IN=singbox MODE_IN=HY2
    [[ "$(selected_port_pairs | grep -Fx 'tcp/80')" != 'tcp/80' ]] || { echo 'FAIL: sing-box HY2 must not reserve TCP/80'; failures=$((failures + 1)); }
    CORE_IN=xray MODE_IN=ALL HY2_ACME_TYPE=http
    [[ "$(selected_port_pairs | grep -Fx 'tcp/80')" == 'tcp/80' ]] || { echo 'FAIL: Xray ALL HTTP-01 must reserve TCP/80'; failures=$((failures + 1)); }
    HY2_ACME_TYPE=dns
    [[ "$(selected_port_pairs | grep -Fx 'tcp/80')" != 'tcp/80' ]] || { echo 'FAIL: DNS-01 must not reserve TCP/80'; failures=$((failures + 1)); }
    unset HY2_DOMAIN HY2_ACME_TYPE CORE_IN MODE_IN VLESS_PORT XHTTP_PORT SS_PORT HY2_BASE_PORT HY2_HOP HY2_HOP_IMPL
    # SNI leg ⑤: no built-in substitute name. The selector is exercised with
    # stubbed probes (no network): all-batches-fail, later-batch success,
    # explicit choice honored/failed, saved-target pass/fail, fresh
    # non-interactive failure, and cache fallback on fetch failure.
    ! declare -F sni_verified_amazon_fallback >/dev/null || { echo 'FAIL: Amazon fallback function must be gone'; failures=$((failures + 1)); }
    ! grep -Fq 'sni_verified_amazon_fallback' "$source_body_file" || { echo 'FAIL: Amazon fallback reference must be gone'; failures=$((failures + 1)); }
    declare -F sni_save_last_successful >/dev/null || { echo 'FAIL: SNI last-successful save helper missing'; failures=$((failures + 1)); }
    declare -F sni_load_last_successful >/dev/null || { echo 'FAIL: SNI last-successful load helper missing'; failures=$((failures + 1)); }
    declare -F sni_seed_freshness_warning >/dev/null || { echo 'FAIL: SNI seed freshness helper missing'; failures=$((failures + 1)); }
    declare -F sni_mainland_status >/dev/null || { echo 'FAIL: SNI mainland status helper missing'; failures=$((failures + 1)); }
    declare -F sni_record_mainland_result >/dev/null || { echo 'FAIL: SNI mainland record helper missing'; failures=$((failures + 1)); }
    ! grep -Fq 'XTLS #2256' "$source_body_file" || { echo 'FAIL: XTLS #2256 citation must be downgraded'; failures=$((failures + 1)); }
    (
        _sni_sel_abox="$tmp/sni-sel-abox"; _sni_sel_seed="$tmp/sni-sel-seed.txt"
        mkdir -p -m 700 "$_sni_sel_abox" || exit 1
        : > "$_sni_sel_seed"
        for ((i = 1; i <= 40; i++)); do printf 'www.root%02d.com\n' "$i" >> "$_sni_sel_seed"; done
        # 60 filler hosts so the seed clears the 100-row minimum (one shared
        # root, so the pool stays 41 lines: roots 1-40 + filler001).
        for ((i = 1; i <= 60; i++)); do printf 'filler%03d.example.org\n' "$i" >> "$_sni_sel_seed"; done
        sni_probe_domain() {
            case " ${FX_SEL_PASS:-} " in *" $1 "*) printf '%s\t%s\tapp=0.04s\tttfb=0.1s\ttotal=0.11s\thttp=2\tcode=200\tip=1.1.1.1\n' '1000' "$1" >> "$2" ;; esac
            return 0
        }
        sni_verify_raw_report() {
            local _v_in="$1" _v_out="$2" _s _d _c3 _c4 _c5 _c6 _c7 _c8
            : > "$_v_out" || return 1
            while IFS=$'\t' read -r _s _d _c3 _c4 _c5 _c6 _c7 _c8; do
                [[ -n "$_d" ]] || continue
                printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\ttls13=1\talpn=h2\tsan=1\tasn=unknown\tcountry=unknown\tasnmatch=0\tsamecountry=0\torg=unknown\tcdnpenalty=0\n' "$_s" "$_d" "$_c3" "$_c4" "$_c5" "$_c6" "$_c7" "$_c8" >> "$_v_out"
            done < "$_v_in"
            return 0
        }
        sni_probe_candidate_tier() { printf '%s\n' "${FX_SEL_TIER:-N}"; return 0; }
        sni_dns_resolvable() { return 0; }
        ABOX_DIR="$_sni_sel_abox"
        # Alpine pure-BusyBox CI has no curl, so the selector's
        # `command -v curl` gate skips every batch before the probe
        # stubs run and (b)/(c) can never pass there (red run:
        # SNI_BLOCK_RC=12). Provide a narrow fake curl in this block's
        # private fakebin: presence + capability probes succeed, any
        # real transfer fails (no network, no fake success), so the
        # (f) download still falls back to cache. Production gates
        # and all assertions are unchanged.
        _sni_sel_fakebin="$_sni_sel_abox/fakebin"
        mkdir -p -m 700 "$_sni_sel_fakebin" || exit 1
        cat > "$_sni_sel_fakebin/curl" <<'EOF_FAKE_CURL'
#!/bin/sh
# Narrow test fake: presence + capability probes succeed; transfers fail.
case "$1" in
    --help)
        printf '%s\n' ' --tlsv1.3' ' --http2'
        exit 0
        ;;
    --version)
        printf '%s\n' 'curl 8.0.0 (x86_64-alpine-linux-musl) libcurl/8.0.0 OpenSSL/3.5.9' 'Features: alt-svc HSTS HTTP2 HTTPS-proxy IPv6 libz SSL TLS-SRP UnixSockets' 'Protocols: dict file ftp ftps http https'
        exit 0
        ;;
    *)
        exit 22
        ;;
esac
EOF_FAKE_CURL
        chmod 700 "$_sni_sel_fakebin/curl" || exit 1
        PATH="$_sni_sel_fakebin:$PATH"
        hash -r 2>/dev/null || true
        command -v curl >/dev/null 2>&1 || exit 1
        # (a) all batches fail, no saved target -> nonzero, no substitute name.
        FX_SEL_PASS=''; FX_SEL_TIER='D'
        ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$_sni_sel_seed" ABOX_SNI_ROTATE_OFFSET=0 \
            sni_auto_select_default </dev/null >"$_sni_sel_abox/out.txt" 2>"$_sni_sel_abox/err.txt" && exit 10
        grep -qi 'amazon' "$_sni_sel_abox/out.txt" "$_sni_sel_abox/err.txt" && exit 11
        # (b) first batch fails, second batch succeeds.
        FX_SEL_PASS='www.root17.com www.root18.com'
        [[ "$(ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$_sni_sel_seed" ABOX_SNI_ROTATE_OFFSET=0 sni_auto_select_default </dev/null 2>/dev/null)" == 'www.root17.com' ]] || exit 12
        # (c) explicit SNI honored, explicit failure stops.
        FX_SEL_TIER='A'
        [[ "$(ABOX_SNI_EXPLICIT='www.root17.com' ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$_sni_sel_seed" ABOX_SNI_ROTATE_OFFSET=0 sni_auto_select_default </dev/null 2>/dev/null)" == 'www.root17.com' ]] || exit 13
        FX_SEL_TIER='D'
        ABOX_SNI_EXPLICIT='www.root17.com' ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$_sni_sel_seed" ABOX_SNI_ROTATE_OFFSET=0 \
            sni_auto_select_default </dev/null >/dev/null 2>&1 && exit 14
        unset ABOX_SNI_EXPLICIT
        # (d) library unavailable + saved target reverifies (pass), then fails (D).
        printf 'www.saved-example.com\t443\t2026-11-29\n' > "$_sni_sel_abox/A-Box-sni-last-successful"
        chmod 600 "$_sni_sel_abox/A-Box-sni-last-successful"
        FX_SEL_TIER='A'
        [[ "$(ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE='/nonexistent/seed-missing.txt' sni_auto_select_default </dev/null 2>/dev/null)" == 'www.saved-example.com' ]] || exit 15
        FX_SEL_TIER='D'
        ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE='/nonexistent/seed-missing.txt' sni_auto_select_default </dev/null >/dev/null 2>&1 && exit 16
        rm -f -- "$_sni_sel_abox/A-Box-sni-last-successful"
        # (e) fresh non-interactive: no library/cache/saved -> nonzero, exact message.
        ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE='/nonexistent/seed-missing.txt' \
            sni_auto_select_default </dev/null >"$_sni_sel_abox/out2.txt" 2>"$_sni_sel_abox/err2.txt" && exit 17
        grep -q 'Candidate library unavailable; no candidates tested; no saved target' "$_sni_sel_abox/err2.txt" || exit 18
        # (f) fetch fails but a validated cache exists -> cache is used, age reported.
        : > "$_sni_sel_abox/A-Box-sni-candidates.txt"
        for ((i = 1; i <= 110; i++)); do printf 'cache%03d.example.org\n' "$i" >> "$_sni_sel_abox/A-Box-sni-candidates.txt"; done
        cat "$_sni_sel_seed" >> "$_sni_sel_abox/A-Box-sni-candidates.txt"
        chmod 600 "$_sni_sel_abox/A-Box-sni-candidates.txt"
        : > "$_sni_sel_abox/seed-out.txt"
        ABOX_SNI_CANDIDATE_URL='https://invalid.example.invalid/sni-candidates.txt' ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE='' \
            sni_load_candidate_seed "$_sni_sel_abox/seed-out.txt" 2>/dev/null || exit 19
        [[ "${SNI_SEED_ORIGIN:-}" == 'cache' ]] || exit 20
        ABOX_AUTO_SNI_SELECTED=''
        [[ -z "$(default_sni_for_port 443)" ]] || exit 21
    ) || { echo 'FAIL: SNI selector must fail closed without a substitute name (explicit/batch/saved/fresh/cache cases)'; failures=$((failures + 1)); }
    [[ "$(sni_domain_penalty www.apple.com)" == '1800' ]] || { echo 'FAIL: Apple www SNI penalty'; failures=$((failures + 1)); }
    [[ "$(sni_domain_penalty maps.apple.com)" == '2400' ]] || { echo 'FAIL: Apple subdomain SNI penalty'; failures=$((failures + 1)); }
    [[ "$(sni_domain_penalty apple.com)" == '2400' ]] || { echo 'FAIL: Apple apex SNI penalty'; failures=$((failures + 1)); }
    [[ "$(sni_domain_penalty github.com)" == '2400' ]] || { echo 'FAIL: GitHub apex SNI penalty'; failures=$((failures + 1)); }
    [[ "$(sni_domain_penalty www.amazon.com)" == '0' ]] || { echo 'FAIL: Amazon SNI must stay neutral (no penalty, no privilege)'; failures=$((failures + 1)); }
    [[ "$(sni_domain_penalty www.microsoft.com)" == '0' ]] || { echo 'FAIL: Microsoft SNI must be neutral (research-aligned)'; failures=$((failures + 1)); }
    [[ "$(sni_raw_score 0.1 0.1 0.1 -220)" == '-92' ]] || { echo 'FAIL: SNI raw score must preserve negative ranking values'; failures=$((failures + 1)); }
    [[ "$(sni_adjust_score -92 -1500)" == '-1592' ]] || { echo 'FAIL: SNI ASN bonus must preserve negative ranking values'; failures=$((failures + 1)); }
    # FAIL-1: end-to-end Reality verification gate. Classifier separates
    # handshake failure from network; the deploy loop swaps auto SNI
    # candidates (<=3), never swaps explicit SNI, and never reports
    # success unverified. Probe/selector are stubbed in a subshell; the
    # loop, classifier, rewrite and explicit-detection code is real.
    (
        _rv_dir=$(mktemp -d "$tmp/fail1-rv.XXXXXX") || exit 1
        printf 'ERROR reality verification failed\n' > "$_rv_dir/hs.log"
        printf 'dial tcp: i/o timeout\n' > "$_rv_dir/net.log"
        [[ "$(reality_probe_classify "$_rv_dir/hs.log" 000)" == 'handshake-failed' ]] || exit 2
        [[ "$(reality_probe_classify "$_rv_dir/net.log" 000)" == 'network' ]] || exit 3
        [[ "$(reality_probe_classify "$_rv_dir/net.log" 204)" == 'verified' ]] || exit 4
        reality_e2e_probe() { case "$4" in bad*) return 2 ;; net*) return 3 ;; *) return 0 ;; esac; }
        sni_auto_select_default() {
            local _c
            for _c in $FX_RV_CANDIDATES; do
                case ",${ABOX_SNI_EXCLUDE:-}," in *",$_c,"*) continue ;; esac
                printf '%s\n' "$_c"; return 0
            done
            return 1
        }
        _rv_rewrites=0
        _rv_rewrite() { _rv_rewrites=$((_rv_rewrites + 1)); return 0; }
        # auto bad -> swap -> verified
        FX_RV_CANDIDATES='bad1.example.com good2.example.com'; _rv_rewrites=0
        reality_verify_deploy sing-box vless 443 bad1.example.com pbk sid uuid tcp 0 _rv_rewrite >/dev/null 2>&1 || exit 5
        [[ "$ABOX_REALITY_VERIFY_STATE" == 'verified' && "$ABOX_REALITY_FINAL_SNI" == 'good2.example.com' && "$_rv_rewrites" == 1 ]] || exit 6
        # all candidates fail -> nonzero, 2 rewrites (3 candidates)
        FX_RV_CANDIDATES='bad2.example.com bad3.example.com bad4.example.com'; _rv_rewrites=0
        reality_verify_deploy sing-box vless 443 bad1.example.com pbk sid uuid tcp 0 _rv_rewrite >/dev/null 2>&1 && exit 7
        [[ "$ABOX_REALITY_VERIFY_STATE" == 'handshake-failed' && "$_rv_rewrites" == 2 ]] || exit 8
        # explicit fail -> nonzero, never swapped
        FX_RV_CANDIDATES='good2.example.com'; _rv_rewrites=0
        reality_verify_deploy sing-box vless 443 bad9.example.com pbk sid uuid tcp 1 _rv_rewrite >/dev/null 2>&1 && exit 9
        [[ "$_rv_rewrites" == 0 ]] || exit 10
        # network -> unverified, no swap
        _rv_rewrites=0
        reality_verify_deploy sing-box vless 443 net1.example.com pbk sid uuid tcp 0 _rv_rewrite >/dev/null 2>&1 && exit 11
        [[ "$ABOX_REALITY_VERIFY_STATE" == 'unverified' && "$_rv_rewrites" == 0 ]] || exit 12
        # explicit detection: auto vs typed vs env vs manual
        ABOX_SNI_EXPLICIT='' ABOX_SNI_MANUAL=0 ABOX_AUTO_SNI_SELECTED='auto.example.com'
        reality_sni_is_explicit 'auto.example.com' && exit 13
        reality_sni_is_explicit 'typed.example.com' || exit 14
        ABOX_SNI_EXPLICIT='auto.example.com'
        reality_sni_is_explicit 'auto.example.com' || exit 15
        ABOX_SNI_EXPLICIT='' ABOX_SNI_MANUAL=1
        reality_sni_is_explicit 'auto.example.com' || exit 16
        ABOX_SNI_MANUAL=0
        # config rewrite: named tag swapped, sibling untouched, missing tag fails clean
        printf '%s' '{"inbounds":[{"tag":"vision","streamSettings":{"realitySettings":{"target":"bad1.example.com:443","serverNames":["bad1.example.com"]}}},{"tag":"xhttp","streamSettings":{"realitySettings":{"target":"keep.example.com:443","serverNames":["keep.example.com"]}}}]}' > "$_rv_dir/xray.json"
        ABOX_REALITY_PROBE_XRAY_BIN=/nonexistent reality_rewrite_config_sni xray "$_rv_dir/xray.json" good2.example.com vision || exit 17
        [[ "$(jq -r '.inbounds[0].streamSettings.realitySettings.serverNames[0]' "$_rv_dir/xray.json")" == 'good2.example.com' ]] || exit 18
        [[ "$(jq -r '.inbounds[1].streamSettings.realitySettings.serverNames[0]' "$_rv_dir/xray.json")" == 'keep.example.com' ]] || exit 19
        ABOX_REALITY_PROBE_XRAY_BIN=/nonexistent reality_rewrite_config_sni xray "$_rv_dir/xray.json" good3.example.com nosuchtag && exit 20
        # arbitration: restart failure rolls disk config back to the
        # old SNI (no disk/.env fork); explicit sibling sharing the
        # failed name is never rewritten.
        printf '%s' '{"inbounds":[{"tag":"vision","streamSettings":{"realitySettings":{"target":"old.example.com:443","serverNames":["old.example.com"]}}},{"tag":"vision-enc","streamSettings":{"realitySettings":{"target":"old.example.com:443","serverNames":["old.example.com"]}}},{"tag":"xhttp","streamSettings":{"realitySettings":{"target":"old.example.com:443","serverNames":["old.example.com"]}}},{"tag":"xhttp-enc","streamSettings":{"realitySettings":{"target":"old.example.com:443","serverNames":["old.example.com"]}}}]}' > "$_rv_dir/pair.json"
        XRAY_SLOT_CFG="$_rv_dir/pair.json"; ABOX_REALITY_PROBE_XRAY_BIN=/nonexistent
        VISION_SNI='old.example.com'; XHTTP_SNI='old.example.com'; VLESS_SNI='old.example.com'
        ABOX_VISION_SNI_EXPLICIT=0; ABOX_XHTTP_SNI_EXPLICIT=0
        restart_service_soft() { return 1; }
        routing_service_stable() { return 0; }
        _reality_rewrite_main_xray new.example.com old.example.com vision && exit 21
        [[ "$(jq -r '.inbounds[0].streamSettings.realitySettings.serverNames[0]' "$XRAY_SLOT_CFG")" == 'old.example.com' && "$VISION_SNI" == 'old.example.com' ]] || exit 22
        restart_service_soft() { return 0; }
        ABOX_VISION_SNI_EXPLICIT=1
        _reality_rewrite_main_xray new.example.com old.example.com xhttp || exit 23
        [[ "$(jq -r '.inbounds[0].streamSettings.realitySettings.serverNames[0]' "$XRAY_SLOT_CFG")" == 'old.example.com' ]] || exit 24
        [[ "$(jq -r '.inbounds[2].streamSettings.realitySettings.serverNames[0]' "$XRAY_SLOT_CFG")" == 'new.example.com' && "$VISION_SNI" == 'old.example.com' && "$XHTTP_SNI" == 'new.example.com' ]] || exit 25
        # D1: rewrite/rollback must preserve service-readable config
        # permissions (0640 root:runtime-group live; exact preserve
        # here), and a restart that does not stay up rolls back so
        # disk SNI still equals the globals write_env persists.
        chmod 640 "$XRAY_SLOT_CFG"
        _rv_grp=$(stat -c %g "$XRAY_SLOT_CFG")
        ABOX_VISION_SNI_EXPLICIT=0; ABOX_XHTTP_SNI_EXPLICIT=1
        VISION_SNI='old.example.com'; XHTTP_SNI='new.example.com'; VLESS_SNI='old.example.com'
        restart_service_soft() { return 0; }
        routing_service_stable() { return 1; }
        _reality_rewrite_main_xray swap.example.com old.example.com vision && exit 31
        [[ "$(jq -r '.inbounds[0].streamSettings.realitySettings.serverNames[0]' "$XRAY_SLOT_CFG")" == 'old.example.com' && "$VISION_SNI" == 'old.example.com' ]] || exit 32
        [[ "$(stat -c %a "$XRAY_SLOT_CFG")" == '640' && "$(stat -c %g "$XRAY_SLOT_CFG")" == "$_rv_grp" ]] || exit 33
        routing_service_stable() { return 0; }
        _reality_rewrite_main_xray swap.example.com old.example.com vision || exit 34
        [[ "$(jq -r '.inbounds[0].streamSettings.realitySettings.serverNames[0]' "$XRAY_SLOT_CFG")" == 'swap.example.com' && "$VISION_SNI" == 'swap.example.com' ]] || exit 35
        [[ "$(stat -c %a "$XRAY_SLOT_CFG")" == '640' && "$(stat -c %g "$XRAY_SLOT_CFG")" == "$_rv_grp" ]] || exit 36
        # arbitration: pair verification re-probes a sibling whose
        # name moved after it verified; final-name failure is never
        # counted as verified.
        printf '%s' '{"inbounds":[{"tag":"vision","streamSettings":{"realitySettings":{"target":"a.example.com:443","serverNames":["a.example.com"]}}},{"tag":"vision-enc","streamSettings":{"realitySettings":{"target":"a.example.com:443","serverNames":["a.example.com"]}}},{"tag":"xhttp","streamSettings":{"realitySettings":{"target":"a.example.com:443","serverNames":["a.example.com"]}}},{"tag":"xhttp-enc","streamSettings":{"realitySettings":{"target":"a.example.com:443","serverNames":["a.example.com"]}}}]}' > "$_rv_dir/pair.json"
        VISION_SNI='a.example.com'; XHTTP_SNI='a.example.com'; VLESS_SNI='a.example.com'
        ABOX_VISION_SNI_EXPLICIT=0; ABOX_XHTTP_SNI_EXPLICIT=0
        reality_e2e_probe() {
            case "$8:$4" in
                tcp:a.example.com|xhttp:b.example.com|tcp:c.example.com) return 0 ;;
                *) return 2 ;;
            esac
        }
        FX_RV_CANDIDATES='b.example.com c.example.com d.example.com'
        reality_verify_xray_pair 443 2053 pbk sid uuid 1 1 >/dev/null 2>&1 && exit 26
        [[ "$ABOX_RV_XHTTP_STATE" != 'verified' || "$XHTTP_SNI" == 'b.example.com' ]] || exit 27
        [[ "$ABOX_RV_VISION_STATE" != 'verified' || "$VISION_SNI" == 'c.example.com' ]] || exit 28
        # arbitration: shared deadline caps selector budget.
        reality_e2e_probe() { return 2; }
        sni_auto_select_default() { printf '%s' "${ABOX_SNI_PROBE_BUDGET_S:-unset}" > "$_rv_dir/budget"; printf 'cand.example.com\n'; }
        ABOX_REALITY_VERIFY_BUDGET_S=90 reality_verify_deploy xray vless 443 a.example.com pbk sid uuid tcp 0 _rv_rewrite >/dev/null 2>&1 && exit 29
        _rv_budget=$(cat "$_rv_dir/budget")
        [[ "$_rv_budget" =~ ^[0-9]+$ ]] && (( _rv_budget >= 10 && _rv_budget <= 60 )) || exit 30
        rm -rf -- "$_rv_dir"
    ) || { echo 'FAIL: FAIL-1 Reality end-to-end verification gate (classify/swap/explicit/network/rewrite)'; failures=$((failures + 1)); }
    local sni_diverse_in="$tmp/sni-diverse.in" sni_diverse_out="$tmp/sni-diverse.out"
    printf '%s\n' \
        'www.example.co.uk' 'example.co.uk' 'another.co.uk' \
        'www.example.com' 'example.com' 'www.other.com' \
        'www.amazon.com' 'a.b.c.example.com' 'api.example.co.uk' \
        > "$sni_diverse_in"
    sni_build_diverse_candidate_pool "$sni_diverse_in" "$sni_diverse_out" || { echo 'FAIL: SNI diverse candidate pool builder'; failures=$((failures + 1)); }
    [[ "$(wc -l < "$sni_diverse_out" | tr -d ' ')" == '5' ]] || { echo 'FAIL: SNI root-domain deduplication collapsed unrelated country domains'; failures=$((failures + 1)); }
    grep -Fxq 'www.example.co.uk' "$sni_diverse_out" || { echo 'FAIL: SNI multi-label suffix candidate omitted'; failures=$((failures + 1)); }
    grep -Fxq 'another.co.uk' "$sni_diverse_out" || { echo 'FAIL: distinct .co.uk registrable domain must survive deduplication'; failures=$((failures + 1)); }
    ! grep -Fxq 'example.co.uk' "$sni_diverse_out" || { echo 'FAIL: same registrable domain must be deduplicated'; failures=$((failures + 1)); }
    grep -Fxq 'www.amazon.com' "$sni_diverse_out" || { echo 'FAIL: Amazon must survive the pool like any other candidate (no fallback privilege, no exclusion)'; failures=$((failures + 1)); }
    [[ "$(sni_report_fit_tier tls13=1 alpn=h2 san=1 asnmatch=1 samecountry=1 cdnpenalty=0)" == 'A' ]] || { echo 'FAIL: SNI same-ASN compatible tier'; failures=$((failures + 1)); }
    [[ "$(sni_report_fit_tier tls13=1 alpn=h2 san=1 asnmatch=1 samecountry=1 cdnpenalty=500)" == 'R' ]] || { echo 'FAIL: SNI CDN-risk tier must override green recommendation'; failures=$((failures + 1)); }
    [[ "$(sni_report_fit_tier tls13=1 alpn=h2 san=1 asnmatch=0 samecountry=1 cdnpenalty=0)" == 'B' ]] || { echo 'FAIL: SNI same-country compatible tier'; failures=$((failures + 1)); }
    [[ "$(sni_report_fit_tier tls13=1 alpn=h2 san=1 asnmatch=0 samecountry=0 cdnpenalty=0)" == 'C' ]] || { echo 'FAIL: SNI other-ASN compatible tier'; failures=$((failures + 1)); }
    [[ "$(sni_report_fit_tier tls13=1 alpn=http/1.1 san=1 asnmatch=1 samecountry=1 cdnpenalty=0)" == 'D' ]] || { echo 'FAIL: SNI incompatible ALPN tier'; failures=$((failures + 1)); }
    [[ "$(sni_org_cdn_penalty api.cloudflare.com 'AS13335 Cloudflare, Inc.')" -ge 300 ]] || { echo 'FAIL: Cloudflare first-party target must retain CDN-risk label'; failures=$((failures + 1)); }
    [[ "$(sni_org_cdn_penalty api.fastly.com 'AS54113 Fastly, Inc.')" -ge 300 ]] || { echo 'FAIL: Fastly first-party target must retain CDN-risk label'; failures=$((failures + 1)); }
    ! grep -Fq 'NR <= 8' <(sed -n '/^traffic_management_menu() {$/,/^manage_ss_whitelist()/p' "$0") || { echo 'FAIL: monthly vnStat display must not truncate after 8 raw lines'; failures=$((failures + 1)); }
    grep -Fq 'ABOX_SNI_FULL_TOPN:-100' "$source_body_file" || { echo 'FAIL: full SNI result display count default'; failures=$((failures + 1)); }
    ! grep -q '^MAIN_LOCK=/run/A-Box.lock$' "$0" || { echo 'FAIL: helper health probe still depends on interactive main lock'; failures=$((failures + 1)); }
    traffic_writer_body=$(sed -n '/write_private_line() {/,/^read_desired() {/p' "$0") || { echo 'FAIL: traffic helper writer static extraction'; failures=$((failures + 1)); }
    ! grep -q 'path_parent_chain_safe "\$dest"' <<< "$traffic_writer_body" || { echo 'FAIL: traffic helper calls main-only function'; failures=$((failures + 1)); }
    grep -q 'export XRAY_LOCATION_ASSET="/usr/local/share/xray"' "$source_body_file" || { echo 'FAIL: OpenRC Xray asset path is not exported'; failures=$((failures + 1)); }
    # R11C8-02: the geo updater now resolves the manifest via SCRIPT_DIR
    # (its own location), not a hardcoded /etc/ddr literal.
    grep -q '^ABOX_CORE_OWNERSHIP="$SCRIPT_DIR/.managed-core-files.tsv"$' "$0" || { echo 'FAIL: Geo updater ownership manifest path missing'; failures=$((failures + 1)); }
    grep -q '^update_geo_ownership() {' "$0" || { echo 'FAIL: Geo updater ownership refresh helper missing'; failures=$((failures + 1)); }
    grep -q 'if ! update_geo_ownership; then' "$source_body_file" || { echo 'FAIL: Geo updater does not roll back when ownership refresh fails'; failures=$((failures + 1)); }
    grep -q 'write_file_atomically_from_stdin "$ABOX_DIR/.swapfile.managed"' "$source_body_file" || { echo 'FAIL: managed swap marker missing'; failures=$((failures + 1)); }
    grep -q 'Authorization: Bearer %s' "$source_body_file" || { echo 'FAIL: GitHub bearer token config support missing'; failures=$((failures + 1)); }
    # H-19: the old assertion grepped the fabricated 'invalid request
    # from' format Xray never emits; the new failregex covers real
    # '... rejected ... invalid request|invalid user' access.log lines.
    grep -Fq 'invalid request|invalid user' "$source_body_file" || { echo 'FAIL: Fail2Ban must cover exact Xray invalid-request scanner logs'; failures=$((failures + 1)); }
    grep -q 'backend=\$(firewall_backend)' "$source_body_file" || { echo 'FAIL: firewall backend routing missing'; failures=$((failures + 1)); }
    grep -q '^remove_abox_native_firewall_rule() {' "$0" || { echo 'FAIL: exact owned firewall port removal helper missing'; failures=$((failures + 1)); }
    grep -q '^forget_native_firewall_rule() {' "$0" || { echo 'FAIL: native firewall ownership-state removal helper missing'; failures=$((failures + 1)); }
    _forget_call_prefix='forget_native_firewall_rule'; _ufw_call_suffix=' "$spec" "$proto" ufw'; _fwd_call_suffix=' "$_spec" "$proto" firewalld'
    grep -Fq -- "${_forget_call_prefix}${_ufw_call_suffix}" "$0" || { echo 'FAIL: UFW firewall-state removal must preserve backend ownership'; failures=$((failures + 1)); }
    grep -Fq -- "${_forget_call_prefix}${_fwd_call_suffix}" "$0" || { echo 'FAIL: firewalld firewall-state removal must preserve backend ownership'; failures=$((failures + 1)); }
    grep -q '^preflight_reset_ownership() {' "$0" || { echo 'FAIL: reset ownership preflight missing'; failures=$((failures + 1)); }
    grep -Fq 'command clear || true' "$source_body_file" || { echo 'FAIL: non-interactive clear guard missing'; failures=$((failures + 1)); }
    grep -Fq 'if [[ -t 0 ]]; then' "$source_body_file" || { echo 'FAIL: pause_return TTY guard missing'; failures=$((failures + 1)); }
    _http01_cleanup_call='remove_abox_native_firewall_rule'; _http01_cleanup_args=' 80 tcp'
    ! grep -Fq -- "${_http01_cleanup_call}${_http01_cleanup_args}" "$0" || { echo 'FAIL: HTTP-01 must keep 80/tcp reachable for CertMagic HTTP challenge and renewal'; failures=$((failures + 1)); }
    _hop_udp_regex='-p udp'; _hop_redirect_regex='REDIRECT --to-ports'
    _hop_udp_rule_count=$(grep -F -- "$_hop_udp_regex" "$0" | grep -Fc -- "$_hop_redirect_regex" || true)
    [[ "$_hop_udp_rule_count" -ge 4 ]] || { echo 'FAIL: HY2 official hop iptables checks must require UDP in both verifier copies'; failures=$((failures + 1)); }
    _http01_cleanup_helper='cleanup_http01_port_after_' ; _http01_cleanup_helper+='hy2_start'
    ! grep -Fq -- "$_http01_cleanup_helper" "$0" || { echo 'FAIL: obsolete HTTP-01 post-start cleanup path remains'; failures=$((failures + 1)); }
    grep -Fq 'IPv6 白名单已配置，但系统没有可用 IPv6 防火墙' "$source_body_file" || { echo 'FAIL: IPv6 whitelist silent-skip guard missing'; failures=$((failures + 1)); }
    grep -Fq '[[ "$current_line" =~ ^-A[[:space:]]+INPUT[[:space:]] ]] || continue' "$source_body_file" || { echo 'FAIL: firewall rule numbering must skip policy/header lines'; failures=$((failures + 1)); }
    grep -q 'iptables_rule_check() {' "$source_body_file" || { echo 'FAIL: standalone firewall restore helper missing'; failures=$((failures + 1)); }
    grep -q 'f2b_action='"'"'firewallcmd-multiport'"'"'' "$0" || { echo 'FAIL: Fail2Ban firewalld action mapping missing'; failures=$((failures + 1)); }
    grep -q 'f2b_action='"'"'ufw'"'"'' "$0" || { echo 'FAIL: Fail2Ban UFW action mapping missing'; failures=$((failures + 1)); }
    grep -q 'bbr_module_file=' "$source_body_file" || { echo 'FAIL: BBR module persistence path missing'; failures=$((failures + 1)); }
    grep -q '^    local -a pids=() exes=()' "$0" || { echo 'FAIL: parallel residual PID collection missing'; failures=$((failures + 1)); }
    grep -q 'pid_exe_matches "$pid" "$exe"' "$source_body_file" || { echo 'FAIL: PID reuse executable recheck missing'; failures=$((failures + 1)); }
    declare -F selftest_abox_signature >/dev/null || { echo 'FAIL: live /etc/ddr side-effect regression guard missing'; failures=$((failures + 1)); }
    grep -q -- '--config -' "$source_body_file" || { echo 'FAIL: GitHub token pipe config guard missing'; failures=$((failures + 1)); }
    grep -q '2300000' "$source_body_file" || { echo 'FAIL: swap free-space safety check missing'; failures=$((failures + 1)); }
    grep -q 'created_by_abox == 1' "$source_body_file" || { echo 'FAIL: swap ownership must only be recorded for A-Box-created swap'; failures=$((failures + 1)); }
    grep -Fq 'setup_zram_swap()' "$source_body_file" || { echo 'FAIL: zram swap setup missing'; failures=$((failures + 1)); }
    grep -Fq 'users_registries_wipe' "$source_body_file" || { echo 'FAIL: registry wipe missing from cleanup paths'; failures=$((failures + 1)); }
    grep -Fq 'users_registry_remove "$core" "$tag"' "$source_body_file" || { echo 'FAIL: single-delete must drop the node registry'; failures=$((failures + 1)); }
    grep -Fq 'users_reg_prune_stale_after_deploy' "$source_body_file" || { echo 'FAIL: stale registry prune after deploy missing (O1)'; failures=$((failures + 1)); }
    grep -Fq 'users_reg_prune_stale_after_deploy xray' "$source_body_file" || { echo 'FAIL: xray deploy must prune stale registries (O1)'; failures=$((failures + 1)); }
    grep -Fq 'users_reg_prune_stale_after_deploy sing-box' "$source_body_file" || { echo 'FAIL: sing-box deploy must prune stale registries (O1)'; failures=$((failures + 1)); }
    grep -Fq '6) swap_menu ;;' "$source_body_file" || { echo 'FAIL: toolbox 6 must open the swap submenu'; failures=$((failures + 1)); }
    grep -Fq '/usr/local/sbin/abox-zram' "$source_body_file" || { echo 'FAIL: zram helper path missing'; failures=$((failures + 1)); }
    grep -q '^swapfile_active_state() {' "$0" || { echo 'FAIL: Swap activity query must have explicit three-state error handling'; failures=$((failures + 1)); }
    grep -Fq '无法可靠判断 /swapfile 当前是否已激活' "$source_body_file" || { echo 'FAIL: Swap activity query failure must fail closed'; failures=$((failures + 1)); }
    swapon() { printf '%s\n' '/swapfile'; }
    [[ "$(swapfile_active_state; echo "$?")" == '0' ]] || { echo 'FAIL: Swap activity query active state'; failures=$((failures + 1)); }
    swapon() { :; }
    [[ "$(swapfile_active_state; echo "$?")" == '1' ]] || { echo 'FAIL: Swap activity query inactive state'; failures=$((failures + 1)); }
    swapon() { return 42; }
    # U204: a swapon failure falls back to /proc/swaps instead of
    # reporting query failure; the expectation follows /proc/swaps.
    # When /proc/swaps is unreadable the query fails closed (2).
    if [[ ! -r /proc/swaps ]]; then _swap_expect=2; elif grep -qE '^/swapfile[[:space:]]' /proc/swaps 2>/dev/null; then _swap_expect=0; else _swap_expect=1; fi
    [[ "$(swapfile_active_state; echo "$?")" == "$_swap_expect" ]] || { echo 'FAIL: Swap activity query swapon-failure fallback'; failures=$((failures + 1)); }
    unset -f swapon
    grep -q '^fstab_path_is_safe() {' "$0" || { echo 'FAIL: swap fstab trust helper missing'; failures=$((failures + 1)); }
    grep -q 'fstab_path_is_safe || return 1' "$source_body_file" || { echo 'FAIL: swap removal must validate trusted fstab before mutation'; failures=$((failures + 1)); }
    grep -q '保留 fstab 备份' "$source_body_file" || { echo 'FAIL: Swap rollback must retain fstab recovery material when rollback fails'; failures=$((failures + 1)); }
    grep -q 'Swap 无法安全关闭' "$source_body_file" || { echo 'FAIL: Swap setup must not delete an active swapfile when swapoff fails'; failures=$((failures + 1)); }
    grep -q '检测到全局 IPv6' "$source_body_file" || { echo 'FAIL: IPv6 manual HY2 hop guard missing'; failures=$((failures + 1)); }
    grep -q 'tr_msg cl_f2b_restart_reset' "$source_body_file" || { echo 'FAIL: environment reset must restart Fail2Ban after removing A-Box jail'; failures=$((failures + 1)); }
    grep -Fq '[[ "$value" != *[[:cntrl:]]* ]]' "$source_body_file" || { echo 'FAIL: secret validator must reject control characters'; failures=$((failures + 1)); }
    grep -Fq '[[ "$fmt" != *' "$source_body_file" || { echo 'FAIL: translation printf must reject backslash escapes'; failures=$((failures + 1)); }
    ( tr_msg() { printf '%s' 'bad\q %s'; }; tprintf synthetic test ) >/dev/null 2>&1 && { echo 'FAIL: tprintf accepted a backslash escape in a translation'; failures=$((failures + 1)); }
    ( tr_msg() { printf '%s' '%n'; }; tprintf synthetic ) >/dev/null 2>&1 && { echo 'FAIL: tprintf accepted an unsupported printf conversion'; failures=$((failures + 1)); }
    ( tr_msg() { printf '%s' '%s %s'; }; tprintf synthetic only-one ) >/dev/null 2>&1 && { echo 'FAIL: tprintf accepted mismatched placeholder arguments'; failures=$((failures + 1)); }
    grep -q 'command -v ss >/dev/null 2>&1 || return 2' "$source_body_file" || { echo 'FAIL: health probe socket checker must distinguish unavailable ss'; failures=$((failures + 1)); }
    # O1-4: the old `2) exit 0 ;;` treated an UNKNOWN probe (ss
    # missing/failed) as healthy and cleared the failure count; the
    # unknown outcome must now return non-zero with probe_unknown
    # set, and the caller must keep the failure count instead of
    # clearing it. No restart is triggered either way (unknown never
    # sets failed_srv).
    grep -q '2) probe_unknown=1; return 2 ;;' "$source_body_file" || { echo 'FAIL: health probe must not restart services when ss is unavailable'; failures=$((failures + 1)); }
    ! grep -q '2) exit 0 ;;' "$source_body_file" || { echo 'FAIL: health probe must not report an unknown probe as healthy'; failures=$((failures + 1)); }
    grep -q 'probe_unknown:-' "$source_body_file" || { echo 'FAIL: health probe must not clear the failure count on an unknown probe'; failures=$((failures + 1)); }
    grep -q 'PY_TRAFFIC_DASH' "$source_body_file" || { echo 'FAIL: main vnStat total must use exact integer arithmetic'; failures=$((failures + 1)); }
    grep -q 'PY_VNSTAT_TOTAL_MONITOR' "$source_body_file" || { echo 'FAIL: traffic monitor vnStat total must use exact integer arithmetic'; failures=$((failures + 1)); }
    grep -q 'PY_TRAFFIC_COMPARE' "$source_body_file" || { echo 'FAIL: traffic quota comparison must use exact integer arithmetic'; failures=$((failures + 1)); }
    ! grep -q '^    \[\[ -d /run/systemd/system \]\] && return 0$' "$0" || { echo 'FAIL: systemd detection must not trust /run/systemd/system alone'; failures=$((failures + 1)); }
    cron_guard_in=$(mktemp /tmp/A-Box-selftest-cron-in.XXXXXX) || { echo 'FAIL: cron regression temp creation'; failures=$((failures + 1)); selftest_cleanup; return 1; }
    cron_guard_out=$(mktemp /tmp/A-Box-selftest-cron-out.XXXXXX) || { rm -f "$cron_guard_in"; echo 'FAIL: cron regression temp creation'; failures=$((failures + 1)); selftest_cleanup; return 1; }
    printf '%s\n' '*/5 * * * * /usr/local/bin/user-job /etc/ddr/geo_update.sh --keep-this' '* * * * * /usr/bin/flock -n /run/A-Box-geo-cron.lock /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1' '# A-Box GEO BEGIN' '0 3 * * 1 /usr/bin/flock -n /run/A-Box-geo-cron.lock /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1' '# A-Box GEO END' > "$cron_guard_in"
    strip_abox_cron_blocks_from_file "$cron_guard_in" "$cron_guard_out" GEO || { rm -f "$cron_guard_in" "$cron_guard_out"; echo 'FAIL: cron exact-command cleanup'; failures=$((failures + 1)); }
    grep -Fxq '*/5 * * * * /usr/local/bin/user-job /etc/ddr/geo_update.sh --keep-this' "$cron_guard_out" || { echo 'FAIL: cron cleanup removed a user-owned command containing an A-Box path'; failures=$((failures + 1)); }
    grep -Fxq '* * * * * /usr/bin/flock -n /run/A-Box-geo-cron.lock /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1' "$cron_guard_out" || { echo 'FAIL: unmarked legacy-like GEO cron must be preserved'; failures=$((failures + 1)); }
    ! grep -Fxq '0 3 * * 1 /usr/bin/flock -n /run/A-Box-geo-cron.lock /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1' "$cron_guard_out" || { echo 'FAIL: marked A-Box GEO cron block was not removed'; failures=$((failures + 1)); }
    rm -f "$cron_guard_in" "$cron_guard_out"
    # The source snapshot above is the same filtered body (self-test region
    # excluded, except that it also omits the `main() {` line itself, which
    # neither crontab pattern can match); reuse it instead of building a
    # second filtered copy.
    grep -Eq 'crontab -l[^\n]*\|.*\|\| true' "$source_body_file" && { echo 'FAIL: crontab read failure must not be swallowed'; failures=$((failures + 1)); return 1; }
    grep -Eq 'remove_abox_cron_block GEO 2>/dev/null \|\| true' "$source_body_file" && { echo 'FAIL: Geo cron removal failure must not be swallowed'; failures=$((failures + 1)); return 1; }
    _devfd_pattern='/dev/''fd/3'; ! grep -q "python3 ${_devfd_pattern}" "$source_body_file" || { echo 'FAIL: /dev/fd/3 portability dependency remains'; failures=$((failures + 1)); }
    unset _devfd_pattern
    [[ "$(port_spec_for_firewalld 20000:25000)" == '20000-25000' ]] || { echo 'FAIL: firewalld range conversion'; failures=$((failures + 1)); }
    [[ "$(port_list_for_firewalld '443,2053:2500')" == '443,2053-2500' ]] || { echo 'FAIL: firewalld comma-separated port/range conversion'; failures=$((failures + 1)); }
    # O1-5: f2b_port_groups must drop out-of-range ports and reversed ranges.
    [[ "$(f2b_port_groups '99999,443')" == '443' ]] || { echo 'FAIL: f2b_port_groups must drop out-of-range ports'; failures=$((failures + 1)); }
    [[ -z "$(f2b_port_groups '0')" ]] || { echo 'FAIL: f2b_port_groups must drop port 0'; failures=$((failures + 1)); }
    [[ -z "$(f2b_port_groups '20010-20000')" ]] || { echo 'FAIL: f2b_port_groups must drop reversed ranges'; failures=$((failures + 1)); }
    [[ "$(f2b_port_groups '20000-20010')" == '20000:20010' ]] || { echo 'FAIL: f2b_port_groups range conversion'; failures=$((failures + 1)); }
    if ! (
        firewall_backend() { printf '%s\n' iptables; }
        mock_iptables() { return 0; }
        ip6tables() { printf '%s\n' 'ip6tables: Table does not exist (do you need to insmod?)' >&2; return 1; }
        # P0-01 verified: test real _iptables_q / _iptables_do in main script
        IPT=mock_iptables; IPT6=ip6tables
        has_ipv6() { return 1; }
        clean_nat_rules
    ); then
        echo 'FAIL: clean_nat_rules must tolerate an unavailable IPv6 NAT table'; failures=$((failures + 1))
    fi
    if ! (
        firewall_backend() { printf '%s\n' iptables; }
        mock_iptables() { return 0; }
        ip6tables() { printf '%s\n' 'ip6tables: Permission denied' >&2; return 1; }
        IPT=mock_iptables; IPT6=ip6tables
        has_ipv6() { return 1; }
        ! clean_nat_rules
    ); then
        echo 'FAIL: clean_nat_rules must remain fail-closed on IPv6 firewall permission errors'; failures=$((failures + 1))
    fi
    if ! (
        firewall_backend() { printf '%s\n' iptables; }
        mock_iptables() { return 0; }
        ip6tables() { printf '%s\n' "ip6tables v1.8.7 (nf_tables): table 'nat' is incompatible, use 'nft' tool." >&2; return 1; }
        IPT=mock_iptables; IPT6=ip6tables
        has_ipv6() { return 1; }
        clean_nat_rules
    ); then
        echo 'FAIL: clean_nat_rules must tolerate an nft-incompatible IPv6 NAT table'; failures=$((failures + 1))
    fi
    if ! (
        firewall_backend() { printf '%s\n' iptables; }
        mock_iptables() { return 0; }
        ip6tables() { printf '%s\n' "can't initialize ip6tables table 'nat': Permission denied (you must be root)" >&2; return 1; }
        IPT=mock_iptables; IPT6=ip6tables
        has_ipv6() { return 1; }
        ! clean_nat_rules
    ); then
        echo 'FAIL: clean_nat_rules must remain fail-closed on ip6tables initialization permission errors'; failures=$((failures + 1))
    fi
    # O2-02: a mixed v6 diagnostic (veto words + a whitelisted substring)
    # must fail closed, not read as "no NAT table".
    if ! (
        firewall_backend() { printf '%s\n' iptables; }
        mock_iptables() { return 0; }
        ip6tables() { printf '%s\n' 'ip6tables: permission denied; protocol not supported by diagnostic helper' >&2; return 1; }
        IPT=mock_iptables; IPT6=ip6tables
        has_ipv6() { return 1; }
        ! clean_nat_rules
    ); then
        echo 'FAIL: clean_nat_rules must remain fail-closed on mixed IPv6 NAT diagnostics'; failures=$((failures + 1))
    fi
    mkdir -p "$tmp/atomic-dest-dir"
    printf '%s\n' 'payload' > "$tmp/atomic.src2"
    assert_bad install_file_atomically "$tmp/atomic.src2" "$tmp/atomic-dest-dir" 600
    printf '%s\n' 'payload' | (write_file_atomically_from_stdin "$tmp/atomic-dest-dir" 600 >/dev/null 2>&1) && { echo 'FAIL: atomic stdin writer accepted destination directory'; failures=$((failures + 1)); }
    printf '%s\n' '#!/usr/bin/env bash' 'echo /etc/ddr/A-Box.sh' > "$tmp/foreign-shortcut.sh"
    ! auxiliary_content_is_abox_managed "$tmp/foreign-shortcut.sh" /usr/local/bin/sb || { echo 'FAIL: arbitrary shortcut mentioning A-Box path was treated as managed'; failures=$((failures + 1)); }
    printf '%s\n' '#!/usr/bin/env bash' 'exec bash /etc/ddr/A-Box.sh "$@"' 'exec sudo bash /etc/ddr/A-Box.sh "$@"' > "$tmp/legacy-shortcut.sh"
    auxiliary_content_is_abox_managed "$tmp/legacy-shortcut.sh" /usr/local/bin/sb || { echo 'FAIL: valid legacy shortcut fingerprint was rejected'; failures=$((failures + 1)); }
    assert_ok valid_port_spec 20000:25000
    assert_bad valid_port_spec 25000:20000
    _arch_case=$(printf '%s\n' 'armv8l')
    grep -Eq 'aarch64\|arm64\) XRAY_ARCH=.*SB_ARCH=.*HY2_ARCH' "$0" || { echo 'FAIL: AArch64 architecture selector missing'; failures=$((failures + 1)); }
    ! grep -Eq 'armv8\*\)' "$0" || { echo 'FAIL: 32-bit armv8 wildcard must not map to arm64'; failures=$((failures + 1)); }
    unset _arch_case
    for _hy2_uri_case in \
        443 \
        20000-25000 \
        443,8443 \
        443,20000-25000 \
        443,20000-25000,30000-30010 \
        1234,5678,9012 \
        1234,5000-6000,7044,8000-9000; do
        assert_ok valid_hy2_uri_ports "$_hy2_uri_case" || { echo "FAIL: HY2 multi-port validator rejected $_hy2_uri_case"; failures=$((failures + 1)); }
        HY2_URI_PORTS="$_hy2_uri_case"
        HY2_HOP=false
        HY2_HOP_IMPL=none
        if [[ "$(build_hy2_uri_endpoint)" != "$_hy2_uri_case"$'\t' ]]; then
            echo "FAIL: HY2 URI builder mismatch for $_hy2_uri_case"
            failures=$((failures + 1))
        fi
    done
    unset _hy2_uri_case HY2_URI_PORTS HY2_HOP HY2_HOP_IMPL
    assert_bad valid_hy2_uri_ports 443,20000:25000
    assert_bad valid_hy2_uri_ports 443,65535-65536
    assert_ok valid_hy2_clash_ports 20000-25000
    assert_ok valid_hy2_clash_ports 443
    assert_bad valid_hy2_clash_ports 20000:25000
    assert_bad valid_hy2_clash_ports 65535-65536
    assert_ok valid_hy2_sb_ports 20000:25000
    assert_bad valid_hy2_sb_ports 20000-25000
    _x25519_pair=$'PrivateKey: private-test\nPassword (PublicKey): public-test\n'
    [[ "$(parse_x25519_keypair_output "$_x25519_pair")" == $'private-test\tpublic-test' ]] || { echo 'FAIL: Xray x25519 output parser'; failures=$((failures + 1)); }
    _x25519_pair=$'Private key: private-test-2\nPublic key: public-test-2\n'
    [[ "$(parse_x25519_keypair_output "$_x25519_pair")" == $'private-test-2\tpublic-test-2' ]] || { echo 'FAIL: Xray x25519 alternate-label parser'; failures=$((failures + 1)); }
    HY2_URI_PORTS='443,20000-25000'; HY2_HOP=true; HY2_HOP_IMPL=manual
    [[ "$(build_hy2_uri_endpoint)" == $'443,20000-25000\t' ]] || { echo 'FAIL: manual HY2 URI endpoint must serialize documented multi-port address directly'; failures=$((failures + 1)); }
    HY2_URI_PORTS='443'; HY2_HOP=true; HY2_HOP_IMPL=manual; HY2_BASE_PORT=443; HY2_RANGE_START=20000; HY2_RANGE_END=25000
    [[ "$(build_hy2_uri_endpoint)" == $'443\t' ]] || { echo 'FAIL: explicit persisted HY2 URI port must remain canonical'; failures=$((failures + 1)); }
    unset HY2_URI_PORTS
    [[ "$(build_hy2_uri_endpoint)" == $'443,20000-25000\t' ]] || { echo 'FAIL: manual HY2 URI endpoint must derive combined documented multi-port address'; failures=$((failures + 1)); }
    HY2_URI_PORTS='20000-25000'; HY2_HOP=true; HY2_HOP_IMPL=official
    [[ "$(build_hy2_uri_endpoint)" == $'20000-25000\t' ]] || { echo 'FAIL: official HY2 URI endpoint must preserve port range'; failures=$((failures + 1)); }
    unset HY2_URI_PORTS HY2_HOP HY2_HOP_IMPL HY2_RANGE_START HY2_RANGE_END HY2_BASE_PORT
    ( ip() { printf '%s\n' '8.8.8.8 dev wg0 src 192.0.2.2'; }; default_route_uses_warp ) || { echo 'FAIL: overlay default-route detector'; failures=$((failures + 1)); }
    ( ip() { printf '%s\n' '8.8.8.8 dev CloudflareWARP src 192.0.2.2'; }; default_route_uses_warp ) || { echo 'FAIL: CloudflareWARP default-route detector'; failures=$((failures + 1)); }
    ! ( ip() { printf '%s\n' '8.8.8.8 dev eth0 src 192.0.2.2'; }; default_route_uses_warp ) || { echo 'FAIL: ordinary default-route detector false positive'; failures=$((failures + 1)); }
    grep -q '^hysteria_official_hop_firewall_ok() {' "$0" || { echo 'FAIL: official HY2 hop firewall verifier missing'; failures=$((failures + 1)); }
    grep -Fq 'hysteria_official_hop_firewall_ok "$HY2_RANGE_START" "$HY2_RANGE_END" "$HY2_MONITOR_PORT"' "$source_body_file" || { echo 'FAIL: official HY2 deployment must verify hop firewall rules after startup'; failures=$((failures + 1)); }
    CORE=singbox MODE=HY2 HY2_BASE_PORT=443 HY2_UP=100 HY2_DOWN=1000 HY2_HOP=false HY2_HOP_IMPL=none
    validate_abox_env_semantics >/dev/null 2>&1 || { echo 'FAIL: valid HY2 bandwidth state'; failures=$((failures + 1)); }
    HY2_UP='not-a-number'
    validate_abox_env_semantics >/dev/null 2>&1 && { echo 'FAIL: invalid HY2 bandwidth state accepted'; failures=$((failures + 1)); }
    unset CORE MODE HY2_BASE_PORT HY2_UP HY2_DOWN HY2_HOP HY2_HOP_IMPL
    if selftest_has python3; then
    assert_ok valid_github_download_url XTLS/Xray-core https://github.com/XTLS/Xray-core/releases/download/v26.9.30/Xray-linux-64.zip v26.9.30
    assert_ok valid_github_download_url HyNetworks/hysteria https://github.com/HyNetworks/hysteria/releases/download/app/v2.13.0/hysteria-linux-amd64 app/v2.13.0 hysteria-linux-amd64
    assert_bad valid_github_download_url HyNetworks/hysteria https://github.com/HyNetworks/hysteria/releases/download/app/v2.13.0/../../evil app/v2.13.0 hysteria-linux-amd64
    assert_bad valid_github_download_url HyNetworks/hysteria 'https://github.com/HyNetworks/hysteria/releases/download/app/v2.13.0/hysteria-linux-amd64?x=1' app/v2.13.0 hysteria-linux-amd64
    assert_bad valid_github_download_url HyNetworks/hysteria 'https://github.com/HyNetworks/hysteria/releases/download/app/v2.13.0/hysteria-linux-arm64' app/v2.13.0 hysteria-linux-amd64
    assert_bad valid_github_download_url XTLS/Xray-core https://github.com/XTLS/Xray-core/releases/download/v26.9.29/Xray-linux-64.zip v26.9.30
    assert_bad valid_github_download_url XTLS/Xray-core https://github.com/SagerNet/sing-box/releases/download/v1.14.1/Xray-linux-64.zip v26.9.30
    else
        selftest_note 'asset-pinned GitHub URL validator suite skipped (python3 missing)'
        assert_ok valid_github_download_url XTLS/Xray-core https://github.com/XTLS/Xray-core/releases/download/v26.9.30/Xray-linux-64.zip v26.9.30
    fi

    # Non-GitHub Geo URLs must be refused (digest trust model); old file preserved.
    geo_existing="$tmp/geo-existing.dat"
    printf '%s' 'OLD-GEO-CONTENT' > "$geo_existing"
    if (
        fetch_geo_data geoip.dat https://example.invalid/geo "$geo_existing" >/dev/null 2>&1
    ); then
        echo 'FAIL: insecure non-GitHub Geo URL unexpectedly accepted'
        failures=$((failures + 1))
    fi
    [[ "$(cat "$geo_existing" 2>/dev/null)" == 'OLD-GEO-CONTENT' ]] || { echo 'FAIL: refused Geo update deleted/replaced valid old file'; failures=$((failures + 1)); }

    # M4: the two Geo fixtures below share one immutable 600 KB zero
    # payload and its SHA-256 (the success mock hashes it for the API
    # reply and writes it as the download). Generate once and share;
    # each fixture keeps its own destination file and assertions.
    geo_payload="$tmp/geo-payload-600k.bin"
    dd if=/dev/zero of="$geo_payload" bs=600000 count=1 status=none || { echo 'FAIL: shared Geo fixture payload'; failures=$((failures + 1)); }
    geo_payload_sha=$(sha256sum < "$geo_payload" 2>/dev/null | awk '{print $1}')
    # GitHub Geo path: digest must fail closed and preserve old content.
    geo_bad_digest="$tmp/geo-bad-digest.dat"
    printf '%s' 'OLD-GEO-CONTENT' > "$geo_bad_digest"
    if (
        github_api_get() {
            printf '%s
' '{"tag_name":"latest","assets":[{"name":"geoip.dat","browser_download_url":"https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/latest/geoip.dat","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}'
        }
        # Mirror leg retries with 5/15/30s backoff on the bad sums
        # this stub serves; stub sleep so the fixture stays instant.
        sleep() { :; }
        curl() {
            local out=''
            while (($#)); do
                case "$1" in -o) out="$2"; shift 2 ;; *) shift ;; esac
            done
            printf '%s' 'bad-download' > "$out"
            return 0
        }
        fetch_geo_data geoip.dat 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat' "$geo_bad_digest" >/dev/null 2>&1
    ); then
        echo 'FAIL: Geo digest failure unexpectedly succeeded'
        failures=$((failures + 1))
    fi
    [[ "$(cat "$geo_bad_digest" 2>/dev/null)" == 'OLD-GEO-CONTENT' ]] || { echo 'FAIL: failed Geo digest update deleted/replaced valid old file'; failures=$((failures + 1)); }

    # Valid GitHub Geo replacement after digest+size checks.
    geo_success="$tmp/geo-success.dat"
    printf '%s' 'OLD-GEO-CONTENT' > "$geo_success"
    if ! (
        github_api_get() {
            jq -nc --arg dig "$geo_payload_sha" '{tag_name:"latest",assets:[{name:"geosite.dat",browser_download_url:"https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/latest/geosite.dat",digest:("sha256:"+$dig)}]}'
        }
        curl() {
            local out=''
            while (($#)); do
                case "$1" in -o) out="$2"; shift 2 ;; *) shift ;; esac
            done
            cat "$geo_payload" > "$out"
        }
        fetch_geo_data geosite.dat 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat' "$geo_success" >/dev/null 2>&1
    ); then
        echo 'FAIL: valid Geo replacement failed'
        failures=$((failures + 1))
    fi
    [[ "$(stat -c %s "$geo_success" 2>/dev/null || echo 0)" == '600000' ]] || { echo 'FAIL: valid Geo replacement was not atomically committed'; failures=$((failures + 1)); }

    # GEO-F4: validate_geo_payload accepts a large non-HTML payload
    # and rejects small, HTML-headed and missing ones.
    if ! (
        _vgp_tmp=$(umask 077; mktemp -d) || exit 71
        dd if=/dev/zero of="$_vgp_tmp/big" bs=600000 count=1 status=none || exit 72
        validate_geo_payload "$_vgp_tmp/big" || exit 73
        dd if=/dev/zero of="$_vgp_tmp/small" bs=100 count=1 status=none || exit 74
        validate_geo_payload "$_vgp_tmp/small" && exit 75
        printf '<!DOCTYPE html><html></html>' > "$_vgp_tmp/html-head" || exit 76
        dd if=/dev/zero bs=600000 count=1 status=none >> "$_vgp_tmp/html-head" || exit 77
        validate_geo_payload "$_vgp_tmp/html-head" && exit 78
        validate_geo_payload "$_vgp_tmp/missing" && exit 79
        rm -rf -- "$_vgp_tmp"
    ); then
        echo 'FAIL: validate_geo_payload must accept a large non-HTML payload and reject small/HTML/missing ones'; failures=$((failures + 1))
    fi

    # F-1: signed geo-mirror fallback. Upstream API fails (rate limit);
    # a fresh signed mirror must recover, a stale signed manifest and a
    # bad signature must both fail closed and preserve the old file.
    if selftest_has openssl && selftest_has python3; then
        _geo_mirror_dir="$tmp/geo-mirror-fixture"
        mkdir -p "$_geo_mirror_dir"
        cp "$geo_payload" "$_geo_mirror_dir/geoip.dat"
        cp "$geo_payload" "$_geo_mirror_dir/geosite.dat"
        openssl genpkey -algorithm ED25519 -out "$tmp/geo-test-priv.pem" >/dev/null 2>&1
        _geo_test_pub=$(openssl pkey -in "$tmp/geo-test-priv.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\n')
        _geo_fresh_ts=$(python3 -I -c 'import datetime;print(datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))')
        _geo_stale_ts=$(python3 -I -c 'import datetime;print((datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(days=40)).strftime("%Y-%m-%dT%H:%M:%SZ"))')
        # D2: openssl pkeyutl -rawin needs OpenSSL 3.0+; on 1.1.1
        # (Debian 10/11, Ubuntu 20.04, Rocky/Alma 8) the fixture could
        # not sign at all and the fresh-mirror case failed even though
        # production verification (ctypes libcrypto) works there. Sign
        # through the same libcrypto EVP one-shot API as fallback; if
        # neither path produces a signature the .sig stays empty and
        # the case fails honestly (never a fake pass).
        _geo_sign_mirror() {
            if openssl pkeyutl -sign -inkey "$tmp/geo-test-priv.pem" -rawin -in "$_geo_mirror_dir/SHA256SUMS" -out "$tmp/geo-test-sig.bin" 2>/dev/null \
                && [[ $(wc -c < "$tmp/geo-test-sig.bin" 2>/dev/null | tr -d ' ') == 64 ]]; then
                base64 < "$tmp/geo-test-sig.bin" > "$_geo_mirror_dir/SHA256SUMS.sig"
                return 0
            fi
            python3 -I - "$tmp/geo-test-priv.pem" "$_geo_mirror_dir/SHA256SUMS" "$_geo_mirror_dir/SHA256SUMS.sig" <<'PY_GEO_SIGN'
import base64, ctypes, ctypes.util, sys
try:
    pem = open(sys.argv[1]).read()
    der = base64.b64decode(''.join(
        line.strip() for line in pem.splitlines()
        if line.strip() and not line.startswith('-----')))
    msg = open(sys.argv[2], 'rb').read()
except Exception:
    sys.exit(1)
# PKCS#8 Ed25519: fixed 16-byte prefix + 32-byte seed.
if len(der) != 48 or not der.startswith(bytes.fromhex('302e020100300506032b657004220420')):
    sys.exit(1)
seed = der[16:]
lib = None
for name in ('libcrypto.so.1.1', 'libcrypto.so.3', 'libcrypto.so'):
    try:
        lib = ctypes.CDLL(name)
        break
    except Exception:
        continue
if lib is None:
    found = ctypes.util.find_library('crypto')
    if found:
        try:
            lib = ctypes.CDLL(found)
        except Exception:
            lib = None
if lib is None:
    sys.exit(1)
try:
    lib.OBJ_sn2nid.restype = ctypes.c_int
    lib.OBJ_sn2nid.argtypes = [ctypes.c_char_p]
    nid = lib.OBJ_sn2nid(b'ED25519')
    if nid == 0:
        sys.exit(1)
    lib.EVP_PKEY_new_raw_private_key.restype = ctypes.c_void_p
    lib.EVP_PKEY_new_raw_private_key.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
    lib.EVP_MD_CTX_new.restype = ctypes.c_void_p
    lib.EVP_MD_CTX_new.argtypes = []
    lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_DigestSignInit.restype = ctypes.c_int
    lib.EVP_DigestSignInit.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    lib.EVP_DigestSign.restype = ctypes.c_int
    lib.EVP_DigestSign.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_char_p, ctypes.c_size_t]
    pkey = lib.EVP_PKEY_new_raw_private_key(nid, None, seed, len(seed))
    if not pkey:
        sys.exit(1)
    ctx = lib.EVP_MD_CTX_new()
    if not ctx:
        lib.EVP_PKEY_free(pkey)
        sys.exit(1)
    try:
        if lib.EVP_DigestSignInit(ctx, None, None, None, pkey) != 1:
            sys.exit(1)
        sig = ctypes.create_string_buffer(64)
        siglen = ctypes.c_size_t(64)
        if lib.EVP_DigestSign(ctx, sig, ctypes.byref(siglen), msg, len(msg)) != 1 or siglen.value != 64:
            sys.exit(1)
    finally:
        lib.EVP_MD_CTX_free(ctx)
        lib.EVP_PKEY_free(pkey)
except SystemExit:
    raise
except Exception:
    sys.exit(1)
open(sys.argv[3], 'w').write(base64.b64encode(sig.raw).decode() + '\n')
PY_GEO_SIGN
        }
        _geo_write_mirror() {
            {
                printf 'upstream_repo=Loyalsoldier/v2ray-rules-dat\n'
                printf 'upstream_tag=%s\n' "${3:-202612010000}"
                printf 'upstream_published_at_utc=%s\n' "${2:-$1}"
                printf 'retrieved_at_utc=%s\n' "$1"
                printf 'geoip.dat.sha256=%s\n' "$geo_payload_sha"
                printf 'geosite.dat.sha256=%s\n' "$geo_payload_sha"
            } > "$_geo_mirror_dir/geo-manifest.txt"
            ( cd "$_geo_mirror_dir" && sha256sum geoip.dat geosite.dat geo-manifest.txt > SHA256SUMS )
            _geo_sign_mirror || : > "$_geo_mirror_dir/SHA256SUMS.sig"
        }
        _geo_mirror_fetch() {
            (
                ABOX_SIGNING_PUBKEYS=("selftest-geo:$_geo_test_pub")
                ABOX_GEO_MIRROR_STATE_FILE="$tmp/geo-mirror-state"
                ABOX_GEO_MIRROR_BASE='https://mirror.invalid/geo-mirror'
                github_api_get() { return 1; }
                sleep() { :; }
                curl() {
                    local out='' url='' _name='' _n=0
                    while (($#)); do
                        case "$1" in
                            -o) out="$2"; shift 2 ;;
                            https://*) url="$1"; shift ;;
                            *) shift ;;
                        esac
                    done
                    _name="$(basename "$url")"
                    # Propagation window simulation: the fixed-name
                    # manifest lags one generation behind the sums.
                    # retry mode: only the first manifest fetch lags;
                    # gen mode: it lags on every fetch, so only the
                    # generation-suffixed bundle can verify.
                    if [[ "${_geo_prop_mode:-}" == 'gen' && "$_name" == 'geo-manifest.txt' ]]; then
                        cp "$tmp/geo-manifest-old.txt" "$out" 2>/dev/null || return 22
                        return 0
                    fi
                    if [[ "${_geo_prop_mode:-}" == 'retry' && "$_name" == 'geo-manifest.txt' ]]; then
                        _n=$(cat "$tmp/geo-prop-count" 2>/dev/null || printf '0')
                        _n=$((_n + 1)); printf '%s' "$_n" > "$tmp/geo-prop-count"
                        if (( _n == 1 )); then
                            cp "$tmp/geo-manifest-old.txt" "$out" 2>/dev/null || return 22
                            return 0
                        fi
                    fi
                    cp "$_geo_mirror_dir/$_name" "$out" 2>/dev/null || return 22
                }
                fetch_geo_data geoip.dat 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat' "$1" >/dev/null 2>&1
            )
        }
        _geo_write_mirror "$_geo_fresh_ts"
        geo_mirror_out="$tmp/geo-mirror-out.dat"
        printf '%s' 'OLD-GEO-CONTENT' > "$geo_mirror_out"
        if ! _geo_mirror_fetch "$geo_mirror_out"; then
            echo 'FAIL: fresh signed geo-mirror fallback must recover when upstream API fails'; failures=$((failures + 1))
        fi
        [[ "$(stat -c %s "$geo_mirror_out" 2>/dev/null || echo 0)" == '600000' ]] || { echo 'FAIL: geo-mirror payload was not committed'; failures=$((failures + 1)); }
        _geo_write_mirror "$_geo_stale_ts"
        printf '%s' 'OLD-GEO-CONTENT' > "$geo_mirror_out"
        if _geo_mirror_fetch "$geo_mirror_out"; then
            echo 'FAIL: stale signed geo-mirror manifest must be refused'; failures=$((failures + 1))
        fi
        [[ "$(cat "$geo_mirror_out" 2>/dev/null)" == 'OLD-GEO-CONTENT' ]] || { echo 'FAIL: stale geo-mirror replaced the old file'; failures=$((failures + 1)); }
        _geo_write_mirror "$_geo_fresh_ts"
        printf '%s' 'tampered' >> "$_geo_mirror_dir/SHA256SUMS"
        printf '%s' 'OLD-GEO-CONTENT' > "$geo_mirror_out"
        if _geo_mirror_fetch "$geo_mirror_out"; then
            echo 'FAIL: geo-mirror with invalid signature must be refused'; failures=$((failures + 1))
        fi
        [[ "$(cat "$geo_mirror_out" 2>/dev/null)" == 'OLD-GEO-CONTENT' ]] || { echo 'FAIL: bad-signature geo-mirror replaced the old file'; failures=$((failures + 1)); }
        # arbitration: fresh retrieved_at cannot launder stale upstream
        # data (published-age gate), and a generation below the
        # accepted one is refused (rollback gate).
        _geo_write_mirror "$_geo_fresh_ts" "$_geo_stale_ts" 202612020000
        printf '%s' 'OLD-GEO-CONTENT' > "$geo_mirror_out"
        if _geo_mirror_fetch "$geo_mirror_out"; then
            echo 'FAIL: stale-published geo-mirror must be refused despite fresh retrieval'; failures=$((failures + 1))
        fi
        [[ "$(cat "$geo_mirror_out" 2>/dev/null)" == 'OLD-GEO-CONTENT' ]] || { echo 'FAIL: stale-published geo-mirror replaced the old file'; failures=$((failures + 1)); }
        _geo_write_mirror "$_geo_fresh_ts" "$_geo_fresh_ts" 202611010000
        printf '%s' 'OLD-GEO-CONTENT' > "$geo_mirror_out"
        if _geo_mirror_fetch "$geo_mirror_out"; then
            echo 'FAIL: rolled-back geo-mirror generation must be refused'; failures=$((failures + 1))
        fi
        [[ "$(cat "$geo_mirror_out" 2>/dev/null)" == 'OLD-GEO-CONTENT' ]] || { echo 'FAIL: rolled-back geo-mirror replaced the old file'; failures=$((failures + 1)); }
        # Propagation window: mixed-generation fixed names must
        # recover via bounded retry, and via the generation-suffixed
        # bundle when the fixed manifest never catches up.
        _geo_hour_ago_ts=$(python3 -I -c 'import datetime;print((datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))')
        _geo_write_mirror "$_geo_hour_ago_ts"
        cp "$_geo_mirror_dir/geo-manifest.txt" "$tmp/geo-manifest-old.txt"
        _geo_write_mirror "$_geo_fresh_ts"
        printf '0' > "$tmp/geo-prop-count"
        _geo_prop_mode='retry'
        printf '%s' 'OLD-GEO-CONTENT' > "$geo_mirror_out"
        if ! _geo_mirror_fetch "$geo_mirror_out"; then
            echo 'FAIL: geo-mirror propagation lag must recover via bounded retry'; failures=$((failures + 1))
        fi
        [[ "$(stat -c %s "$geo_mirror_out" 2>/dev/null || echo 0)" == '600000' ]] || { echo 'FAIL: propagation-retry geo-mirror payload was not committed'; failures=$((failures + 1)); }
        cp "$_geo_mirror_dir/SHA256SUMS" "$_geo_mirror_dir/SHA256SUMS.202612010000"
        cp "$_geo_mirror_dir/SHA256SUMS.sig" "$_geo_mirror_dir/SHA256SUMS.202612010000.sig"
        cp "$_geo_mirror_dir/geo-manifest.txt" "$_geo_mirror_dir/geo-manifest.202612010000.txt"
        cp "$_geo_mirror_dir/geoip.dat" "$_geo_mirror_dir/geoip.202612010000.dat"
        cp "$_geo_mirror_dir/geosite.dat" "$_geo_mirror_dir/geosite.202612010000.dat"
        _geo_prop_mode='gen'
        printf '%s' 'OLD-GEO-CONTENT' > "$geo_mirror_out"
        if ! _geo_mirror_fetch "$geo_mirror_out"; then
            echo 'FAIL: geo-mirror generation-suffixed bundle must recover when fixed names lag'; failures=$((failures + 1))
        fi
        [[ "$(stat -c %s "$geo_mirror_out" 2>/dev/null || echo 0)" == '600000' ]] || { echo 'FAIL: generation-bundle geo-mirror payload was not committed'; failures=$((failures + 1)); }
        unset _geo_prop_mode _geo_hour_ago_ts
        unset _geo_mirror_dir _geo_test_pub _geo_fresh_ts _geo_stale_ts geo_mirror_out
        unset -f _geo_write_mirror _geo_mirror_fetch _geo_sign_mirror
    else
        selftest_note 'geo-mirror fallback fixture skipped (openssl/python3 missing)'
    fi

    # Core download helper must preserve an existing destination until the replacement
    # has passed structural and digest validation.
    github_existing="$tmp/existing-core.zip"
    printf '%s' 'OLD-CORE' > "$github_existing"
    if (
        github_api_get() {
            printf '%s\n' '{"assets":[{"name":"Xray-linux-64.zip","browser_download_url":"https://github.com/XTLS/Xray-core/releases/download/v26.9.30/Xray-linux-64.zip","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}'
        }
        curl() {
            local out='' _w=''
            while (($#)); do
                case "$1" in
                    -o) out="$2"; shift 2 ;;
                    -w) _w=1; shift 2 ;;
                    -w*) _w=1; shift ;;
                    *) shift ;;
                esac
            done
            # M1: the fetch banner probes availability with `curl -w
            # '%{http_code}'` and retries 3x with `sleep 1` on a non-200
            # code. A mock that prints nothing made the probe read an empty
            # code and burn 2 s of sleep (the 2.37 s S2 hotspot was the
            # sleeps, not network: the mock does intercept the calls).
            # Emit 200 for -w probes (banner text only; the invalid-asset
            # verdict below is unchanged). Download legs carry no -w, so
            # their stdout stays empty as before.
            [[ -n "$_w" ]] && printf '200'
            printf '%s' 'invalid-archive' > "$out"
            return 0
        }
        XRAY_ARCH=64 ABOX_XRAY_VERSION=v26.9.30 fetch_github_release XTLS/Xray-core xray_core.zip "$github_existing" > "$tmp/github-fixture-out" 2>&1
    ); then
        echo 'FAIL: invalid GitHub asset injection unexpectedly succeeded'
        failures=$((failures + 1))
    fi
    # M1: the banner above must have seen the mocked HTTP 200s. If it
    # reports unavailable, either the mock regressed or production added
    # an unmocked probe (real network inside self-test).
    grep -q 'release tag XTLS/Xray-core@v26.9.30: available (HTTP 200)' "$tmp/github-fixture-out" 2>/dev/null || { echo 'FAIL: self-test fetch banner must see mocked HTTP 200 (real network or mock regression)'; failures=$((failures + 1)); }
    [[ "$(cat "$github_existing" 2>/dev/null)" == 'OLD-CORE' ]] || { echo 'FAIL: failed core download deleted/replaced existing destination'; failures=$((failures + 1)); }
    [[ "$(msg 'literal\nbackslash\ttext')" == $'literal\\nbackslash\\ttext' ]] || { echo 'FAIL: msg must not reinterpret backslash escapes'; failures=$((failures + 1)); }
    [[ "$(msg "${RED}X${NC}")" == $'\033[0;31mX\033[0m' ]] || { echo 'FAIL: ANSI color escapes must remain functional'; failures=$((failures + 1)); }

    if ! (
        _curl_counter="$tmp/github-retry-count"
        printf '0\n' > "$_curl_counter"
        curl() {
            local out=''; while (($#)); do case "$1" in -o) out="$2"; shift 2;; *) shift;; esac; done
            local n; n=$(cat "$_curl_counter"); n=$((n + 1)); printf '%s\n' "$n" > "$_curl_counter"
            printf '%s\n' "retry-${n}" > "$out"
            if (( n == 1 )); then printf '500'; else printf '200'; fi
        }
        export GITHUB_API_RETRY_DELAY=0
        [[ "$(github_api_get https://example.invalid/selftest-retry)" == 'retry-2' && "$(cat "$_curl_counter")" == 2 ]]
    ); then echo 'FAIL: GitHub API must retry transient 5xx once'; failures=$((failures + 1)); fi
    if ! (
        _curl_counter="$tmp/github-403-count"
        printf '0\n' > "$_curl_counter"
        curl() {
            local out=''; while (($#)); do case "$1" in -o) out="$2"; shift 2;; *) shift;; esac; done
            local n; n=$(cat "$_curl_counter"); n=$((n + 1)); printf '%s\n' "$n" > "$_curl_counter"
            : > "$out"; printf '403'
        }
        unset GITHUB_TOKEN
        export GITHUB_API_RETRY_DELAY=0
        ! github_api_get https://example.invalid/selftest-403 >/dev/null 2>&1 && [[ "$(cat "$_curl_counter")" == 1 ]]
    ); then echo 'FAIL: GitHub API must not retry 403'; failures=$((failures + 1)); fi
    unset GITHUB_API_RETRY_DELAY
    local redacted_json redacted_headers
    redacted_json=$(printf '%s\n' '{"password":"secret","nested":{"token":"abc"},"uri":"vless://abc@host:443"}' | redact_secrets_stream)
    grep -q '\*\*\*REDACTED\*\*\*' <<< "$redacted_json" || { echo 'FAIL: JSON secret redaction'; failures=$((failures + 1)); }
    grep -q '\*\*\*CLIENT_LINK_REDACTED\*\*\*' <<< "$redacted_json" || { echo 'FAIL: client URI redaction'; failures=$((failures + 1)); }
    grep -qE 'secret|vless://abc' <<< "$redacted_json" && { echo 'FAIL: redaction leaked secret'; failures=$((failures + 1)); }
    redacted_json=$(printf '%s\n' '{"public_key":"pub-secret","short_id":"deadbeef","fingerprint":"cafebabe","normal":"visible"}' | redact_secrets_stream)
    [[ "$redacted_json" != *pub-secret* && "$redacted_json" != *deadbeef* && "$redacted_json" != *cafebabe* && "$redacted_json" == *visible* ]] || { echo 'FAIL: diagnostic redaction leaked public key/short id/fingerprint'; failures=$((failures + 1)); }
    redacted_headers=$(printf '%s\n' 'Authorization: Bearer top-secret-token' 'Cookie: sid=top-secret-cookie' 'normal: visible' | redact_secrets_stream)
    [[ "$redacted_headers" != *top-secret-token* && "$redacted_headers" != *top-secret-cookie* && "$redacted_headers" == *visible* ]] || { echo 'FAIL: diagnostic redaction leaked authorization/cookie header values'; failures=$((failures + 1)); }
    grep -q 'visible' <<< "$redacted_headers" || { echo 'FAIL: redaction removed non-secret diagnostic data'; failures=$((failures + 1)); }
    redacted_embedded=$(printf '%s\n' '{"message":"Authorization: Bearer embedded-json-token", "debug":"api_key=embedded-api-secret", "safe":"visible"}' | redact_secrets_stream)
    [[ "$redacted_embedded" != *embedded-json-token* && "$redacted_embedded" != *embedded-api-secret* && "$redacted_embedded" == *visible* ]] || { echo 'FAIL: JSON string-leaf secret redaction'; failures=$((failures + 1)); }

    printf 'new-content
' > "$tmp/atomic.src"
    printf 'old-content
' > "$tmp/atomic.dest"
    assert_ok install_file_atomically "$tmp/atomic.src" "$tmp/atomic.dest" 600
    mkdir -m 750 "$tmp/atomic-parent" || { echo 'FAIL: atomic parent setup'; failures=$((failures + 1)); }
    assert_ok install_file_atomically "$tmp/atomic.src" "$tmp/atomic-parent/kept-mode" 600
    [[ "$(stat -c %a "$tmp/atomic-parent" 2>/dev/null)" == 750 ]] || { echo 'FAIL: install_file_atomically changed an existing parent directory mode'; failures=$((failures + 1)); }
    ln -s "$tmp/atomic-parent" "$tmp/atomic-parent-link"
    assert_bad install_file_atomically "$tmp/atomic.src" "$tmp/atomic-parent-link/dest" 600
    mkdir -p "$tmp/nested-real"
    ln -s "$tmp/nested-real" "$tmp/nested-link"
    assert_bad install_file_atomically "$tmp/atomic.src" "$tmp/nested-link/deeper/dest" 600
    printf '%s\n' 'nested' | (write_file_atomically_from_stdin "$tmp/nested-link/deeper/state" 600 >/dev/null 2>&1) && { echo 'FAIL: atomic stdin writer traversed a nested parent symlink'; failures=$((failures + 1)); }
    mkdir -p "$tmp/sidecar-real/nested"
    ln -s "$tmp/sidecar-real" "$tmp/sidecar-link"
    assert_bad write_private_sidecar "$tmp/sidecar-link/nested/sidecar" 'secret'
    mkdir "$tmp/cert-key-dir"
    assert_bad generate_self_signed_cert_atomically "$tmp/cert-key-dir" "$tmp/cert.crt" localhost
    # Archive extractors must never remove a caller-owned pre-existing destination
    # when rejecting an extraction. This is a regression test for a destructive
    # cleanup bug found during the independent v70/v71 archive audit.
    if selftest_has python3; then
    python3 -I - "$tmp" <<'PY_SELFTEST_ARCHIVE_CREATE' >/dev/null 2>&1 || { echo 'FAIL: archive regression fixture creation'; failures=$((failures + 1)); }
import io, os, sys, tarfile, zipfile
base=sys.argv[1]
with zipfile.ZipFile(os.path.join(base, 'extract-regress.zip'), 'w') as z:
    z.writestr('target.txt', 'new-content')
with tarfile.open(os.path.join(base, 'extract-regress.tar'), 'w') as t:
    data=b'new-content'
    ti=tarfile.TarInfo('target.txt'); ti.size=len(data)
    t.addfile(ti, io.BytesIO(data))
PY_SELFTEST_ARCHIVE_CREATE
    printf '%s\n' 'preserve-me' > "$tmp/extract-preexisting"
    assert_bad extract_zip_member_safely "$tmp/extract-regress.zip" target.txt "$tmp/extract-preexisting"
    [[ -f "$tmp/extract-preexisting" && "$(cat "$tmp/extract-preexisting")" == 'preserve-me' ]] || { echo 'FAIL: ZIP rejection removed pre-existing destination'; failures=$((failures + 1)); }
    rm -f "$tmp/extract-new"
    assert_ok extract_zip_member_safely "$tmp/extract-regress.zip" target.txt "$tmp/extract-new"
    [[ "$(cat "$tmp/extract-new")" == 'new-content' ]] || { echo 'FAIL: ZIP successful extraction content'; failures=$((failures + 1)); }
    printf '%s\n' 'preserve-me' > "$tmp/extract-preexisting"
    assert_bad extract_tar_regular_basename_safely "$tmp/extract-regress.tar" target.txt "$tmp/extract-preexisting"
    [[ -f "$tmp/extract-preexisting" && "$(cat "$tmp/extract-preexisting")" == 'preserve-me' ]] || { echo 'FAIL: TAR rejection removed pre-existing destination'; failures=$((failures + 1)); }
    python3 -I - "$tmp" <<'PY_SELFTEST_TAR_GZ_CREATE' >/dev/null 2>&1 || { echo 'FAIL: tar.gz fixture creation'; failures=$((failures + 1)); }
import io, os, sys, tarfile
base=sys.argv[1]
with tarfile.open(os.path.join(base, 'extract-regress.tar.gz'), 'w:gz') as t:
    data=b'new-content'
    ti=tarfile.TarInfo('target.txt'); ti.size=len(data)
    t.addfile(ti, io.BytesIO(data))
PY_SELFTEST_TAR_GZ_CREATE
    rm -f "$tmp/extract-new-tar"
    assert_ok extract_tar_regular_basename_safely "$tmp/extract-regress.tar.gz" target.txt "$tmp/extract-new-tar"
    [[ "$(cat "$tmp/extract-new-tar")" == 'new-content' ]] || { echo 'FAIL: TAR successful extraction content'; failures=$((failures + 1)); }
    else
        selftest_note 'archive regression tests skipped (python3 missing)'
    fi
    if command -v cmp >/dev/null 2>&1; then
        cmp -s "$tmp/atomic.src" "$tmp/atomic.dest" || { echo 'FAIL: atomic file install content'; failures=$((failures + 1)); }
    else
        [[ "$(cat "$tmp/atomic.src" 2>/dev/null)" == "$(cat "$tmp/atomic.dest" 2>/dev/null)" ]] || { echo 'FAIL: atomic file install content'; failures=$((failures + 1)); }
        selftest_note 'cmp missing; used cat equality for atomic install content check'
    fi
    rollback_binary_install "$tmp/atomic.dest" '' >/dev/null 2>&1 || true
    [[ ! -e "$tmp/atomic.dest" ]] || { echo 'FAIL: first-install rollback must remove destination'; failures=$((failures + 1)); }

    mkdir -p "$tmp/archive-good/root/etc/ddr" "$tmp/archive-good/meta"
    printf 'CORE=xray
' > "$tmp/archive-good/root/etc/ddr/.env"
    printf '%s
' 'A-Box backup manifest v3' > "$tmp/archive-good/meta/manifest.version"
    : > "$tmp/archive-good/meta/managed-paths.txt"
    : > "$tmp/archive-good/meta/services.state"
    printf '%s
' iptables > "$tmp/archive-good/meta/firewall.backend"
    : > "$tmp/archive-good/meta/iptables.snapshot"
    : > "$tmp/archive-good/meta/ip6tables.snapshot"
    : > "$tmp/archive-good/meta/cron.abox.txt"
    printf '%s\n' 'sentinel' > "$tmp/archive-good/meta/manifest-sentinel.txt"
    ln -s "$tmp/archive-good/meta/manifest-sentinel.txt" "$tmp/archive-good/meta/manifest.sha256.tmp"
    if create_backup_manifest "$tmp/archive-good" "$tmp/archive-good/meta/manifest.sha256" >/dev/null 2>&1; then
        echo 'FAIL: backup manifest generation accepted a predictable temp-file symlink'
        failures=$((failures + 1))
    fi
    [[ "$(cat "$tmp/archive-good/meta/manifest-sentinel.txt" 2>/dev/null)" == 'sentinel' ]] || { echo 'FAIL: backup manifest generation followed predictable temp-file symlink'; failures=$((failures + 1)); }
    rm -f "$tmp/archive-good/meta/manifest.sha256.tmp"
    if selftest_has python3; then
        assert_ok create_backup_manifest "$tmp/archive-good" "$tmp/archive-good/meta/manifest.sha256"
        assert_bad create_backup_manifest "$tmp/nonexistent-dir" "$tmp/out.sha256"
        selftest_pack_tar_gz "$tmp/archive-good" "$tmp/good.tar.gz" 1 || { echo 'FAIL: good backup fixture tar creation'; failures=$((failures + 1)); }
        assert_ok validate_backup_archive "$tmp/good.tar.gz"
    else
        selftest_note 'backup archive validation skipped (python3 missing)'
    fi
    if (( EUID == 0 )) && id nobody >/dev/null 2>&1 && getent group nogroup >/dev/null 2>&1; then
        old_hy_user="$ABOX_RUNTIME_HYSTERIA_USER"
        old_hy_group="$ABOX_RUNTIME_HYSTERIA_GROUP"
        ABOX_RUNTIME_HYSTERIA_USER=nobody
        ABOX_RUNTIME_HYSTERIA_GROUP=nogroup
        acme_runtime_fixture="$tmp/archive-acme-runtime"
        mkdir -p "$acme_runtime_fixture/root/etc/ddr" "$acme_runtime_fixture/root/etc/hysteria/acme" "$acme_runtime_fixture/meta"
        printf '%s\n' 'CORE=hysteria' > "$acme_runtime_fixture/root/etc/ddr/.env"
        printf '%s\n' 'ACME-CERT' > "$acme_runtime_fixture/root/etc/hysteria/acme/fullchain.pem"
        printf '%s\n' 'A-Box backup manifest v3' > "$acme_runtime_fixture/meta/manifest.version"
        : > "$acme_runtime_fixture/meta/managed-paths.txt"
        : > "$acme_runtime_fixture/meta/services.state"
        printf '%s\n' iptables > "$acme_runtime_fixture/meta/firewall.backend"
        : > "$acme_runtime_fixture/meta/iptables.snapshot"
        : > "$acme_runtime_fixture/meta/ip6tables.snapshot"
        : > "$acme_runtime_fixture/meta/cron.abox.txt"
        chown root:nogroup "$acme_runtime_fixture/root/etc/hysteria" "$acme_runtime_fixture/root/etc/hysteria/acme"
        chmod 750 "$acme_runtime_fixture/root/etc/hysteria"
        chmod 770 "$acme_runtime_fixture/root/etc/hysteria/acme"
        chown nobody:nogroup "$acme_runtime_fixture/root/etc/hysteria/acme/fullchain.pem"
        chmod 600 "$acme_runtime_fixture/root/etc/hysteria/acme/fullchain.pem"
        if selftest_has python3; then
            create_backup_manifest "$acme_runtime_fixture" "$acme_runtime_fixture/meta/manifest.sha256" || { echo 'FAIL: ACME runtime fixture manifest creation'; failures=$((failures + 1)); }
            selftest_pack_tar_gz "$acme_runtime_fixture" "$tmp/acme-runtime-good.tar.gz" || { echo 'FAIL: ACME runtime fixture tar creation'; failures=$((failures + 1)); }
            assert_ok validate_backup_archive "$tmp/acme-runtime-good.tar.gz" || { echo 'FAIL: legal Hysteria ACME runtime-owned backup rejected'; failures=$((failures + 1)); }
            # R-01 regression: 1770 (sticky) ACME dir must also validate.
            chmod 1770 "$acme_runtime_fixture/root/etc/hysteria/acme"
            create_backup_manifest "$acme_runtime_fixture" "$acme_runtime_fixture/meta/manifest.sha256" || { echo 'FAIL: ACME 1770 fixture manifest creation'; failures=$((failures + 1)); }
            selftest_pack_tar_gz "$acme_runtime_fixture" "$tmp/acme-1770-good.tar.gz" || { echo 'FAIL: ACME 1770 fixture tar creation'; failures=$((failures + 1)); }
            assert_ok validate_backup_archive "$tmp/acme-1770-good.tar.gz" || { echo 'FAIL: Hysteria ACME 1770 backup rejected (R-01 regression)'; failures=$((failures + 1)); }
            python3 -I - "$tmp/acme-runtime-good.tar.gz" <<'PY_TAMPER_ACME' >/dev/null 2>&1
import os,sys,tarfile
arc=sys.argv[1]; out=arc+'.bad'
with tarfile.open(arc,'r:gz') as inp, tarfile.open(out,'w:gz') as outfp:
    for m in inp.getmembers():
        if m.name=='root/etc/hysteria/acme/fullchain.pem': m.uid=12345; m.gid=12345
        outfp.addfile(m, inp.extractfile(m) if m.isfile() else None)
os.replace(out,arc)
PY_TAMPER_ACME
            assert_bad validate_backup_archive "$tmp/acme-runtime-good.tar.gz"
        else
            selftest_note 'ACME runtime backup fixture skipped (python3 missing)'
        fi
        ABOX_RUNTIME_HYSTERIA_USER="$old_hy_user"
        ABOX_RUNTIME_HYSTERIA_GROUP="$old_hy_group"
        unset old_hy_user old_hy_group
    fi

    # ST-02: archive-bad carries the same .env + manifest metadata as
    # archive-good, so the escape symlink is the ONLY defect: a
    # rejection can no longer be blamed on missing metadata. The
    # manifest is generated BEFORE planting the symlink
    # (create_backup_manifest refuses non-regular files), and the
    # same tree without the link must validate (positive control).
    # GPT re-review (2026-12-03): create_backup_manifest needs
    # python3, and validate_backup_archive requires
    # meta/manifest.sha256, so on a GNU-tar host WITHOUT python3 the
    # bad archive was rejected for the missing manifest, not the
    # symlink -- assert_bad passed vacuously and the positive control
    # never ran. Gate the whole case on python3; without it the case
    # is skipped, not passed.
    mkdir -p "$tmp/archive-bad/root/etc/ddr" "$tmp/archive-bad/meta"
    printf 'CORE=xray\n' > "$tmp/archive-bad/root/etc/ddr/.env"
    printf '%s\n' 'A-Box backup manifest v3' > "$tmp/archive-bad/meta/manifest.version"
    : > "$tmp/archive-bad/meta/managed-paths.txt"
    : > "$tmp/archive-bad/meta/services.state"
    printf '%s\n' iptables > "$tmp/archive-bad/meta/firewall.backend"
    : > "$tmp/archive-bad/meta/iptables.snapshot"
    : > "$tmp/archive-bad/meta/ip6tables.snapshot"
    : > "$tmp/archive-bad/meta/cron.abox.txt"
    if selftest_has python3; then
        assert_ok create_backup_manifest "$tmp/archive-bad" "$tmp/archive-bad/meta/manifest.sha256"
        ln -s ../../../../etc/shadow "$tmp/archive-bad/root/etc/ddr/escape"
        selftest_pack_tar_gz "$tmp/archive-bad" "$tmp/bad.tar.gz" 1 || { echo 'FAIL: bad backup fixture tar creation'; failures=$((failures + 1)); }
        assert_bad validate_backup_archive "$tmp/bad.tar.gz"
        rm -f -- "$tmp/archive-bad/root/etc/ddr/escape"
        selftest_pack_tar_gz "$tmp/archive-bad" "$tmp/bad-clean.tar.gz" 1 || { echo 'FAIL: bad-clean backup fixture tar creation'; failures=$((failures + 1)); }
        assert_ok validate_backup_archive "$tmp/bad-clean.tar.gz"
    else
        selftest_note 'malicious backup archive rejection skipped (no python3: manifest cannot be generated)'
    fi

    if selftest_has python3; then
        python3 -I - "$tmp" <<'PY_SELFTEST_LEGACY_STATE' >/dev/null 2>&1 || { echo 'FAIL: legacy-state backup fixture creation'; failures=$((failures + 1)); }
import io, os, sys, tarfile
base=sys.argv[1]
names=['.ip-pref','.dns-state','.timezone-state','.fast-mode','.mirror-prefer','.extra-uuids']
def add_dir(tf,name,mode=0o755):
    item=tarfile.TarInfo(name); item.type=tarfile.DIRTYPE; item.mode=mode; item.uid=0; item.gid=0; tf.addfile(item)
def add_file(tf,name,data,mode=0o600):
    b=data.encode(); item=tarfile.TarInfo(name); item.size=len(b); item.mode=mode; item.uid=0; item.gid=0; tf.addfile(item,io.BytesIO(b))
for state in names:
    path=os.path.join(base,'legacy-'+state.replace('.','')+'.tar.gz')
    with tarfile.open(path,'w:gz') as tf:
        for d in ('root','root/etc','root/etc/ddr','meta'):
            add_dir(tf,d)
        add_file(tf,'root/etc/ddr/.env','CORE=xray\n')
        add_file(tf,'root/etc/ddr/'+state,'dual\n')
        add_file(tf,'meta/metadata.txt','legacy fixture\n')
PY_SELFTEST_LEGACY_STATE
        for _legacy_state in .ip-pref .dns-state .timezone-state .fast-mode .mirror-prefer .extra-uuids; do
            _legacy_path="$tmp/legacy-${_legacy_state#.}.tar.gz"
            validate_legacy_backup_archive "$_legacy_path" || { echo "FAIL: legacy backup containing $_legacy_state was rejected"; failures=$((failures + 1)); }
        done
        unset _legacy_state _legacy_path
    else
        selftest_note 'legacy state backup regression skipped (python3 missing)'
    fi

    cat > "$tmp/iptables.snapshot" <<'EOF_SELFTEST_IPT'
*filter
-A INPUT -p tcp --dport 443 -m comment --comment A-Box-443-tcp -j ACCEPT
-A INPUT -p tcp --dport 22 -m comment --comment Other -j ACCEPT
COMMIT
EOF_SELFTEST_IPT
    extract_abox_iptables_rules "$tmp/iptables.snapshot" all > "$tmp/iptables.abox"
    grep -q 'A-Box-443-tcp' "$tmp/iptables.abox" || { echo 'FAIL: A-Box firewall extraction'; failures=$((failures + 1)); }
    grep -q 'Other' "$tmp/iptables.abox" && { echo 'FAIL: foreign firewall rule extraction'; failures=$((failures + 1)); }

    if [[ $EUID -eq 0 ]]; then
        local saved_abox_env="$ABOX_ENV"
        ABOX_ENV="$tmp/state.env"
        printf '%s
' 'CORE=xray' 'MODE=ALL' 'HY2_MASQ_URL=https://www.example.com/' > "$ABOX_ENV"
        chmod 600 "$ABOX_ENV"
        unset CORE MODE HY2_MASQ_URL
        assert_ok load_abox_env "$ABOX_ENV"
        [[ "${CORE:-}|${MODE:-}|${HY2_MASQ_URL:-}" == 'xray|ALL|https://www.example.com/' ]] || { echo 'FAIL: strict state load'; failures=$((failures + 1)); }
        printf '%s\n' 'HY2_DOMAIN=' >> "$ABOX_ENV"
        assert_ok load_abox_env "$ABOX_ENV"
        [[ "${HY2_DOMAIN+x}:${HY2_DOMAIN:-}" == 'x:' ]] || { echo 'FAIL: blank optional state value must round-trip'; failures=$((failures + 1)); }
        local selftest_sentinel="$tmp/state-file-command-sentinel"
        printf 'BAD=$(touch %q)\n' "$selftest_sentinel" >> "$ABOX_ENV"
        assert_bad load_abox_env "$ABOX_ENV"
        [[ ! -e "$selftest_sentinel" ]] || { echo 'FAIL: state file command execution'; failures=$((failures + 1)); }
        ABOX_ENV="$saved_abox_env"
    fi

    if (( $EUID == 0 )); then
        local env_tmp="$tmp/write-env"
        mkdir -m 700 "$env_tmp" || { echo 'FAIL: write_env temp directory'; failures=$((failures + 1)); }
        ABOX_ENV="$env_tmp/.env" ABOX_DIR="$env_tmp" LINK_IP=203.0.113.77 GLOBAL_PUBLIC_IP=198.51.100.8 CORE=xray MODE=ALL \
            write_env >/dev/null 2>&1 || { echo 'FAIL: write_env default CORE/MODE path'; failures=$((failures + 1)); }
        load_abox_env "$env_tmp/.env" >/dev/null 2>&1 || { echo 'FAIL: write_env round-trip state load'; failures=$((failures + 1)); }
        [[ "${CORE:-}|${MODE:-}|${LINK_IP:-}" == 'xray|ALL|203.0.113.77' ]] || { echo 'FAIL: write_env no-arg preservation/LINK_IP precedence'; failures=$((failures + 1)); }
        printf '%s\n' MANUAL_STOPPED > "$env_tmp/.desired"
        desired_file="$ABOX_DESIRED_STATE"; ABOX_DESIRED_STATE="$env_tmp/.desired" ABOX_ENV="$env_tmp/.env" ABOX_DIR="$env_tmp" CORE=xray MODE=ALL PUBLIC_KEY=new-public PBK=old-private-derived-public write_env >/dev/null 2>&1 || { echo 'FAIL: write_env state-preservation invocation'; failures=$((failures + 1)); }
        [[ "$(cat "$env_tmp/.desired" 2>/dev/null)" == MANUAL_STOPPED ]] || { echo 'FAIL: write_env must not change desired service state'; failures=$((failures + 1)); }
        ABOX_DESIRED_STATE="$desired_file"
        unset PBK; PUBLIC_KEY=loaded-public ABOX_ENV="$env_tmp/.env" ABOX_DIR="$env_tmp" write_env xray ALL >/dev/null 2>&1 || { echo 'FAIL: write_env persisted-public-key fallback'; failures=$((failures + 1)); }
        grep -Fq "PUBLIC_KEY='loaded-public'" "$env_tmp/.env" || { echo 'FAIL: write_env used stale PBK instead of loaded PUBLIC_KEY'; failures=$((failures + 1)); }
        ln -s "$env_tmp/.env" "$env_tmp/.env-symlink-target"
        ( ABOX_ENV="$env_tmp/.env-symlink-target" ABOX_DIR="$env_tmp" CORE=xray MODE=ALL write_env >/dev/null 2>&1 ) && { echo 'FAIL: write_env must reject symlink state targets'; failures=$((failures + 1)); }
        # R6-05: a corrupt old quota must abort the rewrite, not silently
        # cancel the limit: the old file must survive byte-identical.
        printf '%s\n' 'TRAFFIC_LIMIT_GB="100' 'TRAFFIC_LIMIT_MODE=total' > "$env_tmp/.env-corrupt"
        chmod 600 "$env_tmp/.env-corrupt"
        _corrupt_before=$(sha256sum "$env_tmp/.env-corrupt" | awk '{print $1}')
        ( ABOX_ENV="$env_tmp/.env-corrupt" ABOX_DIR="$env_tmp" CORE=xray MODE=ALL write_env xray ALL >/dev/null 2>&1 ) && { echo 'FAIL: write_env must refuse corrupt old quota'; failures=$((failures + 1)); }
        [[ "$(sha256sum "$env_tmp/.env-corrupt" | awk '{print $1}')" == "$_corrupt_before" ]] || { echo 'FAIL: write_env changed .env despite corrupt old quota'; failures=$((failures + 1)); }
        [[ -L "$env_tmp/.env-symlink-target" ]] || { echo 'FAIL: write_env symlink rejection must not replace the symlink'; failures=$((failures + 1)); }
    fi

    if ! selftest_has jq; then
        selftest_note 'Xray/sing-box JSON builder tests skipped (jq missing)'
    else
    UUID=00000000-0000-4000-8000-000000000000
    VLESS_SNI=www.example.com
    VISION_SNI=www.microsoft.com
    # ST-03: XHTTP_SNI must differ from VISION_SNI, or a builder that
    # misreads VISION_SNI for the XHTTP leg still produces the same
    # output and the split test cannot tell the two sources apart.
    XHTTP_SNI=www.cloudflare.com
    VLESS_PORT=8443
    XHTTP_PORT=9443
    SS_PORT=2053
    HY2_BASE_PORT=443
    HY2_UP=100
    HY2_DOWN=1000
    HY2_PASS=testpass
    HY2_OBFS=testobfs
    HY2_MASQ_URL=https://www.example.com/
    PK=privatekey
    PBK=publickey
    SHORT_ID=abcd1234
    SS_PASS=testsspass
    ENABLE_KEEPALIVE=true

    mkdir -p "$tmp/xray" "$tmp/sing-box"
    printf '%s\n' 'sentinel' > "$tmp/xray/sentinel.txt"
    ln -s "$tmp/xray/sentinel.txt" "$tmp/xray/config.json.tmp.$$"
    ( build_xray_config ALL "$tmp/xray/config.json" ) || { echo 'FAIL: build_xray_config ALL'; failures=$((failures + 1)); }
    [[ "$(cat "$tmp/xray/sentinel.txt" 2>/dev/null)" == 'sentinel' ]] || { echo 'FAIL: Xray config generation followed a predictable temp-file symlink'; failures=$((failures + 1)); }
    [[ -L "$tmp/xray/config.json.tmp.$$" ]] || { echo 'FAIL: Xray config generation touched the predictable temp symlink'; failures=$((failures + 1)); }
    rm -f "$tmp/xray/config.json.tmp.$$"
    jq empty "$tmp/xray/config.json" >/dev/null 2>&1 || { echo 'FAIL: build_xray_config JSON'; failures=$((failures + 1)); }
    [[ "$(stat -c %a "$tmp/xray/config.json" 2>/dev/null)" == '600' ]] || { echo 'FAIL: Xray config permissions must be 0600'; failures=$((failures + 1)); }
    local saved_vision_sni="$VISION_SNI" saved_vless_sni="$VLESS_SNI" saved_auto_sni="${ABOX_AUTO_SNI_SELECTED:-}"
    unset VISION_SNI VLESS_SNI
    ABOX_AUTO_SNI_SELECTED='www.jetbrains.com'
    ( build_xray_config VISION "$tmp/xray/default-sni.json" ) || { echo 'FAIL: build_xray_config VISION'; failures=$((failures + 1)); }
    jq -e '.inbounds[] | select(.protocol=="vless" and .streamSettings.realitySettings.serverNames[0]=="www.jetbrains.com")' "$tmp/xray/default-sni.json" >/dev/null 2>&1 || { echo 'FAIL: explicitly selected REALITY SNI must be preserved'; failures=$((failures + 1)); }
    ( ABOX_AUTO_SNI_SELECTED='www.recommended.example'; sni_probe_candidate_tier() { printf 'A\n'; }; result=$(printf '\n' | prompt_reality_sni 'Vision test' 443); [[ "$result" == 'www.recommended.example' ]] ) || { echo 'FAIL: pressing Enter must accept the recommended SNI'; failures=$((failures + 1)); }
    ( ABOX_AUTO_SNI_SELECTED='www.recommended.example'; sni_probe_candidate_tier() { printf 'A\n'; }; sni_dns_resolvable() { return 0; }; result=$(printf 'www.custom.example\n' | prompt_reality_sni 'Vision test' 443); [[ "$result" == 'www.custom.example' ]] ) || { echo 'FAIL: a valid custom SNI must override the recommendation'; failures=$((failures + 1)); }
    ( ABOX_AUTO_SNI_SELECTED=''; sni_probe_candidate_tier() { printf 'A\n'; }; sni_dns_resolvable() { return 0; }; result=$(printf 'www.custom.example\n' | prompt_reality_sni 'Vision test' 443); [[ "$result" == 'www.custom.example' ]] ) || { echo 'FAIL: a valid custom SNI must remain available when no recommendation exists'; failures=$((failures + 1)); }
    VISION_SNI="$saved_vision_sni" VLESS_SNI="$saved_vless_sni" ABOX_AUTO_SNI_SELECTED="$saved_auto_sni"
    jq -e '.inbounds[] | select(.protocol=="shadowsocks" and .port==2053 and .settings.network=="tcp,udp")' "$tmp/xray/config.json" >/dev/null 2>&1 || { echo 'FAIL: Xray SS-2022 2053 tcp,udp'; failures=$((failures + 1)); }
    jq -e '.inbounds[] | select(.protocol=="vless" and .port==8443 and .streamSettings.realitySettings.serverNames[0]=="www.microsoft.com")' "$tmp/xray/config.json" >/dev/null 2>&1 || { echo 'FAIL: Xray Vision SNI split'; failures=$((failures + 1)); }
    # MENU-PORT (fix-menu-port-20261128): Xray ALL is a 3-in-1, so even
    # with XHTTP_PORT set explicitly the ALL config must not contain an
    # xhttp inbound. The XHTTP SNI split is covered by the standalone
    # XHTTP build below (menu 18 entry).
    jq -e '[.inbounds[] | select(.tag=="xhttp")] | length == 0' "$tmp/xray/config.json" >/dev/null 2>&1 || { echo 'FAIL: Xray ALL must not include an xhttp inbound'; failures=$((failures + 1)); }
    ( build_xray_config XHTTP "$tmp/xray/config-xhttp.json" ) || { echo 'FAIL: build_xray_config XHTTP'; failures=$((failures + 1)); }
    jq -e '.inbounds[] | select(.protocol=="vless" and .port==9443 and .streamSettings.realitySettings.serverNames[0]=="www.cloudflare.com")' "$tmp/xray/config-xhttp.json" >/dev/null 2>&1 || { echo 'FAIL: Xray XHTTP SNI split'; failures=$((failures + 1)); }
    jq -e 'all(.inbounds[] | select(.protocol=="vless"); .streamSettings.realitySettings.minClientVer == "1.8.2")' "$tmp/xray/config.json" >/dev/null 2>&1 || { echo 'FAIL: Xray REALITY minClientVer compatibility guard'; failures=$((failures + 1)); }
    # XHTTP+CDN generator (verification branch): render + cert validation +
    # client round-trip with throwaway CA-signed end-entity certs for the
    # reserved placeholder cdn.example.invalid. No network, no real domain,
    # no Xray binary. The expired-cert refusal is covered by the E-leg
    # fixture (fx-xhttp-cdn-gen.sh), which can afford the openssl-ca setup.
    # R4-06/R4-12 reject CA:TRUE and self-signed certificates, so the old
    # `openssl req -x509` self-signed certs are no longer valid fixtures
    # for the positive path.
    if selftest_has jq && selftest_has openssl; then
        local _cdn_tmp _cdn_link _cdn_listen_pid
        _cdn_tmp="$tmp/xhttp-cdn"
        mkdir -p "$_cdn_tmp" || { echo 'FAIL: CDN tmp dir'; failures=$((failures + 1)); }
        openssl req -x509 -newkey rsa:2048 -keyout "$_cdn_tmp/ca-key.pem" -out "$_cdn_tmp/ca-cert.pem" \
            -days 3650 -nodes -subj "/CN=Test Selftest CA" \
            -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1 || { echo 'FAIL: CDN test CA generation'; failures=$((failures + 1)); }
        _cdn_mk_leaf() { # <cn> <cert-out> <key-out>
            # GPT review: `x509 -req -copy_extensions copy` is an
            # OpenSSL 3.x option, unavailable on OpenSSL 1.1.1
            # (Debian 10 in the 14-system matrix). Use -extfile,
            # which 1.1.1 and 3.x both support.
            local _cn="$1" _cert="$2" _key="$3" _csr _ext
            _csr="$_cdn_tmp/csr.$$.tmp"
            _ext="$_cdn_tmp/ext.$$.tmp"
            printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$_cn" > "$_ext" || { rm -f "$_csr" "$_ext"; return 1; }
            openssl req -newkey rsa:2048 -keyout "$_key" -out "$_csr" -nodes -subj "/CN=$_cn" >/dev/null 2>&1 || { rm -f "$_csr" "$_ext"; return 1; }
            openssl x509 -req -in "$_csr" -CA "$_cdn_tmp/ca-cert.pem" -CAkey "$_cdn_tmp/ca-key.pem" \
                -CAcreateserial -out "$_cert" -days 2 -extfile "$_ext" >/dev/null 2>&1 || { rm -f "$_csr" "$_ext"; return 1; }
            rm -f "$_csr" "$_ext"
            [[ -s "$_cert" && -s "$_key" ]]
        }
        _cdn_mk_leaf cdn.example.invalid "$_cdn_tmp/cert.pem" "$_cdn_tmp/key.pem" || { echo 'FAIL: CDN test cert generation'; failures=$((failures + 1)); }
        _cdn_mk_leaf other.example.invalid "$_cdn_tmp/wrong-cert.pem" "$_cdn_tmp/wrong-key.pem" || { echo 'FAIL: CDN wrong-host cert generation'; failures=$((failures + 1)); }
        _cdn_mk_leaf cdn.example.invalid "$_cdn_tmp/other-cert.pem" "$_cdn_tmp/other-key.pem" || { echo 'FAIL: CDN mismatch key generation'; failures=$((failures + 1)); }
        ABOX_CDN_PORT=2083 ABOX_CDN_PATH=/xhttp-cdn ABOX_CDN_ALPN=h2 ABOX_CDN_LISTEN=0.0.0.0 ABOX_CDN_SKIP_PORT_CHECK=1 \
        UUID=00000000-0000-4000-8000-000000000000 \
        abox_render_xhttp_cdn_inbound cdn.example.invalid "$_cdn_tmp/cert.pem" "$_cdn_tmp/key.pem" "$_cdn_tmp/inbound.json" \
            || { echo 'FAIL: CDN inbound render'; failures=$((failures + 1)); }
        jq -e '.tag == "xhttp-cdn" and .port == 2083 and .streamSettings.security == "tls" and .streamSettings.xhttpSettings.mode == "packet-up" and .streamSettings.xhttpSettings.path == "/xhttp-cdn" and .streamSettings.tlsSettings.alpn == ["h2"]' "$_cdn_tmp/inbound.json" >/dev/null 2>&1 \
            || { echo 'FAIL: CDN inbound fields'; failures=$((failures + 1)); }
        ABOX_CDN_SKIP_PORT_CHECK=1 UUID=00000000-0000-4000-8000-000000000000 \
        abox_render_xhttp_cdn_inbound cdn.example.invalid "$_cdn_tmp/wrong-cert.pem" "$_cdn_tmp/wrong-key.pem" "$_cdn_tmp/refused.json" 2>/dev/null \
            && { echo 'FAIL: CDN wrong-host cert must be refused'; failures=$((failures + 1)); }
        ABOX_CDN_SKIP_PORT_CHECK=1 UUID=00000000-0000-4000-8000-000000000000 \
        abox_render_xhttp_cdn_inbound cdn.example.invalid "$_cdn_tmp/cert.pem" "$_cdn_tmp/other-key.pem" "$_cdn_tmp/refused.json" 2>/dev/null \
            && { echo 'FAIL: CDN key mismatch must be refused'; failures=$((failures + 1)); }
        ABOX_CDN_PORT=2083 ABOX_CDN_PATH=/xhttp-cdn ABOX_CDN_ALPN=h2 \
        UUID=00000000-0000-4000-8000-000000000000 \
        _cdn_link=$(abox_render_xhttp_cdn_client cdn.example.invalid "$_cdn_tmp/client.json") \
            || { echo 'FAIL: CDN client render'; failures=$((failures + 1)); }
        jq -e '.outbounds[0].settings.vnext[0].address == "cdn.example.invalid" and .outbounds[0].settings.vnext[0].port == 443 and .outbounds[0].streamSettings.security == "tls"' "$_cdn_tmp/client.json" >/dev/null 2>&1 \
            || { echo 'FAIL: CDN client fields'; failures=$((failures + 1)); }
        case "$_cdn_link" in
            'vless://00000000-0000-4000-8000-000000000000@cdn.example.invalid:443?encryption=none&security=tls&sni=cdn.example.invalid&fp=chrome&alpn=h2&type=xhttp&host=cdn.example.invalid&path=%2Fxhttp-cdn&mode=packet-up#XHTTP-CDN') ;;
            *) echo 'FAIL: CDN client link'; failures=$((failures + 1)); ;;
        esac
        # Default CDN client must carry no pin and no insecure/legacy fields.
        jq -e '.outbounds[0].streamSettings.tlsSettings | (has("pinnedPeerCertSha256") | not) and (has("allowInsecure") | not) and (has("pinnedPeerCertificateChainSha256") | not)' "$_cdn_tmp/client.json" >/dev/null 2>&1 \
            || { echo 'FAIL: CDN default client must carry no pin and no insecure fields'; failures=$((failures + 1)); }
        jq -e '.streamSettings.tlsSettings | (has("allowInsecure") | not) and (has("pinnedPeerCertificateChainSha256") | not)' "$_cdn_tmp/inbound.json" >/dev/null 2>&1 \
            || { echo 'FAIL: CDN inbound must carry no insecure fields'; failures=$((failures + 1)); }
        # direct-origin-test: pin from the local leaf, dials the origin,
        # SNI stays the domain; pin equals the independent DER SHA-256.
        _cdn_pin=$(openssl x509 -in "$_cdn_tmp/cert.pem" -outform DER 2>/dev/null | sha256sum | awk '{print $1}')
        if ! [[ "$_cdn_pin" =~ ^[0-9a-f]{64}$ ]]; then
            echo 'FAIL: CDN independent DER pin computation'; failures=$((failures + 1))
        fi
        ABOX_CDN_PORT=2083 ABOX_CDN_PATH=/xhttp-cdn ABOX_CDN_ALPN=h2 \
        UUID=00000000-0000-4000-8000-000000000000 \
        _cdn_direct_link=$(abox_render_xhttp_cdn_client cdn.example.invalid "$_cdn_tmp/direct-client.json" direct-origin-test 127.0.0.1 "$_cdn_tmp/cert.pem") \
            || { echo 'FAIL: CDN direct-origin-test render'; failures=$((failures + 1)); }
        jq -e --arg p "$_cdn_pin" '.outbounds[0].tag == "direct-origin-test" and .outbounds[0].settings.vnext[0].address == "127.0.0.1" and .outbounds[0].settings.vnext[0].port == 2083 and .outbounds[0].streamSettings.tlsSettings.serverName == "cdn.example.invalid" and .outbounds[0].streamSettings.tlsSettings.pinnedPeerCertSha256 == $p' "$_cdn_tmp/direct-client.json" >/dev/null 2>&1 \
            || { echo 'FAIL: CDN direct client fields/pin'; failures=$((failures + 1)); }
        jq -e '.outbounds[0].streamSettings.tlsSettings.pinnedPeerCertSha256 | test("^[0-9a-f]{64}$")' "$_cdn_tmp/direct-client.json" >/dev/null 2>&1 \
            || { echo 'FAIL: CDN direct pin must be 64 hex chars'; failures=$((failures + 1)); }
        jq -e '.outbounds[0].streamSettings.tlsSettings | (has("allowInsecure") | not) and (has("pinnedPeerCertificateChainSha256") | not)' "$_cdn_tmp/direct-client.json" >/dev/null 2>&1 \
            || { echo 'FAIL: CDN direct client must carry no insecure fields'; failures=$((failures + 1)); }
        # R4-17: the direct link must carry the same pin as the JSON
        # (pinSHA256, equal to the independently computed DER hash).
        _cdn_direct_expected="vless://00000000-0000-4000-8000-000000000000@127.0.0.1:2083?encryption=none&security=tls&sni=cdn.example.invalid&fp=chrome&alpn=h2&type=xhttp&host=cdn.example.invalid&path=%2Fxhttp-cdn&mode=packet-up&pinSHA256=${_cdn_pin}#XHTTP-CDN-DIRECT-ORIGIN-TEST"
        [[ "$_cdn_direct_link" == "$_cdn_direct_expected" ]] || { echo 'FAIL: CDN direct client link'; failures=$((failures + 1)); }
        # Fail closed: cdn + pin request conflicts, unknown profile refused,
        # direct with a missing leaf file refused — none may publish a file.
        rm -f "$_cdn_tmp/refused.json"
        ABOX_CDN_PIN_CERT="$_cdn_tmp/cert.pem" UUID=00000000-0000-4000-8000-000000000000 \
        abox_render_xhttp_cdn_client cdn.example.invalid "$_cdn_tmp/refused.json" cdn 2>/dev/null \
            && { echo 'FAIL: CDN cdn profile + pin cert must conflict'; failures=$((failures + 1)); }
        [[ ! -e "$_cdn_tmp/refused.json" ]] || { echo 'FAIL: CDN cdn+pin conflict must not publish a client'; failures=$((failures + 1)); }
        rm -f "$_cdn_tmp/refused.json"
        UUID=00000000-0000-4000-8000-000000000000 \
        abox_render_xhttp_cdn_client cdn.example.invalid "$_cdn_tmp/refused.json" bogus-profile 2>/dev/null \
            && { echo 'FAIL: CDN unknown profile must be refused'; failures=$((failures + 1)); }
        [[ ! -e "$_cdn_tmp/refused.json" ]] || { echo 'FAIL: CDN unknown profile must not publish a client'; failures=$((failures + 1)); }
        rm -f "$_cdn_tmp/refused.json"
        UUID=00000000-0000-4000-8000-000000000000 \
        abox_render_xhttp_cdn_client cdn.example.invalid "$_cdn_tmp/refused.json" direct-origin-test 127.0.0.1 "$_cdn_tmp/no-such-leaf.pem" 2>/dev/null \
            && { echo 'FAIL: CDN direct with missing leaf must be refused'; failures=$((failures + 1)); }
        [[ ! -e "$_cdn_tmp/refused.json" ]] || { echo 'FAIL: CDN direct with missing leaf must not publish a client'; failures=$((failures + 1)); }
        rm -f "$_cdn_tmp/refused.json"
        UUID=00000000-0000-4000-8000-000000000000 \
        abox_render_xhttp_cdn_client cdn.example.invalid "$_cdn_tmp/refused.json" direct-origin-test 127.0.0.1 "$_cdn_tmp/wrong-cert.pem" 2>/dev/null \
            && { echo 'FAIL: CDN direct with wrong-host leaf must be refused'; failures=$((failures + 1)); }
        [[ ! -e "$_cdn_tmp/refused.json" ]] || { echo 'FAIL: CDN direct with wrong-host leaf must not publish a client'; failures=$((failures + 1)); }
        if selftest_has python3 && { command -v ss >/dev/null 2>&1 || command -v netstat >/dev/null 2>&1; }; then
            python3 -c 'import socket, time; s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 2083)); s.listen(1); time.sleep(30)' &
            _cdn_listen_pid=$!
            sleep 1
            ABOX_CDN_SKIP_PORT_CHECK= UUID=00000000-0000-4000-8000-000000000000 \
            abox_render_xhttp_cdn_inbound cdn.example.invalid "$_cdn_tmp/cert.pem" "$_cdn_tmp/key.pem" "$_cdn_tmp/refused.json" 2>/dev/null \
                && { echo 'FAIL: CDN busy port 2083 must be refused'; failures=$((failures + 1)); }
            kill "$_cdn_listen_pid" 2>/dev/null || true
            wait "$_cdn_listen_pid" 2>/dev/null || true
        else
            selftest_note 'CDN port-conflict check skipped (no python3 or no ss/netstat)'
        fi
    else
        selftest_note 'XHTTP+CDN generator tests skipped (jq or openssl missing)'
    fi

    # XHTTP+CDN lifecycle wiring: state round-trip under a fixture
    # ABOX_DIR, menu entry deploys (no placeholder), env expectation.
    if selftest_has jq && selftest_has openssl; then
        local _cdn_state_dir="$tmp/xhttp-cdn-state"
        mkdir -p "$_cdn_state_dir" || { echo 'FAIL: CDN state tmp dir'; failures=$((failures + 1)); }
        ( ABOX_DIR="$_cdn_state_dir"
          _xhttp_cdn_state_write cdn.example.invalid 2083 /xhttp-cdn 00000000-0000-4000-8000-000000000000 1 "$_cdn_tmp/cert.pem" "$_cdn_tmp/key.pem"           && _xhttp_cdn_state_read           && [[ "$XHTTP_CDN_STATE_DOMAIN" == 'cdn.example.invalid' && "$XHTTP_CDN_STATE_PORT" == '2083' && "$XHTTP_CDN_STATE_ENABLED" == '1' ]]           && [[ "$(stat -c %a "$_cdn_state_dir/xhttp-cdn/key.pem")" == '600' ]]           && [[ "$(stat -c %a "$_cdn_state_dir/xhttp-cdn")" == '700' ]] ) \
            || { echo 'FAIL: CDN state write/read round-trip'; failures=$((failures + 1)); }
        ( ABOX_DIR="$_cdn_state_dir"
          printf 'DOMAIN=bad_domain!\nPORT=2083\nPATH=/xhttp-cdn\nUUID=00000000-0000-4000-8000-000000000000\nENABLED=1\n' > "$_cdn_state_dir/xhttp-cdn/state.env"
          ! _xhttp_cdn_state_read ) \
            || { echo 'FAIL: CDN state reader must reject a bad domain'; failures=$((failures + 1)); }
        declare -F deploy_xhttp_cdn >/dev/null && declare -F xhttp_cdn_menu >/dev/null \
            && declare -F disable_xhttp_cdn >/dev/null && declare -F enable_xhttp_cdn >/dev/null \
            && declare -F remove_xhttp_cdn >/dev/null \
            || { echo 'FAIL: CDN lifecycle functions must exist'; failures=$((failures + 1)); }
        # Client dial-port override is honoured.
        ABOX_CDN_CLIENT_PORT=8443 UUID=00000000-0000-4000-8000-000000000000 \
        _cdn_link=$(abox_render_xhttp_cdn_client cdn.example.invalid "$_cdn_tmp/client8443.json") \
            || { echo 'FAIL: CDN client port override render'; failures=$((failures + 1)); }
        case "$_cdn_link" in *'@cdn.example.invalid:8443?'*) ;; *) echo 'FAIL: CDN client port override link'; failures=$((failures + 1)) ;; esac
    fi

    # D-leg (VLESS native encryption, opt-in): the default build keeps
    # decryption "none" and carries no ENC inbounds.
    jq -e 'all(.inbounds[] | select(.tag == "vision" or .tag == "xhttp"); .settings.decryption == "none")' "$tmp/xray/config.json" >/dev/null 2>&1 || { echo 'FAIL: default build must keep decryption none on vision/xhttp'; failures=$((failures + 1)); }
    jq -e 'all(.inbounds[]; .tag != "vision-enc" and .tag != "xhttp-enc")' "$tmp/xray/config.json" >/dev/null 2>&1 || { echo 'FAIL: default build must not carry ENC inbounds'; failures=$((failures + 1)); }
    local _enc_dec='mlkem768x25519plus.native.600s.QUJDREVGR0hJSg' _enc_enc='mlkem768x25519plus.native.0rtt.QUJDREVGR0hJSg'
    local _enc_pair_old="${VLESS_ENC_PAIR_FILE:-}" _enc_env_old="${ABOX_ENV:-}" _enc_cfg_old="${XRAY_SLOT_CFG:-}"
    # Pair file parsing: valid pair loads, malformed decryption is refused.
    VLESS_ENC_PAIR_FILE="$tmp/vless-enc-pair"
    printf 'decryption=%s\nencryption=%s\n' "$_enc_dec" "$_enc_enc" > "$VLESS_ENC_PAIR_FILE"
    vless_enc_load_pair || { echo 'FAIL: vless_enc_load_pair must parse a valid pair file'; failures=$((failures + 1)); }
    [[ "${VLESS_ENC_DECRYPTION:-}" == "$_enc_dec" && "${VLESS_ENC_ENCRYPTION:-}" == "$_enc_enc" ]] || { echo 'FAIL: vless_enc_load_pair must load both descriptors'; failures=$((failures + 1)); }
    printf 'decryption=bogus\nencryption=%s\n' "$_enc_enc" > "$VLESS_ENC_PAIR_FILE"
    { vless_enc_load_pair; [[ "$?" == 1 ]]; } || { echo 'FAIL: vless_enc_load_pair must reject a malformed decryption descriptor'; failures=$((failures + 1)); }
    # vlessenc output carries two pairs; the 2nd (ML-KEM-768) is the one to take.
    local _vl_out='Choose one Authentication to use, do not mix them.
Authentication: X25519, not Post-Quantum
"decryption": "mlkem768x25519plus.native.600s.AAAAX25519"
"encryption": "mlkem768x25519plus.native.0rtt.BBBBX25519"
Authentication: ML-KEM-768, Post-Quantum
"decryption": "mlkem768x25519plus.native.600s.CCCCMKEM768"
"encryption": "mlkem768x25519plus.native.0rtt.DDDDMKEM768"'
    # ST-04: call the production picker, not a re-implementation of
    # its grep/sed pipeline -- the old assertions verified the fixture
    # pipeline itself, so production picking the 1st pair instead of
    # the 2nd still passed. The expected values are the 2nd pair's.
    local _vl_pair=''
    _vl_pair=$(_vless_enc_pick_pair "$_vl_out") || { echo 'FAIL: vlessenc parsing must take the 2nd (ML-KEM-768) pair'; failures=$((failures + 1)); }
    [[ "$_vl_pair" == $'mlkem768x25519plus.native.600s.CCCCMKEM768\nmlkem768x25519plus.native.0rtt.DDDDMKEM768' ]] || { echo 'FAIL: vlessenc parsing must take the 2nd (ML-KEM-768) decryption/encryption descriptors'; failures=$((failures + 1)); }
    # Negative control: a single-pair output has no 2nd pair to take.
    local _vl_one='Authentication: X25519, not Post-Quantum
"decryption": "mlkem768x25519plus.native.600s.AAAAX25519"
"encryption": "mlkem768x25519plus.native.0rtt.BBBBX25519"'
    _vless_enc_pick_pair "$_vl_one" >/dev/null 2>&1 && { echo 'FAIL: vlessenc parsing must reject a single-pair output'; failures=$((failures + 1)); }
    # Opt-in build, ALL (3-in-1, no XHTTP leg): vision-enc appears
    # with the pair descriptor on its own port and NO xhttp-enc is
    # created (the split-state bug: xhttp-enc without plain xhttp).
    ( VLESS_ENC=1 VLESS_ENC_DECRYPTION="$_enc_dec" VLESS_ENC_PORT=41200 VLESS_ENC_XHTTP_PORT=41201 build_xray_config ALL "$tmp/xray/config-all-enc.json" ) || { echo 'FAIL: build_xray_config ALL with ENC'; failures=$((failures + 1)); }
    jq -e '.inbounds[] | select(.tag == "vision-enc") | .port == 41200 and .settings.decryption == "mlkem768x25519plus.native.600s.QUJDREVGR0hJSg" and .settings.clients[0].flow == "xtls-rprx-vision"' "$tmp/xray/config-all-enc.json" >/dev/null 2>&1 || { echo 'FAIL: vision-enc inbound must carry the pair decryption on its own port with the Vision flow'; failures=$((failures + 1)); }
    jq -e 'all(.inbounds[]; .tag != "xhttp" and .tag != "xhttp-enc")' "$tmp/xray/config-all-enc.json" >/dev/null 2>&1 || { echo 'FAIL: ALL with ENC must not create xhttp or xhttp-enc inbounds'; failures=$((failures + 1)); }
    # Opt-in build, XHTTP: xhttp-enc appears with the pair descriptor;
    # the compatible inbounds stay "none" in both builds.
    ( VLESS_ENC=1 VLESS_ENC_DECRYPTION="$_enc_dec" VLESS_ENC_PORT=41200 VLESS_ENC_XHTTP_PORT=41201 build_xray_config XHTTP "$tmp/xray/config-xhttp-enc.json" ) || { echo 'FAIL: build_xray_config XHTTP with ENC'; failures=$((failures + 1)); }
    jq -e '.inbounds[] | select(.tag == "xhttp-enc") | .port == 41201 and .settings.decryption == "mlkem768x25519plus.native.600s.QUJDREVGR0hJSg" and .streamSettings.xhttpSettings.mode == "auto" and .streamSettings.xhttpSettings.path == "/xhttp"' "$tmp/xray/config-xhttp-enc.json" >/dev/null 2>&1 || { echo 'FAIL: xhttp-enc inbound must carry the pair decryption with auto /xhttp'; failures=$((failures + 1)); }
    jq -e 'all(.inbounds[] | select(.tag == "vision" or .tag == "xhttp"); .settings.decryption == "none")' "$tmp/xray/config-all-enc.json" >/dev/null 2>&1 || { echo 'FAIL: opt-in ALL build must keep decryption none on the compatible inbounds'; failures=$((failures + 1)); }
    jq -e 'all(.inbounds[] | select(.tag == "vision" or .tag == "xhttp"); .settings.decryption == "none")' "$tmp/xray/config-xhttp-enc.json" >/dev/null 2>&1 || { echo 'FAIL: opt-in XHTTP build must keep decryption none on the compatible inbounds'; failures=$((failures + 1)); }
    # Downstream link fixtures need a live config carrying BOTH ENC
    # legs (the historical both-templates state): merge the xhttp-enc
    # inbound into the ALL build. This merged file is a fixture, not
    # a topology any single deploy mode generates now.
    jq --slurpfile x "$tmp/xray/config-xhttp-enc.json" '.inbounds += [$x[0].inbounds[] | select(.tag == "xhttp-enc")]' "$tmp/xray/config-all-enc.json" > "$tmp/xray/config-enc.json" || { echo 'FAIL: assemble both-ENC-legs live fixture'; failures=$((failures + 1)); }
    # D-leg: the enable-path inbound builder copies the live vision /
    # xhttp inbounds with the pair decryption on the ENC ports.
    # Case one: both plain templates present -> two ENC inbounds. The
    # plain xhttp template comes from an independent XHTTP-mode build
    # (ALL is a 3-in-1 with no plain xhttp); no *-enc product goes
    # into this fixture.
    ( unset VLESS_ENC_DECRYPTION VLESS_ENC_PORT VLESS_ENC_XHTTP_PORT
      build_xray_config XHTTP "$tmp/xray/config-plain-xhttp.json"
    ) || { echo 'FAIL: build plain XHTTP template fixture'; failures=$((failures + 1)); }

    jq --slurpfile x "$tmp/xray/config-plain-xhttp.json" '
        .inbounds = ([.inbounds[] | select(.tag == "vision")] +
                     [$x[0].inbounds[] | select(.tag == "xhttp")])
    ' "$tmp/xray/config-enc.json" > "$tmp/xray/config-live-both.json" ||
        { echo 'FAIL: assemble live vision+xhttp template fixture'; failures=$((failures + 1)); }

    local _enc_arr=''
    _enc_arr=$(VLESS_ENC_DECRYPTION="$_enc_dec" VLESS_ENC_PORT=41200 VLESS_ENC_XHTTP_PORT=41201 _vless_enc_build_inbounds "$tmp/xray/config-live-both.json") ||
        { echo 'FAIL: _vless_enc_build_inbounds must build from live vision+xhttp templates'; failures=$((failures + 1)); }

    jq -e 'length == 2' <<<"$_enc_arr" >/dev/null || { echo 'FAIL: two live templates must yield two ENC inbounds'; failures=$((failures + 1)); }
    jq -e --arg dec "$_enc_dec" '.[] | select(.tag == "vision-enc") | .port == 41200 and .settings.decryption == $dec and .settings.clients[0].email == "vision-enc/main"' <<<"$_enc_arr" >/dev/null || { echo 'FAIL: _vless_enc_build_inbounds vision-enc copy'; failures=$((failures + 1)); }
    jq -e --arg dec "$_enc_dec" '.[] | select(.tag == "xhttp-enc") | .port == 41201 and .settings.decryption == $dec and .settings.clients[0].email == "xhttp-enc/main" and .streamSettings.xhttpSettings.mode == "auto" and .streamSettings.xhttpSettings.path == "/xhttp"' <<<"$_enc_arr" >/dev/null || { echo 'FAIL: _vless_enc_build_inbounds xhttp-enc copy'; failures=$((failures + 1)); }

    # Case two: the new 3-in-1 ALL has no plain xhttp, so even with
    # both ENC ports set only vision-enc may come back. config-enc.json
    # is reused deliberately: it also proves an existing xhttp-enc is
    # not mistaken for a template.
    local _enc_all_arr=''
    _enc_all_arr=$(VLESS_ENC_DECRYPTION="$_enc_dec" VLESS_ENC_PORT=41200 VLESS_ENC_XHTTP_PORT=41201 _vless_enc_build_inbounds "$tmp/xray/config-enc.json") ||
        { echo 'FAIL: _vless_enc_build_inbounds must build from the 3-in-1 ALL config'; failures=$((failures + 1)); }

    jq -e 'map(.tag) == ["vision-enc"]' <<<"$_enc_all_arr" >/dev/null || { echo 'FAIL: ALL without plain xhttp must yield exactly vision-enc even with both ENC ports set'; failures=$((failures + 1)); }
    # ENC link round-trip: the combo builder emits the client
    # descriptor (urlencoded) on the ENC port with the enc fragment.
    ABOX_ENV="$tmp/enc.env"
    XRAY_SLOT_CFG="$tmp/xray/config-enc.json"
    printf "UUID='%s'\nPUBLIC_KEY='QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU'\nSHORT_ID='abcd1234'\nVLESS_SNI='www.microsoft.com'\nVISION_SNI='www.microsoft.com'\nXHTTP_SNI='www.microsoft.com'\nVLESS_ENC_PORT='41200'\nVLESS_ENC_XHTTP_PORT='41201'\nLINK_IP='203.0.113.10'\n" '11111111-1111-4111-8111-111111111111' > "$ABOX_ENV"
    printf 'decryption=%s\nencryption=%s\n' "$_enc_dec" "$_enc_enc" > "$VLESS_ENC_PAIR_FILE"
    local _enc_link=''
    _enc_link=$(users_link_combo xray vision-enc main '11111111-1111-4111-8111-111111111111' '' vless 1 2>/dev/null) || { echo 'FAIL: users_link_combo vision-enc must emit a link'; failures=$((failures + 1)); }
    [[ "$_enc_link" == *'encryption=mlkem768x25519plus.native.0rtt.QUJDREVGR0hJSg'* ]] || { echo 'FAIL: vision-enc link must carry the client encryption descriptor'; failures=$((failures + 1)); }
    [[ "$_enc_link" == *':41200?encryption='* ]] || { echo 'FAIL: vision-enc link must use the ENC port'; failures=$((failures + 1)); }
    [[ "$_enc_link" == *'flow=xtls-rprx-vision'* && "$_enc_link" == *'#vision-enc-main' ]] || { echo 'FAIL: vision-enc link must keep the Vision flow and enc fragment'; failures=$((failures + 1)); }
    [[ "$_enc_link" == *'@203.0.113.10:41200?'* ]] || { echo 'FAIL: vision-enc link must use the fixture LINK_IP, not a live public-IP lookup'; failures=$((failures + 1)); }
    _enc_link=$(users_link_combo xray xhttp-enc main '11111111-1111-4111-8111-111111111111' '' vless 1 2>/dev/null) || { echo 'FAIL: users_link_combo xhttp-enc must emit a link'; failures=$((failures + 1)); }
    [[ "$_enc_link" == *'encryption=mlkem768x25519plus.native.0rtt.QUJDREVGR0hJSg'* && "$_enc_link" == *'mode=stream-one'* && "$_enc_link" == *'#xhttp-enc-main' ]] || { echo 'FAIL: xhttp-enc link must carry the client descriptor with stream-one and the enc fragment'; failures=$((failures + 1)); }
    # P22 (xhttp-enc only): live port wins over the env value; with
    # neither level holding a valid port the xhttp-enc link is skipped
    # while the other links stay. Vision-enc is covered by the mirror
    # block below (B variant leg).
    printf "UUID='%s'\nPUBLIC_KEY='QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU'\nSHORT_ID='abcd1234'\nVLESS_SNI='www.microsoft.com'\nVISION_SNI='www.microsoft.com'\nXHTTP_SNI='www.microsoft.com'\nVLESS_ENC_PORT='41200'\nVLESS_ENC_XHTTP_PORT='41299'\nLINK_IP='203.0.113.10'\n" '11111111-1111-4111-8111-111111111111' > "$tmp/enc-prio.env"
    ABOX_ENV="$tmp/enc-prio.env"
    _enc_link=$(users_link_combo xray xhttp-enc main '11111111-1111-4111-8111-111111111111' '' vless 1 2>/dev/null) || { echo 'FAIL: users_link_combo xhttp-enc must emit a link with a live port present'; failures=$((failures + 1)); }
    [[ "$_enc_link" == *'@203.0.113.10:41201?encryption='* ]] || { echo 'FAIL: xhttp-enc link must use the live port 41201, not the env port'; failures=$((failures + 1)); }
    [[ "$_enc_link" != *':41299?encryption='* ]] || { echo 'FAIL: xhttp-enc link must not fall back to the env port when a live port exists'; failures=$((failures + 1)); }
    jq 'del(.inbounds[] | select(.tag == "xhttp-enc"))' "$tmp/xray/config-enc.json" > "$tmp/xray/config-enc-no-xhttp.json" 2>/dev/null || { echo 'FAIL: fixture must build an ENC config without xhttp-enc'; failures=$((failures + 1)); }
    # The no-port env file carries no VLESS_ENC_XHTTP_PORT key at all:
    # a non-empty value there must be a canonical port (the env loader
    # rejects anything else and drops the whole file, LINK_IP included),
    # so "no valid env port" is expressed by absence, not by 0.
    printf "UUID='%s'\nPUBLIC_KEY='QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU'\nSHORT_ID='abcd1234'\nVLESS_SNI='www.microsoft.com'\nVISION_SNI='www.microsoft.com'\nXHTTP_SNI='www.microsoft.com'\nVLESS_ENC_PORT='41200'\nLINK_IP='203.0.113.10'\n" '11111111-1111-4111-8111-111111111111' > "$tmp/enc-noport.env"
    ABOX_ENV="$tmp/enc-noport.env"
    XRAY_SLOT_CFG="$tmp/xray/config-enc-no-xhttp.json"
    _enc_link=''
    if _enc_link=$(users_link_combo xray xhttp-enc main '11111111-1111-4111-8111-111111111111' '' vless 1 2>/dev/null); then
        echo 'FAIL: xhttp-enc link must be skipped when neither live nor env holds a valid port'; failures=$((failures + 1))
    fi
    [[ -z "$_enc_link" ]] || { echo 'FAIL: skipped xhttp-enc link must print nothing'; failures=$((failures + 1)); }
    # An invalid live port is skipped the same way, with no env value.
    jq '(.inbounds[] | select(.tag == "xhttp-enc") | .port) = 0' "$tmp/xray/config-enc.json" > "$tmp/xray/config-enc-badport.json" 2>/dev/null || { echo 'FAIL: fixture must build an ENC config with a bad xhttp-enc port'; failures=$((failures + 1)); }
    XRAY_SLOT_CFG="$tmp/xray/config-enc-badport.json"
    _enc_link=''
    if _enc_link=$(users_link_combo xray xhttp-enc main '11111111-1111-4111-8111-111111111111' '' vless 1 2>/dev/null); then
        echo 'FAIL: xhttp-enc link must be skipped when the live port is invalid and env holds no port'; failures=$((failures + 1))
    fi
    [[ -z "$_enc_link" ]] || { echo 'FAIL: skipped xhttp-enc link with a bad live port must print nothing'; failures=$((failures + 1)); }
    XRAY_SLOT_CFG="$tmp/xray/config-enc-no-xhttp.json"
    _enc_link=$(users_link_combo xray vision-enc main '11111111-1111-4111-8111-111111111111' '' vless 1 2>/dev/null) || { echo 'FAIL: vision-enc link must still be emitted when xhttp-enc is skipped'; failures=$((failures + 1)); }
    [[ "$_enc_link" == *'@203.0.113.10:41200?encryption='* ]] || { echo 'FAIL: vision-enc link must keep the live port 41200 when xhttp-enc is skipped'; failures=$((failures + 1)); }
    # P22 (vision-enc, B variant): mirror of the xhttp-enc skip cases
    # above -- live port wins over the env value; with neither level
    # holding a valid port the vision-enc link is skipped while the
    # other links stay.
    printf "UUID='%s'\nPUBLIC_KEY='QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU'\nSHORT_ID='abcd1234'\nVLESS_SNI='www.microsoft.com'\nVISION_SNI='www.microsoft.com'\nXHTTP_SNI='www.microsoft.com'\nVLESS_ENC_PORT='41299'\nVLESS_ENC_XHTTP_PORT='41201'\nLINK_IP='203.0.113.10'\n" '11111111-1111-4111-8111-111111111111' > "$tmp/enc-prio-vision.env"
    ABOX_ENV="$tmp/enc-prio-vision.env"
    XRAY_SLOT_CFG="$tmp/xray/config-enc.json"
    _enc_link=$(users_link_combo xray vision-enc main '11111111-1111-4111-8111-111111111111' '' vless 1 2>/dev/null) || { echo 'FAIL: users_link_combo vision-enc must emit a link with a live port present'; failures=$((failures + 1)); }
    [[ "$_enc_link" == *'@203.0.113.10:41200?encryption='* ]] || { echo 'FAIL: vision-enc link must use the live port 41200, not the env port'; failures=$((failures + 1)); }
    [[ "$_enc_link" != *':41299?encryption='* ]] || { echo 'FAIL: vision-enc link must not fall back to the env port when a live port exists'; failures=$((failures + 1)); }
    jq 'del(.inbounds[] | select(.tag == "vision-enc"))' "$tmp/xray/config-enc.json" > "$tmp/xray/config-enc-no-vision.json" 2>/dev/null || { echo 'FAIL: fixture must build an ENC config without vision-enc'; failures=$((failures + 1)); }
    # The no-port env file carries neither VLESS_ENC_PORT nor
    # VLESS_ENC_XHTTP_PORT: same absence-not-zero rule as above (the
    # env loader rejects a non-canonical value and drops the file).
    printf "UUID='%s'\nPUBLIC_KEY='QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU'\nSHORT_ID='abcd1234'\nVLESS_SNI='www.microsoft.com'\nVISION_SNI='www.microsoft.com'\nXHTTP_SNI='www.microsoft.com'\nLINK_IP='203.0.113.10'\n" '11111111-1111-4111-8111-111111111111' > "$tmp/enc-noport-vision.env"
    ABOX_ENV="$tmp/enc-noport-vision.env"
    XRAY_SLOT_CFG="$tmp/xray/config-enc-no-vision.json"
    _enc_link=''
    if _enc_link=$(users_link_combo xray vision-enc main '11111111-1111-4111-8111-111111111111' '' vless 1 2>/dev/null); then
        echo 'FAIL: vision-enc link must be skipped when neither live nor env holds a valid port'; failures=$((failures + 1))
    fi
    [[ -z "$_enc_link" ]] || { echo 'FAIL: skipped vision-enc link must print nothing'; failures=$((failures + 1)); }
    # An invalid live port is skipped the same way, with no env value.
    jq '(.inbounds[] | select(.tag == "vision-enc") | .port) = 0' "$tmp/xray/config-enc.json" > "$tmp/xray/config-enc-badport-vision.json" 2>/dev/null || { echo 'FAIL: fixture must build an ENC config with a bad vision-enc port'; failures=$((failures + 1)); }
    XRAY_SLOT_CFG="$tmp/xray/config-enc-badport-vision.json"
    _enc_link=''
    if _enc_link=$(users_link_combo xray vision-enc main '11111111-1111-4111-8111-111111111111' '' vless 1 2>/dev/null); then
        echo 'FAIL: vision-enc link must be skipped when the live port is invalid and env holds no port'; failures=$((failures + 1))
    fi
    [[ -z "$_enc_link" ]] || { echo 'FAIL: skipped vision-enc link with a bad live port must print nothing'; failures=$((failures + 1)); }
    # The other link stays: with vision-enc gone, xhttp-enc still emits
    # on its live port.
    XRAY_SLOT_CFG="$tmp/xray/config-enc-no-vision.json"
    _enc_link=$(users_link_combo xray xhttp-enc main '11111111-1111-4111-8111-111111111111' '' vless 1 2>/dev/null) || { echo 'FAIL: xhttp-enc link must still be emitted when vision-enc is skipped'; failures=$((failures + 1)); }
    [[ "$_enc_link" == *'@203.0.113.10:41201?encryption='* ]] || { echo 'FAIL: xhttp-enc link must keep the live port 41201 when vision-enc is skipped'; failures=$((failures + 1)); }
    ABOX_ENV="$tmp/enc.env"
    XRAY_SLOT_CFG="$tmp/xray/config-enc.json"
    # D-leg: users_link must route vision-enc to the combo builder (the
    # dispatch gate used to list only vision|xhttp|ss|hy2, so the ENC
    # link was skipped at subscription export time).
    local _enc_users_old="${ABOX_USERS_DIR:-}" _enc_users_had=0
    [[ -n "${ABOX_USERS_DIR:-}" ]] && _enc_users_had=1
    ABOX_USERS_DIR="$tmp/enc-users"
    mkdir -p "$ABOX_USERS_DIR"
    printf '%s' '{"protocol":"vless","users":[{"name":"main","secret":"11111111-1111-4111-8111-111111111111","uuid":"11111111-1111-4111-8111-111111111111"}]}' > "$ABOX_USERS_DIR/xray__vision-enc.json"
    _enc_link=$(users_link xray vision-enc main 2>/dev/null) || { echo 'FAIL: users_link xray vision-enc must emit a link'; failures=$((failures + 1)); }
    [[ "$_enc_link" == *'encryption=mlkem768x25519plus.native.0rtt.QUJDREVGR0hJSg'* && "$_enc_link" == *':41200?encryption='* ]] || { echo 'FAIL: users_link vision-enc must route to the combo builder with the ENC descriptor and port'; failures=$((failures + 1)); }
    # D-leg follow-up (item2-followup A+D): the ENC note must not claim
    # two links when only Vision is enabled. The single-link note exists
    # in all six languages, carries no dual-link wording, and the
    # two-link note keeps its dual wording; the success lines split the
    # same way (singular = Vision-ENC only, dual = both ports).
    local _enc_note_lang='' _enc_note_single='' _enc_note_dual=''
    for _enc_note_lang in zh en ru fa zh-tw ja; do
        _enc_note_single=$(ABOX_LANG="$_enc_note_lang" tr_msg vless_enc_note_single 2>/dev/null)
        _enc_note_dual=$(ABOX_LANG="$_enc_note_lang" tr_msg vless_enc_note 2>/dev/null)
        [[ "$_enc_note_single" == *'26.11.9'* ]] || { echo "FAIL: vless_enc_note_single must be a real translation in $_enc_note_lang"; failures=$((failures + 1)); }
        case "$_enc_note_lang" in
            zh) [[ "$_enc_note_dual" == *'两个链接'* && "$_enc_note_single" != *'两个链接'* ]] ;;
            en) [[ "$_enc_note_dual" == *'two links'* && "$_enc_note_single" != *'two links'* ]] ;;
            ru) [[ "$_enc_note_dual" == *'две ссылки'* && "$_enc_note_single" != *'две ссылки'* ]] ;;
            fa) [[ "$_enc_note_dual" == *'دو لینک'* && "$_enc_note_single" != *'دو لینک'* ]] ;;
            zh-tw) [[ "$_enc_note_dual" == *'兩個連結'* && "$_enc_note_single" != *'兩個連結'* ]] ;;
            ja) [[ "$_enc_note_dual" == *'2 リンク'* && "$_enc_note_single" != *'2 リンク'* ]] ;;
        esac || { echo "FAIL: vless_enc_note dual/single wording must split in $_enc_note_lang"; failures=$((failures + 1)); }
    done
    local _enc_ok_single='' _enc_ok_dual=''
    _enc_ok_single=$(tprintf vless_enc_enabled 41200 2>/dev/null)
    _enc_ok_dual=$(tprintf vless_enc_enabled_with_xhttp 41200 41201 2>/dev/null)
    [[ "$_enc_ok_single" == *'Vision-ENC'* && "$_enc_ok_single" != *'XHTTP-ENC'* ]] || { echo 'FAIL: vless_enc_enabled (Vision-only) must not mention XHTTP-ENC'; failures=$((failures + 1)); }
    [[ "$_enc_ok_dual" == *'Vision-ENC'* && "$_enc_ok_dual" == *'XHTTP-ENC'* ]] || { echo 'FAIL: vless_enc_enabled_with_xhttp must mention both ENC ports'; failures=$((failures + 1)); }
    # R5-02: XHTTP-only enable mentions only the XHTTP-ENC port.
    local _enc_ok_xhttp_only=''
    _enc_ok_xhttp_only=$(tprintf vless_enc_enabled_xhttp_only 41201 2>/dev/null)
    [[ "$_enc_ok_xhttp_only" == *'XHTTP-ENC'* && "$_enc_ok_xhttp_only" != *'Vision-ENC'* ]] || { echo 'FAIL: vless_enc_enabled_xhttp_only must mention XHTTP-ENC only'; failures=$((failures + 1)); }
    # R5-02/R5-20: both new keys render in all six languages.
    local _enc_new_lang='' _enc_new_xonly='' _enc_new_unver='' _enc_new_rb='' _enc_new_nobak='' _enc_new_partial=''
    for _enc_new_lang in zh en ru fa zh-tw ja; do
        _enc_new_xonly=$(ABOX_LANG="$_enc_new_lang" tprintf vless_enc_enabled_xhttp_only 41201 2>/dev/null)
        _enc_new_unver=$(ABOX_LANG="$_enc_new_lang" tr_msg vless_enc_status_unverified 2>/dev/null)
        _enc_new_rb=$(ABOX_LANG="$_enc_new_lang" tprintf vless_enc_rollback_failed /tmp/A-Box-xray-enc-bak.TEST 2>/dev/null)
        _enc_new_nobak=$(ABOX_LANG="$_enc_new_lang" tprintf vless_enc_rollback_no_backup /tmp/A-Box-xray-enc-bak.TEST 2>/dev/null)
        _enc_new_partial=$(ABOX_LANG="$_enc_new_lang" tprintf vless_enc_rollback_partial 'port 41200 remains' 2>/dev/null)
        [[ -n "$_enc_new_xonly" && "$_enc_new_xonly" == *'XHTTP-ENC'* ]] || { echo "FAIL: vless_enc_enabled_xhttp_only must render in $_enc_new_lang"; failures=$((failures + 1)); }
        # ST-05: assert each language's OWN wording, not the English
        # phrase -- the English parenthetical is embedded in every
        # translation, so the old check also passed on an English
        # fallback (missing translation) and would fail a correct
        # translation that dropped the parenthesis.
        local _enc_unver_kw=''
        case "$_enc_new_lang" in
            zh) _enc_unver_kw='配置状态' ;;
            en) _enc_unver_kw='configured state only' ;;
            ru) _enc_unver_kw='настроенное состояние' ;;
            fa) _enc_unver_kw='وضعیت پیکربندی‌شده' ;;
            zh-tw) _enc_unver_kw='設定狀態' ;;
            ja) _enc_unver_kw='設定上の状態' ;;
        esac
        [[ -n "$_enc_new_unver" && "$_enc_new_unver" == *"$_enc_unver_kw"* ]] || { echo "FAIL: vless_enc_status_unverified must render in $_enc_new_lang"; failures=$((failures + 1)); }
        [[ -n "$_enc_new_rb" && "$_enc_new_rb" == *'/tmp/A-Box-xray-enc-bak.TEST'* ]] || { echo "FAIL: vless_enc_rollback_failed must render in $_enc_new_lang"; failures=$((failures + 1)); }
        [[ -n "$_enc_new_nobak" && "$_enc_new_nobak" == *'/tmp/A-Box-xray-enc-bak.TEST'* && "$_enc_new_nobak" != *'kept at'* ]] || { echo "FAIL: vless_enc_rollback_no_backup must render in $_enc_new_lang without claiming a copy was kept"; failures=$((failures + 1)); }
        [[ -n "$_enc_new_partial" && "$_enc_new_partial" == *'port 41200 remains'* ]] || { echo "FAIL: vless_enc_rollback_partial must render in $_enc_new_lang"; failures=$((failures + 1)); }
    done
    # ST-05 negative control: the zh rendering must differ from the en
    # one -- an English fallback (missing translation) would make them
    # identical, which the old English-phrase check could not catch.
    [[ "$(ABOX_LANG=zh tr_msg vless_enc_status_unverified 2>/dev/null)" != "$(ABOX_LANG=en tr_msg vless_enc_status_unverified 2>/dev/null)" ]] || { echo 'FAIL: vless_enc_status_unverified zh must differ from en (English fallback?)'; failures=$((failures + 1)); }
    # F-S1-02: the registry-failure diagnostics render in all six
    # languages; the enable path registers only the legs actually built
    # and restores only the tags it attempted; and the registry
    # snapshot/restore helpers round-trip exactly (pre-existing bytes
    # restored, attempt-created registry removed, 0640 mode kept,
    # sidecars restored, directory-at-path refused).
    local _enc_reg_lang='' _enc_reg_fail='' _enc_reg_bakfail=''
    for _enc_reg_lang in zh en ru fa zh-tw ja; do
        _enc_reg_fail=$(ABOX_LANG="$_enc_reg_lang" tprintf vless_enc_reg_fail vision-enc 2>/dev/null)
        [[ -n "$_enc_reg_fail" && "$_enc_reg_fail" == *'vision-enc'* ]] || { echo "FAIL: vless_enc_reg_fail must render in $_enc_reg_lang"; failures=$((failures + 1)); }
        _enc_reg_bakfail=$(ABOX_LANG="$_enc_reg_lang" tr_msg vless_enc_reg_backup_fail 2>/dev/null)
        [[ -n "$_enc_reg_bakfail" ]] || { echo "FAIL: vless_enc_reg_backup_fail must render in $_enc_reg_lang"; failures=$((failures + 1)); }
    done
    grep -Fq 'for _t in "${_reg_tags[@]}"; do' "$source_body_file" || { echo 'FAIL: vless_enc_enable must register only the legs actually built'; failures=$((failures + 1)); }
    grep -Fq 'for _t in vision-enc xhttp-enc; do' "$source_body_file" && { echo 'FAIL: unconditional two-leg registry loop must be gone'; failures=$((failures + 1)); }
    grep -Fq '_vless_enc_reg_restore "$_reg_bak_dir" "${_attempted_tags[@]}"' "$source_body_file" || { echo 'FAIL: loop-failure restore must cover only the tags actually attempted'; failures=$((failures + 1)); }
    local _enc_snap_dir="$tmp/enc-reg-snap"
    mkdir -p "$_enc_snap_dir" || { echo 'FAIL: F-S1-02 snapshot dir must be creatable'; failures=$((failures + 1)); }
    cp -a -- "$ABOX_USERS_DIR/xray__vision-enc.json" "$tmp/enc-reg-before.json" || { echo 'FAIL: F-S1-02 must snapshot the pre-attempt registry'; failures=$((failures + 1)); }
    chmod 640 -- "$ABOX_USERS_DIR/xray__vision-enc.json" || { echo 'FAIL: F-S1-02 fixture must set 0640 on the registry'; failures=$((failures + 1)); }
    printf '%s' '{"steps": ["vision-before"]}' > "$ABOX_USERS_DIR/xray__vision-enc.json.sync-pending"
    printf '%s' '{"steps": ["xhttp-orphan"]}' > "$ABOX_USERS_DIR/xray__xhttp-enc.json.sync-pending"
    _vless_enc_reg_snapshot "$_enc_snap_dir" vision-enc xhttp-enc || { echo 'FAIL: _vless_enc_reg_snapshot must snapshot the ENC registries'; failures=$((failures + 1)); }
    printf '%s' '{"core": "xray", "tag": "vision-enc", "protocol": "vless", "server_secret": "", "users": [{"name": "main", "secret": "22222222-2222-4222-8222-222222222222"}]}' > "$ABOX_USERS_DIR/xray__vision-enc.json"
    printf '%s' '{"steps": ["vision-mutated"]}' > "$ABOX_USERS_DIR/xray__vision-enc.json.sync-pending"
    printf '%s' '{"core": "xray", "tag": "xhttp-enc", "protocol": "vless", "server_secret": "", "users": []}' > "$ABOX_USERS_DIR/xray__xhttp-enc.json"
    _vless_enc_reg_restore "$_enc_snap_dir" vision-enc xhttp-enc || { echo 'FAIL: _vless_enc_reg_restore must restore the ENC registries'; failures=$((failures + 1)); }
    _vless_enc_reg_files_equal "$ABOX_USERS_DIR/xray__vision-enc.json" "$tmp/enc-reg-before.json" || { echo 'FAIL: F-S1-02 restore must return the registry to its pre-attempt bytes'; failures=$((failures + 1)); }
    [[ "$(stat -c %a "$ABOX_USERS_DIR/xray__vision-enc.json" 2>/dev/null)" == '640' ]] || { echo 'FAIL: F-S1-02 restore must keep the pre-existing 0640 mode'; failures=$((failures + 1)); }
    # F-S1-02 v7: fd-pinned verification accepts the restored registry.
    ( _vless_enc_reg_verify_fd "$_enc_snap_dir/vision-enc.json" "$ABOX_USERS_DIR/xray__vision-enc.json" ) || { echo 'FAIL: _vless_enc_reg_verify_fd must accept the restored registry'; failures=$((failures + 1)); }
    [[ "$(cat "$ABOX_USERS_DIR/xray__vision-enc.json.sync-pending" 2>/dev/null)" == '{"steps": ["vision-before"]}' ]] || { echo 'FAIL: F-S1-02 restore must return the sidecar to its pre-attempt bytes'; failures=$((failures + 1)); }
    [[ ! -e "$ABOX_USERS_DIR/xray__xhttp-enc.json" ]] || { echo 'FAIL: F-S1-02 restore must remove a registry created by the failed attempt'; failures=$((failures + 1)); }
    [[ "$(cat "$ABOX_USERS_DIR/xray__xhttp-enc.json.sync-pending" 2>/dev/null)" == '{"steps": ["xhttp-orphan"]}' ]] || { echo 'FAIL: F-S1-02 restore must keep a pre-existing orphan sidecar'; failures=$((failures + 1)); }
    local _enc_dir_users="$tmp/enc-users-dir"
    mkdir -p "$_enc_dir_users/xray__vision-enc.json" || { echo 'FAIL: F-S1-02 dir fixture must be creatable'; failures=$((failures + 1)); }
    ( ABOX_USERS_DIR="$_enc_dir_users" _vless_enc_reg_snapshot "$_enc_snap_dir" vision-enc ) && { echo 'FAIL: _vless_enc_reg_snapshot must refuse a directory at the registry pathname'; failures=$((failures + 1)); }
    local _enc_contra_dir="$tmp/enc-reg-contra"
    mkdir -p "$_enc_contra_dir" || { echo 'FAIL: F-S1-02 contra fixture must be creatable'; failures=$((failures + 1)); }
    cp -a -- "$ABOX_USERS_DIR/xray__vision-enc.json" "$_enc_contra_dir/vision-enc.json" || { echo 'FAIL: F-S1-02 contra fixture must copy the registry'; failures=$((failures + 1)); }
    : > "$_enc_contra_dir/vision-enc.absent" || { echo 'FAIL: F-S1-02 contra fixture must write the marker'; failures=$((failures + 1)); }
    printf '%s' '{"core": "xray", "tag": "vision-enc", "protocol": "vless", "server_secret": "", "users": [{"name": "main", "secret": "33333333-3333-4333-8333-333333333333"}]}' > "$ABOX_USERS_DIR/xray__vision-enc.json"
    # ST-06: the `before` copy must be taken AFTER overwriting live
    # with the contradictory content, and the assertion polarity is
    # "equal means untouched" -- the old copy was taken before the
    # overwrite with an inverted `&& FAIL`, so a restore that deleted
    # or rewrote live still passed.
    cp -a -- "$ABOX_USERS_DIR/xray__vision-enc.json" "$tmp/enc-reg-contra-before.json"
    ( _vless_enc_reg_restore "$_enc_contra_dir" vision-enc ) && { echo 'FAIL: _vless_enc_reg_restore must refuse contradictory snapshot records'; failures=$((failures + 1)); }
    _vless_enc_reg_files_equal "$ABOX_USERS_DIR/xray__vision-enc.json" "$tmp/enc-reg-contra-before.json" || { echo 'FAIL: contradictory-record restore must leave the live registry untouched'; failures=$((failures + 1)); }
    # F-S1-02 v5: absence proof trusts stat exit status + ENOENT only.
    ( _vless_enc_reg_absent "$ABOX_USERS_DIR/xray__vision-enc.json" ) && { echo 'FAIL: _vless_enc_reg_absent must report an existing registry as present'; failures=$((failures + 1)); }
    ( _vless_enc_reg_absent "$tmp/enc-reg-no-such.json" ) || { echo 'FAIL: _vless_enc_reg_absent must report a missing registry as absent'; failures=$((failures + 1)); }
    ( _vless_enc_reg_absent "$tmp/enc-reg-no-such-dir/x.json" ) || { echo 'FAIL: _vless_enc_reg_absent must report a registry under a missing dir as absent'; failures=$((failures + 1)); }
    # F-S1-02 v6: a trailing "/.." in the registry dir is refused.
    ( ABOX_USERS_DIR="$ABOX_USERS_DIR/child/.." _vless_enc_reg_snapshot "$_enc_snap_dir" vision-enc ) && { echo 'FAIL: _vless_enc_reg_snapshot must refuse a trailing /.. registry dir'; failures=$((failures + 1)); }
    cp -a -- "$tmp/enc-reg-before.json" "$ABOX_USERS_DIR/xray__vision-enc.json"
    rm -f -- "$ABOX_USERS_DIR/xray__vision-enc.json.sync-pending" "$ABOX_USERS_DIR/xray__xhttp-enc.json.sync-pending"
    chmod 600 -- "$ABOX_USERS_DIR/xray__vision-enc.json" 2>/dev/null || true
    # Vision-only live config builds exactly one ENC inbound.
    jq 'del(.inbounds[] | select(.tag == "xhttp"))' "$tmp/xray/config-enc.json" > "$tmp/xray/config-vision-only.json" 2>/dev/null || { echo 'FAIL: fixture must build a Vision-only config'; failures=$((failures + 1)); }
    local _enc_vision_only=''
    _enc_vision_only=$(VLESS_ENC_DECRYPTION="$_enc_dec" VLESS_ENC_PORT=41200 VLESS_ENC_XHTTP_PORT='' _vless_enc_build_inbounds "$tmp/xray/config-vision-only.json") || { echo 'FAIL: _vless_enc_build_inbounds must build from a Vision-only live config'; failures=$((failures + 1)); }
    [[ "$(printf '%s' "$_enc_vision_only" | jq -e 'length == 1' 2>/dev/null)" == 'true' ]] || { echo 'FAIL: Vision-only live config must build exactly one ENC inbound'; failures=$((failures + 1)); }
    printf '%s' "$_enc_vision_only" | jq -e '.[] | select(.tag == "vision-enc") | .port == 41200' >/dev/null 2>&1 || { echo 'FAIL: Vision-only build must be the vision-enc inbound on its own port'; failures=$((failures + 1)); }
    if (( _enc_users_had == 1 )); then ABOX_USERS_DIR="$_enc_users_old"; else unset ABOX_USERS_DIR; fi
    ABOX_ENV="$_enc_env_old"
    XRAY_SLOT_CFG="$_enc_cfg_old"
    VLESS_ENC_PAIR_FILE="$_enc_pair_old"
    # O6-03: behavioural coverage for the live subscription exporter
    # (users_export_all). The legacy lightweight subscription
    # exporter was deleted as dead code (zero callers); its grep
    # checks are gone too. Fixture registries + env + live config under $tmp
    # only; nothing touches /etc/ddr.
    local _o6_sub_old="${SUBSCRIBE_DIR:-}" _o6_sub_had=0
    [[ -n "${SUBSCRIBE_DIR:-}" ]] && _o6_sub_had=1
    local _o6_users_old="${ABOX_USERS_DIR:-}" _o6_users_had=0
    [[ -n "${ABOX_USERS_DIR:-}" ]] && _o6_users_had=1
    local _o6_env_old2="${ABOX_ENV:-}" _o6_cfg_old2="${XRAY_SLOT_CFG:-}"
    SUBSCRIBE_DIR="$tmp/o6-subscribe"
    ABOX_USERS_DIR="$tmp/o6-users"
    mkdir -p "$SUBSCRIBE_DIR" "$ABOX_USERS_DIR"
    ABOX_ENV="$tmp/o6.env"
    printf "UUID='%s'\nPUBLIC_KEY='QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU'\nSHORT_ID='abcd1234'\nVLESS_SNI='www.microsoft.com'\nVISION_SNI='www.microsoft.com'\nXHTTP_SNI='www.microsoft.com'\nVLESS_PORT='8443'\nLINK_IP='203.0.113.10'\n" '11111111-1111-4111-8111-111111111111' > "$ABOX_ENV"
    XRAY_SLOT_CFG="$tmp/o6-xray.json"
    ( VLESS_ENC=0 UUID=11111111-1111-4111-8111-111111111111 VLESS_SNI=www.microsoft.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com VLESS_PORT=8443 XHTTP_PORT=9443 SS_PORT=2053 HY2_BASE_PORT=443 HY2_UP=100 HY2_DOWN=1000 HY2_PASS=testpass HY2_OBFS=testobfs HY2_MASQ_URL=https://www.example.com/ PK=privatekey SHORT_ID=abcd1234 SS_PASS=testsspass ENABLE_KEEPALIVE=true build_xray_config VLESS_SS "$tmp/o6-xray.json" ) || { echo 'FAIL: O6-03 fixture must build a VLESS_SS live config'; failures=$((failures + 1)); }
    printf '%s' '{"core":"xray","tag":"vision","protocol":"vless","users":[{"name":"main","secret":"11111111-1111-4111-8111-111111111111","uuid":"11111111-1111-4111-8111-111111111111"},{"name":"guest","secret":"22222222-2222-4222-8222-222222222222","uuid":"22222222-2222-4222-8222-222222222222","disabled":true}]}' > "$ABOX_USERS_DIR/xray__vision.json"
    local _o6_n=''
    _o6_n=$(users_export_all 2>/dev/null) || { echo 'FAIL: O6-03 users_export_all must succeed with one enabled user'; failures=$((failures + 1)); }
    [[ "$_o6_n" == '1' ]] || { echo 'FAIL: O6-03 users_export_all must export exactly 1 link (disabled guest excluded)'; failures=$((failures + 1)); }
    [[ "$(wc -l < "$SUBSCRIBE_DIR/uri-list.txt" | tr -d ' ')" == '1' ]] || { echo 'FAIL: O6-03 uri-list.txt must hold exactly 1 link'; failures=$((failures + 1)); }
    grep -Fq '11111111-1111-4111-8111-111111111111' "$SUBSCRIBE_DIR/uri-list.txt" || { echo 'FAIL: O6-03 uri-list.txt must hold the enabled main link'; failures=$((failures + 1)); }
    ! grep -Fq '22222222-2222-4222-8222-222222222222' "$SUBSCRIBE_DIR/uri-list.txt" || { echo 'FAIL: O6-03 uri-list.txt must not hold the disabled guest link'; failures=$((failures + 1)); }
    grep -Fq 'vless://' "$SUBSCRIBE_DIR/uri-list.txt" || { echo 'FAIL: O6-03 uri-list.txt link must be a vless:// URI'; failures=$((failures + 1)); }
    [[ -s "$SUBSCRIBE_DIR/subscription.base64" ]] || { echo 'FAIL: O6-03 subscription.base64 must be written'; failures=$((failures + 1)); }
    # Partial success: a registry whose inbound is gone from the live
    # config (xhttp is not in VLESS_SS) is skipped, the good link stays.
    printf '%s' '{"core":"xray","tag":"xhttp","protocol":"vless","users":[{"name":"main","secret":"33333333-3333-4333-8333-333333333333","uuid":"33333333-3333-4333-8333-333333333333"}]}' > "$ABOX_USERS_DIR/xray__xhttp.json"
    # ST-07: plant a sentinel in the previous export's output first --
    # without it, a second export that returns 0 without rewriting
    # uri-list.txt still passes every content check on the stale file.
    printf '%s\n' 'STALE-EXPORT-SENTINEL' > "$SUBSCRIBE_DIR/uri-list.txt"
    _o6_n=$(users_export_all 2>/dev/null) || { echo 'FAIL: O6-03 users_export_all must still succeed when one user link fails'; failures=$((failures + 1)); }
    [[ "$_o6_n" == '1' ]] || { echo 'FAIL: O6-03 users_export_all must still export exactly 1 link with a dead xhttp registry present'; failures=$((failures + 1)); }
    grep -Fq 'STALE-EXPORT-SENTINEL' "$SUBSCRIBE_DIR/uri-list.txt" && { echo 'FAIL: O6-03 second export must rewrite uri-list.txt, not leave the previous content'; failures=$((failures + 1)); }
    # a20-N2 (audit-20261201): assert the file is readable BEFORE the
    # `! grep` absence check -- a missing/unreadable file makes grep
    # exit 2, which `!` turns into a pass, conflating "dead link
    # absent" with "file gone".
    [[ -r "$SUBSCRIBE_DIR/uri-list.txt" ]] || { echo 'FAIL: O6-03 uri-list.txt must be readable before asserting the dead-xhttp link is absent'; failures=$((failures + 1)); }
    ! grep -Fq '33333333-3333-4333-8333-333333333333' "$SUBSCRIBE_DIR/uri-list.txt" || { echo 'FAIL: O6-03 uri-list.txt must not hold the dead-xhttp link'; failures=$((failures + 1)); }
    # Zero links: stale files must be cleared, not left serving.
    printf '%s' '{"core":"xray","tag":"vision","protocol":"vless","users":[{"name":"guest","secret":"22222222-2222-4222-8222-222222222222","uuid":"22222222-2222-4222-8222-222222222222","disabled":true}]}' > "$ABOX_USERS_DIR/xray__vision.json"
    rm -f -- "$ABOX_USERS_DIR/xray__xhttp.json"
    printf '%s\n' 'STALE-LINK-SENTINEL' > "$SUBSCRIBE_DIR/uri-list.txt"
    printf '%s\n' 'STALE-B64-SENTINEL' > "$SUBSCRIBE_DIR/subscription.base64"
    _o6_n=$(users_export_all 2>/dev/null) || { echo 'FAIL: O6-03 users_export_all must succeed (0) when no links remain'; failures=$((failures + 1)); }
    [[ "$_o6_n" == '0' ]] || { echo 'FAIL: O6-03 users_export_all must report 0 with no enabled users'; failures=$((failures + 1)); }
    [[ ! -s "$SUBSCRIBE_DIR/uri-list.txt" ]] || { echo 'FAIL: O6-03 zero-link export must clear uri-list.txt'; failures=$((failures + 1)); }
    [[ ! -s "$SUBSCRIBE_DIR/subscription.base64" ]] || { echo 'FAIL: O6-03 zero-link export must clear subscription.base64'; failures=$((failures + 1)); }
    # ENC flag unknown vs explicitly off: a retained vision-enc
    # registry (no ENC inbound in the VLESS_SS fixture config) is
    # skipped silently only on an explicit VLESS_ENC='0'. A missing
    # key must attempt link generation and surface the skipped
    # warning -- _xrc_env_port_value cannot tell missing-key from
    # unreadable-file (both rc 1, empty), so neither may read as off.
    printf '%s' '{"core":"xray","tag":"vision-enc","protocol":"vless","users":[{"name":"main","secret":"44444444-4444-4444-8444-444444444444","uuid":"44444444-4444-4444-8444-444444444444"}]}' > "$ABOX_USERS_DIR/xray__vision-enc.json"
    printf '%s\n' "OTHER='1'" > "$tmp/o6-enc-missing.env"
    _o6_n=$( ( unset VLESS_ENC; ABOX_ENV="$tmp/o6-enc-missing.env"; users_export_all ) 2>"$tmp/o6-enc-err" ) || { echo 'FAIL: O6-03 users_export_all must succeed (0) with ENC flag unknown and a dead ENC registry'; failures=$((failures + 1)); }
    [[ "$_o6_n" == '0' ]] || { echo 'FAIL: O6-03 ENC-unknown export must report 0 when the ENC link cannot be built'; failures=$((failures + 1)); }
    grep -Fq 'Skipped user main (xray/vision-enc)' "$tmp/o6-enc-err" || { echo 'FAIL: O6-03 ENC flag missing/unreadable must attempt generation and warn skipped, not silently skip as off'; failures=$((failures + 1)); }
    printf '%s\n' "VLESS_ENC='0'" > "$tmp/o6-enc-off.env"
    _o6_n=$( ( unset VLESS_ENC; ABOX_ENV="$tmp/o6-enc-off.env"; users_export_all ) 2>"$tmp/o6-enc-err" ) || { echo 'FAIL: O6-03 users_export_all must succeed (0) with ENC explicitly off'; failures=$((failures + 1)); }
    [[ "$_o6_n" == '0' ]] || { echo 'FAIL: O6-03 ENC-off export must report 0 with only a retained ENC registry enabled'; failures=$((failures + 1)); }
    [[ -r "$tmp/o6-enc-err" ]] || { echo 'FAIL: O6-03 ENC-off stderr must be readable before asserting silence'; failures=$((failures + 1)); }
    ! grep -Fq 'vision-enc' "$tmp/o6-enc-err" || { echo 'FAIL: O6-03 ENC explicitly off must skip the retained ENC registry silently'; failures=$((failures + 1)); }
    rm -f -- "$ABOX_USERS_DIR/xray__vision-enc.json"
    if (( _o6_sub_had == 1 )); then SUBSCRIBE_DIR="$_o6_sub_old"; else unset SUBSCRIBE_DIR; fi
    if (( _o6_users_had == 1 )); then ABOX_USERS_DIR="$_o6_users_old"; else unset ABOX_USERS_DIR; fi
    ABOX_ENV="$_o6_env_old2"
    XRAY_SLOT_CFG="$_o6_cfg_old2"
    unset _o6_sub_old _o6_sub_had _o6_users_old _o6_users_had _o6_env_old2 _o6_cfg_old2 _o6_n
    assert_ok valid_github_download_url HyNetworks/hysteria https://github.com/HyNetworks/hysteria/releases/download/app/v2.13.0/hysteria-linux-amd64
    assert_bad valid_github_download_url HyNetworks/hysteria https://example.com/HyNetworks/hysteria/releases/download/app/v2.12.2/hysteria-linux-amd64
    printf '%s\n' 'sentinel' > "$tmp/sing-box/sentinel.txt"
    ln -s "$tmp/sing-box/sentinel.txt" "$tmp/sing-box/config.json.tmp.$$"
    ( build_singbox_config ALL "$tmp/sing-box/config.json" ) || { echo 'FAIL: build_singbox_config ALL'; failures=$((failures + 1)); }
    [[ "$(cat "$tmp/sing-box/sentinel.txt" 2>/dev/null)" == 'sentinel' ]] || { echo 'FAIL: sing-box config generation followed a predictable temp-file symlink'; failures=$((failures + 1)); }
    [[ -L "$tmp/sing-box/config.json.tmp.$$" ]] || { echo 'FAIL: sing-box config generation touched the predictable temp symlink'; failures=$((failures + 1)); }
    rm -f "$tmp/sing-box/config.json.tmp.$$"
    jq empty "$tmp/sing-box/config.json" >/dev/null 2>&1 || { echo 'FAIL: build_singbox_config JSON'; failures=$((failures + 1)); }
    [[ "$(stat -c %a "$tmp/sing-box/config.json" 2>/dev/null)" == '600' ]] || { echo 'FAIL: sing-box config permissions must be 0600'; failures=$((failures + 1)); }
    jq -e '.inbounds[] | select(.type=="shadowsocks" and .listen_port==2053 and (.network|not))' "$tmp/sing-box/config.json" >/dev/null 2>&1 || { echo 'FAIL: sing-box SS-2022 default network with explicit SS_PORT=2053'; failures=$((failures + 1)); }
    jq -e 'all(.inbounds[]; .type != "xhttp")' "$tmp/sing-box/config.json" >/dev/null 2>&1 || { echo 'FAIL: sing-box ALL must not include XHTTP'; failures=$((failures + 1)); }
    # MENU-PORT (fix-menu-port-20261128, leg 0): functional default-port
    # check. With VLESS/XHTTP/SS ports unset, the builders must fall back
    # to the new defaults (Vision 443, XHTTP 2053, SS 8443) and Xray ALL
    # must not include an xhttp inbound (menu 5 is a 3-in-1).
    ( unset VLESS_PORT XHTTP_PORT SS_PORT HY2_BASE_PORT
      UUID=00000000-0000-4000-8000-000000000000 VLESS_SNI=www.example.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com HY2_UP=100 HY2_DOWN=1000 HY2_PASS=testpass HY2_OBFS=testobfs HY2_MASQ_URL=https://www.example.com/ PK=privatekey SHORT_ID=abcd1234 SS_PASS=testsspass ENABLE_KEEPALIVE=true build_xray_config ALL "$tmp/menu-port-xray.json" ) || { echo 'FAIL: MENU-PORT build_xray_config ALL with unset ports'; failures=$((failures + 1)); }
    jq -e '[.inbounds[] | select(.tag=="xhttp")] | length == 0' "$tmp/menu-port-xray.json" >/dev/null 2>&1 || { echo 'FAIL: MENU-PORT Xray ALL must not include an xhttp inbound'; failures=$((failures + 1)); }
    jq -e '.inbounds[] | select(.protocol=="shadowsocks" and .port==8443 and .settings.network=="tcp,udp")' "$tmp/menu-port-xray.json" >/dev/null 2>&1 || { echo 'FAIL: MENU-PORT Xray SS-2022 default port must be 8443'; failures=$((failures + 1)); }
    jq -e '.inbounds[] | select(.protocol=="vless" and .port==443 and .streamSettings.network=="tcp")' "$tmp/menu-port-xray.json" >/dev/null 2>&1 || { echo 'FAIL: MENU-PORT Xray Vision default port must stay 443'; failures=$((failures + 1)); }
    ( unset VLESS_PORT SS_PORT HY2_BASE_PORT
      UUID=00000000-0000-4000-8000-000000000000 VLESS_SNI=www.example.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com HY2_UP=100 HY2_DOWN=1000 HY2_PASS=testpass HY2_OBFS=testobfs HY2_MASQ_URL=https://www.example.com/ PK=privatekey SHORT_ID=abcd1234 SS_PASS=testsspass ENABLE_KEEPALIVE=true build_singbox_config ALL "$tmp/menu-port-sb.json" ) || { echo 'FAIL: MENU-PORT build_singbox_config ALL with unset ports'; failures=$((failures + 1)); }
    jq -e '.inbounds[] | select(.type=="shadowsocks" and .listen_port==8443)' "$tmp/menu-port-sb.json" >/dev/null 2>&1 || { echo 'FAIL: MENU-PORT sing-box SS-2022 default port must be 8443'; failures=$((failures + 1)); }
    # P22: plain-port defaults with no live values and no env ports.
    # Plain XHTTP takes the menu 18 path (independent XHTTP mode, not
    # ALL); SS 8443 is already pinned by the two ALL builds above.
    ( unset VLESS_PORT XHTTP_PORT SS_PORT HY2_BASE_PORT
      UUID=00000000-0000-4000-8000-000000000000 VLESS_SNI=www.example.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com HY2_UP=100 HY2_DOWN=1000 HY2_PASS=testpass HY2_OBFS=testobfs HY2_MASQ_URL=https://www.example.com/ PK=privatekey SHORT_ID=abcd1234 SS_PASS=testsspass ENABLE_KEEPALIVE=true build_xray_config XHTTP "$tmp/menu-port-xhttp.json" ) || { echo 'FAIL: MENU-PORT build_xray_config XHTTP with unset ports'; failures=$((failures + 1)); }
    jq -e '.inbounds[] | select(.tag=="xhttp" and .port==2053 and .streamSettings.network=="xhttp")' "$tmp/menu-port-xhttp.json" >/dev/null 2>&1 || { echo 'FAIL: MENU-PORT plain XHTTP default port must be 2053 via the menu 18 path'; failures=$((failures + 1)); }
    # MENU-PORT Q1 baseline pin (fix-menu-port-20261128, leg 0): xray
    # VLESS_SS must build exactly Vision + SS2022 — no XHTTP inbound.
    # Explicit ports here (not defaults) so the pin tests composition
    # only; the baseline leg proves the same composition end-to-end on
    # a real machine (deploy -> dual-link live connect -> firewall ->
    # uninstall) before menu 2 is rewired to it.
    ( VLESS_ENC=0 UUID=00000000-0000-4000-8000-000000000000 VLESS_SNI=www.example.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com VLESS_PORT=8443 XHTTP_PORT=9443 SS_PORT=2053 HY2_BASE_PORT=443 HY2_UP=100 HY2_DOWN=1000 HY2_PASS=testpass HY2_OBFS=testobfs HY2_MASQ_URL=https://www.example.com/ PK=privatekey SHORT_ID=abcd1234 SS_PASS=testsspass ENABLE_KEEPALIVE=true build_xray_config VLESS_SS "$tmp/menu-port-vless-ss.json" ) || { echo 'FAIL: MENU-PORT build_xray_config VLESS_SS'; failures=$((failures + 1)); }
    jq -e '[.inbounds[] | select(.tag != "api") | .tag] | sort == ["ss","vision"]' "$tmp/menu-port-vless-ss.json" >/dev/null 2>&1 || { echo 'FAIL: MENU-PORT xray VLESS_SS inbounds must be exactly vision + ss'; failures=$((failures + 1)); }
    jq -e '.inbounds[] | select(.protocol=="vless" and .port==8443 and .streamSettings.network=="tcp")' "$tmp/menu-port-vless-ss.json" >/dev/null 2>&1 || { echo 'FAIL: MENU-PORT xray VLESS_SS Vision leg'; failures=$((failures + 1)); }
    jq -e '.inbounds[] | select(.protocol=="shadowsocks" and .port==2053 and .settings.network=="tcp,udp")' "$tmp/menu-port-vless-ss.json" >/dev/null 2>&1 || { echo 'FAIL: MENU-PORT xray VLESS_SS SS-2022 leg'; failures=$((failures + 1)); }
    # D-leg ENC switch control (Q3 B): same valid descriptor and ports,
    # only VLESS_ENC toggles 0/1. Off must stay exactly vision + ss;
    # on must add exactly vision-enc on its own port.
    ( VLESS_ENC=0 VLESS_ENC_DECRYPTION="$_enc_dec" VLESS_ENC_PORT=41200 VLESS_ENC_XHTTP_PORT=41201 UUID=00000000-0000-4000-8000-000000000000 VLESS_SNI=www.example.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com VLESS_PORT=8443 XHTTP_PORT=9443 SS_PORT=2053 HY2_BASE_PORT=443 HY2_UP=100 HY2_DOWN=1000 HY2_PASS=testpass HY2_OBFS=testobfs HY2_MASQ_URL=https://www.example.com/ PK=privatekey SHORT_ID=abcd1234 SS_PASS=testsspass ENABLE_KEEPALIVE=true build_xray_config VLESS_SS "$tmp/menu-port-vless-ss-enc0.json" ) || { echo 'FAIL: MENU-PORT build_xray_config VLESS_SS with VLESS_ENC=0'; failures=$((failures + 1)); }
    jq -e '[.inbounds[] | select(.tag != "api") | .tag] | sort == ["ss","vision"]' "$tmp/menu-port-vless-ss-enc0.json" >/dev/null 2>&1 || { echo 'FAIL: MENU-PORT xray VLESS_SS with VLESS_ENC=0 must be exactly vision + ss'; failures=$((failures + 1)); }
    ( VLESS_ENC=1 VLESS_ENC_DECRYPTION="$_enc_dec" VLESS_ENC_PORT=41200 VLESS_ENC_XHTTP_PORT=41201 UUID=00000000-0000-4000-8000-000000000000 VLESS_SNI=www.example.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com VLESS_PORT=8443 XHTTP_PORT=9443 SS_PORT=2053 HY2_BASE_PORT=443 HY2_UP=100 HY2_DOWN=1000 HY2_PASS=testpass HY2_OBFS=testobfs HY2_MASQ_URL=https://www.example.com/ PK=privatekey SHORT_ID=abcd1234 SS_PASS=testsspass ENABLE_KEEPALIVE=true build_xray_config VLESS_SS "$tmp/menu-port-vless-ss-enc1.json" ) || { echo 'FAIL: MENU-PORT build_xray_config VLESS_SS with VLESS_ENC=1'; failures=$((failures + 1)); }
    jq -e '[.inbounds[] | select(.tag != "api") | .tag] | sort == ["ss","vision","vision-enc"]' "$tmp/menu-port-vless-ss-enc1.json" >/dev/null 2>&1 || { echo 'FAIL: MENU-PORT xray VLESS_SS with VLESS_ENC=1 must be exactly vision + ss + vision-enc'; failures=$((failures + 1)); }
    jq -e '.inbounds[] | select(.tag == "vision-enc") | .port == 41200 and .settings.decryption == "mlkem768x25519plus.native.600s.QUJDREVGR0hJSg"' "$tmp/menu-port-vless-ss-enc1.json" >/dev/null 2>&1 || { echo 'FAIL: MENU-PORT xray VLESS_SS with VLESS_ENC=1 vision-enc must carry the pair decryption on 41200'; failures=$((failures + 1)); }
    ( UUID=00000000-0000-4000-8000-000000000000 VLESS_SNI=www.example.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com VLESS_PORT=8443 XHTTP_PORT=9443 SS_PORT=2053 HY2_BASE_PORT=443 HY2_UP=100 HY2_DOWN=1000 HY2_PASS=testpass HY2_OBFS=testobfs HY2_MASQ_URL=https://www.example.com/ PK=privatekey SHORT_ID=abcd1234 SS_PASS=testsspass ENABLE_KEEPALIVE=true build_singbox_config VLESS_SS "$tmp/menu-port-vless-ss-sb.json" ) || { echo 'FAIL: MENU-PORT build_singbox_config VLESS_SS'; failures=$((failures + 1)); }
    jq -e '[.inbounds[].tag] | sort == ["ss","vision"]' "$tmp/menu-port-vless-ss-sb.json" >/dev/null 2>&1 || { echo 'FAIL: MENU-PORT sing-box VLESS_SS inbounds must be exactly vision + ss'; failures=$((failures + 1)); }
    jq -e '(.route.rules[] | select(.action=="sniff")) and (.route.rules[] | select(.protocol=="bittorrent" and .action=="reject"))' "$tmp/sing-box/config.json" >/dev/null 2>&1 || { echo 'FAIL: sing-box sniff/reject route action'; failures=$((failures + 1)); }
    jq -e '.route.rules[0].action=="sniff" and .route.rules[0].network==["tcp"]' "$tmp/sing-box/config.json" >/dev/null 2>&1 || { echo 'FAIL: sing-box sniff must remain TCP-only to avoid HY2 UDP sniff coupling'; failures=$((failures + 1)); }
    jq -e 'all(.outbounds[]; .type != "block")' "$tmp/sing-box/config.json" >/dev/null 2>&1 || { echo 'FAIL: sing-box legacy block outbound remains'; failures=$((failures + 1)); }
    fi
    # MENU-PORT (fix-menu-port-20261128, leg 0): menu layout + stock
    # defaults. Menu 2 = VLESS+SS2022, menu 5 = Xray 3-in-1 without XHTTP,
    # menu 18 gains an XHTTP direct entry; defaults SS 8443 / XHTTP 2053.
    # Placed BEFORE the mid-run early-exit checkpoint below: a failure
    # here must be reported together with the functional failures above,
    # not swallowed by an early return.
    # Anti-self-match: menu/DEF checks read sed ranges (this block lives
    # in run_self_tests, outside those ranges); port-fallback needles
    # are built from variables so the literal never appears in this block.
    _mp_menu=$(sed -n '/^main_loop() {$/,/^clear() {$/p' "$0")
    _mp_opm=$(sed -n '/^other_protocols_menu() {$/,/^_acheck_file_valid() {/p' "$0")
    _mp_setup=$(sed -n '/^pre_install_setup() {$/,/^json_sockopt_xray() {/p' "$0")
    _mp_dx=$(sed -n '/^deploy_xray() {$/,/^deploy_singbox() {/p' "$0")
    _mp_new_xhttp='2053'; _mp_new_ss='8443'; _mp_old_xhttp='8443'; _mp_old_ss='2053'
    grep -Fq '2) deploy_xray VLESS_SS' <<< "$_mp_menu" || { echo 'FAIL: MENU-PORT menu 2 must dispatch deploy_xray VLESS_SS'; failures=$((failures + 1)); }
    grep -Eq '\$\{CYAN\}2\.\$\{NC\} +VLESS \+ SS-2022' <<< "$_mp_menu" || { echo 'FAIL: MENU-PORT menu 2 Xray label must be VLESS + SS-2022'; failures=$((failures + 1)); }
    # O6-01: the manual (menu 13, show_usage) item 2 must describe
    # what key 2 does: Xray VLESS + SS-2022, not XHTTP (XHTTP lives
    # under menu 18). All six language branches must agree.
    _o6_usage2=$(sed -n '/^show_usage() {/,/^}/p' "$0" | grep -E '^2  ' || true)
    [[ "$(printf '%s\n' "$_o6_usage2" | wc -l | tr -d ' ')" == '6' ]] || { echo 'FAIL: O6-01 show_usage item 2 must appear once per language (6)'; failures=$((failures + 1)); }
    [[ "$(printf '%s\n' "$_o6_usage2" | sort -u)" == '2  Xray VLESS + Shadowsocks-2022' ]] || { echo 'FAIL: O6-01 show_usage item 2 must read "Xray VLESS + Shadowsocks-2022" in all languages'; failures=$((failures + 1)); }
    ! grep -q 'XHTTP' <<< "$_o6_usage2" || { echo 'FAIL: O6-01 show_usage item 2 must not mention XHTTP'; failures=$((failures + 1)); }
    unset _o6_usage2
    # O6-04: the main menu must display the r/R one-click Reality
    # entry once per language branch (dispatch + manual already had
    # it; the display did not).
    [[ "$(grep -c 'r/R\.' <<< "$_mp_menu")" == '6' ]] || { echo 'FAIL: O6-04 main menu must display the r/R one-click Reality entry in all 6 language branches'; failures=$((failures + 1)); }
    grep -Fq 'r/R.${NC}  One-click Reality' <<< "$_mp_menu" || { echo 'FAIL: O6-04 main menu en branch must show the r/R One-click Reality entry'; failures=$((failures + 1)); }
    grep -Eq '\$\{CYAN\}5\.\$\{NC\} +全协议三合一 \(Xray\+Hy2\)' <<< "$_mp_menu" || { echo 'FAIL: MENU-PORT menu 5 zh label must be 全协议三合一 (Xray+Hy2)'; failures=$((failures + 1)); }
    grep -Eq 'All protocols: 3-in-1 \(Xray\+Hy2\)' <<< "$_mp_menu" || { echo 'FAIL: MENU-PORT menu 5 en label must be All protocols: 3-in-1 (Xray+Hy2)'; failures=$((failures + 1)); }
    ! grep -q 'VLESS-XHTTP-Reality' <<< "$_mp_menu" || { echo 'FAIL: MENU-PORT main menu must not list VLESS-XHTTP-Reality in rows 1-10'; failures=$((failures + 1)); }
    ! grep -q '四合一' <<< "$_mp_menu" || { echo 'FAIL: MENU-PORT main menu must not list 四合一 in rows 1-10'; failures=$((failures + 1)); }
    ! grep -q '4-in-1' <<< "$_mp_menu" || { echo 'FAIL: MENU-PORT main menu must not list 4-in-1 in rows 1-10'; failures=$((failures + 1)); }
    grep -Fq 'deploy_xray XHTTP' <<< "$_mp_opm" || { echo 'FAIL: MENU-PORT menu 18 must dispatch deploy_xray XHTTP'; failures=$((failures + 1)); }
    grep -Fq 'DEF_X_PORT=2053' <<< "$_mp_setup" || { echo 'FAIL: MENU-PORT DEF_X_PORT must be 2053'; failures=$((failures + 1)); }
    grep -Fq 'DEF_S_PORT=8443' <<< "$_mp_setup" || { echo 'FAIL: MENU-PORT DEF_S_PORT must be 8443'; failures=$((failures + 1)); }
    ! grep -Fq -- "\${XHTTP_PORT:-${_mp_old_xhttp}}" "$0" || { echo 'FAIL: MENU-PORT stale XHTTP fallback must not remain'; failures=$((failures + 1)); }
    ! grep -q "SS_PORT:-${_mp_old_ss}" "$0" || { echo 'FAIL: MENU-PORT stale SS fallback must not remain'; failures=$((failures + 1)); }
    # D-6 (fix-menu-port-20261128): the fallback counts grew by one site
    # each -- _rebuild_load_live_port_defaults prints the effective
    # default in its explicit fallback warning (XHTTP 2053 / SS 8443
    # when neither live nor .env supplies the port) -- plus two more
    # XHTTP sites from the deploy-commit SNI saves (deploy_xray and
    # deploy_singbox each save the XHTTP SNI with the new default
    # after a successful deploy). Any further change to the count
    # still means a fallback site was added or removed. The count
    # keeps the historical substring form on purpose: the _rebuild
    # site spells its fallback as ABOX_REBUILD_XHTTP_PORT, so a full
    # ${XHTTP_PORT:-...} needle would count 5, not 6. The guard
    # against a future ENC fallback on the same number is the 4c
    # stale check above, which does match the full variable form.
    [[ "$(grep -c "XHTTP_PORT:-${_mp_new_xhttp}" "$0")" == 6 ]] || { echo 'FAIL: MENU-PORT expected 6 XHTTP fallback sites'; failures=$((failures + 1)); }
    [[ "$(grep -c "SS_PORT:-${_mp_new_ss}" "$0")" == 5 ]] || { echo 'FAIL: MENU-PORT expected 5 SS fallback sites'; failures=$((failures + 1)); }
    # MENU-PORT Q1 baseline pin: deploy_xray installs Hy2 only for MODE
    # ALL (08:4491-4492), so a VLESS_SS deploy never deploys Hy2.
    # PIPEFAIL-SIGPIPE (fix-menu-port-20261128-fix1): never pipe a producer
    # into `grep -q` here -- install.sh runs under `set -o pipefail`, and
    # grep -q exits on the first match, so BusyBox grep dies 141/SIGPIPE
    # writing the trailing line (Alpine 3.18/3.19 SELF_TEST_FAILED=1).
    # Capture first, then test the variable; `|| true` keeps the capture
    # at rc 0 when the pattern is absent, so the [[ ]] test below is the
    # sole verdict (an empty capture fails it, exactly as before).
    _mp_hy2_gate=$(grep -B1 -F 'deploy_official_hy2 SILENT' <<< "$_mp_dx" || true)
    [[ "$_mp_hy2_gate" == *ALL* ]] || { echo 'FAIL: MENU-PORT Hy2 install in deploy_xray must be ALL-gated'; failures=$((failures + 1)); }
    # Parent-directory traversal regression for the dedicated runtime user.
    # R15C17-01: local init so an inherited environment value can never
    # reach the cleanup below (which previously deleted it).
    local runtime_traverse=''
    if (( EUID == 0 )) && id nobody >/dev/null 2>&1 && getent group nogroup >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
        runtime_traverse=$(mktemp -d /tmp/A-Box-runtime-traverse.XXXXXX) || { echo 'FAIL: runtime traversal regression temp creation'; failures=$((failures + 1)); }
        # U134: never operate on an empty or non-/tmp path; mktemp failure
        # above must skip this block, not degrade to root paths. The body
        # keeps its indentation; the guard's fi closes just before the
        # outer fi below.
        if [[ -n "${runtime_traverse:-}" && "$runtime_traverse" == /tmp/* && -d "$runtime_traverse" ]]; then
        chmod 755 "$runtime_traverse"
        mkdir -p "$runtime_traverse/sing-box" "$runtime_traverse/hysteria"
        printf '%s\n' runtime-readable > "$runtime_traverse/sing-box/config.json"
        printf '%s\n' runtime-readable > "$runtime_traverse/hysteria/config.yaml"
        chown root:root "$runtime_traverse/sing-box" "$runtime_traverse/hysteria"
        chmod 700 "$runtime_traverse/sing-box" "$runtime_traverse/hysteria"
        chown root:nogroup "$runtime_traverse/sing-box/config.json" "$runtime_traverse/hysteria/config.yaml"
        chmod 640 "$runtime_traverse/sing-box/config.json" "$runtime_traverse/hysteria/config.yaml"
        runuser -u nobody -- cat "$runtime_traverse/sing-box/config.json" >/dev/null 2>&1 && { echo 'FAIL: 0700 sing-box parent directory was readable by runtime user'; failures=$((failures + 1)); }
        runuser -u nobody -- cat "$runtime_traverse/hysteria/config.yaml" >/dev/null 2>&1 && { echo 'FAIL: 0700 Hysteria parent directory was readable by runtime user'; failures=$((failures + 1)); }
        chown root:nogroup "$runtime_traverse/sing-box" "$runtime_traverse/hysteria"
        chmod 750 "$runtime_traverse/sing-box" "$runtime_traverse/hysteria"
        runuser -u nobody -- cat "$runtime_traverse/sing-box/config.json" >/dev/null 2>&1 || { echo 'FAIL: 0750 sing-box parent directory blocked runtime user'; failures=$((failures + 1)); }
        runuser -u nobody -- cat "$runtime_traverse/hysteria/config.yaml" >/dev/null 2>&1 || { echo 'FAIL: 0750 Hysteria parent directory blocked runtime user'; failures=$((failures + 1)); }
        fi
    fi
    [[ -n "$runtime_traverse" && "$runtime_traverse" == /tmp/A-Box-runtime-traverse.* && -d "$runtime_traverse" ]] && rm -rf -- "$runtime_traverse"
    unset runtime_traverse

    if (( EUID == 0 )); then
        # S9 (R65 follow-up): the ML-KEM warning check is static (it only
        # greps the source), so it stays outside the python3 gate below
        # and still runs when python3 is missing.
        grep -Fq '较新的 REALITY ML-KEM ClientHello 门槛' "$source_body_file" || { echo 'FAIL: Xray ML-KEM compatibility warning missing'; failures=$((failures + 1)); }
        # Gate the whole Clash YAML generation segment on python3:
        # write_clash_yaml / write_mihomo_user_yaml need it internally
        # (realpath), so without it every generation would count as a
        # failure instead of a skip. R65-01 only gated the three bare
        # `python3 -I` calls; the generation calls themselves were not.
        if ! selftest_has python3; then
            selftest_note 'Clash YAML generation tests skipped (python3 missing)'
        else
        local clash_dir="$tmp/abox"
        mkdir -m 700 "$clash_dir" || { echo 'FAIL: self-test A-Box temp directory'; failures=$((failures + 1)); }
        ensure_abox_dir_owned "$clash_dir" || { echo 'FAIL: self-test A-Box temp ownership setup'; failures=$((failures + 1)); }
        # SELFTEST-ISOLATION (leftover 20261126): the emitters below
        # merge live state by design (H-24: never silently drop
        # multi-user UUIDs). On a host with a live deployment that
        # live state leaks into the fixtures and breaks the count
        # assertions (a live users.d UUID adds Vision+XHTTP nodes, so
        # the ML-KEM flag counts read 4 instead of 2). Point every
        # live-read at an empty/nonexistent temp path for this block:
        #   ABOX_USERS_DIR  -> empty temp dir (list_usersd_uuids,
        #                      users_reg_file, ss/hy2 effective passwords)
        #   XRAY_SLOT_CFG   -> fixture live config below with exact
        #                      vision/xhttp/ss inbounds (plain XHTTP is
        #                      emitted only for a live exact xhttp
        #                      inbound, so MODE=ALL here exercises the
        #                      historical 4-in-1 consumer path)
        #   ABOX_HY2_CONFIG -> nonexistent temp path (hy2_effective_password
        #                      fails open to $HY2_PASS; _hy2_node_publishable
        #                      sees nothing readable and fails open)
        #   ABOX_SB_CFG     -> nonexistent temp path (_singbox_hy2_inbound_state
        #                      / _hy2_node_publishable fail open; the
        #                      standalone calls below override it with
        #                      their own fixture paths)
        #   ABOX_XRAY_CFG   -> nonexistent temp path (write_clash_yaml
        #                      merges standalone Xray inbounds via
        #                      write_clash_standalone_yaml; a live
        #                      trojan/socks5-landing inbound otherwise
        #                      leaks into the hop/escaping fixtures)
        # Plain assignments: the emitters run in this shell, so dynamic
        # scope carries them; restored at the end of this block.
        # Product emitters untouched.
        local clash_users_dir="$tmp/abox-users.d"
        mkdir -m 700 "$clash_users_dir" || { echo 'FAIL: self-test users.d isolation directory'; failures=$((failures + 1)); }
        local _st_old_users_dir="${ABOX_USERS_DIR:-}" _st_old_slot_cfg="${XRAY_SLOT_CFG:-}" _st_old_hy2_cfg="${ABOX_HY2_CONFIG:-}" _st_old_sb_cfg="${ABOX_SB_CFG:-}" _st_old_xray_cfg="${ABOX_XRAY_CFG:-}"
        local _st_had_users_dir=0 _st_had_slot_cfg=0 _st_had_hy2_cfg=0 _st_had_sb_cfg=0 _st_had_xray_cfg=0
        [[ -n "${ABOX_USERS_DIR:-}" ]] && _st_had_users_dir=1
        [[ -n "${XRAY_SLOT_CFG:-}" ]] && _st_had_slot_cfg=1
        [[ -n "${ABOX_HY2_CONFIG:-}" ]] && _st_had_hy2_cfg=1
        [[ -n "${ABOX_SB_CFG:-}" ]] && _st_had_sb_cfg=1
        [[ -n "${ABOX_XRAY_CFG:-}" ]] && _st_had_xray_cfg=1
        ABOX_USERS_DIR="$clash_users_dir"
        printf '%s' '{"inbounds":[{"tag":"vision","port":443,"protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111"}],"decryption":"none"},"streamSettings":{"network":"tcp","security":"reality"}},{"tag":"xhttp","port":8443,"protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111"}],"decryption":"none"},"streamSettings":{"network":"xhttp","security":"reality"}},{"tag":"ss","port":2053,"protocol":"shadowsocks","settings":{"method":"2022-blake3-aes-128-gcm","password":"testss","network":"tcp,udp"}}]}' > "$clash_dir/live-xray.json" || { echo 'FAIL: self-test live xray fixture'; failures=$((failures + 1)); }
        XRAY_SLOT_CFG="$clash_dir/live-xray.json"
        ABOX_HY2_CONFIG="$clash_dir/no-live-hy2.yaml"
        ABOX_SB_CFG="$clash_dir/no-live-sb.json"
        ABOX_XRAY_CFG="$clash_dir/no-live-xray-cfg.json"
        # M1: self-test must not do real network I/O. write_clash_yaml
        # probes the VPS country via a Cloudflare trace fetch; these
        # fixtures only check YAML structure, so fail the detection here
        # and exercise the global-nameserver fallback (1.1.1.1/8.8.8.8).
        _detect_vps_country() { return 1; }
        ABOX_XRAY_VERSION=v26.7.28 ABOX_DIR="$clash_dir" ABOX_ENV="$clash_dir/.env" CORE=xray MODE=ALL PUBLIC_KEY=publickey LINK_IP=203.0.113.10 UUID=11111111-1111-4111-8111-111111111111 VLESS_PORT=443 XHTTP_PORT=8443 SS_PORT=2053 HY2_BASE_PORT=443 VLESS_SNI=www.microsoft.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com HY2_DOMAIN='' HY2_HOP=false HY2_CERT_SHA256_FP=abcdef HY2_CERT_PUBKEY_SHA256_B64=abcdef CLASH_YAML_PATH="$clash_dir/A-Box-clash.yaml" write_clash_yaml >/dev/null 2>&1 || { echo 'FAIL: Clash YAML generation'; failures=$((failures + 1)); }
        [[ "$(stat -c %a "$clash_dir/A-Box-clash.yaml" 2>/dev/null)" == '600' ]] || { echo 'FAIL: Clash YAML permissions must be 0600'; failures=$((failures + 1)); }
        ABOX_DIR="$clash_dir" ABOX_ENV="$clash_dir/.env" CORE=xray MODE=HY2 PUBLIC_KEY=publickey LINK_IP=203.0.113.10 HY2_DOMAIN=hy2.example.com HY2_HOP=true HY2_BASE_PORT=443 HY2_RANGE_START=20000 HY2_RANGE_END=25000 HY2_CLASH_PORTS=20000-25000 HY2_CERT_SHA256_FP=abcdef CLASH_YAML_PATH="$clash_dir/A-Box-clash-hop.yaml" write_clash_yaml >/dev/null 2>&1 || { echo 'FAIL: Clash Hysteria2 hop YAML generation'; failures=$((failures + 1)); }
        grep -q '^    port: 20000$' "$clash_dir/A-Box-clash-hop.yaml" || { echo 'FAIL: official Clash Hysteria2 hop YAML primary port must be first range port'; failures=$((failures + 1)); }
        grep -q '^    ports: 20000-25000$' "$clash_dir/A-Box-clash-hop.yaml" || { echo 'FAIL: Clash Hysteria2 hop YAML ports missing'; failures=$((failures + 1)); }
        if ABOX_DIR="$clash_dir" ABOX_ENV="$clash_dir/.env" CORE=xray MODE=HY2 PUBLIC_KEY=publickey LINK_IP=203.0.113.10 HY2_DOMAIN=hy2.example.com HY2_HOP=true HY2_BASE_PORT=443 HY2_RANGE_START=20000 HY2_RANGE_END=25000 HY2_URI_PORTS= HY2_CLASH_PORTS= HY2_SB_PORTS= CLASH_YAML_PATH="$clash_dir/A-Box-clash-invalid-hop.yaml" write_clash_yaml >/dev/null 2>&1; then
            echo 'FAIL: client export accepted incomplete port-hop state'; failures=$((failures + 1))
        fi
        [[ ! -e "$clash_dir/A-Box-clash-invalid-hop.yaml" ]] || { echo 'FAIL: invalid port-hop state produced a client config file'; failures=$((failures + 1)); }
        grep -q '^proxy-groups:' "$clash_dir/A-Box-clash.yaml" || { echo 'FAIL: Clash YAML proxy-groups'; failures=$((failures + 1)); }
        grep -q '^dns:' "$clash_dir/A-Box-clash.yaml" || { echo 'FAIL: Clash YAML dns'; failures=$((failures + 1)); }
        grep -q '^  listen: 127.0.0.1:1053$' "$clash_dir/A-Box-clash.yaml" || { echo 'FAIL: Clash DNS listener must stay loopback-only'; failures=$((failures + 1)); }
        grep -q '^  default-nameserver:' "$clash_dir/A-Box-clash.yaml" || { echo 'FAIL: Clash YAML default-nameserver'; failures=$((failures + 1)); }
        grep -q '^  fake-ip-filter:' "$clash_dir/A-Box-clash.yaml" || { echo 'FAIL: Clash YAML fake-ip-filter'; failures=$((failures + 1)); }
        grep -q 'host: "www.microsoft.com"' "$clash_dir/A-Box-clash.yaml" || { echo 'FAIL: Clash XHTTP host'; failures=$((failures + 1)); }
        [[ "$(grep -Fc 'support-x25519mlkem768: false' "$clash_dir/A-Box-clash.yaml")" -eq 2 ]] || { echo 'FAIL: Xray 26.7.28 must disable REALITY ML-KEM flags'; failures=$((failures + 1)); }
        ABOX_XRAY_VERSION=v26.9.8 ABOX_DIR="$clash_dir" ABOX_ENV="$clash_dir/.env" CORE=xray MODE=ALL PUBLIC_KEY=publickey LINK_IP=203.0.113.10 UUID=11111111-1111-4111-8111-111111111111 VLESS_PORT=443 XHTTP_PORT=8443 SS_PORT=2053 HY2_BASE_PORT=443 VLESS_SNI=www.microsoft.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com HY2_DOMAIN='' HY2_HOP=false HY2_CERT_SHA256_FP=abcdef HY2_CERT_PUBKEY_SHA256_B64=abcdef CLASH_YAML_PATH="$clash_dir/A-Box-clash-mlkem.yaml" write_clash_yaml >/dev/null 2>&1 || { echo 'FAIL: new-Xray Clash YAML generation'; failures=$((failures + 1)); }
        [[ "$(grep -Fc 'support-x25519mlkem768: true' "$clash_dir/A-Box-clash-mlkem.yaml")" -eq 2 ]] || { echo 'FAIL: Xray >= ML-KEM threshold must enable REALITY ML-KEM flags'; failures=$((failures + 1)); }
        ABOX_XRAY_VERSION=v26.11.9 ABOX_DIR="$clash_dir" ABOX_ENV="$clash_dir/.env" CORE=xray MODE=ALL PUBLIC_KEY=publickey LINK_IP=203.0.113.10 UUID=11111111-1111-4111-8111-111111111111 VLESS_PORT=443 XHTTP_PORT=8443 SS_PORT=2053 HY2_BASE_PORT=443 VLESS_SNI=www.microsoft.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com HY2_DOMAIN='' HY2_HOP=false HY2_CERT_SHA256_FP=abcdef HY2_CERT_PUBKEY_SHA256_B64=abcdef CLASH_YAML_PATH="$clash_dir/A-Box-clash-mlkem-new.yaml" write_clash_yaml >/dev/null 2>&1 || { echo 'FAIL: new-Xray Clash YAML generation'; failures=$((failures + 1)); }
        [[ "$(grep -Fc 'support-x25519mlkem768: true' "$clash_dir/A-Box-clash-mlkem-new.yaml")" -eq 2 ]] || { echo 'FAIL: Xray 26.11.9 must enable REALITY ML-KEM flags'; failures=$((failures + 1)); }
        ABOX_XRAY_VERSION=v26.11.9 ABOX_DIR="$clash_dir" ABOX_ENV="$clash_dir/.env" CORE=xray MODE=ALL PUBLIC_KEY=publickey LINK_IP=203.0.113.10 UUID=11111111-1111-4111-8111-111111111111 VLESS_PORT=443 XHTTP_PORT=8443 SS_PORT=2053 HY2_BASE_PORT=443 VLESS_SNI=www.microsoft.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com HY2_DOMAIN='' HY2_HOP=false HY2_CERT_SHA256_FP=abcdef HY2_CERT_PUBKEY_SHA256_B64=abcdef MIHOMO_USER_YAML_PATH="$clash_dir/A-Box-mihomo-single.yaml" write_mihomo_user_yaml >/dev/null 2>&1 || { echo 'FAIL: Mihomo single-user YAML generation'; failures=$((failures + 1)); }
        [[ "$(stat -c %a "$clash_dir/A-Box-mihomo-single.yaml" 2>/dev/null)" == '600' ]] || { echo 'FAIL: Mihomo single-user YAML permissions must be 0600'; failures=$((failures + 1)); }
        [[ "$(grep -Fc 'support-x25519mlkem768: true' "$clash_dir/A-Box-mihomo-single.yaml")" -eq 2 ]] || { echo 'FAIL: Mihomo single-user YAML must enable REALITY ML-KEM flags on new Xray'; failures=$((failures + 1)); }
        [[ "$(grep -Fc '11111111-1111-4111-8111-111111111111' "$clash_dir/A-Box-mihomo-single.yaml")" -eq 2 ]] || { echo 'FAIL: Mihomo single-user YAML must carry only the current user UUID'; failures=$((failures + 1)); }
        ABOX_XRAY_VERSION=v26.7.28 ABOX_DIR="$clash_dir" ABOX_ENV="$clash_dir/.env" CORE=xray MODE=ALL PUBLIC_KEY=publickey LINK_IP=203.0.113.10 UUID=11111111-1111-4111-8111-111111111111 VLESS_PORT=443 XHTTP_PORT=8443 SS_PORT=2053 HY2_BASE_PORT=443 VLESS_SNI=www.microsoft.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com HY2_DOMAIN='' HY2_HOP=false HY2_CERT_SHA256_FP=abcdef HY2_CERT_PUBKEY_SHA256_B64=abcdef MIHOMO_USER_YAML_PATH="$clash_dir/A-Box-mihomo-single-old.yaml" write_mihomo_user_yaml >/dev/null 2>&1 || { echo 'FAIL: Mihomo single-user YAML generation on old Xray'; failures=$((failures + 1)); }
        [[ "$(grep -Fc 'support-x25519mlkem768: false' "$clash_dir/A-Box-mihomo-single-old.yaml")" -eq 2 ]] || { echo 'FAIL: Mihomo single-user YAML must disable REALITY ML-KEM flags on old Xray'; failures=$((failures + 1)); }
        # H-5 (Gemini): the standalone exporter must carry the ML-KEM
        # flag on its Xray Trojan-Reality node too (the main-stack count
        # assertions above are blind to it: standalone nodes are
        # appended by write_clash_standalone_yaml, not by the emit
        # helper). Fake sb/xray configs with one Trojan-Reality
        # inbound each; the sing-box node must NOT get the field.
        local _sa_sb="$clash_dir/sa-sb.json" _sa_xr="$clash_dir/sa-xray.json"
        printf '%s' '{"inbounds": [{"tag": "trojan-landing", "type": "trojan", "listen_port": 8444, "users": [{"password": "sbpass123"}], "tls": {"enabled": true, "server_name": "www.jetbrains.com", "reality": {"enabled": true, "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "short_id": "0123456789abcdef"}}}, {"tag": "snell-in", "type": "snell", "listen_port": 35152, "version": 6, "psk": "11111111-1111-4111-8111-111111111111", "mode": "default"}]}' > "$_sa_sb" || { echo 'FAIL: standalone ML-KEM fixture (sb config)'; failures=$((failures + 1)); }
        printf '%s' '{"inbounds": [{"tag": "trojan-landing", "protocol": "trojan", "port": 8443, "settings": {"clients": [{"password": "testpassword123"}]}, "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverNames": ["www.jetbrains.com"], "privateKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "shortIds": ["0123456789abcdef"]}}}]}' > "$_sa_xr" || { echo 'FAIL: standalone ML-KEM fixture (xray config)'; failures=$((failures + 1)); }
        chmod 600 "$_sa_sb" "$_sa_xr" || { echo 'FAIL: standalone ML-KEM fixture (perms)'; failures=$((failures + 1)); }
        ABOX_SB_CFG="$_sa_sb" ABOX_XRAY_CFG="$_sa_xr" ABOX_XRAY_VERSION=v26.11.9 LINK_IP=203.0.113.10 write_clash_standalone_yaml "$clash_dir/sa-nodes-new.yaml" "$clash_dir/sa-groups-new.yaml" >/dev/null 2>&1 || { echo 'FAIL: standalone Clash YAML generation (new Xray)'; failures=$((failures + 1)); }
        [[ "$(grep -Fc 'support-x25519mlkem768: true' "$clash_dir/sa-nodes-new.yaml")" -eq 1 ]] || { echo 'FAIL: standalone Xray Trojan-Reality node must enable REALITY ML-KEM flag on new Xray'; failures=$((failures + 1)); }
        grep -q 'Trojan-Reality-sing-box' "$clash_dir/sa-nodes-new.yaml" || { echo 'FAIL: standalone sing-box Trojan-Reality node missing'; failures=$((failures + 1)); }
        grep -q 'Snell-V6' "$clash_dir/sa-nodes-new.yaml" || { echo 'FAIL: standalone Snell-V6 node missing'; failures=$((failures + 1)); }
        grep -q 'psk: "11111111-1111-4111-8111-111111111111"' "$clash_dir/sa-nodes-new.yaml" || { echo 'FAIL: standalone Snell-V6 node psk missing'; failures=$((failures + 1)); }
        grep -q 'version: 6' "$clash_dir/sa-nodes-new.yaml" || { echo 'FAIL: standalone Snell-V6 node version must be 6'; failures=$((failures + 1)); }
        grep -q 'mode: "default"' "$clash_dir/sa-nodes-new.yaml" || { echo 'FAIL: standalone Snell-V6 node mode must be default'; failures=$((failures + 1)); }
        ABOX_SB_CFG="$_sa_sb" ABOX_XRAY_CFG="$_sa_xr" ABOX_XRAY_VERSION=v26.7.28 LINK_IP=203.0.113.10 write_clash_standalone_yaml "$clash_dir/sa-nodes-old.yaml" "$clash_dir/sa-groups-old.yaml" >/dev/null 2>&1 || { echo 'FAIL: standalone Clash YAML generation (old Xray)'; failures=$((failures + 1)); }
        [[ "$(grep -Fc 'support-x25519mlkem768: false' "$clash_dir/sa-nodes-old.yaml")" -eq 1 ]] || { echo 'FAIL: standalone Xray Trojan-Reality node must disable REALITY ML-KEM flag on old Xray'; failures=$((failures + 1)); }
        if ABOX_XRAY_VERSION=v26.11.9 ABOX_DIR="$clash_dir" ABOX_ENV="$clash_dir/.env" CORE=xray MODE=SS LINK_IP=203.0.113.10 UUID=11111111-1111-4111-8111-111111111111 SS_PORT=2053 MIHOMO_USER_YAML_PATH="$clash_dir/A-Box-mihomo-single-ss.yaml" write_mihomo_user_yaml >/dev/null 2>&1; then
            echo 'FAIL: Mihomo single-user YAML must refuse a mode with no VLESS leg'; failures=$((failures + 1))
        fi
        [[ ! -e "$clash_dir/A-Box-mihomo-single-ss.yaml" ]] || { echo 'FAIL: refused single-user YAML must not leave a file behind'; failures=$((failures + 1)); }
        ABOX_DIR="$clash_dir" CORE=xray MODE=SS LINK_IP=203.0.113.10 SS_PORT=2053 SS_PASS='a"b\c' HY2_PASS='h"p' HY2_OBFS='o\b' CLASH_YAML_PATH="$clash_dir/A-Box-clash-escaped.yaml" write_clash_yaml >/dev/null 2>&1 || { echo 'FAIL: Clash YAML escaped secret generation'; failures=$((failures + 1)); }
        # Plain-XHTTP live state: exact inbound present / absent
        # (new ALL, xhttp-enc only) / unreadable (malformed, missing).
        _xhttp_plain_live_state; [[ $? == 0 ]] || { echo 'FAIL: historical live xhttp must read as present'; failures=$((failures + 1)); }
        printf '%s' '{"inbounds":[{"tag":"vision","port":443,"protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111"}],"decryption":"none"},"streamSettings":{"network":"tcp","security":"reality"}},{"tag":"ss","port":2053,"protocol":"shadowsocks","settings":{}}]}' > "$clash_dir/live-new-all.json"
        ( XRAY_SLOT_CFG="$clash_dir/live-new-all.json" _xhttp_plain_live_state ); [[ $? == 1 ]] || { echo 'FAIL: new ALL without xhttp must read as authoritatively absent'; failures=$((failures + 1)); }
        printf '%s' '{"inbounds":[{"tag":"vision-enc","port":41200,"protocol":"vless","settings":{"clients":[],"decryption":"mlkem768x25519plus.native.600s.QUJD"},"streamSettings":{"network":"tcp","security":"reality"}},{"tag":"xhttp-enc","port":41201,"protocol":"vless","settings":{"clients":[],"decryption":"mlkem768x25519plus.native.600s.QUJD"},"streamSettings":{"network":"xhttp","security":"reality"}}]}' > "$clash_dir/live-enc-only.json"
        ( XRAY_SLOT_CFG="$clash_dir/live-enc-only.json" _xhttp_plain_live_state ); [[ $? == 1 ]] || { echo 'FAIL: xhttp-enc only must not count as plain xhttp'; failures=$((failures + 1)); }
        printf '%s' 'not json{' > "$clash_dir/live-bad.json"
        ( XRAY_SLOT_CFG="$clash_dir/live-bad.json" _xhttp_plain_live_state ); [[ $? == 2 ]] || { echo 'FAIL: malformed live config must read as unverifiable'; failures=$((failures + 1)); }
        ( XRAY_SLOT_CFG="$clash_dir/no-live-xray.json" _xhttp_plain_live_state ); [[ $? == 2 ]] || { echo 'FAIL: missing live config must read as unverifiable'; failures=$((failures + 1)); }
        # Consumer level: new ALL (no live xhttp) with a stale
        # XHTTP_PORT emits no XHTTP Clash node and warns about
        # neither the port nor the missing inbound.
        local _new_all_yaml_err=''
        _new_all_yaml_err=$(XRAY_SLOT_CFG="$clash_dir/live-new-all.json" ABOX_XRAY_VERSION=v26.11.9 ABOX_DIR="$clash_dir" ABOX_ENV="$clash_dir/.env" CORE=xray MODE=ALL PUBLIC_KEY=publickey LINK_IP=203.0.113.10 UUID=11111111-1111-4111-8111-111111111111 VLESS_PORT=443 XHTTP_PORT=8443 SS_PORT=2053 HY2_BASE_PORT=443 VLESS_SNI=www.microsoft.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com HY2_DOMAIN='' HY2_HOP=false HY2_CERT_SHA256_FP=abcdef HY2_CERT_PUBKEY_SHA256_B64=abcdef CLASH_YAML_PATH="$clash_dir/A-Box-clash-new-all.yaml" write_clash_yaml 2>&1 >/dev/null) || { echo 'FAIL: new ALL Clash YAML generation'; failures=$((failures + 1)); }
        grep -q 'name: "XHTTP"' "$clash_dir/A-Box-clash-new-all.yaml" && { echo 'FAIL: new ALL must not emit an XHTTP Clash node'; failures=$((failures + 1)); }
        grep -q 'name: "Vision"' "$clash_dir/A-Box-clash-new-all.yaml" || { echo 'FAIL: new ALL must still emit the Vision Clash node'; failures=$((failures + 1)); }
        [[ "$_new_all_yaml_err" != *'XHTTP'* ]] || { echo 'FAIL: new ALL Clash YAML must not warn about XHTTP'; failures=$((failures + 1)); }
        # SELFTEST-ISOLATION (leftover 20261126): restore the five
        # live-read variables the block above redirected; later blocks
        # (W2/L2) save and restore their own overrides from these values.
        if (( _st_had_users_dir == 1 )); then ABOX_USERS_DIR="$_st_old_users_dir"; else unset ABOX_USERS_DIR; fi
        if (( _st_had_slot_cfg == 1 )); then XRAY_SLOT_CFG="$_st_old_slot_cfg"; else unset XRAY_SLOT_CFG; fi
        if (( _st_had_hy2_cfg == 1 )); then ABOX_HY2_CONFIG="$_st_old_hy2_cfg"; else unset ABOX_HY2_CONFIG; fi
        if (( _st_had_sb_cfg == 1 )); then ABOX_SB_CFG="$_st_old_sb_cfg"; else unset ABOX_SB_CFG; fi
        if (( _st_had_xray_cfg == 1 )); then ABOX_XRAY_CFG="$_st_old_xray_cfg"; else unset ABOX_XRAY_CFG; fi
        if selftest_has python3; then
        python3 -I - "$clash_dir/A-Box-clash-escaped.yaml" <<'PY_SELFTEST_YAML' >/dev/null 2>&1 || { echo 'FAIL: Clash YAML secret escaping'; failures=$((failures + 1)); }
import json, sys
from pathlib import Path
text=Path(sys.argv[1]).read_text()
values=[]
for line in text.splitlines():
    stripped=line.strip()
    if stripped.startswith('password:'):
        values.append(json.loads(stripped.split(':',1)[1].strip()))
if values != ['a"b\\c']:
    raise SystemExit(1)
PY_SELFTEST_YAML
        else
            selftest_note 'Clash YAML secret escaping check skipped (python3 missing)'
        fi
        unset -f _detect_vps_country
        fi
    else
        echo 'SELF_TEST_NOTE: root-only Clash YAML ownership tests skipped for non-root execution'
    fi
    CORE=xray HY2_DOMAIN=hy2.example.com HY2_CERT_PUBKEY_SHA256_B64='' singbox_hy2_tls_json | grep -q '"server_name": "hy2.example.com"' || { echo 'FAIL: sing-box HY2 ACME TLS sample'; failures=$((failures + 1)); }
    CORE=singbox HY2_DOMAIN=hy2.example.com HY2_CERT_PUBKEY_SHA256_B64=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= singbox_hy2_tls_json | grep -q 'certificate_public_key_sha256' || { echo 'FAIL: sing-box HY2 self-signed TLS sample'; failures=$((failures + 1)); }
    # N-18: invalid fingerprint must be rejected.
    CORE=singbox HY2_CERT_PUBKEY_SHA256_B64='abcdef"; evil' singbox_hy2_tls_json >/dev/null 2>&1 && { echo 'FAIL: singbox_hy2_tls_json accepted invalid fingerprint'; failures=$((failures + 1)); }
    local _saved_release="${release:-}" _saved_sb_arch="${SB_ARCH:-}" _regex
    SB_ARCH=amd64
    release=alpine
    _regex=$(singbox_asset_regex)
    [[ "$_regex" == '^sing-box-.*-linux-amd64-musl\.tar\.gz$' ]] || { echo 'FAIL: sing-box Alpine musl asset selector'; failures=$((failures + 1)); }
    release=debian
    _regex=$(singbox_asset_regex)
    [[ "$_regex" == '^sing-box-.*-linux-amd64-glibc\.tar\.gz$' ]] || { echo 'FAIL: sing-box glibc asset selector'; failures=$((failures + 1)); }
    _fake_sb_release='{"assets":[{"name":"sing-box-1.14.2-linux-amd64.tar.gz","browser_download_url":"https://github.com/SagerNet/sing-box/releases/download/v1.14.2/sing-box-1.14.2-linux-amd64.tar.gz","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}'
    SB_ARCH=amd64 release=debian
    assert_bad singbox_asset_json_from_release "$_fake_sb_release"
    _fake_sb_release='{"assets":[{"name":"sing-box-1.14.2-linux-amd64-musl.tar.gz","browser_download_url":"https://github.com/SagerNet/sing-box/releases/download/v1.14.2/sing-box-1.14.2-linux-amd64-musl.tar.gz","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}'
    release=debian
    assert_bad singbox_asset_json_from_release "$_fake_sb_release"
    _fake_sb_release='{"assets":[{"name":"sing-box-1.14.2-linux-amd64-glibc.tar.gz","browser_download_url":"https://github.com/SagerNet/sing-box/releases/download/v1.14.2/sing-box-1.14.2-linux-amd64-glibc.tar.gz","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}'
    assert_ok singbox_asset_json_from_release "$_fake_sb_release"
    unset _fake_sb_release
    assert_ok valid_github_download_url XTLS/Xray-core 'https://github.com/XTLS/Xray-core/releases/download/v26.9.30/Xray-linux-64.zip' v26.9.30
    assert_bad valid_github_download_url XTLS/Xray-core 'https://github.com/XTLS/Xray-core/releases/download/V26.9.30/Xray-linux-64.zip' v26.9.30
    assert_bad valid_github_download_url XTLS/Xray-core 'https://github.com/XTLS/Xray-core/releases/download/v26.9.9/Xray-linux-64.zip' v26.9.30
    assert_bad valid_github_download_url XTLS/Xray-core 'https://github.com/Evil/Xray-core/releases/download/v26.9.30/Xray-linux-64.zip' v26.9.30
    assert_bad valid_url_https 'https://example.com:443:444/'
    assert_bad valid_url_https 'https://example.com::443/'
    [[ "$(openrc_cron_service_name debian)" == 'cron' ]] || { echo 'FAIL: Debian OpenRC cron service name must be cron'; failures=$((failures + 1)); }
    [[ "$(openrc_cron_service_name ubuntu)" == 'cron' ]] || { echo 'FAIL: Ubuntu OpenRC cron service name must be cron'; failures=$((failures + 1)); }
    # Alpine default is BusyBox crond unless cronie/dcron units are present.
    if [[ -x /etc/init.d/cronie ]]; then
        [[ "$(openrc_cron_service_name alpine)" == 'cronie' ]] || { echo 'FAIL: Alpine OpenRC cron service name must prefer cronie when installed'; failures=$((failures + 1)); }
    elif [[ -x /etc/init.d/dcron ]]; then
        [[ "$(openrc_cron_service_name alpine)" == 'dcron' ]] || { echo 'FAIL: Alpine OpenRC cron service name must prefer dcron when installed'; failures=$((failures + 1)); }
    else
        [[ "$(openrc_cron_service_name alpine)" == 'crond' ]] || { echo 'FAIL: Alpine OpenRC cron service name must be crond by default'; failures=$((failures + 1)); }
    fi
    # The old assertion grepped the policy comment itself, so it passed
    # even if the Alpine deps array installed cronie. Check the logic:
    # the alpine) branch's deps array must not contain cronie.
    _alpine_deps=$(awk '/Use BusyBox crond/{f=1} f && /deps=\(/ {g=1} g{print} g && /\)/{exit}' "$source_body_file")
    [[ -n "$_alpine_deps" && "$_alpine_deps" != *'cronie'* ]] || { echo 'FAIL: Alpine deps must not force-install cronie by default'; failures=$((failures + 1)); }
    grep -Fq 'curl-minimal' "$source_body_file" || { echo 'FAIL: RHEL/Rocky curl-minimal conflict handling missing'; failures=$((failures + 1)); }
    release="$_saved_release"
    SB_ARCH="$_saved_sb_arch"

    grep -q 'traffic_error() {' "$source_body_file" || { echo 'FAIL: safe traffic error logger missing'; failures=$((failures + 1)); }
    grep -Fq '非交互部署检测到 wg/warp/tun 默认出口' "$source_body_file" || { echo 'FAIL: WARP default-route deployment gate missing'; failures=$((failures + 1)); }
    grep -q 'A-Box-traffic.log' "$source_body_file" || { echo 'FAIL: traffic log path missing'; failures=$((failures + 1)); }
    ! grep -Eq 'deps=\([^\n]*\bvnstat\b' "$0" || { echo 'FAIL: vnStat must not be a baseline hard dependency'; failures=$((failures + 1)); }
    ! grep -Eq '^    need_cmd_pkg vnstat ' "$0" || { echo 'FAIL: vnStat must not be an unconditional command dependency'; failures=$((failures + 1)); }
    ! grep -Eq '^    need_cmd_pkg (qrencode|fail2ban-client) ' "$0" || { echo 'FAIL: optional qrencode/Fail2Ban must not be hard dependencies'; failures=$((failures + 1)); }
    grep -Fq 'if ! remove_abox_swap; then' "$source_body_file" || { echo 'FAIL: full uninstall must retain ownership marker when swap cleanup fails'; failures=$((failures + 1)); }
    grep -q '^rollback_new_swap_activation_only() {' "$0" || { echo 'FAIL: early Swap rollback must have fstab-independent activation-only helper'; failures=$((failures + 1)); }
    grep -Fq 'fstab 备份失败；已回滚新建 Swap，且未修改 /etc/fstab。' "$source_body_file" || { echo 'FAIL: early Swap backup failure must not invoke fstab-modifying rollback'; failures=$((failures + 1)); }
    grep -Fq 'rm -rf -- "$ABOX_DIR" || die' "$source_body_file" || { echo 'FAIL: full uninstall must verify A-Box directory removal'; failures=$((failures + 1)); }
    ! grep -Eq 'mapfile -t rules < <\(\"\$cmd\" -w -S INPUT|done < <\(\"\$cmd\" -w -S INPUT' "$0" || { echo 'FAIL: firewall reorder must propagate iptables -S failure'; failures=$((failures + 1)); }
    grep -Fq 'ABOX_DEPLOY_TX_BACKUP_DIR="$uninstall_tx_dir"' "$source_body_file" || { echo 'FAIL: full uninstall rollback must use an external transaction backup'; failures=$((failures + 1)); }
    grep -Fq 'backup_auth_verify_with_key_file "$_rbc" "${_rbc}.hmac" "$key_file"' "$source_body_file" || { echo 'FAIL: rollback external transaction key verification missing'; failures=$((failures + 1)); }
    ! grep -Fq "asn_cache='/tmp'" "$source_body_file" || { echo 'FAIL: ASN cache must never fall back to shared /tmp'; failures=$((failures + 1)); }
    ! grep -Eq 'mktemp -d /tmp/A-Box-asn-cache\.XXXXXX.*\|\|[[:space:]]*asn_cache=.*/tmp' "$source_body_file" || { echo 'FAIL: ASN cache mktemp failure must not fall back to shared /tmp'; failures=$((failures + 1)); }
    ! grep -Fq 'used=$(month_bytes "$iface" "${TRAFFIC_LIMIT_MODE:-total}") || exit 0' "$source_body_file" || { echo 'FAIL: traffic measurement failure must not fail open'; failures=$((failures + 1)); }
    grep -q '^traffic_fail_closed() {' "$source_body_file" || { echo 'FAIL: traffic monitor fail-closed enforcement helper missing'; failures=$((failures + 1)); }
    traffic_body=$(sed -n '/cat > \"\$_tm_tmp\" <<'"'"'EOF_TRAFFIC'"'"'/,/^EOF_TRAFFIC$/p' "$0") || traffic_body=''
    ! grep -Fq 'load_state || exit 0' <<< "$traffic_body" || { echo 'FAIL: traffic monitor must not silently exit on persisted state load failure'; failures=$((failures + 1)); }
    grep -Fq 'state_load_failed=0' <<< "$traffic_body" || { echo 'FAIL: traffic monitor persisted-state failure handling missing'; failures=$((failures + 1)); }
    grep -Fq 'stop_all_owned_services() {' <<< "$traffic_body" || { echo 'FAIL: traffic monitor fail-closed stop path missing'; failures=$((failures + 1)); }
    # M41-NEW-03 follow-up: the main-script stop family (used by
    # clear_all_protocols) must stay byte-identical to the template
    # copies in traffic_monitor.sh; a drift means one side was edited
    # without the other.
    for _sf in managed_unit_path owned force_stop_owned_openrc core_family_unit_registered _core_exe_and_config _cmdline_has_arg core_process_matches find_core_residual_pid stop_core_residual_process stop_owned; do
        _main_fn=$(sed -n '/^# BEGIN MAIN STOP FAMILY/,/^# END MAIN STOP FAMILY/p' "$0" | awk -v fn="$_sf" '$0 ~ "^" fn "\\(\\) \\{" {on=1} on {print} /^}$/ && on {exit}')
        _tmpl_fn=$(printf '%s\n' "$traffic_body" | awk -v fn="$_sf" '$0 ~ "^" fn "\\(\\) \\{" {on=1} on {print} /^}$/ && on {exit}')
        [[ -n "$_main_fn" && "$_main_fn" == "$_tmpl_fn" ]] || { echo "FAIL: stop family drift: $_sf differs between main script and traffic_monitor template"; failures=$((failures + 1)); }
    done
    # O4-2 (audit-20261201): behaviour-level template/main parity for
    # the traffic pair reader + state rollback. The stop-family guard
    # above is byte-identical, which cannot apply here (the template
    # uses PAIR_STATE + inline validators, main uses
    # ABOX_TRAFFIC_PAIR_STATE + helper validators), so prove the
    # behaviour matches on the two audit cases instead: a two-line
    # pair file is corrupt on both sides, and a symlinked rollback
    # target is broken (not written through) on both sides. Root
    # only: the pair gate requires root:root ownership.
    if (( EUID == 0 )); then
        local _o42_tmp='' _o42_ok=1
        _o42_tmp=$(mktemp -d "$tmp/A-Box-o42-selftest.XXXXXX") || { echo 'FAIL: O4-2 self-test temp dir creation failed'; failures=$((failures + 1)); _o42_ok=0; }
        if [[ -n "$_o42_tmp" && "$_o42_ok" == 1 ]]; then
            : > "$_o42_tmp/tmpl-fns.sh"
            for _sf in read_traffic_pair_fields __abox_tm_state_rollback; do
                printf '%s\n' "$traffic_body" | awk -v fn="$_sf" '$0 ~ "^" fn "\\(\\) \\{" {on=1} on {print} on && ($0 == "}" || $0 ~ "^" fn "\\(\\) \\{.*\\}$") {exit}' >> "$_o42_tmp/tmpl-fns.sh"
            done
            : > "$_o42_tmp/main-fns.sh"
            for _sf in desired_state_valid traffic_period_valid read_traffic_pair_fields __abox_traffic_state_rollback; do
                awk -v fn="$_sf" '$0 ~ "^" fn "\\(\\) \\{" {on=1} on {print} on && ($0 == "}" || $0 ~ "^" fn "\\(\\) \\{.*\\}$") {exit}' "$0" >> "$_o42_tmp/main-fns.sh"
            done
            bash -n "$_o42_tmp/tmpl-fns.sh" || { echo 'FAIL: O4-2 self-test traffic template extraction is not valid bash'; failures=$((failures + 1)); }
            bash -n "$_o42_tmp/main-fns.sh" || { echo 'FAIL: O4-2 self-test main traffic extraction is not valid bash'; failures=$((failures + 1)); }
            # a21-N2 (audit-20261201): `bash -n` only proves the file
            # parses -- it never proves the functions were actually
            # extracted. A missing read_traffic_pair_fields makes the
            # subshell exit 127, which the `... && { echo FAIL; }`
            # assertions below never see (vacuous pass). Assert the
            # functions exist as functions after sourcing.
            # ST-08(a): the type -t check must run in a CLEAN bash -c,
            # not a subshell that inherits this shell's already-loaded
            # functions -- the inherited copy made the check true even
            # when the extraction file lacked the function.
            bash -c 'source "$1"; [[ "$(type -t read_traffic_pair_fields 2>/dev/null)" == "function" ]] && [[ "$(type -t __abox_tm_state_rollback 2>/dev/null)" == "function" ]]' _ "$_o42_tmp/tmpl-fns.sh" >/dev/null 2>&1 || { echo 'FAIL: O4-2 self-test traffic template extraction missed a function'; failures=$((failures + 1)); }
            bash -c 'source "$1"; [[ "$(type -t read_traffic_pair_fields 2>/dev/null)" == "function" ]] && [[ "$(type -t __abox_traffic_state_rollback 2>/dev/null)" == "function" ]] && [[ "$(type -t desired_state_valid 2>/dev/null)" == "function" ]] && [[ "$(type -t traffic_period_valid 2>/dev/null)" == "function" ]]' _ "$_o42_tmp/main-fns.sh" >/dev/null 2>&1 || { echo 'FAIL: O4-2 self-test main extraction missed a function'; failures=$((failures + 1)); }
            mkdir -p "$_o42_tmp/tmpl" "$_o42_tmp/main"
            printf 'RUNNING|2026-11\n' > "$_o42_tmp/tmpl/pair-good"
            printf 'RUNNING|2026-11\n' > "$_o42_tmp/main/pair-good"
            printf 'RUNNING|\nTRAFFIC_BLOCKED|2026-11\n' > "$_o42_tmp/tmpl/pair"
            printf 'RUNNING|\nTRAFFIC_BLOCKED|2026-11\n' > "$_o42_tmp/main/pair"
            if chgrp 0 "$_o42_tmp/tmpl/pair" "$_o42_tmp/main/pair" "$_o42_tmp/tmpl/pair-good" "$_o42_tmp/main/pair-good" && chmod 600 "$_o42_tmp/tmpl/pair" "$_o42_tmp/main/pair" "$_o42_tmp/tmpl/pair-good" "$_o42_tmp/main/pair-good"; then
                # ST-08(b): positive control first -- a legal pair must
                # be accepted, so a rejection below proves the reader
                # rejects malformed input rather than being absent.
                ( PAIR_STATE="$_o42_tmp/tmpl/pair-good" bash -c 'source "$1"; read_traffic_pair_fields' _ "$_o42_tmp/tmpl-fns.sh" ) >/dev/null 2>&1 || { echo 'FAIL: O4-2 template must accept a legal pair file'; failures=$((failures + 1)); }
                ( ABOX_TRAFFIC_PAIR_STATE="$_o42_tmp/main/pair-good" bash -c 'source "$1"; read_traffic_pair_fields' _ "$_o42_tmp/main-fns.sh" ) >/dev/null 2>&1 || { echo 'FAIL: O4-2 main must accept a legal pair file'; failures=$((failures + 1)); }
                ( PAIR_STATE="$_o42_tmp/tmpl/pair" bash -c 'source "$1"; read_traffic_pair_fields' _ "$_o42_tmp/tmpl-fns.sh" ) >/dev/null 2>&1 && { echo 'FAIL: O4-2 template must reject a two-line pair file'; failures=$((failures + 1)); }
                ( ABOX_TRAFFIC_PAIR_STATE="$_o42_tmp/main/pair" bash -c 'source "$1"; read_traffic_pair_fields' _ "$_o42_tmp/main-fns.sh" ) >/dev/null 2>&1 && { echo 'FAIL: O4-2 main must reject a two-line pair file'; failures=$((failures + 1)); }
            else
                echo 'FAIL: O4-2 self-test pair file setup failed'; failures=$((failures + 1))
            fi
            printf 'GOOD\n' > "$_o42_tmp/tmpl-backup"; printf 'OUTSIDE\n' > "$_o42_tmp/tmpl-outside"; ln -s "$_o42_tmp/tmpl-outside" "$_o42_tmp/tmpl-target"
            ( source "$_o42_tmp/tmpl-fns.sh"; __abox_tm_state_rollback 1 "$_o42_tmp/tmpl-backup" "$_o42_tmp/tmpl-target" 0 '' "$_o42_tmp/no-desired" 0 '' "$_o42_tmp/no-block" ) >/dev/null 2>&1
            [[ "$(cat "$_o42_tmp/tmpl-outside")" == 'OUTSIDE' && ! -L "$_o42_tmp/tmpl-target" && "$(cat "$_o42_tmp/tmpl-target")" == 'GOOD' ]] || { echo 'FAIL: O4-2 template rollback must break a symlinked target, not write through it'; failures=$((failures + 1)); }
            printf 'GOOD\n' > "$_o42_tmp/main-backup"; printf 'OUTSIDE\n' > "$_o42_tmp/main-outside"; ln -s "$_o42_tmp/main-outside" "$_o42_tmp/main-target"
            ( source "$_o42_tmp/main-fns.sh"; __abox_traffic_state_rollback 1 "$_o42_tmp/main-backup" "$_o42_tmp/main-target" 0 '' "$_o42_tmp/no-desired" 0 '' "$_o42_tmp/no-block" ) >/dev/null 2>&1
            [[ "$(cat "$_o42_tmp/main-outside")" == 'OUTSIDE' && ! -L "$_o42_tmp/main-target" && "$(cat "$_o42_tmp/main-target")" == 'GOOD' ]] || { echo 'FAIL: O4-2 main rollback must break a symlinked target, not write through it'; failures=$((failures + 1)); }
            # a21-N3 (audit-20261201): the O4-2 dir now lives inside the
            # self-test $tmp tree (same as C-1), so the unified cleanup
            # covers it; a failed cleanup is a FAIL, not silent litter.
            rm -rf -- "$_o42_tmp" || { echo 'FAIL: O4-2 self-test temp dir cleanup failed'; failures=$((failures + 1)); }
        fi
    fi
    # C-1 (Gemini): behaviour-level stop-family check with a fake core
    # process. The drift guard above only proves the two copies match; a
    # helper missing from BOTH sides would still pass it. Source the
    # extracted traffic-template family (standalone, as the cron script
    # runs it) and the main-script family (with the main-script helpers),
    # then prove core_process_matches / find_core_residual_pid /
    # stop_core_residual_process actually kill a fake xray process (exe +
    # whole-argv config token). The fake-process part runs only as root,
    # only when no real /usr/local/bin/xray exists (never clobber a real
    # install), and only when /usr/local/bin is writable; the dependency
    # behaviour checks below it always run. The fake core is a copy of the
    # bash binary itself (never `yes`): on Alpine `yes` is a BusyBox
    # symlink, so a copy run as "xray" dies at once with "applet not
    # found" (rc=127) and the match checks fail; bash is a real ELF on
    # every matrix image. The `-c 'sleep 120; :'` form matters: a lone
    # `sleep` would be exec'd directly by bash, turning exe into
    # /usr/bin/sleep and dropping the config token; the trailing `:`
    # forces a fork so the bash copy stays alive with exe + config argv.
    local _c1_tmp='' _c1_pid='' _c1_fake=0 _c1_out='' _c1_rc=0 _c1_bash=''
    _c1_tmp=$(mktemp -d "$tmp/A-Box-c1-selftest.XXXXXX") || { echo 'FAIL: C-1 self-test temp dir creation failed'; failures=$((failures + 1)); }
    if [[ -n "$_c1_tmp" ]]; then
        : > "$_c1_tmp/traffic_fns.sh"
        for _sf in managed_unit_path owned force_stop_owned_openrc core_family_unit_registered _core_exe_and_config _cmdline_has_arg core_process_matches find_core_residual_pid stop_core_residual_process stop_owned systemd_available pid_exe_matches proc_starttime _manifest_rows_valid; do
            printf '%s\n' "$traffic_body" | awk -v fn="$_sf" '$0 ~ "^" fn "\\(\\) \\{" {on=1} on {print} /^}$/ && on {exit}' >> "$_c1_tmp/traffic_fns.sh"
        done
        : > "$_c1_tmp/main_fns.sh"
        for _sf in managed_unit_path owned force_stop_owned_openrc core_family_unit_registered _core_exe_and_config _cmdline_has_arg core_process_matches find_core_residual_pid stop_core_residual_process stop_owned; do
            sed -n '/^# BEGIN MAIN STOP FAMILY/,/^# END MAIN STOP FAMILY/p' "$0" | awk -v fn="$_sf" '$0 ~ "^" fn "\\(\\) \\{" {on=1} on {print} /^}$/ && on {exit}' >> "$_c1_tmp/main_fns.sh"
        done
        for _sf in systemd_available pid_exe_matches proc_starttime _manifest_rows_valid; do
            awk -v fn="$_sf" '$0 ~ "^" fn "\\(\\) \\{" {on=1} on {print} /^}$/ && on {exit}' "$source_body_file" >> "$_c1_tmp/main_fns.sh"
        done
        bash -n "$_c1_tmp/traffic_fns.sh" || { echo 'FAIL: C-1 self-test traffic family extraction is not valid bash'; failures=$((failures + 1)); }
        bash -n "$_c1_tmp/main_fns.sh" || { echo 'FAIL: C-1 self-test main family extraction is not valid bash'; failures=$((failures + 1)); }
        # Dependency behaviour (no fake process, always runs): each helper
        # must be defined AND behave, not merely exist as a name.
        bash -c 'source "$0"; pid_exe_matches "$$" "$(readlink "/proc/$$/exe")"' "$_c1_tmp/traffic_fns.sh" || { echo 'FAIL: C-1 traffic pid_exe_matches self-check failed'; failures=$((failures + 1)); }
        bash -u -c 'source "$0"; pid_exe_matches "$$" "$(readlink "/proc/$$/exe")"' "$_c1_tmp/main_fns.sh" || { echo 'FAIL: C-1 main pid_exe_matches self-check failed'; failures=$((failures + 1)); }
        _c1_out=$(bash -c 'source "$0"; proc_starttime "$$"' "$_c1_tmp/traffic_fns.sh" 2>/dev/null) || { echo 'FAIL: C-1 traffic proc_starttime self-check failed'; failures=$((failures + 1)); }
        [[ "$_c1_out" =~ ^[0-9]+$ ]] || { echo 'FAIL: C-1 traffic proc_starttime did not print digits'; failures=$((failures + 1)); }
        printf 'F\txray\t/etc/systemd/system/xray.service\t%s\n' "$(printf '0%.0s' {1..64})" > "$_c1_tmp/valid.tsv"
        bash -c 'source "$0"; _manifest_rows_valid "$1"' "$_c1_tmp/traffic_fns.sh" "$_c1_tmp/valid.tsv" || { echo 'FAIL: C-1 traffic _manifest_rows_valid on a valid row failed'; failures=$((failures + 1)); }
        bash -c 'source "$0"; _manifest_rows_valid "$1"' "$_c1_tmp/traffic_fns.sh" "$_c1_tmp/does-not-exist" 2>/dev/null && { echo 'FAIL: C-1 traffic _manifest_rows_valid must fail on a missing file'; failures=$((failures + 1)); } || true
        bash -c 'source "$0"; systemd_available' "$_c1_tmp/traffic_fns.sh" 2>/dev/null; _c1_rc=$?; (( _c1_rc == 0 || _c1_rc == 1 )) || { echo 'FAIL: C-1 traffic systemd_available must return 0/1, not 127'; failures=$((failures + 1)); }
        _c1_bash=$(command -v bash 2>/dev/null || true)
        if (( EUID == 0 )) && [[ -n "$_c1_bash" ]]; then
            cp -f "$_c1_bash" "$_c1_tmp/xray" || { echo 'FAIL: C-1 self-test fake core install failed'; failures=$((failures + 1)); }
            if [[ -e "$_c1_tmp/xray" ]]; then
                _c1_fake=1
                "$_c1_tmp/xray" -c 'sleep 120; :' /usr/local/etc/xray/config.json >"$_c1_tmp/spawn-traffic.err" 2>&1 &
                _c1_pid=$!
                sleep 0.3
                # a21-N1 (audit-20261201): the fake core must be alive
                # before any match assertion runs. On a noexec tmp
                # mount the exec fails (rc 126) and the old
                # `>/dev/null 2>&1` swallowed it, so a dead fake was
                # misreported as an implementation miss. Fail here,
                # with the spawn error, instead.
                if ! kill -0 "$_c1_pid" 2>/dev/null; then echo 'FAIL: C-1 traffic fake core did not stay alive after spawn (check whether the self-test tmp dir is mounted noexec)'; failures=$((failures + 1)); [[ -s "$_c1_tmp/spawn-traffic.err" ]] && sed 's/^/FAIL: C-1 traffic spawn stderr: /' "$_c1_tmp/spawn-traffic.err" || true; fi
                ABOX_C1_FAKE_XRAY="$_c1_tmp/xray" bash -c 'source "$0"; core_process_matches "$1" "$2"' "$_c1_tmp/traffic_fns.sh" xray "$_c1_pid" || { echo 'FAIL: C-1 traffic core_process_matches missed the fake core'; failures=$((failures + 1)); }
                _c1_out=$(ABOX_C1_FAKE_XRAY="$_c1_tmp/xray" bash -c 'source "$0"; find_core_residual_pid "$1"' "$_c1_tmp/traffic_fns.sh" xray 2>/dev/null) || { echo 'FAIL: C-1 traffic find_core_residual_pid missed the fake core'; failures=$((failures + 1)); }
                [[ "$_c1_out" == "$_c1_pid" ]] || { echo 'FAIL: C-1 traffic find_core_residual_pid returned the wrong pid'; failures=$((failures + 1)); }
                ABOX_C1_FAKE_XRAY="$_c1_tmp/xray" bash -c 'source "$0"; stop_core_residual_process "$1"' "$_c1_tmp/traffic_fns.sh" xray || { echo 'FAIL: C-1 traffic stop_core_residual_process failed'; failures=$((failures + 1)); }
                sleep 0.5
                if kill -0 "$_c1_pid" 2>/dev/null; then echo 'FAIL: C-1 traffic stop reported success but the fake core is still alive'; failures=$((failures + 1)); _c1_kill_tree "$_c1_pid" "$_c1_tmp/xray"; fi
                wait "$_c1_pid" 2>/dev/null || true
                _c1_pid=''
                "$_c1_tmp/xray" -c 'sleep 120; :' /usr/local/etc/xray/config.json >"$_c1_tmp/spawn-main.err" 2>&1 &
                _c1_pid=$!
                sleep 0.3
                # a21-N1 (audit-20261201): same alive check as the
                # traffic spawn above -- a dead fake must fail here
                # with its spawn error, not downstream as a miss.
                if ! kill -0 "$_c1_pid" 2>/dev/null; then echo 'FAIL: C-1 main fake core did not stay alive after spawn (check whether the self-test tmp dir is mounted noexec)'; failures=$((failures + 1)); [[ -s "$_c1_tmp/spawn-main.err" ]] && sed 's/^/FAIL: C-1 main spawn stderr: /' "$_c1_tmp/spawn-main.err" || true; fi
                ABOX_C1_FAKE_XRAY="$_c1_tmp/xray" bash -u -c 'source "$0"; core_process_matches "$1" "$2"' "$_c1_tmp/main_fns.sh" xray "$_c1_pid" || { echo 'FAIL: C-1 main core_process_matches missed the fake core'; failures=$((failures + 1)); }
                _c1_out=$(ABOX_C1_FAKE_XRAY="$_c1_tmp/xray" bash -u -c 'source "$0"; find_core_residual_pid "$1"' "$_c1_tmp/main_fns.sh" xray 2>/dev/null) || { echo 'FAIL: C-1 main find_core_residual_pid missed the fake core'; failures=$((failures + 1)); }
                [[ "$_c1_out" == "$_c1_pid" ]] || { echo 'FAIL: C-1 main find_core_residual_pid returned the wrong pid'; failures=$((failures + 1)); }
                ABOX_C1_FAKE_XRAY="$_c1_tmp/xray" bash -u -c 'source "$0"; stop_core_residual_process "$1"' "$_c1_tmp/main_fns.sh" xray || { echo 'FAIL: C-1 main stop_core_residual_process failed'; failures=$((failures + 1)); }
                sleep 0.5
                if kill -0 "$_c1_pid" 2>/dev/null; then echo 'FAIL: C-1 main stop reported success but the fake core is still alive'; failures=$((failures + 1)); _c1_kill_tree "$_c1_pid" "$_c1_tmp/xray"; fi
                wait "$_c1_pid" 2>/dev/null || true
                _c1_pid=''
                rm -f "$_c1_tmp/xray"
                _c1_fake=0
            fi
        fi
        if (( _c1_fake == 1 )); then [[ -n "$_c1_pid" ]] && _c1_kill_tree "$_c1_pid" "$_c1_tmp/xray"; rm -f "$_c1_tmp/xray"; fi
        rm -rf "$_c1_tmp"
    fi
    grep -Fq 'persisted traffic state is unreadable or invalid' <<< "$traffic_body" || { echo 'FAIL: traffic monitor invalid persisted state must fail closed'; failures=$((failures + 1)); }
    grep -q '^reorder_ss_whitelist_rules_one() {' "$source_body_file" || { echo 'FAIL: firewall reorder transaction missing'; failures=$((failures + 1)); }
    grep -q '^manage_specified_ip() {' "$source_body_file" || { echo 'FAIL: specified-IP menu missing'; failures=$((failures + 1)); }
    grep -q '^specip_entries_from_inventory() {' "$source_body_file" || { echo 'FAIL: specified-IP inventory mapping missing'; failures=$((failures + 1)); }
    grep -q '^specip_ssh_source_ip() {' "$source_body_file" || { echo 'FAIL: specified-IP SSH source helper missing'; failures=$((failures + 1)); }
    grep -Fq '_specip_trial_confirm_or_rollback' "$source_body_file" || { echo 'FAIL: specified-IP trial rollback missing'; failures=$((failures + 1)); }
    grep -Fq '16) manage_specified_ip ;;' "$source_body_file" || { echo 'FAIL: toolbox 16 must open specified-IP menu'; failures=$((failures + 1)); }
    grep -Fq 'exec {lock_fd}>>"$lock_file"' "$source_body_file" || { echo 'FAIL: firewall reorder transaction lock missing'; failures=$((failures + 1)); }
    grep -Fq '[[ "$lock_fd" =~ ^[0-9]+$ ]]' "$source_body_file" || { echo 'FAIL: __abox_firewall_unlock "$lock_fd"; lock_fd='' must guard empty lock_fd'; failures=$((failures + 1)); }
    # P1-19 (20261130): the status lock fd is dynamically allocated
    # (never the hardcoded 8, which could be the caller's); the
    # assertion still requires a shared non-blocking flock.
    grep -Fq 'flock -s -n "$_status_lock_fd"' "$source_body_file" || { echo 'FAIL: status/preflight must use shared non-blocking flock'; failures=$((failures + 1)); }
    grep -Fq 'abox_mktemp_exec_dir A-Box-test-tool' "$source_body_file" || { echo 'FAIL: mirrored test script temp must use private mktemp dir'; failures=$((failures + 1)); }
    ! grep -Fq 'mktemp /tmp/A-Box-remote.XXXXXX.sh' "$source_body_file" || { echo 'FAIL: remote script temp must not use .sh suffix (BusyBox mktemp requires template to end with XXXXXX)'; failures=$((failures + 1)); }
    grep -Fq 'unset ABOX_DIE_HOOK' "$source_body_file" || { echo 'FAIL: enter_runtime must ignore ambient ABOX_DIE_HOOK'; failures=$((failures + 1)); }

    grep -Fq 'firewall_rollback() {' "$source_body_file" || { echo 'FAIL: firewall reorder rollback helper missing'; failures=$((failures + 1)); }
    grep -Fq 'recovery snapshot preserved at $recovery_snapshot' "$source_body_file" || { echo 'FAIL: firewall rollback conflict must preserve recovery snapshot'; failures=$((failures + 1)); }
    grep -Fq "_restore_input+=$'\\n-D INPUT '" "$source_body_file" || { echo 'FAIL: firewall rollback must remove exact owned rules'; failures=$((failures + 1)); }
    grep -Fq 'iptables-restore backend mismatch' "$source_body_file" || { echo 'FAIL: firewall rollback must match iptables-restore backend before atomic rollback'; failures=$((failures + 1)); }
    grep -Fq 'current_foreign_lines' "$source_body_file" || { echo 'FAIL: firewall rollback must track foreign INPUT rules'; failures=$((failures + 1)); }
    grep -Fq 'path_parent_chain_safe "$ABOX_DIR" || return 1' "$source_body_file" || { echo 'FAIL: rollback restore must validate A-Box parent chain'; failures=$((failures + 1)); }
    grep -Fq 'install -d -m 700 "$ABOX_DIR" || return 1' "$source_body_file" || { echo 'FAIL: rollback restore must recreate a missing A-Box directory'; failures=$((failures + 1)); }
    grep -Fq 'previous_state=$(get_desired_state)' "$source_body_file" || { echo 'FAIL: manual service transitions must snapshot desired state'; failures=$((failures + 1)); }
    grep -Fq 'local pre_state=' "$source_body_file" || { echo 'FAIL: manual service transactions must capture pre-state'; failures=$((failures + 1)); }
    # R16-05: per-service restore routes each changed service through
    # restore_managed_service_state with its own singleton journals
    # (the old whole-journal call shape is gone; the guard is the same
    # function, so the expected-state conflict preflight still applies).
    grep -Fq 'restore_managed_service_state "$_rb_sp" "$_rb_se"' "$source_body_file" || { echo 'FAIL: manual service rollback must use expected-state conflict guards'; failures=$((failures + 1)); }
    grep -Fq 'current_state_before=$(managed_service_state_value' "$source_body_file" || { echo 'FAIL: service rollback must recheck state before mutation'; failures=$((failures + 1)); }
    grep -Fq 'start_abox_service_soft "$srv"' "$source_body_file" || { echo 'FAIL: manual start must use non-fatal service start path'; failures=$((failures + 1)); }
    declare -p redacted_json >/dev/null 2>&1 && declare -p redacted_headers >/dev/null 2>&1 || { echo 'FAIL: redaction self-test variables are not separated'; failures=$((failures + 1)); }
    grep -Fq 'target_ref="$ABOX_RESOLVED_XRAY_VERSION"' "$source_body_file" || { echo 'FAIL: Xray core-only upgrade must use centralized compatibility version'; failures=$((failures + 1)); }
    grep -q '^core_post_upgrade_health_gate() {' "$0" || { echo 'FAIL: core post-upgrade health gate missing'; failures=$((failures + 1)); }
    # L15 (R62-L02): the health gate now lives in _core_upgrade_commit_install
    # (shared by all three cores); check the wiring instead of the old
    # inline call sites: the helper must enforce the gate, and the xray /
    # sing-box call sites must pass their own health argument through.
    grep -Fq 'core_post_upgrade_health_gate "$health_arg"' "$source_body_file" || { echo 'FAIL: Xray post-upgrade health gate not enforced'; failures=$((failures + 1)); }
    grep -Fq '_core_upgrade_commit_install xray xray' "$source_body_file" || { echo 'FAIL: Xray post-upgrade health gate not enforced'; failures=$((failures + 1)); }
    grep -Fq '_core_upgrade_commit_install sing-box singbox' "$source_body_file" || { echo 'FAIL: sing-box post-upgrade health gate not enforced'; failures=$((failures + 1)); }
    # Audit 2026-10-14: regression guards for P1-1/P1-2/P2/P3 fixes.
    declare -F stop_abox_service_soft >/dev/null || { echo 'FAIL: stop_abox_service_soft must be defined'; failures=$((failures + 1)); }
    # B9-02: core_tls_listen_ports removed (was dead code).
    grep -Fq "svc='sing-box'" "$source_body_file" || { echo 'FAIL: health gate must map singbox to sing-box systemd unit'; failures=$((failures + 1)); }
    grep -Fq "ota_choice=''" "$source_body_file" || { echo 'FAIL: ota_choice must be cleared before read'; failures=$((failures + 1)); }
    grep -Fq "Policy: latest-first (user directive)" "$source_body_file" || { echo 'FAIL: test-script must stay latest-first with verified-mirror fallback'; failures=$((failures + 1)); }
    _traffic_menu=$(sed -n '/^traffic_management_menu() {$/,/^manage_ss_whitelist()/p' "$0") || _traffic_menu=''
    _setup_line=$(grep -n -m1 'setup_traffic_monitor' <<< "$_traffic_menu" | cut -d: -f1 || true)
    _update_line=$(grep -n -m1 'update_traffic_state_atomically "$limit_gb" "$mode_choice"' <<< "$_traffic_menu" | cut -d: -f1 || true)
    [[ "$_setup_line" =~ ^[0-9]+$ && "$_update_line" =~ ^[0-9]+$ && "$_setup_line" -lt "$_update_line" ]] || { echo 'FAIL: quota monitor must be provisioned before quota-state commit'; failures=$((failures + 1)); }
    grep -q '^capture_vnstat_runtime_state() {' "$0" || { echo 'FAIL: traffic transaction vnStat snapshot helper missing'; failures=$((failures + 1)); }
    grep -q '^traffic_restore_cron_block() {' "$0" || { echo 'FAIL: traffic transaction must restore only the A-Box TRAFFIC cron block'; failures=$((failures + 1)); }
    grep -q '^traffic_quota_transaction_rollback() {' "$0" || { echo 'FAIL: traffic quota rollback helper missing'; failures=$((failures + 1)); }
    grep -Fq 'expected_vnstat' "$source_body_file" || { echo 'FAIL: traffic rollback must not reuse cron expected-state variable for vnStat'; failures=$((failures + 1)); }
    grep -Fq 'ABOX_DIE_HOOK=traffic_quota_menu_die_rollback' "$source_body_file" || { echo 'FAIL: traffic setup/commit failure must trigger transaction rollback'; failures=$((failures + 1)); }
    grep -q '^firewall_snapshot_is_abox_managed() {' "$source_body_file" || { echo 'FAIL: firewall persistence ownership gate missing'; failures=$((failures + 1)); }
    grep -Fq 'auxiliary_content_is_abox_managed "$fw_file" /etc/ddr/firewall_restore.sh || return 1' "$source_body_file" || { echo 'FAIL: firewall persistence must preflight ownership before service deletion'; failures=$((failures + 1)); }
    grep -Fq '(( uid != 0 && gid != 0 )) || return 1' "$source_body_file" || { echo 'FAIL: runtime service identity must never resolve to root UID/GID'; failures=$((failures + 1)); }
    grep -Fq 'prepare_abox_runtime_permissions "$srv" || return 1' "$source_body_file" || { echo 'FAIL: restore must reapply runtime service permissions before start'; failures=$((failures + 1)); }
    grep -q '^install_optional_package() {' "$0" || { echo 'FAIL: optional package installer missing'; failures=$((failures + 1)); }
    grep -q '^ensure_abox_log_file() {' "$0" || { echo 'FAIL: safe A-Box log file gate missing'; failures=$((failures + 1)); }
    grep -q 'firewalld_zone_for_abox' "$source_body_file" || { echo 'FAIL: firewalld zone-aware routing missing'; failures=$((failures + 1)); }
    grep -Fq 'read -r -p "$(tr_msg main_command)" choice || exit 0' "$source_body_file" || { echo 'FAIL: main menu must use EOF-safe non-readline input'; failures=$((failures + 1)); }
    grep -q '^prompt_hy2_bandwidth_mbps_input() {' "$0" || { echo 'FAIL: HY2 bandwidth prompt helper missing'; failures=$((failures + 1)); }
    grep -Fq 'valid_traffic_limit_gb "$limit_gb"' "$source_body_file" || { echo 'FAIL: traffic-limit prompt must use the persisted traffic-limit validator'; failures=$((failures + 1)); }
    grep -Fq 'read -r -p "$prompt" input || return 1' "$source_body_file" || { echo 'FAIL: looped input prompts must return failure on EOF'; failures=$((failures + 1)); }
    grep -Fq 'VLESS_PORT=$(prompt_port_input "$L_VISION" "$DEF_V_PORT" vless_port) || die' "$source_body_file" || { echo 'FAIL: prompt command substitutions must propagate EOF failure'; failures=$((failures + 1)); }
    grep -Fq 'exec < /dev/tty || die' "$source_body_file" || { echo 'FAIL: need_interactive_tty must fail fast when opening /dev/tty fails'; failures=$((failures + 1)); }
    # L12: the two residual hardcoded no-TTY refusals must go through i18n,
    # and the non-interactive CLI entry must resolve the language first
    # (same root cause as the A-leg enter_runtime fix).
    grep -Fq 'tr_msg legacy_xl_retire_noninteractive' "$source_body_file" || { echo 'FAIL: retired xray-latest non-interactive refusal must use i18n'; failures=$((failures + 1)); }
    grep -Fq 'tr_msg legacy_backup_no_checksum_noninteractive' "$source_body_file" || { echo 'FAIL: legacy backup no-checksum non-interactive refusal must use i18n'; failures=$((failures + 1)); }
    awk '/^prepare_noninteractive_file_operation\(\) \{/,/^}/' "$source_body_file" | grep -Fq 'detect_lang' || { echo 'FAIL: prepare_noninteractive_file_operation must resolve language before its messages'; failures=$((failures + 1)); }
    if grep -Eq '(^|[[:space:];])read[[:space:]]+-r[[:space:]]+-e(p)?([[:space:]]|$)' "$0" || grep -Eq '(^|[[:space:];])read[[:space:]]+-r[[:space:]]+-e[[:space:]]+-p([[:space:]]|$)' "$0"; then
        echo 'FAIL: interactive reads must not use readline mode because Ctrl-D/EOF can stall on PTY inputs'
        failures=$((failures + 1))
    fi
    if remove_core_family_force __A_BOX_INVALID_CORE_FAMILY__; then
        echo 'FAIL: core path enumeration failure must abort forced cleanup'
        failures=$((failures + 1))
    fi
    grep -Fq 'local -a paths=()' "$source_body_file" || { echo 'FAIL: forced core cleanup must preflight all paths before deletion'; failures=$((failures + 1)); }
    grep -Fq 'core_paths=$(core_family_paths "$srv") || return 1' "$source_body_file" || { echo 'FAIL: ownership recording must not swallow core path enumeration errors'; failures=$((failures + 1)); }
    grep -q '^backup_root_contains_service() {' "$0" || { echo 'FAIL: backup service path checker missing'; failures=$((failures + 1)); }
    grep -Fq 'core_paths=$(core_family_paths "$srv") || { rm -rf "$work"; die "Core path enumeration failed during backup: $srv"; }' "$source_body_file" || { echo 'FAIL: backup core path enumeration must fail closed'; failures=$((failures + 1)); }
    grep -Fq 'def path_is_mountpoint(path):' "$source_body_file" || { echo 'FAIL: core ownership recording must use mountinfo-aware mount detection'; failures=$((failures + 1)); }
    grep -Fq 'fail closed instead of using the weaker ismount()' "$source_body_file" || { echo 'FAIL: destructive manifest removal must not fall back to weak mount detection'; failures=$((failures + 1)); }
    if sed -n "/^python3 -I - \"\$srv\" \"\$ABOX_CORE_OWNERSHIP\" <<'PY_CORE_REMOVE'$/,/^PY_CORE_REMOVE$/p" "$0" | grep -Fq 'return os.path.ismount(path)'; then
        echo 'FAIL: destructive manifest removal still contains fail-open mountinfo fallback'
        failures=$((failures + 1))
    fi
    path_tree_has_mountpoint /proc || { echo 'FAIL: mountpoint guard does not detect /proc'; failures=$((failures + 1)); }
    ! path_tree_has_mountpoint "$tmp" || { echo 'FAIL: mountpoint guard falsely reports self-test temp directory'; failures=$((failures + 1)); }
    if command -v python3 >/dev/null 2>&1; then
        _prod_decode=$(sed -n "/^def decode_mountinfo_path(value):/,/return/p" "$0" | head -2)
        python3 -I - "$_prod_decode" <<'PY_MOUNTINFO_DECODE_TEST' || { echo 'FAIL: mountinfo path decoder must decode octal escapes in one pass'; failures=$((failures + 1)); }
import re, sys
exec(sys.argv[1])
checks = {
    r'/mnt/a\040b': '/mnt/a b',
    r'/mnt/a\011b': '/mnt/a\tb',
    r'/mnt/a\012b': '/mnt/a\nb',
    r'/mnt/a\134011b': r'/mnt/a\011b',
}
for raw, expected in checks.items():
    if decode_mountinfo_path(raw) != expected:
        raise SystemExit(1)
PY_MOUNTINFO_DECODE_TEST
    fi
    if command -v python3 >/dev/null 2>&1; then
        python3 -I - "$0" <<'PY_MOUNTINFO_DECODE_CONSISTENCY' || { echo 'FAIL: mountinfo path decoder copies disagree'; failures=$((failures + 1)); }
import re, sys
src = open(sys.argv[1]).read().splitlines()
blocks, cur = [], None
for line in src:
    if line.startswith('def decode_mountinfo_path(value):'):
        cur = [line]
    elif cur is not None:
        cur.append(line)
        if line.lstrip().startswith('return '):
            blocks.append('\n'.join(cur))
            cur = None
assert len(blocks) == 2, 'expected 2 decode copies, got %d' % len(blocks)
vecs = [r'/mnt/a\040b', r'/mnt/a\134011b', r'/mnt/plain', r'/x\011y']
outs = []
for b in blocks:
    ns = {}
    exec(b, {'re': re}, ns)
    outs.append([ns['decode_mountinfo_path'](v) for v in vecs])
assert outs[0] == outs[1], 'decode copies disagree'
PY_MOUNTINFO_DECODE_CONSISTENCY
    fi
    if command -v python3 >/dev/null 2>&1; then
        _guard_fail_bin="$tmp/.A-Box-failing-python"
        _guard_fail_fixture="$tmp/.guard-target"
        printf '%s\n' '#!/usr/bin/env bash' 'exit 42' > "$_guard_fail_bin" || { echo 'FAIL: mount helper failure-test fixture creation'; failures=$((failures + 1)); }
        chmod 700 "$_guard_fail_bin" || { echo 'FAIL: mount helper failure-test fixture chmod'; failures=$((failures + 1)); }
        ln -sf -- "$_guard_fail_bin" "$tmp/python3" || { echo 'FAIL: mount helper failure-test python shim'; failures=$((failures + 1)); }
        if ! ( PATH="${tmp}:$PATH"; path_tree_has_mountpoint "$tmp" ); then
            echo 'FAIL: path_tree_has_mountpoint must fail closed on helper errors'; failures=$((failures + 1))
        fi
        if ! ( PATH="${tmp}:$PATH"; path_is_mountpoint "$tmp" ); then
            echo 'FAIL: path_is_mountpoint must fail closed on helper errors'; failures=$((failures + 1))
        fi
        mkdir -p "$_guard_fail_fixture" || { echo 'FAIL: mount helper target fixture creation'; failures=$((failures + 1)); }
        if ! ( PATH="${tmp}:$PATH"; core_family_paths() { printf '%s\n' "$_guard_fail_fixture"; }; ! remove_core_family_force xray ); then
            echo 'FAIL: remove_core_family_force did not fail closed on mount-helper error'; failures=$((failures + 1))
        elif [[ ! -d "$_guard_fail_fixture" ]]; then
            echo 'FAIL: remove_core_family_force deleted target after mount-helper error'; failures=$((failures + 1))
        fi
        rm -f -- "$tmp/python3" "$_guard_fail_bin"
        rm -rf -- "$_guard_fail_fixture"
    fi
    grep -Fq '/proc/self/mountinfo' "$source_body_file" || { echo 'FAIL: core ownership record/remove mountpoint guard missing'; failures=$((failures + 1)); }
    grep -q 'Restore cleanup encountered a mountpoint' "$source_body_file" || { echo 'FAIL: restore cleanup mountpoint guard missing'; failures=$((failures + 1)); }
    grep -Fq 'path_tree_has_mountpoint "$path" && return 1' "$source_body_file" || { echo 'FAIL: source-absent restore must guard the entire target tree for nested mounts'; failures=$((failures + 1)); }
    grep -Fq 'remove_owned_runtime_helper "$ABOX_DIR/geo_update.sh"' "$source_body_file" || { echo 'FAIL: Geo helper deletion must be ownership-gated'; failures=$((failures + 1)); }
    grep -q 'validate_backup_core_init_compatibility' "$source_body_file" || { echo 'FAIL: restore must preflight backup/current init compatibility before destructive changes'; failures=$((failures + 1)); }
    grep -Fq 'path_parent_chain_safe /etc/fail2ban/filter.d/A-Box.conf' "$source_body_file" || { echo 'FAIL: Fail2Ban filter parent chain must be checked before mkdir/write'; failures=$((failures + 1)); }
    grep -Fq 'path_parent_chain_safe /etc/fail2ban/jail.d/A-Box.local' "$source_body_file" || { echo 'FAIL: Fail2Ban jail parent chain must be checked before mkdir/write'; failures=$((failures + 1)); }
    grep -Fq 'path_parent_chain_safe /etc/sysctl.d/99-A-Box-tune.conf || return 1' "$source_body_file" || { echo 'FAIL: tune restore must check sysctl parent chain before restore'; failures=$((failures + 1)); }
    grep -Fq 'path_parent_chain_safe /etc/security/limits.d/A-Box.conf || return 1' "$source_body_file" || { echo 'FAIL: tune restore must check limits parent chain before restore'; failures=$((failures + 1)); }
    grep -Fq 'path_parent_chain_safe /etc/conf.d/hysteria || die' "$source_body_file" || { echo 'FAIL: Hysteria OpenRC conf.d parent chain guard missing'; failures=$((failures + 1)); }
    grep -Fq 'path_parent_chain_safe /etc/conf.d/xray || die' "$source_body_file" || { echo 'FAIL: Xray OpenRC conf.d parent chain guard missing'; failures=$((failures + 1)); }
    grep -Fq 'path_parent_chain_safe /etc/conf.d/sing-box || die' "$source_body_file" || { echo 'FAIL: sing-box OpenRC conf.d parent chain guard missing'; failures=$((failures + 1)); }
    grep -Fq 'aux_paths=$(managed_auxiliary_paths) ||' "$source_body_file" || { echo 'FAIL: backup must not swallow managed auxiliary path enumeration errors through process substitution'; failures=$((failures + 1)); }
    # R16-03: the reclaim branches (and their lock_dir_created flag)
    # are gone; creation ownership is now tracked by the identity pin
    # (_fb_id: dev:ino captured at mkdir, verified before any cleanup
    # touches the dir), which the failure cleanup below still checks.
    grep -Fq '_fb_id=$(stat -Lc' "$source_body_file" || { echo 'FAIL: fallback runtime lock must track newly created directory for rollback'; failures=$((failures + 1)); }
    if command -v flock >/dev/null 2>&1; then
        (
            _saved_lock_fallback="$LOCK_FALLBACK_DIR"
            LOCK_FALLBACK_DIR="$tmp/.A-Box-fallback-lock-regression"
            # G10b-7: the old shape (`! acquire` + path check as two
            # unchained statements) let a wrongly-succeeding acquire
            # pass, and never proved the injected chown failure fired.
            # Assert all three: acquire fails, the injection fired, and
            # no lock dir remains.
            chown() { : > "$tmp/.A-Box-fallback-lock-chown-called"; return 42; }
            acquire_fallback_runtime_lock && exit 1
            [[ -e "$tmp/.A-Box-fallback-lock-chown-called" ]] || exit 1
            [[ ! -e "$LOCK_FALLBACK_DIR" && ! -L "$LOCK_FALLBACK_DIR" ]]
        ) || { echo 'FAIL: fallback runtime lock failure must clean newly created lock directory'; failures=$((failures + 1)); }
    fi
    grep -Fq 'Backup init system is incompatible with the current VPS; restore was aborted before destructive changes.' "$source_body_file" || { echo 'FAIL: manual restore must abort cross-init backups before destructive changes'; failures=$((failures + 1)); }
    grep -Fq 'service_active_state_value() {' "$source_body_file" || { echo 'FAIL: service active-state helper missing'; failures=$((failures + 1)); }
    _svc_test_bin="$tmp/service-state-bin"
    mkdir -m 700 "$_svc_test_bin" || { echo 'FAIL: service-state test directory'; failures=$((failures + 1)); }
    cat > "$_svc_test_bin/systemctl" <<'EOF_SVC_TEST_SYSTEMCTL' || { echo 'FAIL: service-state systemctl fixture'; failures=$((failures + 1)); }
#!/usr/bin/env bash
# ST-09: log every invocation so the rollback-guard test can prove
# the rejection happened before any service change, not just that
# the return code was non-zero.
if [[ -n "${ABOX_SELFTEST_SVC_LOG:-}" ]]; then printf '%s\n' "$*" >> "$ABOX_SELFTEST_SVC_LOG"; fi
case "$1 $2 $3 $4" in
  'show -p ActiveState --value')
    [[ "${ABOX_SELFTEST_SERVICE_QUERY_FAIL:-0}" == 1 ]] && exit 42
    printf '%s\n' active
    ;;
  'show -p UnitFileState --value')
    [[ "${ABOX_SELFTEST_SERVICE_QUERY_FAIL:-0}" == 1 ]] && exit 42
    printf '%s\n' enabled
    ;;
  *) exit 0 ;;
esac
EOF_SVC_TEST_SYSTEMCTL
    chmod 700 "$_svc_test_bin/systemctl" || { echo 'FAIL: service-state systemctl fixture chmod'; failures=$((failures + 1)); }
    local _svc_test_saved_path="$PATH" _svc_test_saved_init='' _svc_test_saved_init_set=0
    if [[ ${INIT_SYS+x} ]]; then _svc_test_saved_init="$INIT_SYS"; _svc_test_saved_init_set=1; fi
    PATH="${_svc_test_bin}:$PATH"
    systemd_available() { return 0; }
    INIT_SYS=systemd
    _svc_guard_pre="$tmp/service-guard-pre.state"
    _svc_guard_expected="$tmp/service-guard-expected.state"
    _svc_guard_log="$tmp/service-guard.log"
    printf '%s\n' 'xray|0|disabled' > "$_svc_guard_pre"
    printf '%s\n' 'xray|1|enabled' > "$_svc_guard_expected"
    chmod 600 "$_svc_guard_pre" "$_svc_guard_expected"
    if (( EUID == 0 )); then
        chown root:root "$_svc_guard_pre" "$_svc_guard_expected" || { echo 'FAIL: root service-state fixture ownership setup'; failures=$((failures + 1)); }
        _svc_guard_saved_state_fn=$(declare -f managed_service_state_value)
        _svc_guard_saved_owns_fn=$(declare -f abox_owns_service)
        managed_service_state_value() { printf '%s\n' 'xray|1|disabled'; }
        abox_owns_service() { return 0; }
        : > "$_svc_guard_log"
        export ABOX_SELFTEST_SVC_LOG="$_svc_guard_log"
        if restore_managed_service_state "$_svc_guard_pre" "$_svc_guard_expected" >/dev/null 2>&1; then
            echo 'FAIL: service rollback must reject externally changed state'
            failures=$((failures + 1))
        fi
        unset ABOX_SELFTEST_SVC_LOG
        # ST-09: the rejection must happen before any service change --
        # a rollback that stopped a service and then failed would still
        # return non-zero, so the return code alone proves nothing.
        [[ ! -s "$_svc_guard_log" ]] || { echo 'FAIL: service rollback issued service changes before rejecting externally changed state'; failures=$((failures + 1)); }
        eval "$_svc_guard_saved_state_fn"
        eval "$_svc_guard_saved_owns_fn"
    else
        echo 'SELF_TEST_NOTE: root-only service rollback fixture skipped for non-root execution' >&2
    fi
    export ABOX_SELFTEST_SERVICE_QUERY_FAIL=1
    if service_active_state_value xray >/dev/null 2>&1; then
        echo 'FAIL: systemd active-state query error was accepted'
        failures=$((failures + 1))
    fi
    export ABOX_SELFTEST_SERVICE_QUERY_FAIL=0
    [[ "$(service_active_state_value xray 2>/dev/null)" == 1 ]] || { echo 'FAIL: systemd active-state success decode'; failures=$((failures + 1)); }
    PATH="$_svc_test_saved_path"
    if (( _svc_test_saved_init_set )); then INIT_SYS="$_svc_test_saved_init"; else unset INIT_SYS; fi

    cat > "$_svc_test_bin/rc-service" <<'EOF_SVC_TEST_RCSERVICE' || { echo 'FAIL: service-state rc-service fixture'; failures=$((failures + 1)); }
#!/usr/bin/env bash
if [[ "$2" == status ]]; then exit "${ABOX_SELFTEST_RC_STATUS:-3}"; fi
exit 0
EOF_SVC_TEST_RCSERVICE
    cat > "$_svc_test_bin/rc-update" <<'EOF_SVC_TEST_RCUPDATE' || { echo 'FAIL: service-state rc-update fixture'; failures=$((failures + 1)); }
#!/usr/bin/env bash
if [[ "$1" == 'show' && "$2" == 'default' ]]; then
    [[ "${ABOX_SELFTEST_RC_UPDATE_FAIL:-0}" == 1 ]] && exit 42
    printf '%s\n' 'xray | default'
    exit 0
fi
exit 0
EOF_SVC_TEST_RCUPDATE
    chmod 700 "$_svc_test_bin/rc-service" "$_svc_test_bin/rc-update" || { echo 'FAIL: OpenRC service-state fixture chmod'; failures=$((failures + 1)); }
    PATH="${_svc_test_bin}:$PATH"
    INIT_SYS=openrc
    export ABOX_SELFTEST_RC_STATUS=42 ABOX_SELFTEST_RC_UPDATE_FAIL=0
    if service_active_state_value xray >/dev/null 2>&1; then
        echo 'FAIL: OpenRC active-state query error was accepted'
        failures=$((failures + 1))
    fi
    export ABOX_SELFTEST_RC_STATUS=0 ABOX_SELFTEST_RC_UPDATE_FAIL=1
    if service_enabled_state_value xray >/dev/null 2>&1; then
        echo 'FAIL: OpenRC enabled-state query error was accepted'
        failures=$((failures + 1))
    fi
    export ABOX_SELFTEST_RC_STATUS=3 ABOX_SELFTEST_RC_UPDATE_FAIL=0
    [[ "$(service_active_state_value xray 2>/dev/null)" == 0 ]] || { echo 'FAIL: OpenRC stopped-state decode'; failures=$((failures + 1)); }
    PATH="$_svc_test_saved_path"
    if (( _svc_test_saved_init_set )); then INIT_SYS="$_svc_test_saved_init"; else unset INIT_SYS; fi
    unset ABOX_SELFTEST_SERVICE_QUERY_FAIL ABOX_SELFTEST_RC_STATUS ABOX_SELFTEST_RC_UPDATE_FAIL

    _canon_env_tmp="$tmp/.canonical-port-env"
    printf '%s\n' 'CORE=xray' 'MODE=SS' 'SS_PORT="02053"' > "$_canon_env_tmp" || { echo 'FAIL: canonical-port env fixture creation'; failures=$((failures + 1)); }
    chmod 600 "$_canon_env_tmp" || { echo 'FAIL: canonical-port env fixture chmod'; failures=$((failures + 1)); }
    if (( EUID == 0 )); then chown root:root "$_canon_env_tmp" || { echo 'FAIL: canonical-port env fixture ownership'; failures=$((failures + 1)); }; fi
    if load_abox_env "$_canon_env_tmp" >/dev/null 2>&1; then
        echo 'FAIL: persisted .env accepted non-canonical port with leading zero'
        failures=$((failures + 1))
    fi
    declare -F load_optional_abox_env_or_die >/dev/null 2>&1 || { echo 'FAIL: safe optional env loader missing'; failures=$((failures + 1)); }
    if ! ( unset ABOX_DIE_HOOK; ABOX_ENV="$tmp/.env-not-present"; load_optional_abox_env_or_die ); then
        echo 'FAIL: optional env loader rejected a genuinely absent first-install state'
        failures=$((failures + 1))
    fi
    _invalid_env="$tmp/.env-invalid-existing"
    printf '%s\n' 'UNKNOWN_KEY=unexpected' > "$_invalid_env" || { echo 'FAIL: invalid env fixture creation'; failures=$((failures + 1)); }
    chmod 600 "$_invalid_env" || { echo 'FAIL: invalid env fixture chmod'; failures=$((failures + 1)); }
    if ( unset ABOX_DIE_HOOK; ABOX_ENV="$_invalid_env"; load_optional_abox_env_or_die ) >/dev/null 2>&1; then
        echo 'FAIL: optional env loader accepted an existing invalid state file'
        failures=$((failures + 1))
    fi
    # M-08(3) quoter split: write_env must persist $/backtick/! values
    # exactly, and load_abox_env must read them back unchanged.
    # End-to-end guard (no sed extraction: see L-08).
    if (( EUID == 0 )); then
        _qt_dir="$tmp/.quoter-e2e"
        mkdir -p "$_qt_dir" || { echo 'FAIL: quoter e2e fixture mkdir'; failures=$((failures + 1)); }
        if ( unset ABOX_DIE_HOOK; ABOX_ENV="$_qt_dir/.env" ABOX_DIR="$_qt_dir" CORE=xray MODE=VISION SS_PASS='p$ss' HY2_PASS='a`b`c' HY2_MASQ_URL='https://example.com/cb?x=a!b' HY2_OBFS="a'b" write_env >/dev/null 2>&1 ); then
            if load_abox_env "$_qt_dir/.env" >/dev/null 2>&1; then
                [[ "${SS_PASS:-}" == 'p$ss' ]] || { echo "FAIL: quoter e2e round-trip corrupted SS_PASS (got '${SS_PASS:-}')"; failures=$((failures + 1)); }
                [[ "${HY2_PASS:-}" == 'a`b`c' ]] || { echo "FAIL: quoter e2e round-trip corrupted HY2_PASS (got '${HY2_PASS:-}')"; failures=$((failures + 1)); }
                [[ "${HY2_MASQ_URL:-}" == 'https://example.com/cb?x=a!b' ]] || { echo "FAIL: quoter e2e round-trip corrupted HY2_MASQ_URL (got '${HY2_MASQ_URL:-}')"; failures=$((failures + 1)); }
                [[ "${HY2_OBFS:-}" == "a'b" ]] || { echo "FAIL: quoter e2e round-trip corrupted HY2_OBFS (got '${HY2_OBFS:-}')"; failures=$((failures + 1)); }
            else
                echo 'FAIL: quoter e2e env failed to load'
                failures=$((failures + 1))
            fi
        else
            echo 'FAIL: quoter e2e write_env failed'
            failures=$((failures + 1))
        fi
        clear_abox_env_vars
    else
        echo 'SELF_TEST_NOTE: quoter round-trip fixture skipped for non-root execution' >&2
    fi
    # P2-03: Return code contract — 0=success, 1=general failure, 2=preflight failure.
    # Applies to CLI top-level and rollback orchestrators; NOT to polymorphic internals.
    grep -Fq 'P2-03 Return Code Contract' "$source_body_file" || { echo 'FAIL: P2-03 return code contract not documented'; failures=$((failures + 1)); }
    # traffic_quota_transaction_rollback: missing tx_dir is a preflight failure (return 2).
    traffic_quota_transaction_rollback "/nonexistent-tx-dir-$$" >/dev/null 2>&1; _rc=$?
    (( _rc == 2 )) || { echo "FAIL: traffic rollback preflight must return 2, got $_rc"; failures=$((failures + 1)); }
    # Polymorphic internals must NOT be standardized (callers depend on case $?):
    # remove_recorded_core_family uses 2/3/4; core_version_upgrade_decision uses 2/3/4.
    grep -Fq 'remove_recorded_core_family() {' "$source_body_file" || { echo 'FAIL: remove_recorded_core_family missing'; failures=$((failures + 1)); }
    if (( failures > 0 )); then
        _selftest_check_live_abox_sig
        echo "SELF_TEST_FAILED=$failures"
        selftest_cleanup
        return 1
    fi

    # Read-only status reporting must distinguish an inactive service from an
    # unqueryable service; query failure is an unknown state, not "stopped".
    _status_owns_orig=$(declare -f abox_owns_service)
    _status_state_orig=$(declare -f service_active_state_value)
    abox_owns_service() { return 0; }
    service_active_state_value() { printf '0\n'; return 0; }
    [[ "$(service_report_state xray)" == 'inactive' ]] || { echo 'FAIL: inactive service status'; failures=$((failures + 1)); }
    service_active_state_value() { return 1; }
    [[ "$(service_report_state xray)" == 'unknown' ]] || { echo 'FAIL: unknown service status'; failures=$((failures + 1)); }
    eval "$_status_owns_orig"
    eval "$_status_state_orig"

    # A mixed active/unknown stack must not collapse to a plain "stopped" UI.
    _status_owns_orig=$(declare -f abox_owns_service)
    _status_state_orig=$(declare -f service_active_state_value)
    abox_owns_service() { [[ "$1" == xray || "$1" == hysteria ]]; }
    service_active_state_value() {
        case "$1" in
            xray) printf '1\n' ;;
            hysteria) return 1 ;;
            *) printf '0\n' ;;
        esac
    }
    # build_status_str state words are localized; assert the English rendering.
    ( ABOX_LANG=en; [[ "$(build_status_str)" == *'Xray'* && "$(build_status_str)" == *'State Unknown'* ]] ) || { echo 'FAIL: mixed active/unknown status UI'; failures=$((failures + 1)); }
    eval "$_status_owns_orig"
    eval "$_status_state_orig"

    # A managed-service state query failure must not be treated as "no services"
    # during deployment replacement confirmation.  Unknown state must reach the
    # confirmation path rather than silently auto-approving a destructive change.
    managed_services_active__orig=$(declare -f managed_services_active)
    read__orig=$(declare -f read 2>/dev/null || true)
    die__orig=$(declare -f die)
    managed_services_active() { return 2; }
    # ST-11: the mock read records every call and its prompt -- the old
    # test only asserted the overall non-zero return, which also holds
    # when the function aborts on the query failure WITHOUT consulting
    # the user (never prompting) or when the prompt itself errors.
    # GPT re-review (2026-12-03): the prompt text must be the -p
    # ARGUMENT, not merely present somewhere in the argv -- with -p
    # dropped, bash treats the text as a variable name and shows no
    # prompt, yet a substring check still passes. Record the -p value.
    _confirm_read_calls=0
    _confirm_read_p_arg=''
    _confirm_expect_prompt=$(tr_msg dp_choice_prompt 2>/dev/null)
    read() {
        _confirm_read_calls=$((_confirm_read_calls + 1))
        local _ra='' _prev=''
        for _ra in "$@"; do
            if [[ "$_prev" == '-p' ]]; then _confirm_read_p_arg="$_ra"; fi
            _prev="$_ra"
        done
        answer='N'; return 0
    }
    die() { return 99; }
    clear_abox_env_vars
    CORE=''; MODE=''
    # SELFTEST-ISOLATION (leftover 20261126): confirm_deployment_replacement
    # reloads $ABOX_ENV when CORE/MODE are empty, and load_abox_env parses
    # the state file with `while IFS= read -r -d '' key` -- which invokes
    # THIS fixture's mocked `read` (always returns 0, never assigns key),
    # so the loop body expands unset $key under `set -u` and aborts the
    # whole self-test shell (`key: unbound variable`, exit 1, no verdict;
    # stderr is swallowed by the caller's >/dev/null 2>&1). On a host
    # without /etc/ddr/.env the load fails early at the readability guard
    # and the fixture passes, so the bug only fires on a live host.
    # Point ABOX_ENV at a nonexistent temp path so the load fails early
    # exactly as on a clean host -- and the fixture keeps testing its
    # intended path (query failure -> confirmation prompt, not a silent
    # auto-approve driven by a reloaded live CORE/MODE).
    _confirm_old_env="${ABOX_ENV:-}"
    ABOX_ENV="$tmp/no-live-abox.env"
    if confirm_deployment_replacement xray VISION >/dev/null 2>&1; then
        echo 'FAIL: managed-service state query failure was silently auto-approved'
        failures=$((failures + 1))
    fi
    # ST-11: the query failure must reach the confirmation prompt (the
    # user is actually asked), not merely produce a non-zero return.
    (( _confirm_read_calls >= 1 )) || { echo 'FAIL: query failure must reach the confirmation prompt (read never called)'; failures=$((failures + 1)); }
    [[ -n "$_confirm_expect_prompt" && "$_confirm_read_p_arg" == "$_confirm_expect_prompt" ]] || { echo 'FAIL: query failure must present the deployment choice prompt via read -p'; failures=$((failures + 1)); }
    if [[ -n "$_confirm_old_env" ]]; then ABOX_ENV="$_confirm_old_env"; else unset ABOX_ENV; fi
    eval "$managed_services_active__orig"
    eval "$die__orig"
    if [[ -n "$read__orig" ]]; then
        eval "$read__orig"
    else
        unset -f read 2>/dev/null || true
    fi
    # Native nftables-only firewalls must be recognized rather than silently
    # treated as an iptables backend. A mocked ruleset keeps this deterministic.
    _selftest_nft_orig=$(declare -f nft 2>/dev/null || true)
    nft() { printf '%s\n' 'table inet filter {' ' chain input {' ' }' '}'; }
    if ! nftables_native_rules_present; then
        echo 'FAIL: native nftables inet table was not detected'
        failures=$((failures + 1))
    fi
    if [[ -n "$_selftest_nft_orig" ]]; then
        eval "$_selftest_nft_orig"
    else
        unset -f nft 2>/dev/null || true
    fi
    # Wallos anti-downgrade comparator and backup/restore transaction tests.
    if ! wallos_version_is_older v1.9.0 v1.10.0; then
        echo 'FAIL: Wallos semver comparison must compare numeric components'
        failures=$((failures + 1))
    fi
    if wallos_version_is_older v2.0.0 v1.99.0; then
        echo 'FAIL: Wallos semver comparison accepted a downgrade as older'
        failures=$((failures + 1))
    fi
    if ! (
        WALLOS_DIR="$tmp/wallos-fixture"
        mkdir -p "$WALLOS_DIR/db" "$WALLOS_DIR/logos" "$WALLOS_DIR/backups" || exit 31
        printf 'before-upgrade\n' > "$WALLOS_DIR/db/state.txt" || exit 32
        printf 'test-db\n' > "$WALLOS_DIR/db/wallos.db" || exit 49
        printf 'old-logo\n' > "$WALLOS_DIR/logos/logo.txt" || exit 33
        printf 'IMAGE=bellamy/wallos:1.2.3\nPORT=8282\nTZ=UTC\n' > "$WALLOS_DIR/.abox-state" || exit 34
        backup=$(wallos_create_backup selftest) || exit 35
        wallos_upgrade_journal_write active 'bellamy/wallos:1.2.3' 8282 UTC 127.0.0.1 "$backup" 1 || exit 46
        [[ "$(stat -c %a "$WALLOS_DIR/.upgrade-transaction")" == 600 ]] || exit 47
        [[ "$(wallos_txn_value "$WALLOS_DIR/.upgrade-transaction" phase)" == active ]] || exit 48
        printf 'partially-migrated\n' > "$WALLOS_DIR/db/state.txt" || exit 36
        printf 'new-logo\n' > "$WALLOS_DIR/logos/logo.txt" || exit 37
        printf 'IMAGE=bellamy/wallos:1.2.4\nPORT=8282\nTZ=UTC\n' > "$WALLOS_DIR/.abox-state" || exit 38
        wallos_restore_backup "$backup" || exit 39
        grep -Fxq 'before-upgrade' "$WALLOS_DIR/db/state.txt" || exit 40
        grep -Fxq 'test-db' "$WALLOS_DIR/db/wallos.db" || exit 49
        grep -Fxq 'old-logo' "$WALLOS_DIR/logos/logo.txt" || exit 41
        grep -Fxq 'IMAGE=bellamy/wallos:1.2.3' "$WALLOS_DIR/.abox-state" || exit 42
        printf 'not-a-valid-gzip\n' > "$WALLOS_DIR/backups/wallos-corrupt.tar.gz" || exit 43
        if wallos_restore_backup "$WALLOS_DIR/backups/wallos-corrupt.tar.gz"; then exit 44; fi
        grep -Fxq 'before-upgrade' "$WALLOS_DIR/db/state.txt" || exit 45
    ); then
        echo 'FAIL: Wallos backup/restore transaction failed or damaged data on invalid archive'
        failures=$((failures + 1))
    fi
    # wallos_status retained-data claim: with the container confirmed
    # gone (docker stubbed), only a non-empty regular db proves data
    # is retained. The marker alone, and an empty db, must not claim
    # it. The retained line is the only one naming $WALLOS_DIR.
    if ! (
        WALLOS_DIR="$tmp/wallos-status-fixture"
        mkdir -p "$WALLOS_DIR/db" || exit 51
        docker() {
            case "${1:-}" in
                container) printf 'Error: No such container: wallos\n' >&2; return 1 ;;
                ps) return 0 ;;
                *) return 1 ;;
            esac
        }
        : > "$WALLOS_DIR/.A-Box-managed" || exit 52
        _ws_out=$(wallos_status 2>&1) || exit 53
        [[ "$_ws_out" != *"$WALLOS_DIR"* ]] || exit 54
        : > "$WALLOS_DIR/db/wallos.db" || exit 55
        _ws_out=$(wallos_status 2>&1) || exit 56
        [[ "$_ws_out" != *"$WALLOS_DIR"* ]] || exit 57
        printf 'db-bytes\n' > "$WALLOS_DIR/db/wallos.db" || exit 58
        _ws_out=$(wallos_status 2>&1) || exit 59
        [[ "$_ws_out" == *"$WALLOS_DIR"* ]] || exit 60
    ); then
        echo 'FAIL: wallos_status must claim retained data only when a non-empty db exists (not marker-only, not empty db)'
        failures=$((failures + 1))
    fi
    # F-05: Ed25519 detached-signature round-trip with a throwaway keypair.
    # Generates a fresh key, signs data, verifies OK; tampered data/sig must FAIL.
    # Also exercises the enforcement gate and anti-replay timestamp check.
    if selftest_has openssl && selftest_has python3; then
        _f05_tdir=$(umask 077; mktemp -d "$tmp/f05.XXXXXX") || { echo 'FAIL: F-05 mktemp'; failures=$((failures + 1)); }
        # M3-B2 (P2-4): the sig-gate messages below are asserted in English;
        # force English for this section (gate messages are translated per ABOX_LANG).
        # GPT-review G5: restore ABOX_LANG exactly -- the old save turned an
        # initially-unset variable into set-to-'' and left an initially
        # set-but-unexported variable exported afterwards.
        _f05_saved_lang_set=0; _f05_saved_lang_exported=0
        if [[ -n "${ABOX_LANG+x}" ]]; then
            _f05_saved_lang_set=1; _f05_saved_lang="$ABOX_LANG"
            [[ "$(declare -p ABOX_LANG 2>/dev/null)" == *'declare -x'* ]] && _f05_saved_lang_exported=1
        fi
        export ABOX_LANG='en'
        if [[ -n "${_f05_tdir:-}" && -d "$_f05_tdir" ]]; then
            # Throwaway keypair (never the production key).
            if openssl genpkey -algorithm ed25519 -out "$_f05_tdir/priv.pem" 2>/dev/null && \
               openssl pkey -in "$_f05_tdir/priv.pem" -pubout -out "$_f05_tdir/pub.pem" 2>/dev/null; then
                _f05_pub_b64=$(python3 -I - "$_f05_tdir/pub.pem" <<'PY_F05_TPUB' 2>/dev/null
import base64, sys
pem = open(sys.argv[1]).read()
der = base64.b64decode(''.join(l for l in pem.splitlines() if '---' not in l))
print(base64.b64encode(der[-32:]).decode())
PY_F05_TPUB
) || _f05_pub_b64=''
                if [[ -n "$_f05_pub_b64" ]]; then
                    printf 'F-05 test fixture data\n' > "$_f05_tdir/data.txt"
                    # Ed25519 CLI signing needs `openssl pkeyutl -rawin` (OpenSSL 3.0+).
                    # On older OpenSSL (e.g. 1.1.1 on RHEL8) the positive roundtrip is
                    # impossible by design; assert the fail-closed behavior instead.
                    if _openssl_has_ed25519; then
                        openssl pkeyutl -sign -inkey "$_f05_tdir/priv.pem" -rawin \
                            -in "$_f05_tdir/data.txt" 2>/dev/null | base64 > "$_f05_tdir/data.txt.sig" || \
                            { echo 'FAIL: F-05 signing'; failures=$((failures + 1)); }
                    else
                        selftest_note 'F-05 positive roundtrip skipped (no Ed25519 CLI support); asserting fail-closed'
                        : > "$_f05_tdir/data.txt.sig"
                    fi
                    # Swap in the throwaway pubkey (save/restore the real array).
                    _f05_saved_pubkeys=("${ABOX_SIGNING_PUBKEYS[@]}")
                    ABOX_SIGNING_PUBKEYS=("f05-selftest:$_f05_pub_b64")
                    # V-C baked ctypes test vector (generated with OpenSSL 3.x;
                    # Ed25519 signatures are deterministic, so this vector is stable).
                    _f05_ct_pub_b64='H0fQSWPH2HDNqN3F6fFbu9Ye5XpY0H3228D3RgO7ixo='
                    _f05_ct_msg_b64='QS1Cb3ggRFMtUTQgY3R5cGVzIHRlc3QgdmVjdG9yIG1lc3NhZ2U='
                    _f05_ct_sig_b64='/4fy58kyo+tkmM1OT/Y2G88bdbKHsMmjsqgZWdH3Ey4koy6dSPelN/2VT2iBPUCr3L3NcxVJ287oimxF3gPxBg=='
                    if _openssl_has_ed25519; then
                        if ! verify_ed25519_detached "$_f05_tdir/data.txt" "$_f05_tdir/data.txt.sig"; then
                            echo 'FAIL: F-05 valid signature rejected'; failures=$((failures + 1))
                        fi
                        if ! ABOX_SIGNING_ENFORCE=1 abox_verify_sig_gate "$_f05_tdir/data.txt" "$_f05_tdir/data.txt.sig" "f05-test" 2>/dev/null; then
                            echo 'FAIL: F-05 gate rejected valid signature'; failures=$((failures + 1))
                        fi
                        # ST-12: the ctypes fallback must also be
                        # exercised with the REAL generated key, not
                        # only the baked vector -- on OpenSSL 3.0+
                        # hosts the else branch never runs, so a
                        # ctypes regression in real-key handling had
                        # no coverage. ABOX_SIGNING_PUBKEYS already
                        # holds the throwaway real pubkey here.
                        # GPT re-review (2026-12-03): the ctypes
                        # verifier is tri-state (0 valid, 1 invalid,
                        # 2 unavailable -- no loadable libcrypto).
                        # On a host with a working Ed25519 CLI but no
                        # loadable libcrypto, rc 2 is "fallback
                        # unavailable", not a verification failure:
                        # skip, do not fail the self-test.
                        verify_ed25519_detached_ctypes "$_f05_tdir/data.txt" "$_f05_tdir/data.txt.sig"
                        _f05_ct_rc=$?
                        if (( _f05_ct_rc == 2 )); then
                            selftest_note 'F-05 ctypes fallback unavailable (no loadable libcrypto); skipped'
                        elif (( _f05_ct_rc != 0 )); then
                            echo 'FAIL: F-05 ctypes fallback rejected a real-key signature'; failures=$((failures + 1))
                        fi
                    else
                        # V-C: CLI path unavailable; exercise the ctypes verifier with the
                        # baked vector, and assert the gate routes through it (fail-closed
                        # on dummy sig, accepted on the valid vector).
                        printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n' > "$_f05_tdir/dummy.sig"
                        printf '%s' "$_f05_ct_msg_b64" | base64 -d > "$_f05_tdir/ct-msg.txt" 2>/dev/null || { echo 'FAIL: F-05 ctypes vector decode'; failures=$((failures + 1)); }
                        printf '%s' "$_f05_ct_sig_b64" > "$_f05_tdir/ct-data.txt.sig"
                        _f05_ct_saved_pubkeys=("${ABOX_SIGNING_PUBKEYS[@]}")
                        ABOX_SIGNING_PUBKEYS=("f05-ct:$_f05_ct_pub_b64")
                        if ! verify_ed25519_detached_ctypes "$_f05_tdir/ct-msg.txt" "$_f05_tdir/ct-data.txt.sig"; then
                            echo 'FAIL: F-05 ctypes baked vector rejected'; failures=$((failures + 1))
                        fi
                        printf 'F-05 CT TAMPERED\n' > "$_f05_tdir/ct-msg-bad.txt"
                        if verify_ed25519_detached_ctypes "$_f05_tdir/ct-msg-bad.txt" "$_f05_tdir/ct-data.txt.sig"; then
                            echo 'FAIL: F-05 ctypes tampered message accepted'; failures=$((failures + 1))
                        fi
                        if ! ABOX_SIGNING_ENFORCE=1 abox_verify_sig_gate "$_f05_tdir/ct-msg.txt" "$_f05_tdir/ct-data.txt.sig" "f05-test" 2>/dev/null; then
                            echo 'FAIL: F-05 gate rejected ctypes-valid signature'; failures=$((failures + 1))
                        fi
                        if _f05_gate_err=$(ABOX_SIGNING_ENFORCE=1 abox_verify_sig_gate "$_f05_tdir/ct-msg.txt" "$_f05_tdir/dummy.sig" "f05-test" 2>&1 >/dev/null); then
                            echo 'FAIL: F-05 gate did not fail-closed on dummy sig via ctypes'; failures=$((failures + 1))
                        else
                            grep -q 'WARNING: invalid Ed25519 signature' <<< "$_f05_gate_err" || { echo 'FAIL: F-05 gate dummy sig emitted no invalid WARNING'; failures=$((failures + 1)); }
                            grep -q 'FATAL: signature enforcement is ON' <<< "$_f05_gate_err" || { echo 'FAIL: F-05 gate dummy sig emitted no enforcement FATAL'; failures=$((failures + 1)); }
                        fi
                        ABOX_SIGNING_PUBKEYS=("${_f05_ct_saved_pubkeys[@]}")
                    fi
                    # Tampered data must FAIL.
                    printf 'F-05 TAMPERED\n' > "$_f05_tdir/data-tampered.txt"
                    if verify_ed25519_detached "$_f05_tdir/data-tampered.txt" "$_f05_tdir/data.txt.sig"; then
                        echo 'FAIL: F-05 tampered data accepted'; failures=$((failures + 1))
                    fi
                    # Tampered signature must FAIL.
                    printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n' > "$_f05_tdir/bad.sig"
                    if verify_ed25519_detached "$_f05_tdir/data.txt" "$_f05_tdir/bad.sig"; then
                        echo 'FAIL: F-05 bad signature accepted'; failures=$((failures + 1))
                    fi
                    # Missing sig file must FAIL verify (gate decides enforcement).
                    if verify_ed25519_detached "$_f05_tdir/data.txt" "$_f05_tdir/nonexistent.sig"; then
                        echo 'FAIL: F-05 missing sig accepted'; failures=$((failures + 1))
                    fi
                    # Enforcement gate: with ENFORCE=1, missing sig must return 1
                    # on every host (V-C: ctypes covers 1.1.1, so no DS-Q4 exemption).
                    if _openssl_has_ed25519; then
                        if ! ABOX_SIGNING_ENFORCE=1 abox_verify_sig_gate "$_f05_tdir/data.txt" "$_f05_tdir/nonexistent.sig" "f05-test" 2>/dev/null; then
                            : # expected: gate returns 1
                        else
                            echo 'FAIL: F-05 gate did not fail-closed on missing sig'; failures=$((failures + 1))
                        fi
                    else
                        if _f05_gate_err=$(ABOX_SIGNING_ENFORCE=1 abox_verify_sig_gate "$_f05_tdir/data.txt" "$_f05_tdir/nonexistent.sig" "f05-test" 2>&1 >/dev/null); then
                            echo 'FAIL: F-05 gate did not fail-closed on missing sig without Ed25519 CLI'; failures=$((failures + 1))
                        else
                            grep -q 'WARNING: missing signature' <<< "$_f05_gate_err" || { echo 'FAIL: F-05 missing-sig error message missing'; failures=$((failures + 1)); }
                            grep -q 'FATAL: signature enforcement is ON' <<< "$_f05_gate_err" || { echo 'FAIL: F-05 missing-sig enforcement message missing'; failures=$((failures + 1)); }
                        fi
                    fi
                    # Enforcement gate: with ENFORCE=0, missing sig warns but returns 0.
                    if ! ABOX_SIGNING_ENFORCE=0 abox_verify_sig_gate "$_f05_tdir/data.txt" "$_f05_tdir/nonexistent.sig" "f05-test" 2>/dev/null; then
                        echo 'FAIL: F-05 gate should warn-only when enforcement off'; failures=$((failures + 1))
                    fi
                    # Unconditionally test the ctypes gate routing: injected
                    # capability-missing forces the probe-false branch on every host,
                    # so ctypes routing is covered even when all CI hosts are 3.0+.
                    printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n' > "$_f05_tdir/dummy.sig"
                    printf '%s' "$_f05_ct_msg_b64" | base64 -d > "$_f05_tdir/ct-msg.txt" 2>/dev/null || { echo 'FAIL: F-05 ctypes vector decode'; failures=$((failures + 1)); }
                    printf '%s' "$_f05_ct_sig_b64" > "$_f05_tdir/ct-data.txt.sig"
                    _f05_ct_saved_pubkeys=("${ABOX_SIGNING_PUBKEYS[@]}")
                    ABOX_SIGNING_PUBKEYS=("f05-ct:$_f05_ct_pub_b64")
                    if ! _f05_gate_err=$(_OPENSSL_ED25519_OK=1 ABOX_SIGNING_ENFORCE=1 abox_verify_sig_gate "$_f05_tdir/ct-msg.txt" "$_f05_tdir/ct-data.txt.sig" "f05-test" 2>&1 >/dev/null); then
                        echo 'FAIL: F-05 gate rejected ctypes-valid signature under injected incapable state'; failures=$((failures + 1))
                    fi
                    # H-14: the direct call (run_mirrored_test_script uses
                    # verify_ed25519_detached directly, bypassing the gate)
                    # must also fall back to ctypes when the CLI lacks
                    # -rawin; a valid signature must verify.
                    if ! _OPENSSL_ED25519_OK=1 verify_ed25519_detached "$_f05_tdir/ct-msg.txt" "$_f05_tdir/ct-data.txt.sig" 2>/dev/null; then
                        echo 'FAIL: F-05 direct verify rejected valid signature under injected incapable state'; failures=$((failures + 1))
                    fi
                    if _f05_gate_err=$(verify_ed25519_detached_ctypes() { return 2; }; _OPENSSL_ED25519_OK=1 ABOX_SIGNING_ENFORCE=1 abox_verify_sig_gate "$_f05_tdir/ct-msg.txt" "$_f05_tdir/dummy.sig" "f05-test" 2>&1 >/dev/null); then
                        echo 'FAIL: F-05 gate did not fail-closed on stubbed no-verifier'; failures=$((failures + 1))
                    else
                        grep -q 'lacks Ed25519/rawin support; no ctypes verifier available' <<< "$_f05_gate_err" || { echo 'FAIL: F-05 stubbed no-verifier emitted no lacks-no-verifier WARNING'; failures=$((failures + 1)); }
                        grep -q 'FATAL: signature enforcement is ON' <<< "$_f05_gate_err" || { echo 'FAIL: F-05 stubbed no-verifier emitted no enforcement FATAL'; failures=$((failures + 1)); }
                    fi
                    if _f05_gate_err=$(_openssl_has_ed25519() { _OPENSSL_ED25519_PROBE_FAILED=1; return 1; }; verify_ed25519_detached_ctypes() { return 2; }; ABOX_SIGNING_ENFORCE=1 abox_verify_sig_gate "$_f05_tdir/ct-msg.txt" "$_f05_tdir/dummy.sig" "f05-test" 2>&1 >/dev/null); then
                        echo 'FAIL: F-05 gate did not fail-closed on stubbed no-verifier probe failure'; failures=$((failures + 1))
                    else
                        grep -q 'capability probe failed' <<< "$_f05_gate_err" || { echo 'FAIL: F-05 stubbed probe failure emitted no probe-failed WARNING'; failures=$((failures + 1)); }
                        grep -q 'no ctypes verifier available' <<< "$_f05_gate_err" || { echo 'FAIL: F-05 stubbed probe failure emitted no no-verifier WARNING'; failures=$((failures + 1)); }
                        grep -q 'FATAL: signature enforcement is ON' <<< "$_f05_gate_err" || { echo 'FAIL: F-05 stubbed probe failure emitted no enforcement FATAL'; failures=$((failures + 1)); }
                    fi
                    printf 'F-05 CT TAMPERED\n' > "$_f05_tdir/ct-msg-bad.txt"
                    # H-14 (fail-closed): the direct call must still reject
                    # a tampered message when routing through ctypes.
                    if _OPENSSL_ED25519_OK=1 verify_ed25519_detached "$_f05_tdir/ct-msg-bad.txt" "$_f05_tdir/ct-data.txt.sig" 2>/dev/null; then
                        echo 'FAIL: F-05 direct verify accepted tampered signature under injected incapable state'; failures=$((failures + 1))
                    fi
                    if _f05_gate_err=$(_OPENSSL_ED25519_OK=1 ABOX_SIGNING_ENFORCE=1 abox_verify_sig_gate "$_f05_tdir/ct-msg-bad.txt" "$_f05_tdir/ct-data.txt.sig" "f05-test" 2>&1 >/dev/null); then
                        echo 'FAIL: F-05 gate accepted ctypes-tampered signature under injected incapable state'; failures=$((failures + 1))
                    else
                        grep -q 'WARNING: invalid Ed25519 signature' <<< "$_f05_gate_err" || { echo 'FAIL: F-05 injected tampered emitted no invalid WARNING'; failures=$((failures + 1)); }
                        grep -q 'FATAL: signature enforcement is ON' <<< "$_f05_gate_err" || { echo 'FAIL: F-05 injected tampered emitted no enforcement FATAL'; failures=$((failures + 1)); }
                    fi
                    if _f05_gate_err=$(_OPENSSL_ED25519_OK=1 ABOX_SIGNING_ENFORCE=0 abox_verify_sig_gate "$_f05_tdir/ct-msg-bad.txt" "$_f05_tdir/ct-data.txt.sig" "f05-test" 2>&1 >/dev/null); then
                        grep -q 'WARNING: invalid Ed25519 signature' <<< "$_f05_gate_err" || { echo 'FAIL: F-05 injected tampered ENFORCE=0 emitted no invalid WARNING'; failures=$((failures + 1)); }
                    else
                        echo 'FAIL: F-05 gate with ENFORCE=0 did not warn-and-continue on invalid sig'; failures=$((failures + 1))
                    fi
                    if _f05_gate_err=$(verify_ed25519_detached_ctypes() { return 2; }; _OPENSSL_ED25519_OK=1 ABOX_SIGNING_ENFORCE=0 abox_verify_sig_gate "$_f05_tdir/ct-msg.txt" "$_f05_tdir/dummy.sig" "f05-test" 2>&1 >/dev/null); then
                        grep -q 'no ctypes verifier available' <<< "$_f05_gate_err" || { echo 'FAIL: F-05 stubbed no-verifier ENFORCE=0 emitted no no-verifier WARNING'; failures=$((failures + 1)); }
                    else
                        echo 'FAIL: F-05 gate with ENFORCE=0 did not warn-and-continue on stubbed no-verifier'; failures=$((failures + 1))
                    fi
                    ABOX_SIGNING_PUBKEYS=("${_f05_ct_saved_pubkeys[@]}")
                    # Anti-replay: old timestamp rejected, current accepted.
                    if abox_signing_timestamp_ok "20200101000000"; then
                        echo 'FAIL: F-05 stale timestamp accepted'; failures=$((failures + 1))
                    fi
                    if ! abox_signing_timestamp_ok "$(date -u +%Y%m%d%H%M%S)"; then
                        echo 'FAIL: F-05 current timestamp rejected'; failures=$((failures + 1))
                    fi
                    if abox_signing_timestamp_ok "not-a-timestamp"; then
                        echo 'FAIL: F-05 malformed timestamp accepted'; failures=$((failures + 1))
                    fi
                    # Revocation: revoked key must not verify.
                    # R66-01: the old assertion used data.txt.sig, which
                    # is EMPTY on hosts without Ed25519 CLI support (the
                    # `: >` fallback above), so it passed vacuously even
                    # if revocation were broken. Reuse the baked ctypes
                    # vector instead: it verifies while unrevoked and
                    # must fail once its pubkey fingerprint is revoked.
                    # _OPENSSL_ED25519_OK=1 forces the ctypes path on
                    # every host, so the check is real everywhere.
                    _f05_ct_fp=$(printf '%s' "$_f05_ct_pub_b64" | base64 -d 2>/dev/null | sha256sum | awk '{print $1}')
                    _f05_saved_revoked=("${ABOX_REVOKED_PUBKEY_FPS[@]}")
                    _f05_ct_saved_pubkeys2=("${ABOX_SIGNING_PUBKEYS[@]}")
                    ABOX_SIGNING_PUBKEYS=("f05-ct:$_f05_ct_pub_b64")
                    if ! _OPENSSL_ED25519_OK=1 verify_ed25519_detached "$_f05_tdir/ct-msg.txt" "$_f05_tdir/ct-data.txt.sig" 2>/dev/null; then
                        echo 'FAIL: F-05 baked vector rejected before revocation'; failures=$((failures + 1))
                    fi
                    ABOX_REVOKED_PUBKEY_FPS=("$_f05_ct_fp")
                    if _OPENSSL_ED25519_OK=1 verify_ed25519_detached "$_f05_tdir/ct-msg.txt" "$_f05_tdir/ct-data.txt.sig" 2>/dev/null; then
                        echo 'FAIL: F-05 revoked key still verifies'; failures=$((failures + 1))
                    fi
                    ABOX_REVOKED_PUBKEY_FPS=("${_f05_saved_revoked[@]}")
                    ABOX_SIGNING_PUBKEYS=("${_f05_ct_saved_pubkeys2[@]}")
                    ABOX_SIGNING_PUBKEYS=("${_f05_saved_pubkeys[@]}")
                else
                    echo 'FAIL: F-05 pubkey extraction'; failures=$((failures + 1))
                fi
            else
                selftest_note 'F-05 Ed25519 keygen unavailable; skipped'
            fi
            rm -rf -- "$_f05_tdir"
        fi
        if (( _f05_saved_lang_set )); then
            ABOX_LANG="$_f05_saved_lang"
            (( _f05_saved_lang_exported )) || export -n ABOX_LANG
        else
            unset ABOX_LANG
        fi
    else
        selftest_note 'F-05 Ed25519 tests skipped (openssl/python3 missing)'
    fi
    # G2 (roadmap step 3, gate 4): seven high-risk scenarios from the
    # 2026-11-25/26 arbitrations. Each guard below FAILS on the pre-fix
    # code named in legs/g2/high-risk-scenarios.md and PASSES on the fixed
    # code; per-item对照 logs live in legs/g2/gate4/.
    # g2_ordered_in_func FN BEFORE AFTER: both fixed strings must occur in
    # FN's body, BEFORE earlier than AFTER. g2_func_contains FN PAT: PAT
    # must occur in FN's body. Single-process awk on purpose: the script
    # runs under `set -o pipefail`, so a `sed | grep -q` pipeline reports
    # 141 (SIGPIPE) when grep -q exits early on a long function body
    # while sed is still writing -- the match is found yet the guard
    # fails (measured: rc=141 on 539- and 224-line bodies, 0 on short
    # ones). The source snapshot excludes this region, so these patterns
    # can never match their own assertion lines. The closing brace is
    # matched as a bare `}` line: deploy_singbox embeds lines starting
    # with }" inside a quoted string, which a /^}/ end would mistake
    # for the function's closing brace. Heredoc bodies are tracked
    # and skipped for the same reason: unit heredocs now embed an
    # OpenRC start_pre() whose closing brace is a bare `}` line, and
    # truncating there made every later needle report missing
    # (13 ordering guards, 2026-12-12).
    g2_ordered_in_func() {
        awk -v fn="$1" -v before="$2" -v after="$3" '
            $0 == fn "() {" { in_fn = 1; next }
            in_fn && hd != "" { t = $0; sub(/^[[:space:]]+/, "", t); if (t == hd) hd = ""; next }
            in_fn && $0 == "}" { exit }
            in_fn && $0 ~ /^[[:space:]]*#/ { next }
            in_fn { line = $0; sub(/[[:space:]]#.*$/, "", line)
                    if (match(line, /<<-?[^A-Za-z_[:space:]]?[A-Za-z_][A-Za-z0-9_]*/)) { d = substr(line, RSTART, RLENGTH); gsub(/[^A-Za-z0-9_]/, "", d); hd = d } }
            in_fn && bl == 0 && index(line, before) { bl = NR }
            in_fn && al == 0 && index(line, after) { al = NR }
            END { exit (bl > 0 && al > 0 && bl < al) ? 0 : 1 }
        ' "$source_body_file"
    }
    g2_func_contains() {
        awk -v fn="$1" -v pat="$2" '
            $0 == fn "() {" { in_fn = 1; next }
            in_fn && hd != "" { t = $0; sub(/^[[:space:]]+/, "", t); if (t == hd) hd = ""; next }
            in_fn && $0 == "}" { exit }
            in_fn && $0 ~ /^[[:space:]]*#/ { next }
            in_fn { line = $0; sub(/[[:space:]]#.*$/, "", line)
                    if (match(line, /<<-?[^A-Za-z_[:space:]]?[A-Za-z_][A-Za-z0-9_]*/)) { d = substr(line, RSTART, RLENGTH); gsub(/[^A-Za-z0-9_]/, "", d); hd = d } }
            in_fn && index(line, pat) { found = 1; exit 0 }
            END { exit(found ? 0 : 1) }
        ' "$source_body_file"
    }
    # GPT assembly review M2 (follow-up 20261203): g2_func_contains
    # is function-wide, so it cannot tell one call site from two.
    # Count lines matching pat inside fn and require exactly want.
    # GPT re-review: a commented-out call still matches index(), so
    # full-line comments are skipped -- otherwise commenting out one
    # call leaves the count at 2 and the assertion false-passes.
    # GPT re-review (2026-12-03, 2nd round): an INLINE comment still
    # counted (": # pattern"), so all three helpers now strip the
    # " #..." tail before matching as well.
    g2_func_count() {
        awk -v fn="$1" -v pat="$2" -v want="$3" '
            $0 == fn "() {" { in_fn = 1; next }
            in_fn && hd != "" { t = $0; sub(/^[[:space:]]+/, "", t); if (t == hd) hd = ""; next }
            in_fn && $0 == "}" { exit }
            in_fn && $0 ~ /^[[:space:]]*#/ { next }
            in_fn { line = $0; sub(/[[:space:]]#.*$/, "", line)
                    if (match(line, /<<-?[^A-Za-z_[:space:]]?[A-Za-z_][A-Za-z0-9_]*/)) { d = substr(line, RSTART, RLENGTH); gsub(/[^A-Za-z0-9_]/, "", d); hd = d } }
            in_fn && index(line, pat) { n++ }
            END { exit(n == want ? 0 : 1) }
        ' "$source_body_file"
    }
    # 1. H7-F1 (33b): recovery must accept the container this transaction
    # created. The journal's new_container_id is the expected live pin
    # after B is built; comparing live only against the old container A
    # refused recovery of its own replacement.
    g2_func_contains _wallos_recover_interrupted_upgrade_impl '[[ "$_rc_cid" != "$_journal_new_id" ]]' || { echo 'FAIL: H7-F1 Wallos recovery must compare the live container against the journal new_container_id'; failures=$((failures + 1)); }
    # 2. LOW-2 / H-2 dim 1 (Gemini): the TUIC uniqueness gate must run
    # before any certificate is generated, so a duplicate/foreign tag
    # dies before it can mint a key/cert pair.
    g2_ordered_in_func deploy_singbox_tuic 'length) == 1 and $same[0].type == "tuic"' 'generate_self_signed_cert_atomically "$_tuic_key" "$_tuic_crt"' || { echo 'FAIL: LOW-2 TUIC uniqueness gate must precede certificate generation'; failures=$((failures + 1)); }
    # 3. H-2 dim 2 (Gemini): a restored TUIC key/cert comes back 0600 and
    # sing-box runs as abox-singbox (needs 0640 root:abox-singbox);
    # restore_tuic_backups must re-apply runtime permissions after the
    # copy, before any caller restarts the service.
    g2_ordered_in_func restore_tuic_backups 'restore_cfg_backup "$cfg_bak" "$cfg"' 'prepare_abox_runtime_permissions sing-box' || { echo 'FAIL: H-2 TUIC restore must re-apply runtime permissions after the copy'; failures=$((failures + 1)); }
    # 4. M-6 (Gemini): deploy must snapshot before mutating config, and jq
    # must never read a JSONC config raw (a // comment breaks the parse
    # and the check silently passes or dies). The jq guards are scoped to
    # their functions: the same stripped-view prefix occurs in other
    # functions, so a whole-file grep would pass on pre-fix code.
    # ST-13: presence is not order -- deploy_singbox's only
    # auto_backup_silent is a POST-deployment snapshot, so a presence
    # check passes even with the pre-mutation snapshot deleted. Assert
    # the snapshot call precedes the first config write instead.
    # sing-box: standalone_preserve_snapshot ... before build_singbox_config.
    g2_ordered_in_func deploy_singbox 'standalone_preserve_snapshot sing-box /etc/sing-box/config.json' 'build_singbox_config' || { echo 'FAIL: M-6 deploy_singbox must snapshot before building the new config'; failures=$((failures + 1)); }
    # Hy2: begin_deployment_transaction takes the pre-deployment backup
    # (auto_backup_silent inside it) before build_hysteria_config writes.
    g2_ordered_in_func deploy_official_hy2 "begin_deployment_transaction 'official Hysteria 2 deployment' hysteria" 'build_hysteria_config' || { echo 'FAIL: M-6 deploy_official_hy2 must snapshot before building the new config'; failures=$((failures + 1)); }
    # Post-deployment snapshot vs registry adopt: backup_current_config
    # tars all of ABOX_DIR=/etc/ddr (users.d included, no exclude), so
    # each deploy tail must adopt main into users.d BEFORE its
    # post-deployment snapshot or the newest trusted backup restores
    # a stack whose fresh registry is missing. All three tails alike.
    g2_ordered_in_func deploy_official_hy2 'users_reg_ensure "$_d1_c"' 'auto_backup_silent "post-deployment snapshot: hysteria2' || { echo 'FAIL: deploy_official_hy2 must adopt into users.d before the post-deployment snapshot'; failures=$((failures + 1)); }
    g2_ordered_in_func deploy_xray 'users_reg_ensure "$_s2n03_c"' 'auto_backup_silent "post-deployment snapshot: xray' || { echo 'FAIL: deploy_xray must adopt into users.d before the post-deployment snapshot'; failures=$((failures + 1)); }
    g2_ordered_in_func deploy_singbox 'users_reg_ensure "$_s2n03_c"' 'auto_backup_silent "post-deployment snapshot: sing-box' || { echo 'FAIL: deploy_singbox must adopt into users.d before the post-deployment snapshot'; failures=$((failures + 1)); }
    # Q4-1: the legacy retire must run INSIDE the xray deployment
    # transaction (after begin), so a commit failure can roll the
    # legacy instance back from its registered retire snapshot.
    g2_ordered_in_func deploy_xray 'begin_deployment_transaction' 'xray_latest_legacy_retire' || { echo 'FAIL: Q4-1 deploy_xray must retire xray-latest after begin_deployment_transaction'; failures=$((failures + 1)); }
    # D-leg (VLESS native encryption, opt-in): the ENC config writer
    # must restore the abox-xray read permission after installing a
    # root:root 600 config, or the service cannot start (permission
    # denied on the config file).
    g2_func_contains _vless_enc_apply_inbounds 'prepare_abox_runtime_permissions xray' || { echo 'FAIL: _vless_enc_apply_inbounds must restore the abox-xray config read permission'; failures=$((failures + 1)); }
    g2_func_contains xray_config_reality_flags 'jsonc_strip_comments "$cfg" 2>/dev/null | jq -e' || { echo 'FAIL: M-6 reality flag probes must strip JSONC comments before jq'; failures=$((failures + 1)); }
    g2_func_contains _xrc_config_has_expected_data_inbound 'jsonc_strip_comments "$cfg" 2>/dev/null | jq -r' || { echo 'FAIL: M-6 xray port probe must strip JSONC comments before jq'; failures=$((failures + 1)); }
    g2_func_contains _xrc_restore_divergence_check 'jsonc_strip_comments "$_cfg" 2>/dev/null | jq -r' || { echo 'FAIL: M-6 xray divergence check must strip JSONC comments before jq'; failures=$((failures + 1)); }
    # 5. Manifest NUL (Gemini C-1): a NUL byte in the ownership manifest
    # must fail closed -- a truncated or injected row must never be
    # treated as a valid manifest.
    printf 'F\txray\t/etc/xray/config.json\t%064d\n' 0 > "$tmp/g2-manifest-good"
    assert_ok _manifest_rows_valid "$tmp/g2-manifest-good"
    { printf 'F\txray\t/etc/xray/config.json\t%064d' 0; printf '\x00\n'; } > "$tmp/g2-manifest-nul"
    assert_bad _manifest_rows_valid "$tmp/g2-manifest-nul"
    # #205 changed the mechanism, not the behavior: the pre-#205 check
    # piped through `cmp` (diffutils, absent on minimal RPM images), so
    # with cmp broken it rejects even a good manifest. The byte-count
    # check must accept a good manifest with cmp stubbed out.
    ( cmp() { return 1; }; _manifest_rows_valid "$tmp/g2-manifest-good" ) >/dev/null 2>&1 || { echo 'FAIL: manifest validation must not depend on cmp'; failures=$((failures + 1)); }
    # 6. S-X (33b): the uniqueness guard must demand exactly one same-tag
    # object of the right type, and it must run before the merge that
    # deletes the whole tag group -- otherwise a duplicate or foreign
    # inbound is silently wiped with the group.
    g2_ordered_in_func deploy_singbox_socks5_landing 'length) == 1 and ($same[0].type == "socks" or $same[0].type == "mixed")' 'map(select(.tag!=$t))' || { echo 'FAIL: S-X socks5 uniqueness guard must precede the tag-group merge'; failures=$((failures + 1)); }
    g2_ordered_in_func deploy_xray_trojan_landing 'length) == 1 and $same[0].protocol == "trojan"' 'map(select(.tag!=$t))' || { echo 'FAIL: S-X xray trojan uniqueness guard must precede the tag-group merge'; failures=$((failures + 1)); }
    g2_ordered_in_func deploy_singbox_trojan_landing 'length) == 1 and $same[0].type == "trojan"' 'map(select(.tag!=$t))' || { echo 'FAIL: S-X sing-box trojan uniqueness guard must precede the tag-group merge'; failures=$((failures + 1)); }
    # 6b. D1 (fix-226-d1): the merged config must be refused before any
    # write when two inbounds share (overlapping listen, transport,
    # port). The prompt only sees live listeners, so a stopped service
    # + live vision:443 otherwise lets an explicit Trojan 443 through
    # the merge, run -test (no bind) and the restart. The gate must
    # run after the merge and before run -test / sing-box check.
    g2_ordered_in_func deploy_xray_trojan_landing 'check_merged_inbounds_no_port_conflict "$tmp_cfg" xray' 'xray run -test -config "$tmp_cfg"' || { echo 'FAIL: D1 xray trojan deploy must run the merged-config port-collision gate before run -test'; failures=$((failures + 1)); }
    g2_ordered_in_func deploy_singbox_trojan_landing 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'sing-box check -c "$tmp_cfg"' || { echo 'FAIL: D1 sing-box trojan deploy must run the merged-config port-collision gate before sing-box check'; failures=$((failures + 1)); }
    # 6c. D1 gate extension (finaldef-gate): the same merged-config
    # port-collision gate must guard the six independent landing
    # deploys (plus the xray socks5 hot-add helper, that path's second
    # merged-write site), running after the merge and before run -test /
    # sing-box check in each.
    g2_ordered_in_func deploy_singbox_socks5_landing 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'sing-box check -c "$tmp_cfg"' || { echo 'FAIL: D1 gate extension: sing-box SOCKS5 deploy must run the merged-config port-collision gate before sing-box check'; failures=$((failures + 1)); }
    g2_ordered_in_func deploy_singbox_tuic 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'sing-box check -c "$tmp_cfg"' || { echo 'FAIL: D1 gate extension: TUIC deploy must run the merged-config port-collision gate before sing-box check'; failures=$((failures + 1)); }
    g2_ordered_in_func deploy_singbox_snell 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'sing-box check -c "$tmp_cfg"' || { echo 'FAIL: D1 gate extension: Snell deploy must run the merged-config port-collision gate before sing-box check'; failures=$((failures + 1)); }
    g2_ordered_in_func deploy_singbox_anytls 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'sing-box check -c "$tmp_cfg"' || { echo 'FAIL: D1 gate extension: AnyTLS deploy must run the merged-config port-collision gate before sing-box check'; failures=$((failures + 1)); }
    g2_ordered_in_func deploy_singbox_shadowtls 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'sing-box check -c "$tmp_cfg"' || { echo 'FAIL: D1 gate extension: ShadowTLS deploy must run the merged-config port-collision gate before sing-box check'; failures=$((failures + 1)); }
    g2_ordered_in_func deploy_socks5_landing 'check_merged_inbounds_no_port_conflict "$tmp_cfg" xray' 'xray run -test -config "$tmp_cfg"' || { echo 'FAIL: D1 gate extension: xray SOCKS5 deploy must run the merged-config port-collision gate before run -test'; failures=$((failures + 1)); }
    g2_ordered_in_func xray_hot_add_inbound 'check_merged_inbounds_no_port_conflict "$tmp" xray' 'xray run -test -config "$tmp"' || { echo 'FAIL: D1 gate extension: xray hot-add must run the merged-config port-collision gate before run -test'; failures=$((failures + 1)); }
    printf '%s' '{"inbounds":[{"tag":"vision","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"tcp"}},{"tag":"trojan-landing","protocol":"trojan","port":443,"listen":"::","streamSettings":{"network":"tcp"}}]}' > "$tmp/d1-xray-dup.json"
    assert_bad check_merged_inbounds_no_port_conflict "$tmp/d1-xray-dup.json" xray
    printf '%s' '{"inbounds":[{"tag":"vision","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"tcp"}},{"tag":"trojan-landing","protocol":"trojan","port":8444,"listen":"::","streamSettings":{"network":"tcp"}}]}' > "$tmp/d1-xray-ok.json"
    assert_ok check_merged_inbounds_no_port_conflict "$tmp/d1-xray-ok.json" xray
    printf '%s' '{"inbounds":[{"tag":"vision","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"tcp"}},{"tag":"hy2like","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"quic"}}]}' > "$tmp/d1-xray-tcp-udp.json"
    assert_ok check_merged_inbounds_no_port_conflict "$tmp/d1-xray-tcp-udp.json" xray
    printf '%s' '{"inbounds":[{"tag":"api","protocol":"dokodemo-door","port":10085,"listen":"127.0.0.1"},{"tag":"trojan-landing","protocol":"trojan","port":10085,"listen":"0.0.0.0","streamSettings":{"network":"tcp"}}]}' > "$tmp/d1-xray-loopback.json"
    assert_bad check_merged_inbounds_no_port_conflict "$tmp/d1-xray-loopback.json" xray
    printf '%s' '{"inbounds":[{"tag":"vision","type":"vless","listen":"::","listen_port":443},{"tag":"trojan-landing","type":"trojan","listen":"::","listen_port":443}]}' > "$tmp/d1-sb-dup.json"
    assert_bad check_merged_inbounds_no_port_conflict "$tmp/d1-sb-dup.json" sing-box
    printf '%s' '{"inbounds":[{"tag":"vision","type":"vless","listen":"::","listen_port":443},{"tag":"hy2","type":"hysteria2","listen":"::","listen_port":443},{"tag":"trojan-landing","type":"trojan","listen":"::","listen_port":8444}]}' > "$tmp/d1-sb-ok.json"
    assert_ok check_merged_inbounds_no_port_conflict "$tmp/d1-sb-ok.json" sing-box
    g2_ordered_in_func deploy_singbox_tuic 'length) == 1 and $same[0].type == "tuic"' 'map(select(.tag!=$t))' || { echo 'FAIL: S-X TUIC uniqueness guard must precede the tag-group merge'; failures=$((failures + 1)); }
    g2_ordered_in_func deploy_singbox_snell 'length) == 1 and $same[0].type == "snell"' 'map(select(.tag!=$t))' || { echo 'FAIL: S-X Snell uniqueness guard must precede the tag-group merge'; failures=$((failures + 1)); }
    [[ "$(snell_links_for 203.0.113.10 35152 11111111-1111-4111-8111-111111111111 | sed -n '1p')" == 'snell://11111111-1111-4111-8111-111111111111@203.0.113.10:35152?version=6&reuse=true&mode=default#Snell-V6' ]] || { echo 'FAIL: Snell standard share link mismatch'; failures=$((failures + 1)); }
    [[ "$(snell_links_for 203.0.113.10 35152 11111111-1111-4111-8111-111111111111 | sed -n '2p')" == 'snell://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNToxMTExMTExMS0xMTExLTQxMTEtODExMS0xMTExMTExMTExMTFAMjAzLjAuMTEzLjEwOjM1MTUy?tfo=1&version=6&reuse=1&mode=default&udp=1#Snell-V6' ]] || { echo 'FAIL: Snell Shadowrocket share link mismatch'; failures=$((failures + 1)); }
    g2_ordered_in_func argo_deploy_ws 'length) == 1 and $same[0].type == "vmess"' 'map(select(.tag=="vmess-ws-in" or .tag=="vless-ws-in"))' || { echo 'FAIL: S-X argo vmess uniqueness guard must precede the ws merge'; failures=$((failures + 1)); }
    g2_ordered_in_func argo_deploy_ws 'length) == 1 and $same[0].type == "vless"' 'map(select(.tag=="vmess-ws-in" or .tag=="vless-ws-in"))' || { echo 'FAIL: S-X argo vless uniqueness guard must precede the ws merge'; failures=$((failures + 1)); }
    # 7. C-2 (Gemini): a RETURN trap that cleans up a temp file must save
    # and restore the caller's RETURN trap first -- a bare `trap - RETURN`
    # in the cleanup kills the caller's trap chain and aborts the session.
    g2_func_contains users_xray_ensure_tags '_jq_caller_trap=$(trap -p RETURN' || { echo 'FAIL: C-2 users_xray_ensure_tags must save the caller RETURN trap'; failures=$((failures + 1)); }
    g2_func_contains users_xray_ensure_tags 'eval "$_jq_caller_trap"' || { echo 'FAIL: C-2 users_xray_ensure_tags must restore the caller RETURN trap'; failures=$((failures + 1)); }
    g2_func_contains users_sb_ensure_tags '_jq_caller_trap=$(trap -p RETURN' || { echo 'FAIL: C-2 users_sb_ensure_tags must save the caller RETURN trap'; failures=$((failures + 1)); }
    g2_func_contains users_sb_ensure_tags 'eval "$_jq_caller_trap"' || { echo 'FAIL: C-2 users_sb_ensure_tags must restore the caller RETURN trap'; failures=$((failures + 1)); }
    # C-2 (CI fix, PR #233): the three firewall-state lock holders must
    # save/restore the caller's RETURN trap too -- a bare unlock trap
    # lingers and refires on ancestor returns (fatal under set -u).
    g2_func_contains record_native_firewall_rule '_fw_caller_trap=$(trap -p RETURN' || { echo 'FAIL: C-2 record_native_firewall_rule must save the caller RETURN trap'; failures=$((failures + 1)); }
    g2_func_contains record_native_firewall_rule 'eval "$_fw_caller_trap"' || { echo 'FAIL: C-2 record_native_firewall_rule must restore the caller RETURN trap'; failures=$((failures + 1)); }
    g2_func_contains remove_native_firewall_rules '_fw_caller_trap=$(trap -p RETURN' || { echo 'FAIL: C-2 remove_native_firewall_rules must save the caller RETURN trap'; failures=$((failures + 1)); }
    g2_func_contains remove_native_firewall_rules 'eval "$_fw_caller_trap"' || { echo 'FAIL: C-2 remove_native_firewall_rules must restore the caller RETURN trap'; failures=$((failures + 1)); }
    g2_func_contains forget_native_firewall_rule '_fw_caller_trap=$(trap -p RETURN' || { echo 'FAIL: C-2 forget_native_firewall_rule must save the caller RETURN trap'; failures=$((failures + 1)); }
    g2_func_contains forget_native_firewall_rule 'eval "$_fw_caller_trap"' || { echo 'FAIL: C-2 forget_native_firewall_rule must restore the caller RETURN trap'; failures=$((failures + 1)); }
    # 8. W2-FAIL-1 (2026-11-26 matrix): §5.1 deleting the xray Vision
    # inbound while Hysteria 2 still listened on UDP 443 left
    # VLESS_PORT=443 in .env (the old pooled keep-rule), so the
    # per-minute probe read it as an xray expectation and
    # auto-restored the stale ALL backup. The .env reconciliation
    # must keep a var only while a live inbound OF ITS OWN protocol
    # serves the port, and the published desired config must match
    # the .env expectations exactly to be usable for auto-recovery.
    {
        local _w2d="$tmp/w2f1" _w2_env='' _w2_cov=0 _l4_st=0
        local _w2_old_slot="${XRAY_SLOT_CFG:-}" _w2_old_dir="${ABOX_DIR:-}" _w2_old_env="${ABOX_ENV:-}" _w2_old_sb="${ABOX_SB_CFG:-}" _w2_old_hy2="${ABOX_HY2_CFG:-}" _w2_old_xbin="${XRAY_BIN:-}" _w2_old_xcfg="${XRAY_CFG:-}"
        mkdir -p "$_w2d/ddr" || { echo 'FAIL: W2-FAIL-1 test dir'; failures=$((failures + 1)); }
        XRAY_SLOT_CFG="$_w2d/xray.json"
        # Assemble fix (20261203): NEW-03 made _xrc_desired_config_usable
        # compare staged inbound identities against the LIVE config
        # (${XRAY_CFG:-/usr/local/etc/xray/config.json}). The block never
        # controlled XRAY_CFG, so on any machine with a live xray config
        # whose identities differ from the staged api-only file the gate
        # failed (S1: live vision+ss vs staged api-only). Point the live
        # config at the staged file, like the other overrides above.
        XRAY_CFG="$_w2d/xray.json"
        ABOX_DIR="$_w2d/ddr"
        ABOX_ENV="$_w2d/.env"
        ABOX_SB_CFG="$_w2d/sb.json"
        ABOX_HY2_CFG="$_w2d/hy2.yaml"
        printf 'listen: :443\n' > "$_w2d/hy2.yaml"
        cat > "$_w2d/xray.json" <<'EOF_W2F1'
{"inbounds":[
 {"tag":"api","protocol":"dokodemo-door","port":10085,"listen":"127.0.0.1"},
 {"tag":"vision","protocol":"vless","port":443},
 {"tag":"xhttp","protocol":"vless","port":8443},
 {"tag":"ss","protocol":"shadowsocks","port":2053}
]}
EOF_W2F1
        cat > "$_w2d/.env" <<'EOF_W2F1'
CORE="xray"
MODE="ALL"
VLESS_PORT="443"
XHTTP_PORT="8443"
SS_PORT="2053"
HY2_BASE_PORT="443"
HY2_MONITOR_PORT="443"
HY2_URI_PORTS="443"
SOCKS_PORT=""
TROJAN_PORT=""
EOF_W2F1
        # Delete Vision (Hy2 still on 443): VLESS_PORT must clear,
        # the other ports must survive, and the coverage check must
        # pass so the probe does not restore.
        jq --arg t vision '.inbounds |= map(select(.tag != $t))' "$_w2d/xray.json" > "$_w2d/xray.new" && mv -f "$_w2d/xray.new" "$_w2d/xray.json"
        sync_env_ports_after_removal >/dev/null 2>&1 || { echo 'FAIL: W2-FAIL-1 sync after Vision delete'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^VLESS_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_w2_env" ]] || { echo 'FAIL: W2-FAIL-1 VLESS_PORT must clear when no Vision inbound remains (Hy2 alone must not keep it)'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^XHTTP_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == '8443' ]] || { echo 'FAIL: W2-FAIL-1 XHTTP_PORT must survive while XHTTP lives'; failures=$((failures + 1)); }
        # G10b-6: assert every surviving field on the sync product, not
        # just the two the old block checked -- a sync that wrongly
        # drops SS_PORT or a Hy2 var used to pass unnoticed.
        _w2_env=$(sed -n 's/^SS_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == '2053' ]] || { echo 'FAIL: W2-FAIL-1 SS_PORT must survive a Vision delete while SS lives'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^HY2_BASE_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == '443' ]] || { echo 'FAIL: W2-FAIL-1 HY2_BASE_PORT must survive a Vision delete while Hy2 lives'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^HY2_MONITOR_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == '443' ]] || { echo 'FAIL: W2-FAIL-1 HY2_MONITOR_PORT must survive a Vision delete while Hy2 lives'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^HY2_URI_PORTS=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == '443' ]] || { echo 'FAIL: W2-FAIL-1 HY2_URI_PORTS must survive a Vision delete while Hy2 lives'; failures=$((failures + 1)); }
        # O-1 (2026-11-27): official hop writes `listen: :20000-25000`
        # in the Hysteria YAML while HY2_BASE_PORT stays 443, so the
        # Vision delete must not clear it (the menu would show
        # "Hy2:?"). Rebuild the fixture in hop mode and re-run the
        # same Vision delete, then restore the non-hop fixture the
        # rest of this block expects (api+xhttp+ss, listen :443).
        printf 'listen: :20000-25000\n' > "$_w2d/hy2.yaml"
        printf 'CORE="xray"\nMODE="ALL"\nVLESS_PORT="443"\nXHTTP_PORT="8443"\nSS_PORT="2053"\nHY2_BASE_PORT="443"\nHY2_MONITOR_PORT="20000"\nHY2_URI_PORTS="20000-25000"\nSOCKS_PORT=""\nTROJAN_PORT=""\n' > "$_w2d/.env"
        cat > "$_w2d/xray.json" <<'EOF_W2F1'
{"inbounds":[
 {"tag":"api","protocol":"dokodemo-door","port":10085,"listen":"127.0.0.1"},
 {"tag":"vision","protocol":"vless","port":443},
 {"tag":"xhttp","protocol":"vless","port":8443},
 {"tag":"ss","protocol":"shadowsocks","port":2053}
]}
EOF_W2F1
        jq --arg t vision '.inbounds |= map(select(.tag != $t))' "$_w2d/xray.json" > "$_w2d/xray.new" && mv -f "$_w2d/xray.new" "$_w2d/xray.json"
        sync_env_ports_after_removal >/dev/null 2>&1 || { echo 'FAIL: O-1 sync after Vision delete (official hop)'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^HY2_BASE_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == '443' ]] || { echo 'FAIL: O-1 HY2_BASE_PORT must survive a Vision delete while official-hop Hy2 lives'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^VLESS_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_w2_env" ]] || { echo 'FAIL: O-1 VLESS_PORT must still clear on Vision delete (official hop)'; failures=$((failures + 1)); }
        # G10b-6: same direct-product assertions in hop mode.
        _w2_env=$(sed -n 's/^SS_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == '2053' ]] || { echo 'FAIL: O-1 SS_PORT must survive a Vision delete while SS lives'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^XHTTP_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == '8443' ]] || { echo 'FAIL: O-1 XHTTP_PORT must survive a Vision delete while XHTTP lives'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^HY2_MONITOR_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == '20000' ]] || { echo 'FAIL: O-1 HY2_MONITOR_PORT must survive a Vision delete while official-hop Hy2 lives'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^HY2_URI_PORTS=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == '20000-25000' ]] || { echo 'FAIL: O-1 HY2_URI_PORTS must survive a Vision delete while official-hop Hy2 lives'; failures=$((failures + 1)); }
        printf 'listen: :443\n' > "$_w2d/hy2.yaml"
        # G10b-6: never hand-write the expected post-sync state before
        # the coverage check -- restore the PRE-sync fixture and let the
        # syncer produce the state under test, then assert the surviving
        # fields on that product before checking coverage against it.
        printf 'CORE="xray"\nMODE="ALL"\nVLESS_PORT="443"\nXHTTP_PORT="8443"\nSS_PORT="2053"\nHY2_BASE_PORT="443"\nHY2_MONITOR_PORT="443"\nHY2_URI_PORTS="443"\nSOCKS_PORT=""\nTROJAN_PORT=""\n' > "$_w2d/.env"
        sync_env_ports_after_removal >/dev/null 2>&1 || { echo 'FAIL: W2-FAIL-1 sync after Vision delete (restore)'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^VLESS_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_w2_env" ]] || { echo 'FAIL: W2-FAIL-1 VLESS_PORT must clear when no Vision inbound remains (Hy2 alone must not keep it)'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^SS_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == '2053' ]] || { echo 'FAIL: W2-FAIL-1 SS_PORT must survive a Vision delete while SS lives'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^XHTTP_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == '8443' ]] || { echo 'FAIL: W2-FAIL-1 XHTTP_PORT must survive a Vision delete while XHTTP lives'; failures=$((failures + 1)); }
        _xrc_config_has_expected_data_inbound "$_w2d/xray.json" 2>/dev/null; _w2_cov=$?
        (( _w2_cov == 0 )) || { echo 'FAIL: W2-FAIL-1 coverage must pass after Vision delete (else the probe restores)'; failures=$((failures + 1)); }
        # Delete the remaining xray inbounds: every xray var clears
        # and the coverage check passes vacuously.
        jq '.inbounds |= map(select(.tag == "api"))' "$_w2d/xray.json" > "$_w2d/xray.new" && mv -f "$_w2d/xray.new" "$_w2d/xray.json"
        sync_env_ports_after_removal >/dev/null 2>&1 || { echo 'FAIL: W2-FAIL-1 sync after full xray delete'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^SS_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_w2_env" ]] || { echo 'FAIL: W2-FAIL-1 SS_PORT must clear when no SS inbound remains'; failures=$((failures + 1)); }
        _xrc_config_has_expected_data_inbound "$_w2d/xray.json" 2>/dev/null; _w2_cov=$?
        (( _w2_cov == 0 )) || { echo 'FAIL: W2-FAIL-1 coverage must pass vacuously with no expected ports'; failures=$((failures + 1)); }
        # A live sing-box Vision inbound keeps VLESS_PORT; a corrupt
        # xray config fails the sync closed with .env untouched.
        printf '{"inbounds":[{"tag":"vision","type":"vless","listen_port":443}]}' > "$_w2d/sb.json"
        printf 'VLESS_PORT="443"\n' > "$_w2d/.env"
        sync_env_ports_after_removal >/dev/null 2>&1 || { echo 'FAIL: W2-FAIL-1 sync with sing-box Vision'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^VLESS_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == '443' ]] || { echo 'FAIL: W2-FAIL-1 VLESS_PORT must survive a live sing-box Vision inbound'; failures=$((failures + 1)); }
        printf 'this is not json{' > "$_w2d/xray.json"
        if sync_env_ports_after_removal >/dev/null 2>&1; then echo 'FAIL: W2-FAIL-1 sync must fail on a corrupt config'; failures=$((failures + 1)); fi
        _w2_env=$(sed -n 's/^VLESS_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == '443' ]] || { echo 'FAIL: W2-FAIL-1 corrupt config must leave .env untouched'; failures=$((failures + 1)); }
        # W7-OBS-4: a live sing-box hysteria2 inbound (listen_port =
        # HY2_BASE_PORT) keeps the Hy2 ports; and the non-port Hy2
        # keys clear only once no Hy2 remains anywhere, are kept
        # while one lives, and are kept when survivorship is
        # unverifiable (fail-closed skip).
        printf '{"inbounds":[{"tag":"hy2","type":"hysteria2","listen_port":443}]}' > "$_w2d/sb.json"
        printf '{"inbounds":[{"tag":"api","protocol":"dokodemo-door","port":10085}]}' > "$_w2d/xray.json"
        printf 'HY2_BASE_PORT="443"\nHY2_MONITOR_PORT="443"\nHY2_URI_PORTS="443"\n' > "$_w2d/.env"
        rm -f "$_w2d/hy2.yaml"
        sync_env_ports_after_removal >/dev/null 2>&1 || { echo 'FAIL: W2-FAIL-1 sync with sing-box Hy2'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^HY2_BASE_PORT=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == '443' ]] || { echo 'FAIL: W2-FAIL-1 HY2_BASE_PORT must survive a live sing-box Hy2 inbound'; failures=$((failures + 1)); }
        printf 'HY2_DOMAIN="example.com"\nHY2_PASS="stale"\nHY2_CERT_SHA256_FP="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"\nHY2_HOP="true"\nHY2_HOP_IMPL="official"\nHY2_RANGE_START="20000"\nHY2_RANGE_END="25000"\nHY2_CLASH_PORTS="20000-25000"\nHY2_ACME_DNS_CF_API_TOKEN="stale-token"\n' >> "$_w2d/.env"
        _clear_hy2_nonport_env_vars >/dev/null 2>&1 || { echo 'FAIL: W2-FAIL-1 Hy2 non-port cleanup must not fail while Hy2 lives'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^HY2_DOMAIN=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == 'example.com' ]] || { echo 'FAIL: W2-FAIL-1 Hy2 keys must be kept while a Hy2 inbound lives'; failures=$((failures + 1)); }
        printf '{"inbounds":[]}' > "$_w2d/sb.json"
        _clear_hy2_nonport_env_vars >/dev/null 2>&1 || { echo 'FAIL: W2-FAIL-1 Hy2 non-port cleanup with no Hy2 left'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^HY2_DOMAIN=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_w2_env" ]] || { echo 'FAIL: W2-FAIL-1 HY2_DOMAIN must clear once no Hy2 remains'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^HY2_HOP=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_w2_env" ]] || { echo 'FAIL: W2-FAIL-1 HY2_HOP must clear once no Hy2 remains'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^HY2_RANGE_START=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_w2_env" ]] || { echo 'FAIL: W2-FAIL-1 HY2_RANGE_START must clear once no Hy2 remains'; failures=$((failures + 1)); }
        # NB: reset the two keys in place (sed) -- appending would
        # leave duplicate keys and the first-line read below would
        # see the cleared value, not the reset one.
        sed -i 's/^HY2_DOMAIN=.*/HY2_DOMAIN="example.com"/; s/^HY2_PASS=.*/HY2_PASS="stale"/' "$_w2d/.env"
        printf 'this is not json{' > "$_w2d/sb.json"
        _clear_hy2_nonport_env_vars >/dev/null 2>&1 || { echo 'FAIL: W2-FAIL-1 Hy2 cleanup must skip (rc 0) on an unverifiable config'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^HY2_DOMAIN=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == 'example.com' ]] || { echo 'FAIL: W2-FAIL-1 Hy2 keys must be kept when survivorship is unverifiable'; failures=$((failures + 1)); }
        g2_func_contains _protocol_removed_side_effects '_clear_hy2_nonport_env_vars' || { echo 'FAIL: W2-FAIL-1 _protocol_removed_side_effects must call the Hy2 non-port cleanup'; failures=$((failures + 1)); }
        # L4 (leftover 20261126): Hy2 cert cleanup helper wiring +
        # tri-state inbound verdict. The helper must be reachable
        # from every path that used to skip E16, and the verdict
        # must separate "valid config, no match" (rc 1) from
        # "the query never saw the expected structure" (rc 2).
        g2_func_contains _protocol_removed_side_effects '_singbox_cleanup_hy2_certs_when_none_remain' || { echo 'FAIL: L4 _protocol_removed_side_effects must call the Hy2 cert cleanup helper'; failures=$((failures + 1)); }
        g2_func_contains deploy_singbox '_singbox_cleanup_hy2_certs_when_none_remain' || { echo 'FAIL: L4 deploy_singbox must call the Hy2 cert cleanup helper'; failures=$((failures + 1)); }
        g2_func_contains clear_all_protocols '_singbox_cleanup_hy2_certs_when_none_remain' || { echo 'FAIL: L4 clear_all_protocols must call the Hy2 cert cleanup helper'; failures=$((failures + 1)); }
        g2_func_contains clear_all_protocols '_clear_hy2_nonport_env_vars' || { echo 'FAIL: L4 clear_all_protocols must clear the Hy2 .env keys'; failures=$((failures + 1)); }
        g2_func_contains write_clash_yaml '_singbox_hy2_inbound_state' || { echo 'FAIL: L4 write_clash_yaml must gate the Hy2 node on the live sing-box inbound'; failures=$((failures + 1)); }
        printf '{"inbounds":[{"tag":"hy2","type":"hysteria2","listen_port":443}]}' > "$_w2d/sb.json"
        _singbox_hy2_inbound_state >/dev/null 2>&1; _l4_st=$?
        (( _l4_st == 0 )) || { echo 'FAIL: L4 live hysteria2 inbound must report state 0'; failures=$((failures + 1)); }
        printf '{"inbounds":[{"tag":"vless-in","type":"vless","listen_port":8443}]}' > "$_w2d/sb.json"
        _singbox_hy2_inbound_state >/dev/null 2>&1; _l4_st=$?
        (( _l4_st == 1 )) || { echo 'FAIL: L4 valid config without Hy2 must report state 1'; failures=$((failures + 1)); }
        printf '{"inbounds":"oops"}' > "$_w2d/sb.json"
        _singbox_hy2_inbound_state >/dev/null 2>&1; _l4_st=$?
        (( _l4_st == 2 )) || { echo 'FAIL: L4 non-array inbounds must report state 2 (unverifiable), never state 1'; failures=$((failures + 1)); }
        printf 'this is not json{' > "$_w2d/sb.json"
        _singbox_hy2_inbound_state >/dev/null 2>&1; _l4_st=$?
        (( _l4_st == 2 )) || { echo 'FAIL: L4 unparseable config must report state 2'; failures=$((failures + 1)); }
        printf '{"inbounds":[]}' > "$_w2d/sb.json"
        _singbox_hy2_inbound_state >/dev/null 2>&1; _l4_st=$?
        (( _l4_st == 1 )) || { echo 'FAIL: L4 empty inbounds must report state 1'; failures=$((failures + 1)); }
        rm -f "$_w2d/sb.json"
        _singbox_hy2_inbound_state >/dev/null 2>&1; _l4_st=$?
        (( _l4_st == 3 )) || { echo 'FAIL: L4 missing config must report state 3'; failures=$((failures + 1)); }
        # A symlinked config is unverifiable (M-29), never "no match".
        printf '{"inbounds":[]}' > "$_w2d/sb-real.json"
        ln -sf "$_w2d/sb-real.json" "$_w2d/sb.json"
        _singbox_hy2_inbound_state >/dev/null 2>&1; _l4_st=$?
        (( _l4_st == 2 )) || { echo 'FAIL: L4 symlinked config must report state 2'; failures=$((failures + 1)); }
        rm -f "$_w2d/sb.json" "$_w2d/sb-real.json"
        # ... and the .env cleanup must keep keys on that same
        # structurally bad shape (rc 0, keys kept), not clear them.
        printf '{"inbounds":"oops"}' > "$_w2d/sb.json"
        printf 'HY2_DOMAIN="example.com"\nHY2_PASS="stale"\n' > "$_w2d/.env"
        _clear_hy2_nonport_env_vars >/dev/null 2>&1 || { echo 'FAIL: L4 Hy2 .env cleanup must skip (rc 0) on a structurally bad config'; failures=$((failures + 1)); }
        _w2_env=$(sed -n 's/^HY2_DOMAIN=//p' "$_w2d/.env" | head -n 1 | tr -d '"')
        [[ "$_w2_env" == 'example.com' ]] || { echo 'FAIL: L4 Hy2 keys must be kept on a structurally bad config'; failures=$((failures + 1)); }
        # F4 (follow-up 20261128): official-hysteria uninstall must
        # drop the manifest rows for the files it deletes (the L4
        # observation: 6 rows survived), keep the surviving binary
        # row, and be an idempotent no-op on repeat. Wiring only --
        # the end states are proven by fixture-hy2manifest-f4.sh.
        g2_func_contains _remove_hy2_official '_manifest_drop_paths' || { echo 'FAIL: F4 _remove_hy2_official must drop the manifest rows for the files it deletes'; failures=$((failures + 1)); }
        g2_func_contains _remove_hy2_official '_hy2_manifest_doomed_paths' || { echo 'FAIL: F4 _remove_hy2_official must collect the doomed manifest rows before deleting'; failures=$((failures + 1)); }
        # leg4 (follow-up 20261203): the F4 no-op branch now lives in
        # _hy2_heal_stale_manifest_rows, so these two gates are
        # asserted on the helper, not on the caller.
        g2_func_contains _hy2_heal_stale_manifest_rows '_hy2_manifest_only_binary_or_doomed' || { echo 'FAIL: F4 heal must gate the idempotent repeat on the manifest state'; failures=$((failures + 1)); }
        g2_func_contains _hy2_heal_stale_manifest_rows '_hy2_binary_residue_is_ours' || { echo 'FAIL: F4 heal must prove the surviving binary is ours before a no-op repeat'; failures=$((failures + 1)); }
        g2_func_contains _remove_hy2_official 'mapfile -t _hy2_manifest_doomed' || { echo 'FAIL: F4 _remove_hy2_official must collect the doomed rows before deleting files'; failures=$((failures + 1)); }
        g2_func_contains _remove_hy2_official '_manifest_drop_paths "${_hy2_manifest_doomed[@]}"' || { echo 'FAIL: F4 _remove_hy2_official must drop exactly the collected rows after the deletion'; failures=$((failures + 1)); }
        # leg4 (follow-up 20261203): the heal is shared by the repeat
        # delete, clear-all, and prune, so a pre-F4 leak heals from
        # every clean entry point. Wiring only -- the end states are
        # proven by leg4/fixture-manifest-hy2.sh.
        g2_func_contains _remove_hy2_official '_hy2_heal_stale_manifest_rows' || { echo 'FAIL: leg4 _remove_hy2_official must delegate the idempotent repeat to _hy2_heal_stale_manifest_rows'; failures=$((failures + 1)); }
        g2_func_contains _hy2_heal_stale_manifest_rows '_manifest_drop_paths "${_hy2_stale[@]}"' || { echo 'FAIL: leg4 _hy2_heal_stale_manifest_rows must drop exactly the collected stale rows'; failures=$((failures + 1)); }
        g2_func_contains clear_all_protocols '_hy2_heal_stale_manifest_rows' || { echo 'FAIL: leg4 clear_all_protocols must heal pre-F4 leaked hysteria manifest rows'; failures=$((failures + 1)); }
        # GPT assembly review M2 (follow-up 20261203): the prune
        # heal has TWO call sites (gate-fail and post-removal); a
        # function-wide contains check passes with either one
        # missing. Require exactly two occurrences.
        g2_func_count prune_owned_core_families_except '_hy2_heal_stale_manifest_rows' 2 || { echo 'FAIL: leg4 prune_owned_core_families_except must heal pre-F4 leaked hysteria manifest rows in both branches (gate-fail and post-removal)'; failures=$((failures + 1)); }
        # Post-delete verification helper.
        printf '{"inbounds":[{"tag":"vision","protocol":"vless","port":443}]}' > "$_w2d/xray.json"
        if _removed_tags_absent_from_config "$_w2d/xray.json" vision; then echo 'FAIL: W2-FAIL-1 present tag must fail verification'; failures=$((failures + 1)); fi
        printf '{"inbounds":[{"tag":"api","protocol":"dokodemo-door","port":10085}]}' > "$_w2d/xray.json"
        _removed_tags_absent_from_config "$_w2d/xray.json" vision xhttp ss >/dev/null 2>&1 || { echo 'FAIL: W2-FAIL-1 removed tags must verify absent'; failures=$((failures + 1)); }
        # Desired-state publish + gate (needs root: the gate requires
        # a root-owned 0600 file, mirroring production).
        if (( EUID == 0 )); then
            cat > "$_w2d/fake-xray" <<'EOF_W2F1'
#!/usr/bin/env bash
cfg="${@: -1}"
python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$cfg" >/dev/null 2>&1 && exit 0 || exit 23
EOF_W2F1
            chmod +x "$_w2d/fake-xray"
            XRAY_BIN="$_w2d/fake-xray"
            printf 'CORE="xray"\nMODE="ALL"\nVLESS_PORT=""\nXHTTP_PORT=""\nSS_PORT=""\nSOCKS_PORT=""\nTROJAN_PORT=""\n' > "$_w2d/.env"
            _xrc_publish_desired_config >/dev/null 2>&1 || { echo 'FAIL: W2-FAIL-1 desired-config publish'; failures=$((failures + 1)); }
            [[ "$(stat -c %a "$_w2d/ddr/.xray-desired-config.json" 2>/dev/null || echo '')" == '600' ]] || { echo 'FAIL: W2-FAIL-1 desired config must be 0600'; failures=$((failures + 1)); }
            _xrc_desired_config_usable "$_w2d/work.json" >/dev/null 2>&1 || { echo 'FAIL: W2-FAIL-1 exact-match desired config must be usable'; failures=$((failures + 1)); }
            # NEW-03 negative case: the live config carries different
            # inbound identities -- the gate must reject the staged file
            # (this is the production behaviour that keeps a stale
            # desired file from resurrecting a deleted credential).
            # NOTE: this case also changes topology (api-only desired
            # vs a vision live inbound), so on its own it cannot prove
            # the gate compares identities rather than tags/ports; the
            # same-topology identity test below is the discriminating
            # one (GPT assembly review Q1, 20261203).
            printf '{"inbounds":[{"tag":"vision","protocol":"vless","port":443,"settings":{"clients":[{"id":"11111111-1111-1111-1111-111111111111"}]}}]}' > "$_w2d/live-other.json"
            XRAY_CFG="$_w2d/live-other.json"
            if _xrc_desired_config_usable "$_w2d/work.json" >/dev/null 2>&1; then echo 'FAIL: W2-FAIL-1 desired config must be rejected when live identities differ'; failures=$((failures + 1)); fi
            XRAY_CFG="$_w2d/xray.json"
            printf 'VLESS_PORT="443"\nXHTTP_PORT="8443"\nSS_PORT="2053"\n' > "$_w2d/.env"
            if _xrc_desired_config_usable "$_w2d/work.json" >/dev/null 2>&1; then echo 'FAIL: W2-FAIL-1 stale desired config must be rejected'; failures=$((failures + 1)); fi
            # NEW-03 same-topology identity test (GPT assembly review
            # Q1, 20261203): one unchanged vision listener, two clients.
            # Identical desired+live must pass; deleting one client from
            # live (same tag/port/protocol) must reject -- this is the
            # case a tags/ports-only gate would wrongly accept.
            printf '{"inbounds":[{"tag":"api","protocol":"dokodemo-door","port":10085},{"tag":"vision","protocol":"vless","port":443,"settings":{"clients":[{"id":"22222222-2222-2222-2222-222222222222"},{"id":"33333333-3333-3333-3333-333333333333"}]}}]}' > "$_w2d/xray.json"
            printf 'CORE="xray"\nMODE="ALL"\nVLESS_PORT="443"\nXHTTP_PORT=""\nSS_PORT=""\nSOCKS_PORT=""\nTROJAN_PORT=""\n' > "$_w2d/.env"
            _xrc_publish_desired_config >/dev/null 2>&1 || { echo 'FAIL: W2-FAIL-1 desired-config publish (two-client)'; failures=$((failures + 1)); }
            _xrc_desired_config_usable "$_w2d/work.json" >/dev/null 2>&1 || { echo 'FAIL: W2-FAIL-1 identical desired config must be usable'; failures=$((failures + 1)); }
            printf '{"inbounds":[{"tag":"api","protocol":"dokodemo-door","port":10085},{"tag":"vision","protocol":"vless","port":443,"settings":{"clients":[{"id":"22222222-2222-2222-2222-222222222222"}]}}]}' > "$_w2d/xray.json"
            if _xrc_desired_config_usable "$_w2d/work.json" >/dev/null 2>&1; then echo 'FAIL: W2-FAIL-1 desired config must be rejected when a live client is deleted'; failures=$((failures + 1)); fi
        else
            echo 'SKIP: W2-FAIL-1 desired-config publish/gate (needs root)'
        fi
        XRAY_SLOT_CFG="$_w2_old_slot"; ABOX_DIR="$_w2_old_dir"; ABOX_ENV="$_w2_old_env"; ABOX_SB_CFG="$_w2_old_sb"; ABOX_HY2_CFG="$_w2_old_hy2"; XRAY_BIN="$_w2_old_xbin"; XRAY_CFG="$_w2_old_xcfg"
    }
    # 8b. CONF-16/17/18/19 + HARD-09 (pass3-20261207): the xray
    # expected-port set is ownership-scoped. A saved ENC port for a
    # leg this mode never built (ghost), a sing-box standalone
    # trojan/socks port recorded in the shared key, and main-stack
    # ports on a singbox/hysteria CORE must not poison autorecover;
    # a pre-ENC backup (G1-06) and a pre-Trojan backup must still be
    # rejected; deleting an enc inbound clears its port and, with no
    # leg left, the flag; a sing-box deploy must not steal the shared
    # key from a live xray standalone.
    {
        local _p3d="$tmp/pass3" _p3_cov=0 _p3_env=''
        local _p3_old_slot="${XRAY_SLOT_CFG:-}" _p3_old_dir="${ABOX_DIR:-}" _p3_old_env="${ABOX_ENV:-}" _p3_old_sb="${ABOX_SB_CFG:-}" _p3_old_hy2="${ABOX_HY2_CFG:-}" _p3_old_xcfg="${XRAY_CFG:-}"
        mkdir -p "$_p3d/ddr" || { echo 'FAIL: pass3 test dir'; failures=$((failures + 1)); }
        XRAY_SLOT_CFG="$_p3d/xray.json"; XRAY_CFG="$_p3d/xray.json"
        ABOX_DIR="$_p3d/ddr"; ABOX_ENV="$_p3d/.env"; ABOX_SB_CFG="$_p3d/sb.json"; ABOX_HY2_CFG="$_p3d/hy2.yaml"
        rm -f "$ABOX_SB_CFG" "$ABOX_HY2_CFG"
        # S1 ghost xhttp-enc port on a VISION+ENC stack: no poison.
        printf 'VLESS_PORT=443\nVLESS_ENC=1\nVLESS_ENC_PORT=41200\nVLESS_ENC_XHTTP_PORT=41201\n' > "$ABOX_ENV"
        printf '{"inbounds":[{"tag":"vision","protocol":"vless","port":443},{"tag":"vision-enc","protocol":"vless","port":41200}]}' > "$XRAY_CFG"
        _xrc_config_has_expected_data_inbound "$XRAY_CFG" 2>/dev/null; _p3_cov=$?
        (( _p3_cov == 0 )) || { echo 'FAIL: CONF-16 ghost xhttp-enc port must not poison coverage'; failures=$((failures + 1)); }
        # G1-06: pre-ENC config missing the built leg is rejected.
        printf '{"inbounds":[{"tag":"vision","protocol":"vless","port":443}]}' > "$XRAY_CFG"
        _xrc_config_has_expected_data_inbound "$XRAY_CFG" 2>/dev/null; _p3_cov=$?
        (( _p3_cov == 1 )) || { echo 'FAIL: G1-06 pre-ENC config must not count as covering'; failures=$((failures + 1)); }
        # S4: deleting vision-enc, sync clears port + flag.
        sync_env_ports_after_removal >/dev/null 2>&1 || { echo 'FAIL: CONF-16 sync after enc delete'; failures=$((failures + 1)); }
        _p3_env=$(sed -n 's/^VLESS_ENC_PORT=//p' "$ABOX_ENV" | head -n 1 | tr -d '"')
        [[ -z "$_p3_env" ]] || { echo 'FAIL: CONF-16 sync must clear the deleted enc leg port'; failures=$((failures + 1)); }
        _p3_env=$(sed -n 's/^VLESS_ENC=//p' "$ABOX_ENV" | head -n 1 | tr -d '"')
        [[ "$_p3_env" == '0' ]] || { echo 'FAIL: CONF-16 sync must flip VLESS_ENC=0 when no enc leg remains'; failures=$((failures + 1)); }
        # A1: sing-box trojan recorded in the shared key is not an
        # xray expectation; anti-steal keeps a live xray trojan key.
        printf 'CORE=xray\nVLESS_PORT=443\nTROJAN_PORT=8445\n' > "$ABOX_ENV"
        printf '{"inbounds":[{"tag":"vision","protocol":"vless","port":443}]}' > "$XRAY_CFG"
        printf '{"inbounds":[{"tag":"trojan-landing","type":"trojan","listen_port":8445}]}' > "$ABOX_SB_CFG"
        _xrc_config_has_expected_data_inbound "$XRAY_CFG" 2>/dev/null; _p3_cov=$?
        (( _p3_cov == 0 )) || { echo 'FAIL: CONF-17 sing-box trojan port must not poison xray coverage'; failures=$((failures + 1)); }
        printf 'CORE=xray\nVLESS_PORT=443\nTROJAN_PORT=8444\n' > "$ABOX_ENV"
        printf '{"inbounds":[{"tag":"vision","protocol":"vless","port":443},{"tag":"trojan-landing","protocol":"trojan","port":8444}]}' > "$XRAY_CFG"
        env_set_trojan_port 8445 singbox >/dev/null 2>&1
        _p3_env=$(sed -n 's/^TROJAN_PORT=//p' "$ABOX_ENV" | head -n 1 | tr -d "'\"")
        [[ "$_p3_env" == '8444' ]] || { echo 'FAIL: CONF-17 sing-box deploy must not steal TROJAN_PORT from live xray trojan'; failures=$((failures + 1)); }
        # B1: singbox main ports + ENC flag are not xray expectations;
        # the xray standalone trojan still is.
        printf 'CORE=singbox\nVLESS_PORT=443\nSS_PORT=8443\nTROJAN_PORT=8444\nVLESS_ENC=1\nVLESS_ENC_PORT=41200\n' > "$ABOX_ENV"
        printf '{"inbounds":[{"tag":"trojan-landing","protocol":"trojan","port":8444}]}' > "$XRAY_CFG"
        printf '{"inbounds":[{"tag":"vision","type":"vless","listen_port":443},{"tag":"ss","type":"shadowsocks","listen_port":8443}]}' > "$ABOX_SB_CFG"
        _xrc_config_has_expected_data_inbound "$XRAY_CFG" 2>/dev/null; _p3_cov=$?
        (( _p3_cov == 0 )) || { echo 'FAIL: CONF-17/18 singbox-main ports and ENC must not poison xray coverage'; failures=$((failures + 1)); }
        printf '{"inbounds":[]}' > "$XRAY_CFG"
        _xrc_config_has_expected_data_inbound "$XRAY_CFG" 2>/dev/null; _p3_cov=$?
        (( _p3_cov == 1 )) || { echo 'FAIL: CONF-17 xray standalone trojan must stay expected on singbox main'; failures=$((failures + 1)); }
        # HARD-09: deep mkdir_private creates intermediates 700 and
        # never re-modes an existing parent.
        ( umask 022; mkdir_private "$_p3d/deep/a/b" ) >/dev/null 2>&1
        [[ "$(stat -c %a "$_p3d/deep/a" 2>/dev/null || echo '')" == '700' ]] || { echo 'FAIL: HARD-09 mkdir_private intermediate must be 700 under umask 022'; failures=$((failures + 1)); }
        mkdir -p "$_p3d/exist/x"; chmod 755 "$_p3d/exist/x"
        ( umask 022; mkdir_private "$_p3d/exist/x/y" ) >/dev/null 2>&1
        [[ "$(stat -c %a "$_p3d/exist/x" 2>/dev/null || echo '')" == '755' ]] || { echo 'FAIL: HARD-09 mkdir_private must not re-mode an existing parent'; failures=$((failures + 1)); }
        # GPT review: corrupt xray live config is not proof of
        # absence -- the sb-owned shared port stays expected.
        printf 'CORE=xray\nVLESS_PORT=443\nTROJAN_PORT=8445\n' > "$ABOX_ENV"
        printf '{"inbounds":[{"tag":"vision","protocol":"vless","port":443}]}' > "$_p3d/cand.json"
        printf 'not json{' > "$XRAY_CFG"
        printf '{"inbounds":[{"tag":"trojan-landing","type":"trojan","listen_port":8445}]}' > "$ABOX_SB_CFG"
        _xrc_config_has_expected_data_inbound "$_p3d/cand.json" 2>/dev/null; _p3_cov=$?
        (( _p3_cov == 1 )) || { echo 'FAIL: GPT corrupt xray config must keep the shared-port expectation'; failures=$((failures + 1)); }
        # GPT review: export-form ENC port clears on sync; saved ENC
        # state survives sync on a singbox main.
        printf 'VLESS_PORT=443\nXHTTP_PORT=2053\nVLESS_ENC=1\nVLESS_ENC_PORT=41200\nexport VLESS_ENC_XHTTP_PORT=41201\n' > "$ABOX_ENV"
        printf '{"inbounds":[{"tag":"vision","protocol":"vless","port":443},{"tag":"vision-enc","protocol":"vless","port":41200},{"tag":"xhttp","protocol":"vless","port":2053}]}' > "$XRAY_CFG"
        rm -f "$ABOX_SB_CFG"
        sync_env_ports_after_removal >/dev/null 2>&1 || { echo 'FAIL: GPT sync export-form enc'; failures=$((failures + 1)); }
        grep -q '41201' "$ABOX_ENV" && { echo 'FAIL: GPT export-form enc port must clear on sync'; failures=$((failures + 1)); }
        printf 'CORE=singbox\nTROJAN_PORT=8444\nVLESS_ENC=1\nVLESS_ENC_PORT=41200\n' > "$ABOX_ENV"
        printf '{"inbounds":[{"tag":"trojan-landing","protocol":"trojan","port":8444}]}' > "$XRAY_CFG"
        printf '{"inbounds":[]}' > "$ABOX_SB_CFG"
        sync_env_ports_after_removal >/dev/null 2>&1 || { echo 'FAIL: GPT sync singbox main'; failures=$((failures + 1)); }
        _p3_env=$(sed -n 's/^VLESS_ENC_PORT=//p' "$ABOX_ENV" | head -n 1 | tr -d '"')
        [[ "$_p3_env" == '41200' ]] || { echo 'FAIL: GPT saved ENC port must survive sync on singbox main'; failures=$((failures + 1)); }
        XRAY_SLOT_CFG="$_p3_old_slot"; ABOX_DIR="$_p3_old_dir"; ABOX_ENV="$_p3_old_env"; ABOX_SB_CFG="$_p3_old_sb"; ABOX_HY2_CFG="$_p3_old_hy2"; XRAY_CFG="$_p3_old_xcfg"
    }
    # CONF-18 quick branch mirrors the normal ENC firewall allow
    # (two allowPort sites in pre_install_setup: quick + normal);
    # CONF-19 placeholder key goes through tprintf, never tr_msg.
    g2_func_count pre_install_setup 'allowPort "$VLESS_ENC_PORT" tcp' 2 || { echo 'FAIL: CONF-18 pre_install_setup must allow the ENC port on quick and normal paths'; failures=$((failures + 1)); }
    g2_func_contains deploy_official_hy2 'tprintf hy2hop_history_write_failed "$HY2_LISTEN"' || { echo 'FAIL: CONF-19 hy2hop failure must tprintf the listen identity'; failures=$((failures + 1)); }
    # 9. L2 (fix-leftover-20261126): generalize the W7-OBS-4 Hy2
    # non-port cleanup to SS_PASS / SOCKS_USER / SOCKS_PASS / UUID /
    # VLESS_SNI / VISION_SNI / XHTTP_SNI. verify4 saw SS_PASS survive
    # four SS deletes because sync_env_ports_after_removal only
    # reconciles listener ports. Each key must clear only when no
    # live inbound of the protocol that owns it remains on either
    # core, and must survive while one does.
    {
        local _l2d="$tmp/l2keys" _l2_env=''
        local _l2_old_slot="${XRAY_SLOT_CFG:-}" _l2_old_dir="${ABOX_DIR:-}" _l2_old_env="${ABOX_ENV:-}" _l2_old_sb="${ABOX_SB_CFG:-}" _l2_old_hy2="${ABOX_HY2_CFG:-}"
        mkdir -p "$_l2d/ddr" || { echo 'FAIL: L2 test dir'; failures=$((failures + 1)); }
        XRAY_SLOT_CFG="$_l2d/xray.json"
        ABOX_DIR="$_l2d/ddr"
        ABOX_ENV="$_l2d/.env"
        ABOX_SB_CFG="$_l2d/sb.json"
        ABOX_HY2_CFG="$_l2d/hy2.yaml"
        rm -f "$_l2d/hy2.yaml"
        cat > "$_l2d/xray.json" <<'EOF_L2'
{"inbounds":[
 {"tag":"api","protocol":"dokodemo-door","port":10085,"listen":"127.0.0.1"},
 {"tag":"vision","protocol":"vless","port":443},
 {"tag":"xhttp","protocol":"vless","port":8443},
 {"tag":"ss","protocol":"shadowsocks","port":2053},
 {"tag":"socks5-landing","protocol":"socks","port":1080}
]}
EOF_L2
        printf '{"inbounds":[]}' > "$_l2d/sb.json"
        cat > "$_l2d/.env" <<'EOF_L2'
CORE="xray"
MODE="ALL"
UUID="11111111-1111-4111-8111-111111111111"
VLESS_SNI="www.microsoft.com"
VISION_SNI="www.microsoft.com"
XHTTP_SNI="www.microsoft.com"
VLESS_PORT="443"
XHTTP_PORT="8443"
SS_PORT="2053"
SOCKS_PORT="1080"
SOCKS_USER="socksuser"
SOCKS_PASS="sockspass"
SS_PASS="sspass-stale"
EOF_L2
        # SS delete: the port sync clears SS_PORT; the helper must
        # clear SS_PASS while keeping every surviving key.
        jq --arg t ss '.inbounds |= map(select(.tag != $t))' "$_l2d/xray.json" > "$_l2d/xray.new" && mv -f "$_l2d/xray.new" "$_l2d/xray.json"
        _clear_stale_nonport_env_vars >/dev/null 2>&1 || { echo 'FAIL: L2 helper must not fail after SS delete'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^SS_PASS=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_l2_env" ]] || { echo 'FAIL: L2 SS_PASS must clear once no SS inbound remains'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^UUID=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ "$_l2_env" == '11111111-1111-4111-8111-111111111111' ]] || { echo 'FAIL: L2 UUID must survive while Vision+XHTTP live'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^VISION_SNI=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -n "$_l2_env" ]] || { echo 'FAIL: L2 VISION_SNI must survive while Vision lives'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^SOCKS_USER=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -n "$_l2_env" ]] || { echo 'FAIL: L2 SOCKS_USER must survive while SOCKS lives'; failures=$((failures + 1)); }
        # Vision-only delete: VISION_SNI clears; UUID and VLESS_SNI
        # survive as the XHTTP fallback still needs them.
        jq --arg t vision '.inbounds |= map(select(.tag != $t))' "$_l2d/xray.json" > "$_l2d/xray.new" && mv -f "$_l2d/xray.new" "$_l2d/xray.json"
        _clear_stale_nonport_env_vars >/dev/null 2>&1 || { echo 'FAIL: L2 helper must not fail after Vision delete'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^VISION_SNI=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_l2_env" ]] || { echo 'FAIL: L2 VISION_SNI must clear when Vision is gone'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^UUID=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -n "$_l2_env" ]] || { echo 'FAIL: L2 UUID must survive while XHTTP lives'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^VLESS_SNI=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -n "$_l2_env" ]] || { echo 'FAIL: L2 VLESS_SNI must survive as the XHTTP fallback while XHTTP lives'; failures=$((failures + 1)); }
        # Vision+XHTTP delete: UUID and all three SNI keys clear;
        # SOCKS credentials survive (SOCKS still lives).
        jq --arg t xhttp '.inbounds |= map(select(.tag != $t))' "$_l2d/xray.json" > "$_l2d/xray.new" && mv -f "$_l2d/xray.new" "$_l2d/xray.json"
        _clear_stale_nonport_env_vars >/dev/null 2>&1 || { echo 'FAIL: L2 helper must not fail after Vision+XHTTP delete'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^UUID=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_l2_env" ]] || { echo 'FAIL: L2 UUID must clear when no VLESS-family inbound remains'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^XHTTP_SNI=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_l2_env" ]] || { echo 'FAIL: L2 XHTTP_SNI must clear when XHTTP is gone'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^VLESS_SNI=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_l2_env" ]] || { echo 'FAIL: L2 VLESS_SNI must clear when neither Vision nor XHTTP can fall back to it'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^SOCKS_PASS=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -n "$_l2_env" ]] || { echo 'FAIL: L2 SOCKS_PASS must survive while SOCKS lives'; failures=$((failures + 1)); }
        # SOCKS delete on both cores clears the credentials; a live
        # sing-box mixed inbound keeps them.
        jq --arg t socks5-landing '.inbounds |= map(select(.tag != $t))' "$_l2d/xray.json" > "$_l2d/xray.new" && mv -f "$_l2d/xray.new" "$_l2d/xray.json"
        _clear_stale_nonport_env_vars >/dev/null 2>&1 || { echo 'FAIL: L2 helper must not fail after SOCKS delete'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^SOCKS_USER=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_l2_env" ]] || { echo 'FAIL: L2 SOCKS_USER must clear when no SOCKS inbound remains'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^SOCKS_PASS=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_l2_env" ]] || { echo 'FAIL: L2 SOCKS_PASS must clear when no SOCKS inbound remains'; failures=$((failures + 1)); }
        printf '{"inbounds":[{"tag":"socks5-landing","type":"mixed","listen_port":1080}]}' > "$_l2d/sb.json"
        sed -i 's/^SOCKS_USER=.*/SOCKS_USER="socksuser"/; s/^SOCKS_PASS=.*/SOCKS_PASS="sockspass"/' "$_l2d/.env"
        _clear_stale_nonport_env_vars >/dev/null 2>&1 || { echo 'FAIL: L2 helper must not fail with a live sing-box SOCKS'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^SOCKS_USER=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -n "$_l2_env" ]] || { echo 'FAIL: L2 SOCKS_USER must survive a live sing-box mixed inbound'; failures=$((failures + 1)); }
        # Cross-core SS keep, ShadowTLS companion exclusion, corrupt
        # config skip, and the Argo UUID exclusion.
        printf '{"inbounds":[{"tag":"ss","type":"shadowsocks","listen_port":2053}]}' > "$_l2d/sb.json"
        sed -i 's/^SS_PASS=.*/SS_PASS="sspass-stale"/' "$_l2d/.env"
        _clear_stale_nonport_env_vars >/dev/null 2>&1 || { echo 'FAIL: L2 helper must not fail with a live sing-box SS'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^SS_PASS=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -n "$_l2_env" ]] || { echo 'FAIL: L2 SS_PASS must survive a live sing-box SS inbound'; failures=$((failures + 1)); }
        printf '{"inbounds":[{"tag":"shadowtls-ss","type":"shadowsocks","listen":"127.0.0.1","method":"2022-blake3-aes-128-gcm","password":"inner-not-ss-pass"}]}' > "$_l2d/sb.json"
        _clear_stale_nonport_env_vars >/dev/null 2>&1 || { echo 'FAIL: L2 helper must not fail with only a ShadowTLS companion'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^SS_PASS=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_l2_env" ]] || { echo 'FAIL: L2 ShadowTLS loopback companion (own password, no listen_port) must not keep SS_PASS'; failures=$((failures + 1)); }
        sed -i 's/^SS_PASS=.*/SS_PASS="sspass-stale"/' "$_l2d/.env"
        printf 'this is not json{' > "$_l2d/sb.json"
        _clear_stale_nonport_env_vars >/dev/null 2>&1 || { echo 'FAIL: L2 helper must skip (rc 0) on an unverifiable config'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^SS_PASS=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -n "$_l2_env" ]] || { echo 'FAIL: L2 SS_PASS must be kept when survivorship is unverifiable'; failures=$((failures + 1)); }
        printf '{"inbounds":[{"tag":"vless-ws-in","type":"vless","listen_port":10000}]}' > "$_l2d/sb.json"
        sed -i 's/^UUID=.*/UUID="11111111-1111-4111-8111-111111111111"/' "$_l2d/.env"
        _clear_stale_nonport_env_vars >/dev/null 2>&1 || { echo 'FAIL: L2 helper must not fail with only an Argo inbound'; failures=$((failures + 1)); }
        _l2_env=$(sed -n 's/^UUID=//p' "$_l2d/.env" | head -n 1 | tr -d '"')
        [[ -z "$_l2_env" ]] || { echo 'FAIL: L2 Argo vless-ws-in (own ARGO_UUID) must not keep the main UUID'; failures=$((failures + 1)); }
        g2_func_contains _protocol_removed_side_effects '_clear_stale_nonport_env_vars' || { echo 'FAIL: L2 _protocol_removed_side_effects must call the non-port cleanup'; failures=$((failures + 1)); }
        g2_func_contains clear_all_protocols '_clear_stale_nonport_env_vars' || { echo 'FAIL: L2 clear_all_protocols must call the non-port cleanup'; failures=$((failures + 1)); }
        XRAY_SLOT_CFG="$_l2_old_slot"; ABOX_DIR="$_l2_old_dir"; ABOX_ENV="$_l2_old_env"; ABOX_SB_CFG="$_l2_old_sb"; ABOX_HY2_CFG="$_l2_old_hy2"
    }
    # Native-core impl selection (shadowsocks-rust / official hysteria):
    # legacy empty impl must keep the old topology (never silently
    # switch on OTA/restore), non-TTY/EOF prompts default native, an
    # invalid preset is a hard error, and the shadowsocks family is
    # enumerated with its real paths.
    {
        local _nc_old_core="${CORE:-}" _nc_old_ss="${SS_IMPL:-}" _nc_old_hy2="${HY2_IMPL:-}" _nc_old_arch="${SS_ARCH:-}" _nc_old_rel="${release:-}" _nc_out=''
        CORE='singbox'; SS_IMPL=''; HY2_IMPL=''
        [[ "$(ss_impl_effective)" == 'builtin' && "$(hy2_impl_effective)" == 'builtin' ]] || { echo 'FAIL: legacy singbox empty impl must stay builtin/builtin'; failures=$((failures + 1)); }
        CORE='xray'; SS_IMPL=''; HY2_IMPL=''
        [[ "$(ss_impl_effective)" == 'builtin' && "$(hy2_impl_effective)" == 'native' ]] || { echo 'FAIL: legacy xray empty impl must stay SS builtin + Hy2 native'; failures=$((failures + 1)); }
        CORE='shadowsocks'; SS_IMPL=''; HY2_IMPL=''
        [[ "$(ss_impl_effective)" == 'native' ]] || { echo 'FAIL: shadowsocks core empty impl must be native'; failures=$((failures + 1)); }
        CORE='hysteria'; SS_IMPL=''; HY2_IMPL=''
        [[ "$(hy2_impl_effective)" == 'native' ]] || { echo 'FAIL: hysteria core empty impl must be native'; failures=$((failures + 1)); }
        SS_IMPL='native'; HY2_IMPL='builtin'; CORE='singbox'
        [[ "$(ss_impl_effective)" == 'native' && "$(hy2_impl_effective)" == 'builtin' ]] || { echo 'FAIL: explicit impl must win over legacy default'; failures=$((failures + 1)); }
        _nc_out=$(prompt_impl_choice ss '' </dev/null) || _nc_out='ERR'
        [[ "$_nc_out" == 'native' ]] || { echo 'FAIL: non-TTY SS impl prompt must default native'; failures=$((failures + 1)); }
        _nc_out=$(prompt_impl_choice hy2 builtin </dev/null) || _nc_out='ERR'
        [[ "$_nc_out" == 'builtin' ]] || { echo 'FAIL: valid impl preset must be honoured without prompting'; failures=$((failures + 1)); }
        if _nc_out=$(prompt_impl_choice ss bogus </dev/null); then
            echo 'FAIL: invalid impl preset must be a hard error'; failures=$((failures + 1))
        fi
        [[ -z "$_nc_out" ]] || { echo 'FAIL: invalid impl preset must print nothing'; failures=$((failures + 1)); }
        _nc_out=$(core_family_paths shadowsocks systemd) || _nc_out=''
        [[ "$_nc_out" == *'/usr/local/bin/ssserver'* && "$_nc_out" == *'/etc/shadowsocks'* && "$_nc_out" == *'/etc/systemd/system/shadowsocks.service'* ]] || { echo 'FAIL: shadowsocks family paths (systemd) incomplete'; failures=$((failures + 1)); }
        _nc_out=$(core_family_paths shadowsocks openrc) || _nc_out=''
        [[ "$_nc_out" == *'/etc/init.d/shadowsocks'* && "$_nc_out" == *'/etc/conf.d/shadowsocks'* ]] || { echo 'FAIL: shadowsocks family paths (openrc) incomplete'; failures=$((failures + 1)); }
        SS_ARCH='x86_64'; release='debian'
        [[ "$(shadowsocks_asset_leaf v1.25.0)" == 'shadowsocks-v1.25.0.x86_64-unknown-linux-gnu.tar.xz' ]] || { echo 'FAIL: shadowsocks gnu asset leaf mismatch'; failures=$((failures + 1)); }
        release='alpine'
        [[ "$(shadowsocks_asset_leaf v1.25.0)" == 'shadowsocks-v1.25.0.x86_64-unknown-linux-musl.tar.xz' ]] || { echo 'FAIL: shadowsocks musl asset leaf mismatch'; failures=$((failures + 1)); }
        CORE='shadowsocks'; MODE='SS'; SS_IMPL='native'; HY2_IMPL=''
        validate_abox_env_semantics || { echo 'FAIL: shadowsocks:SS native env semantics must validate'; failures=$((failures + 1)); }
        SS_IMPL='builtin'
        if validate_abox_env_semantics; then echo 'FAIL: shadowsocks core with SS_IMPL=builtin must be rejected'; failures=$((failures + 1)); fi
        CORE='hysteria'; MODE='HY2'; SS_IMPL=''; HY2_IMPL='builtin'
        if validate_abox_env_semantics; then echo 'FAIL: hysteria core with HY2_IMPL=builtin must be rejected'; failures=$((failures + 1)); fi
        SS_IMPL='bogus'; CORE='singbox'; MODE='ALL'; HY2_IMPL='native'
        if validate_abox_env_semantics; then echo 'FAIL: bogus SS_IMPL must be rejected'; failures=$((failures + 1)); fi
        # Armed deploy choice must survive mid-deploy load_abox_env of
        # the old .env (S2 2026-12-07: confirm_deployment_replacement
        # load unset/clobbered SS_IMPL/HY2_IMPL, set -u killed menus
        # 5/10 and native companions never deployed). Disarmed loads
        # must still read .env verbatim (OTA/uninstall/menu).
        local _nc_env_tmp=''
        _nc_env_tmp=$(mktemp /tmp/A-Box-impl-choice.XXXXXX 2>/dev/null || true)
        if [[ -n "$_nc_env_tmp" ]]; then
            printf "CORE='singbox'\nMODE='ALL'\nSS_IMPL='builtin'\nHY2_IMPL='builtin'\n" > "$_nc_env_tmp"; chmod 600 "$_nc_env_tmp"
            impl_choice_arm native native
            load_abox_env "$_nc_env_tmp" >/dev/null 2>&1 || { echo 'FAIL: armed load of old .env must succeed'; failures=$((failures + 1)); }
            [[ "$SS_IMPL" == 'native' && "$HY2_IMPL" == 'native' ]] || { echo 'FAIL: armed native choice clobbered by old .env load'; failures=$((failures + 1)); }
            printf "CORE='singbox'\nMODE='ALL'\nSS_IMPL='native'\nHY2_IMPL='native'\n" > "$_nc_env_tmp"; chmod 600 "$_nc_env_tmp"
            impl_choice_arm builtin builtin
            load_abox_env "$_nc_env_tmp" >/dev/null 2>&1 || { echo 'FAIL: armed builtin load of old .env must succeed'; failures=$((failures + 1)); }
            [[ "$SS_IMPL" == 'builtin' && "$HY2_IMPL" == 'builtin' ]] || { echo 'FAIL: armed builtin choice clobbered by old .env load'; failures=$((failures + 1)); }
            impl_choice_arm native ''
            if load_abox_env "$_nc_env_tmp.missing" >/dev/null 2>&1; then echo 'FAIL: missing .env load must fail'; failures=$((failures + 1)); fi
            [[ "$SS_IMPL" == 'native' && "$HY2_IMPL" == '' ]] || { echo 'FAIL: armed choice lost on load failure'; failures=$((failures + 1)); }
            impl_choice_disarm
            printf "CORE='singbox'\nMODE='ALL'\nSS_IMPL='builtin'\nHY2_IMPL='native'\n" > "$_nc_env_tmp"; chmod 600 "$_nc_env_tmp"
            load_abox_env "$_nc_env_tmp" >/dev/null 2>&1 || { echo 'FAIL: disarmed load must succeed'; failures=$((failures + 1)); }
            [[ "$SS_IMPL" == 'builtin' && "$HY2_IMPL" == 'native' ]] || { echo 'FAIL: disarmed load must read .env impl values'; failures=$((failures + 1)); }
            clear_abox_env_vars
            [[ "$SS_IMPL" == '' && "$HY2_IMPL" == '' ]] || { echo 'FAIL: disarmed clear must reset impl to empty (bare refs, set -u)'; failures=$((failures + 1)); }
            rm -f "$_nc_env_tmp"
        else
            echo 'FAIL: impl-choice fixture temp file'; failures=$((failures + 1))
        fi
        grep -q 'deploy_native_ss_standalone' "$0" || { echo 'FAIL: native SS standalone entry missing'; failures=$((failures + 1)); }
        grep -q '9) deploy_native_ss_standalone' "$0" || { echo 'FAIL: menu 18-9 must dispatch native SS standalone'; failures=$((failures + 1)); }
        grep -q 'shadowsocks/shadowsocks-rust:ss_core.tar.xz' "$0" || { echo 'FAIL: ss-rust fetch rule missing'; failures=$((failures + 1)); }
        CORE="$_nc_old_core"; SS_IMPL="$_nc_old_ss"; HY2_IMPL="$_nc_old_hy2"; SS_ARCH="$_nc_old_arch"; release="$_nc_old_rel"
    }

    # S1 findings (2026-12-08): F1 native SS link must enter the
    # subscription, F3 ShadowTLS link must carry the live handshake
    # SNI (not the stale standalone link), F4 export must not skip
    # shadowsocks/ss or sing-box/shadowtls-ss, F2 mirror resolution
    # must fall back to the pinned mirror version when CORE-VERSIONS
    # has no line for the core yet (ss-rust) and upstream API is down.
    {
        local _s1_d="$tmp/s1-links" _s1_link='' _s1_host='' _s1_n=''
        mkdir -p "$_s1_d/users" "$_s1_d/sub" "$_s1_d/ddr/standalone-links.d"
        printf "CORE='shadowsocks'\nMODE='SS'\nSS_IMPL='native'\nSS_PORT='8443'\nLINK_IP='203.0.113.10'\n" > "$_s1_d/.env"
        printf '%s' '{"server":"::","server_port":8443,"password":"c2VydmVyc2VjcmV0MTIzNA==","method":"2022-blake3-aes-128-gcm","mode":"tcp_and_udp"}' > "$_s1_d/ss.json"
        printf '%s' '{"inbounds":[{"type":"shadowtls","tag":"shadowtls-in","listen":"::","listen_port":10443,"version":3,"users":[{"password":"outerpass"}],"handshake":{"server":"www.sydney.edu.au","server_port":443},"detour":"shadowtls-ss"},{"type":"shadowsocks","tag":"shadowtls-ss","listen":"127.0.0.1","method":"2022-blake3-aes-128-gcm","password":"aW5uZXJzZWNyZXQxMjM0"}]}' > "$_s1_d/sb.json"
        printf '%s' '{"core":"shadowsocks","tag":"ss","protocol":"shadowsocks","server_secret":"","users":[{"name":"main","secret":"c2VydmVyc2VjcmV0MTIzNA=="}]}' > "$_s1_d/users/shadowsocks__ss.json"
        printf '%s' '{"core":"sing-box","tag":"shadowtls-ss","protocol":"shadowsocks","server_secret":"","users":[{"name":"main","secret":"aW5uZXJzZWNyZXQxMjM0"}]}' > "$_s1_d/users/sing-box__shadowtls-ss.json"
        _s1_link=$(ABOX_DIR="$_s1_d/ddr" ABOX_USERS_DIR="$_s1_d/users" ABOX_ENV="$_s1_d/.env" ABOX_SS_CFG="$_s1_d/ss.json" ABOX_SB_CFG="$_s1_d/sb.json" LINK_IP='203.0.113.10' users_link shadowsocks ss main 2>/dev/null) || _s1_link=''
        [[ "$_s1_link" == ss://*':8443#ss-main' ]] || { echo 'FAIL: S1 F1 native SS users_link must build ss://...:8443#ss-main'; failures=$((failures + 1)); }
        _s1_link=$(ABOX_DIR="$_s1_d/ddr" ABOX_USERS_DIR="$_s1_d/users" ABOX_ENV="$_s1_d/.env" ABOX_SS_CFG="$_s1_d/ss.json" ABOX_SB_CFG="$_s1_d/sb.json" LINK_IP='203.0.113.10' users_link sing-box shadowtls-ss main 2>/dev/null) || _s1_link=''
        _s1_host=$(printf '%s' "${_s1_link##*shadow-tls=}" | cut -d'#' -f1 | base64 -d 2>/dev/null | jq -r '.host // ""' 2>/dev/null)
        [[ "$_s1_link" == ss://*'?shadow-tls='* && "$_s1_host" == 'www.sydney.edu.au' ]] || { echo 'FAIL: S1 F3 ShadowTLS users_link must carry the live handshake SNI'; failures=$((failures + 1)); }
        _s1_n=$(ABOX_DIR="$_s1_d/ddr" ABOX_USERS_DIR="$_s1_d/users" SUBSCRIBE_DIR="$_s1_d/sub" ABOX_ENV="$_s1_d/.env" ABOX_SS_CFG="$_s1_d/ss.json" ABOX_SB_CFG="$_s1_d/sb.json" LINK_IP='203.0.113.10' users_export_all 2>"$_s1_d/err") || _s1_n=''
        [[ "$_s1_n" == '2' ]] || { echo 'FAIL: S1 F4 export must export native SS + ShadowTLS (2 links)'; failures=$((failures + 1)); }
        ! grep -q 'link build failed' "$_s1_d/err" || { echo 'FAIL: S1 F4 export must not skip shadowsocks/ss or shadowtls-ss'; failures=$((failures + 1)); }
        grep -q ':8443#ss-main' "$_s1_d/sub/uri-list.txt" || { echo 'FAIL: S1 F1 uri-list.txt must hold the native SS link'; failures=$((failures + 1)); }
        [[ -s "$_s1_d/sub/subscription.base64" ]] || { echo 'FAIL: S1 F1 subscription.base64 must be written'; failures=$((failures + 1)); }
        mkdir -p "$_s1_d/mirror"
        printf 'updated_at_utc=%s\nXray=v26.11.9\nsing-box=v1.14.8\nHysteria=app/v2.14.0\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$_s1_d/mirror/CORE-VERSIONS"
        ( cd "$_s1_d/mirror" && sha256sum CORE-VERSIONS > SHA256SUMS )
        _s1_link=$(
            ABOX_CORE_MIRROR_BASE='https://mirror.example.invalid/core-binaries'
            ABOX_SIGNING_ENFORCE=0
            _s1_mirror="$_s1_d/mirror"
            curl() {
                local _out='' _url='' _prev='' _a=''
                for _a in "$@"; do [[ "$_prev" == '-o' ]] && _out="$_a"; _prev="$_a"; _url="$_a"; done
                case "$_url" in
                    */CORE-VERSIONS) cp "$_s1_mirror/CORE-VERSIONS" "$_out" ;;
                    */SHA256SUMS) cp "$_s1_mirror/SHA256SUMS" "$_out" ;;
                    *) return 22 ;;
                esac
            }
            github_api_get() { return 1; }
            clear_core_release_resolution shadowsocks/shadowsocks-rust
            resolve_core_release_target shadowsocks/shadowsocks-rust 2>/dev/null \
                && printf '%s %s' "$(core_resolved_version shadowsocks/shadowsocks-rust)" "$(core_resolved_source shadowsocks/shadowsocks-rust)"
        ) || _s1_link=''
        [[ "$_s1_link" == "$ABOX_SHADOWSOCKS_MIRROR_VERSION mirror"* ]] || { echo 'FAIL: S1 F2 resolve must fall back to pinned mirror version when CORE-VERSIONS lacks Shadowsocks'; failures=$((failures + 1)); }
    }
    # ===== Final batch (20261207) regression block =====
    # H1: standalone Hy2 resets impl markers after loading old .env;
    # menu 4/9 native topologies validate.
    g2_func_contains deploy_official_hy2 "impl_choice_arm '' native" || { echo 'FAIL: H1 deploy_official_hy2 must arm impl markers'; failures=$((failures + 1)); }
    {
        local _h1_core="${CORE:-}" _h1_mode="${MODE:-}" _h1_ss="${SS_IMPL:-}" _h1_hy2="${HY2_IMPL:-}"
        CORE='hysteria'; MODE='HY2'; SS_IMPL=''; HY2_IMPL='native'
        validate_abox_env_semantics || { echo 'FAIL: H1 menu4 hysteria native topology must validate'; failures=$((failures + 1)); }
        CORE='singbox'; MODE='ALL'; SS_IMPL='native'; HY2_IMPL='native'
        validate_abox_env_semantics || { echo 'FAIL: H1 menu9 singbox native/native topology must validate'; failures=$((failures + 1)); }
        CORE="$_h1_core"; MODE="$_h1_mode"; SS_IMPL="$_h1_ss"; HY2_IMPL="$_h1_hy2"
    }
    # M1: health probe source carries the native sidecar missing-unit gate.
    grep -Fq 'native sidecar unit missing' "$source_body_file" || { echo 'FAIL: M1 health probe native sidecar gate missing'; failures=$((failures + 1)); }
    # M3: cloudflared fallback decision matrix.
    [[ "$(_cf_fallback_decision '' 2027.1.0 latest 2026.12.0)" == 'install-fallback' ]] || { echo 'FAIL: M3 no installed + latest fail must install floor'; failures=$((failures + 1)); }
    [[ "$(_cf_fallback_decision 2026.11.2 2027.1.0 latest 2026.12.0)" == 'install-fallback' ]] || { echo 'FAIL: M3 older installed + latest fail must install floor'; failures=$((failures + 1)); }
    [[ "$(_cf_fallback_decision 2026.12.0 2027.1.0 latest 2026.12.0)" == 'keep-installed' ]] || { echo 'FAIL: M3 installed at floor must keep'; failures=$((failures + 1)); }
    [[ "$(_cf_fallback_decision 2027.0.0 2027.1.0 latest 2026.12.0)" == 'keep-installed' ]] || { echo 'FAIL: M3 installed newer than floor must not downgrade'; failures=$((failures + 1)); }
    [[ "$(_cf_fallback_decision '' 2026.12.0 fallback 2026.12.0)" == 'fail' ]] || { echo 'FAIL: M3 floor candidate failure must fail'; failures=$((failures + 1)); }
    g2_func_contains install_cloudflared '_cf_download_verified' || { echo 'FAIL: M3 install must use verified download helper'; failures=$((failures + 1)); }
    g2_func_contains argo_update_cloudflared '_cf_fallback_decision' || { echo 'FAIL: M3 upa must use fallback decision'; failures=$((failures + 1)); }
    # M4: Caddy foreign newer/equal refused without execution or install;
    # owned digest match skips, mismatch reinstalls.
    for _caddy_fake_ver in 2.11.10 2.11.9; do
        ( _caddy_dir="$tmp/caddy-foreign-$_caddy_fake_ver"; mkdir -p "$_caddy_dir"
          ABOX_CADDY_BIN="$_caddy_dir/caddy"; ABOX_CADDY_OWNED_FILE="$_caddy_dir/.owned"
          printf '%s\n' '#!/bin/sh' "echo ran >> $_caddy_dir/ran" "echo \"v$_caddy_fake_ver h1:fake\"" > "$ABOX_CADDY_BIN"; chmod 755 "$ABOX_CADDY_BIN"
          _wallos_caddy_resolve_latest() { printf '%s %s %s' '2.11.9' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'; }
          _wallos_caddy_install_candidate() { echo called > "$_caddy_dir/called"; return 0; }
          ! install_wallos_caddy >/dev/null 2>&1 && [[ ! -e "$_caddy_dir/called" && ! -e "$_caddy_dir/ran" ]] ) || { echo "FAIL: M4 Caddy foreign $_caddy_fake_ver must be refused unexecuted"; failures=$((failures + 1)); }
    done
    ( _caddy_dir="$tmp/caddy-owned-match"; mkdir -p "$_caddy_dir"
      ABOX_CADDY_BIN="$_caddy_dir/caddy"; ABOX_CADDY_OWNED_FILE="$_caddy_dir/.owned"
      printf 'owned-bytes' > "$ABOX_CADDY_BIN"; chmod 755 "$ABOX_CADDY_BIN"
      printf '2.11.9 %s\n' "$(command sha256sum "$ABOX_CADDY_BIN" | awk '{print $1}')" > "$ABOX_CADDY_OWNED_FILE"
      _wallos_caddy_resolve_latest() { return 1; }
      _wallos_caddy_install_candidate() { echo called > "$_caddy_dir/called"; return 0; }
      install_wallos_caddy >/dev/null 2>&1 && [[ ! -e "$_caddy_dir/called" ]] ) || { echo 'FAIL: M4 Caddy owned digest match at floor must skip install'; failures=$((failures + 1)); }
    ( _caddy_dir="$tmp/caddy-owned-tamper"; mkdir -p "$_caddy_dir"
      ABOX_CADDY_BIN="$_caddy_dir/caddy"; ABOX_CADDY_OWNED_FILE="$_caddy_dir/.owned"
      printf 'tampered' > "$ABOX_CADDY_BIN"; chmod 755 "$ABOX_CADDY_BIN"
      printf '2.11.9 %s\n' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' > "$ABOX_CADDY_OWNED_FILE"
      _wallos_caddy_resolve_latest() { return 1; }
      _wallos_caddy_install_candidate() { [[ "$1" == '2.11.9' ]] && echo "$1" > "$_caddy_dir/called"; return 0; }
      install_wallos_caddy >/dev/null 2>&1 && [[ "$(cat "$_caddy_dir/called" 2>/dev/null)" == '2.11.9' ]] ) || { echo 'FAIL: M4 Caddy owned digest mismatch must reinstall verified floor'; failures=$((failures + 1)); }
    # M5: wgcf foreign refused; latest-digest adoption; owned check.
    ( _wgcf_dir="$tmp/wgcf-foreign"; mkdir -p "$_wgcf_dir"
      WGCF_BIN="$_wgcf_dir/wgcf"; ABOX_WGCF_VERSION_FILE="$_wgcf_dir/.version"; ABOX_WGCF_OWNED_FILE="$_wgcf_dir/.owned"
      printf 'foreign' > "$WGCF_BIN"; chmod 755 "$WGCF_BIN"
      wgcf_resolve_latest() { printf '2.3.1 sha256:%s\n' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; }
      wgcf_resolve_version() { return 1; }
      ! warp_fetch_wgcf >/dev/null 2>&1 && [[ "$(cat "$WGCF_BIN")" == 'foreign' ]] ) || { echo 'FAIL: M5 wgcf foreign binary must not be overwritten'; failures=$((failures + 1)); }
    ( _wgcf_dir="$tmp/wgcf-adopt"; mkdir -p "$_wgcf_dir"
      WGCF_BIN="$_wgcf_dir/wgcf"; ABOX_WGCF_VERSION_FILE="$_wgcf_dir/.version"; ABOX_WGCF_OWNED_FILE="$_wgcf_dir/.owned"
      printf 'latest-bytes' > "$WGCF_BIN"; chmod 755 "$WGCF_BIN"
      _wgcf_sha=$(command sha256sum "$WGCF_BIN" | awk '{print $1}')
      wgcf_resolve_latest() { printf '2.3.1 sha256:%s\n' "$_wgcf_sha"; }
      warp_fetch_wgcf >/dev/null 2>&1 && _wgcf_is_owned && [[ "$(wgcf_installed_version)" == '2.3.1' ]] ) || { echo 'FAIL: M5 wgcf latest-digest adoption must record ownership'; failures=$((failures + 1)); }
    # D1: probe chain name length cap + sweep + foreign exclusion.
    _probe_worst="AB-probe-1234567-32767-4"
    (( ${#_probe_worst} <= 28 )) || { echo 'FAIL: D1 probe chain worst-case name exceeds 28'; failures=$((failures + 1)); }
    grep -Fq 'AB-probe-$$-${RANDOM}-${_probe_try}' "$source_body_file" || { echo 'FAIL: D1 short probe chain name missing'; failures=$((failures + 1)); }
    grep -Fq 'stale probe chain' "$source_body_file" || { echo 'FAIL: D1 stale probe sweep missing'; failures=$((failures + 1)); }
    # D2: desired publish wiring on all rewrite paths.
    g2_func_contains users_sync "publish-desired" || { echo 'FAIL: D2 users_sync publish-desired missing'; failures=$((failures + 1)); }
    g2_func_contains _routing_commit_applied_and_restart '_xrc_publish_desired_best_effort' || { echo 'FAIL: D2 routing desired publish missing'; failures=$((failures + 1)); }
    grep -Fq '_xrc_publish_desired_best_effort "$cfg"' "$source_body_file" || { echo 'FAIL: D2 nsni desired publish missing'; failures=$((failures + 1)); }
    g2_func_contains restore_from_backup '_xrc_publish_desired_best_effort' || { echo 'FAIL: D2 restore desired publish missing'; failures=$((failures + 1)); }
    ( _d2_dir="$tmp/d2-desired"; mkdir -p "$_d2_dir"
      ABOX_DIR="$_d2_dir"; XRAY_SLOT_CFG="$_d2_dir/xray.json"
      printf '{"inbounds":[]}' > "$XRAY_SLOT_CFG"
      _xrc_publish_desired_best_effort && [[ "$(cat "$XRAY_SLOT_CFG")" == "$(cat "$_d2_dir/.xray-desired-config.json")" ]] && [[ ! -e "$_d2_dir/.xray-desired-publish-pending" ]] ) || { echo 'FAIL: D2 desired publish helper must publish live config'; failures=$((failures + 1)); }
    # D3: Snell single-user gates.
    g2_func_contains users_link "snell" || { echo 'FAIL: D3 users_link snell gate missing'; failures=$((failures + 1)); }
    grep -Fq 'snell_single_user_note' "$source_body_file" || { echo 'FAIL: D3 snell single-user note missing'; failures=$((failures + 1)); }
    for _lang in zh en ru fa zh-tw ja; do
        [[ -n "${_TR_MSG[${_lang}:snell_single_user_note]:-}" ]] || { echo "FAIL: D3 snell note missing lang $_lang"; failures=$((failures + 1)); }
    done
    # D4: native firewall record restore wiring.
    g2_func_contains _tx_restore_preclean_fw_rules '.firewall-native.rules' || { echo 'FAIL: D4 native record restore missing'; failures=$((failures + 1)); }
    g2_func_contains _tx_count_owned_fw_rules 'ABOX_FW_STATE' || { echo 'FAIL: D4 native count missing'; failures=$((failures + 1)); }
    # D5: Argo ws registry targeted removal keeps live inbound registry.
    ( _d5_dir="$tmp/d5-argo"; mkdir -p "$_d5_dir/users.d"
      ABOX_USERS_DIR="$_d5_dir/users.d"; USERS_DIR="$_d5_dir/users.d"
      printf '{"core":"sing-box","tag":"vmess-ws-in","inbound_snapshot":{"tag":"vmess-ws-in"}}' > "$_d5_dir/users.d/sing-box__vmess-ws-in.json"
      printf '{"core":"sing-box","tag":"vless-ws-in","inbound_snapshot":{"tag":"vless-ws-in"}}' > "$_d5_dir/users.d/sing-box__vless-ws-in.json"
      printf '{"inbounds":[{"tag":"vless-ws-in"}]}' > "$_d5_dir/sb.json"
      _argo_ws_registries_remove "$_d5_dir/sb.json" && [[ ! -e "$_d5_dir/users.d/sing-box__vmess-ws-in.json" && -e "$_d5_dir/users.d/sing-box__vless-ws-in.json" ]] ) || { echo 'FAIL: D5 ws registry removal must drop absent, keep live'; failures=$((failures + 1)); }
    # D6: routeOnly sniffing + probe timing.
    _routeonly_n=$(grep -c 'routeOnly:true' "$source_body_file" || true)
    (( _routeonly_n >= 4 )) || { echo 'FAIL: D6 sniffing routeOnly missing'; failures=$((failures + 1)); }
    grep -Fq 'time_total' "$source_body_file" || { echo 'FAIL: D6 probe time_total missing'; failures=$((failures + 1)); }
    # M2: native SS config keeps SS_PASS; absent clears SS_PASS+SS_IMPL.
    ( _m2_dir="$tmp/m2-native-ss"; mkdir -p "$_m2_dir"
      ABOX_ENV="$_m2_dir/.env"; ABOX_DIR="$_m2_dir"
      XRAY_SLOT_CFG="$_m2_dir/no-xray.json"; ABOX_SB_CFG="$_m2_dir/no-sb.json"; ABOX_SS_CFG="$_m2_dir/ss.json"
      printf 'SS_PASS=keepme\nSS_IMPL=native\n' > "$ABOX_ENV"
      printf '{"password":"x"}' > "$ABOX_SS_CFG"
      _clear_stale_nonport_env_vars >/dev/null 2>&1 && grep -q '^SS_PASS=keepme$' "$ABOX_ENV" ) || { echo 'FAIL: M2 native SS alive must keep SS_PASS'; failures=$((failures + 1)); }
    ( _m2_dir="$tmp/m2-native-ss2"; mkdir -p "$_m2_dir"
      ABOX_ENV="$_m2_dir/.env"; ABOX_DIR="$_m2_dir"
      XRAY_SLOT_CFG="$_m2_dir/no-xray.json"; ABOX_SB_CFG="$_m2_dir/no-sb.json"; ABOX_SS_CFG="$_m2_dir/no-ss.json"
      printf 'SS_PASS=gone\nSS_IMPL=native\nHY2_IMPL=native\n' > "$ABOX_ENV"
      _clear_stale_nonport_env_vars >/dev/null 2>&1 && grep -q '^SS_PASS=""$' "$ABOX_ENV" && grep -q '^SS_IMPL=""$' "$ABOX_ENV" ) || { echo 'FAIL: M2 native SS gone must clear SS_PASS and SS_IMPL'; failures=$((failures + 1)); }
    # Fusion batch: mainland blacklist, editor v2, core history, CLI.
    grep -Fq 'cn_block_deploy_prompt' "$source_body_file" || { echo 'FAIL: fusion cn deploy prompt missing'; failures=$((failures + 1)); }
    grep -Fq 'geosite:cn' "$source_body_file" || { echo 'FAIL: fusion geosite:cn missing'; failures=$((failures + 1)); }
    grep -Fq 'fusion_cli' "$source_body_file" || { echo 'FAIL: fusion CLI missing'; failures=$((failures + 1)); }
    grep -Fq 'core_history_retain' "$source_body_file" || { echo 'FAIL: fusion core history missing'; failures=$((failures + 1)); }
    for _lang in zh en ru fa zh-tw ja; do
        [[ -n "${_TR_MSG[${_lang}:cn_block_title]:-}" ]] || { echo "FAIL: fusion cn_block_title missing lang $_lang"; failures=$((failures + 1)); }
        [[ -n "${_TR_MSG[${_lang}:core_rollback_title]:-}" ]] || { echo "FAIL: fusion core_rollback_title missing lang $_lang"; failures=$((failures + 1)); }
    done
    ( _fx_dir="$tmp/fusion"; mkdir -p "$_fx_dir/geo" "$_fx_dir/cn-block"
      ABOX_CN_POLICY_FILE="$_fx_dir/.cn-block-policy.json"
      ABOX_CN_BLOCK_DIR="$_fx_dir/cn-block"
      ABOX_FUSION_GEO_DIR="$_fx_dir/geo"
      ABOX_CORE_HISTORY_DIR="$_fx_dir/core-history"
      export ABOX_CN_POLICY_FILE ABOX_CN_BLOCK_DIR ABOX_FUSION_GEO_DIR ABOX_CORE_HISTORY_DIR
      printf '%s' '{"routing":{"domainStrategy":"IPOnDemand","rules":[{"type":"field","ip":["127.0.0.0/8","::1/128"],"outboundTag":"block"},{"type":"field","protocol":["bittorrent"],"outboundTag":"block"},{"type":"field","domain":["domain:example.com"],"outboundTag":"warp-out"}]},"outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"block"}]}' | jq . > "$_fx_dir/xray.json"
      cp "$_fx_dir/xray.json" "$_fx_dir/xray.orig"
      cn_policy_write true && cn_sync_json_config xray "$_fx_dir/xray.json"         && jq -e '[.routing.rules[] | select(.domain == ["geosite:cn"])] | length == 1' "$_fx_dir/xray.json" >/dev/null         && jq -e '[.routing.rules[] | select(.ip == ["geoip:cn"])] | length == 1' "$_fx_dir/xray.json" >/dev/null         && cn_policy_write false && cn_sync_json_config xray "$_fx_dir/xray.json"         && [[ "$(cat "$_fx_dir/xray.orig")" == "$(cat "$_fx_dir/xray.json")" ]] ) || { echo 'FAIL: fusion xray inject/restore'; failures=$((failures + 1)); }
    routing_validate_match_csv 'geosite:openai,full:api.example.com,10.0.0.0/8' || { echo 'FAIL: fusion typed match valid'; failures=$((failures + 1)); }
    routing_validate_match_csv 'https://bad.example/path' && { echo 'FAIL: fusion typed match must reject URL'; failures=$((failures + 1)); }
    ( _fx_dir="$tmp/fusion-cli"; mkdir -p "$_fx_dir"
      printf '%s' '{"version":1,"deploy":{"core":"xray","mode":"ALL","password":"x"}}' > "$_fx_dir/bad.json"
      fusion_cli deploy --manifest "$_fx_dir/bad.json" --plan >/dev/null 2>&1; [[ $? == 2 ]] ) || { echo 'FAIL: fusion CLI secret-in-manifest must exit 2'; failures=$((failures + 1)); }

    # Optimization batch 1: hy2 quota reconcile, alerts, patrol,
    # version floor, trial rollback, audit, auto security updates.
    for _fn in hy2_stats_snapshot hy2_quota_reconcile opt_notify_send \
               opt_reality_patrol core_version_floor_ok opt_trial_begin \
               opt_trial_check opt_security_audit opt_autoupdate_enable \
               optbatch_menu opt_periodic_checks; do
        declare -F "$_fn" >/dev/null || { echo "FAIL: optbatch $_fn missing"; failures=$((failures + 1)); }
    done
    for _lang in zh en ru fa zh-tw ja; do
        [[ -n "${_TR_MSG[${_lang}:opt_menu_title]:-}" ]] || { echo "FAIL: optbatch opt_menu_title missing lang $_lang"; failures=$((failures + 1)); }
    done
    grep -Fq '19) cn_block_menu' "$source_body_file" || { echo 'FAIL: toolbox 19 cn_block missing'; failures=$((failures + 1)); }
    grep -Fq '19) optbatch_menu' "$source_body_file" && { echo 'FAIL: duplicate toolbox 19 optbatch still present'; failures=$((failures + 1)); }
    # Toolbox display: every language shows 19 (cn_block) on the last
    # row with 0 opposite it (symmetric columns, 0 last).
    [[ $(grep -Fc '19.${NC}  $(tr_msg cn_block_title)' "$source_body_file") == 6 ]] || { echo 'FAIL: toolbox 19 display row must exist in all 6 languages'; failures=$((failures + 1)); }
    grep -Eq '\$\{CYAN\}[A-Z]\.' "$source_body_file" && { echo 'FAIL: letter-numbered menu item still present'; failures=$((failures + 1)); }
    grep -Fq 'trafficStats:' "$source_body_file" || { echo 'FAIL: optbatch hy2 trafficStats missing'; failures=$((failures + 1)); }
    core_version_floor_ok xray 26.11.9 || { echo 'FAIL: optbatch floor xray current'; failures=$((failures + 1)); }
    core_version_floor_ok xray 26.1.1 && { echo 'FAIL: optbatch floor xray old must reject'; failures=$((failures + 1)); }
    core_version_floor_ok hysteria 2.14.0 || { echo 'FAIL: optbatch floor hy2 current'; failures=$((failures + 1)); }
    core_version_floor_ok hysteria 2.0.0 && { echo 'FAIL: optbatch floor hy2 old must reject'; failures=$((failures + 1)); }
    ( _fx_dir="$tmp/optbatch"; mkdir -p "$_fx_dir/users.d"
      ABOX_OPT_STATE_DIR="$_fx_dir/state"; ABOX_NOTIFY_FILE="$_fx_dir/.notify.json"
      ABOX_USERS_DIR="$_fx_dir/users.d"; export ABOX_OPT_STATE_DIR ABOX_NOTIFY_FILE ABOX_USERS_DIR
      printf '%s' '{"alice":{"tx":1073741824,"rx":536870912}}' > "$_fx_dir/stats.json"
      ABOX_HY2_STATS_FIXTURE="$_fx_dir/stats.json"; export ABOX_HY2_STATS_FIXTURE
      hy2_stats_snapshot | jq -e '.alice.down == 1073741824 and .alice.up == 536870912' >/dev/null ) || { echo 'FAIL: optbatch hy2 snapshot mapping'; failures=$((failures + 1)); }
    ( _fx_dir="$tmp/optbatch-trial"; mkdir -p "$_fx_dir"
      ABOX_OPT_STATE_DIR="$_fx_dir/state"; export ABOX_OPT_STATE_DIR
      printf 'original\n' > "$_fx_dir/target.conf"; chmod 640 "$_fx_dir/target.conf"
      opt_trial_begin fixture "$_fx_dir/target.conf" 10 \
        && printf 'changed\n' > "$_fx_dir/target.conf" \
        && ! opt_trial_begin fixture2 "$_fx_dir/target.conf" 10 2>/dev/null \
        && [[ "$(cat "$ABOX_OPT_STATE_DIR/trial-snapshot")" == 'original' ]] \
        && opt_trial_check_now \
        && [[ "$(cat "$_fx_dir/target.conf")" == 'original' ]] \
        && [[ "$(stat -c %a "$_fx_dir/target.conf")" == '640' ]] ) || { echo 'FAIL: optbatch trial rollback'; failures=$((failures + 1)); }
    # Neon3: hy2 config without trailing newline gains trafficStats
    # on its own line; telegram token never rides curl argv.
    ( _fx_dir="$tmp/optbatch-hy2cfg"; mkdir -p "$_fx_dir"
      ABOX_OPT_STATE_DIR="$_fx_dir/state"; export ABOX_OPT_STATE_DIR
      printf 'listen: :443' > "$_fx_dir/config.yaml"
      hy2_stats_ensure_config "$_fx_dir/config.yaml"; [[ $? == 3 ]] \
        && grep -q '^trafficStats:' "$_fx_dir/config.yaml" \
        && grep -q '^listen: :443$' "$_fx_dir/config.yaml" ) || { echo 'FAIL: neon3 hy2 config newline'; failures=$((failures + 1)); }
    grep -Fq 'bot${_tg_token}' "$source_body_file" && { echo 'FAIL: neon3 telegram token in curl argv'; failures=$((failures + 1)); }
    grep -Eq 'flock -w [0-9]' "$source_body_file" && [[ $(grep -c 'flock -w 0 9' "$source_body_file") -ge 1 ]] && [[ $(grep -Ec 'flock -w [0-9]' "$source_body_file") == $(grep -c 'flock -w 0 9' "$source_body_file") ]] || { echo 'FAIL: neon3 flock -w call site remains'; failures=$((failures + 1)); }
    ( _fx_dir="$tmp/optbatch-notify"; mkdir -p "$_fx_dir"
      ABOX_OPT_STATE_DIR="$_fx_dir/state"; ABOX_NOTIFY_FILE="$_fx_dir/.notify.json"
      export ABOX_OPT_STATE_DIR ABOX_NOTIFY_FILE
      opt_notify_configured && exit 1
      printf '%s' '{"ntfy_url":"https://ntfy.example.invalid/topic"}' > "$ABOX_NOTIFY_FILE"
      opt_notify_configured ) || { echo 'FAIL: optbatch notify configured detection'; failures=$((failures + 1)); }

    # G10b-5: the /etc/ddr side-effect check used to run mid-test, so
    # anything the later ~1200 lines of cases wrote to the live directory
    # went undetected. Compare only after every case has run, on both the
    # success and the failure path (this block sits before the verdict).
    _selftest_check_live_abox_sig
    if (( failures > 0 )); then
        echo "SELF_TEST_FAILED=$failures"
        selftest_cleanup
        return 1
    fi
    # G10b-8: the verdict must follow cleanup, not precede it: a failed
    # cleanup (e.g. an undeletable temp file holding test key material)
    # turns the run into a failure instead of printing SELF_TEST_OK.
    if ! selftest_cleanup; then
        echo 'SELF_TEST_FAILED=selftest_cleanup'
        return 1
    fi
    echo 'SELF_TEST_OK'
    return 0
}

main() {
    case "${1:-}" in
        --version|-V) printf 'A-Box %s (%s)\n' "$ABOX_BUILD" "$ABOX_BUILD_EPOCH"; exit 0 ;;
        --export-backup-key) shift; prepare_noninteractive_file_operation; export_backup_recovery_key "${1:-}"; exit $? ;;
        --convert-legacy-backup) shift; prepare_noninteractive_file_operation; _conv_out="${2:-$(dirname -- "${1:-.}")}"; [[ ! -L "$_conv_out" ]] || die 'Legacy conversion output directory must not be a symbolic link.'; _conv_out=$(realpath -m -- "$_conv_out" 2>/dev/null) || _conv_out="$_conv_out"; convert_legacy_backup_archive "${1:-}" "$_conv_out"; exit $? ;;
        --xray-config-autorecover) shift; prepare_noninteractive_file_operation; xray_config_autorecover; exit $? ;;
        --help|-h) show_cli_help; exit 0 ;;
        --self-test) run_self_tests; exit $? ;;
        --user-guard-tick) user_guard_tick; exit $? ;;
        --sni-test)
            # Hidden test hook: run SNI radar non-interactively for A/B testing.
            # Usage: sudo ABOX_SNI_TEST_PROFILE=mini ABOX_SNI_MINI_CONCURRENCY=16 \
            #          ABOX_SNI_MINI_MAX=500 bash install.sh --sni-test
            # Timing note: a driver-side timeout (e.g. 540 s) is not the radar
            # wall clock -- if the driver kills the parent, orphaned probes
            # may run on (observed 592 s total on S2); read stage timings
            # from workdir file mtimes, not the driver clock.
            prepare_noninteractive_file_operation
            run_builtin_sni_radar "${ABOX_SNI_TEST_PROFILE:-mini}" "SNI test (${ABOX_SNI_TEST_PROFILE:-mini})"
            exit 0
            ;;
        deploy|policy|upgrade) fusion_cli "$@"; exit $? ;;
        --cn-block-refresh) prepare_noninteractive_file_operation; cn_block_refresh; exit $? ;;
        --status) show_status_report; exit 0 ;;
        --stop) manual_stop_managed_stack; exit $? ;;
        --start) manual_start_managed_stack; exit $? ;;
        upa) prepare_noninteractive_service_control; argo_update_cloudflared; exit $? ;;
        --vless-enc)
            prepare_noninteractive_service_control
            case "${2:-}" in
                enable) vless_enc_enable; exit $? ;;
                disable) vless_enc_disable; exit $? ;;
                status) vless_enc_status; exit $? ;;
                *) show_cli_help >&2; exit 2 ;;
            esac ;;
        cf-register) prepare_noninteractive_service_control; argo_register_cloudflared; exit $? ;;
        # B6: unattended temp-tunnel domain refresh (per-minute probe
        # child / manual run). Quiet: the outcome goes to the refresh
        # log, not the terminal. Uses its own prep without the fd-9
        # runtime lock (see prepare_argo_refresh).
        argo-refresh-temp-domains) prepare_argo_refresh; _ARGO_REFRESH_QUIET=1 argo_refresh_temp_domains; exit $? ;;
        --lang)
            ABOX_LANG_OVERRIDE="${2:-zh}"
            enter_runtime "$@"
            ABOX_LANG=$(normalize_lang "$ABOX_LANG_OVERRIDE")
            save_lang
            main_loop "$@"
            ;;
        --lang=*)
            ABOX_LANG_OVERRIDE="${1#--lang=}"
            enter_runtime "$@"
            ABOX_LANG=$(normalize_lang "$ABOX_LANG_OVERRIDE")
            save_lang
            main_loop "$@"
            ;;
        '') enter_runtime "$@"; main_loop "$@" ;;
        *) show_cli_help >&2; exit 2 ;;
    esac
}

main_loop() {
    detect_lang
    init_system_environment soft
    setup_shortcut
    # Menu status row: 3 segments spread left/center/right with margins
    # 14-system safe: ASCII only, standard ANSI colors, CJK width aware
    # Safely migrate active, exactly marked v7 installations into the new
    # per-file ownership model. Inactive or ambiguous services are not adopted.
    local _srv _pid _exe
    for _srv in xray sing-box hysteria; do
        abox_owns_service "$_srv" && is_service_running "$_srv" || continue
        _pid=$(managed_service_pid "$_srv" 2>/dev/null || true); _pid=${_pid%%$'\n'*}
        case "$_srv" in xray) _exe=/usr/local/bin/xray ;; sing-box) _exe=/usr/local/bin/sing-box ;; hysteria) _exe=/usr/local/bin/hysteria ;; esac
        if pid_exe_matches "$_pid" "$_exe"; then
            record_core_family_ownership "$_srv" || msg "${YELLOW}[!] Ownership migration for active ${_srv} could not be verified; destructive maintenance will remain blocked until registration succeeds.${NC}" >&2
        fi
    done
    GLOBAL_PUBLIC_IP=$(get_public_ip_swr || true)
    while true; do
        local choice
        # A1: STATUS_STR/CUR_MODE were recomputed on cache expiry but
        # never displayed (build_status_str cost a systemctl batch for
        # nothing). load_abox_env stays: it refreshes the CORE/MODE
        # globals the menu display and deploy branches read.
        # A finished/failed deploy's armed impl choice ends here: this
        # ordinary load must read .env, never resurrect the choice.
        impl_choice_disarm
        load_abox_env "$ABOX_ENV" 2>/dev/null || true
        clear
        _menu_banner
        # F3 B1: menu-banner orphan report (read-only; never rebuilds).
        singbox_orphan_banner_report || true
        case "${ABOX_LANG:-zh}" in
            en)
                _menu_info_display
                msg "${CYAN}[ Xray-core Deployment ]${NC}                ${CYAN}[ sing-box Deployment ]${NC}"
                msg "${CYAN}1.${NC}  VLESS-Vision-Reality                ${CYAN}6.${NC}  VLESS-Vision-Reality"
                msg "${CYAN}2.${NC}  VLESS + SS-2022                     ${CYAN}7.${NC}  VLESS + SS-2022"
                msg "${CYAN}3.${NC}  Shadowsocks-2022                    ${CYAN}8.${NC}  Shadowsocks-2022"
                msg "${CYAN}4.${NC}  Hysteria 2 (Official)               ${CYAN}9.${NC}  Hysteria 2 (sing-box)"
                msg "${CYAN}5.${NC}  All protocols: 3-in-1 (Xray+Hy2)    ${CYAN}10.${NC} All protocols: 3-in-1 (sing-box)"
                msg "${CYAN}────────────────────────────────────────────────────────────────────────────────${NC}"
                msg "${CYAN}[ Tools & System ]${NC}                      ${CYAN}[ Ops & Policy ]${NC}"
                msg "${CYAN}11.${NC}  Toolbox                            ${CYAN}16.${NC}  Wipe Nodes & Reset Env"
                msg "${CYAN}12.${NC}  View Node Configs & Links          ${CYAN}17.${NC}  Monthly Traffic Quota"
                msg "${CYAN}13.${NC}  User Guide & Manual                ${CYAN}18.${NC}  More Protocols"
                msg "${CYAN}14.${NC}  Update Core & Script (OTA)         ${CYAN}19.${NC}  Language / 语言设置"
                msg "${CYAN}15.${NC}  VPS Optimization                   ${CYAN}20.${NC}  Uninstall Script & Cores${NC}"
                msg "${CYAN}────────────────────────────────────────────────────────────────────────────────${NC}"
                msg "${CYAN}0.${NC}  Exit"
                msg "${CYAN}r/R.${NC}  One-click Reality"
                ;;
            ru)
                _menu_info_display
                msg "${CYAN}[ Развёртывание Xray ]${NC}                  ${CYAN}[ Развёртывание sing-box ]${NC}"
                msg "${CYAN}1.${NC}  VLESS-Vision-Reality                ${CYAN}6.${NC}  VLESS-Vision-Reality"
                msg "${CYAN}2.${NC}  VLESS + SS-2022                     ${CYAN}7.${NC}  VLESS + SS-2022"
                msg "${CYAN}3.${NC}  Shadowsocks-2022                    ${CYAN}8.${NC}  Shadowsocks-2022"
                msg "${CYAN}4.${NC}  Hysteria 2 (официальный)            ${CYAN}9.${NC}  Hysteria 2 (sing-box)"
                msg "${CYAN}5.${NC}  Все протоколы: 3 в 1 (Xray+Hy2)      ${CYAN}10.${NC} Все протоколы: 3 в 1 (sing-box)"
                msg "${CYAN}────────────────────────────────────────────────────────────────────────────────${NC}"
                msg "${CYAN}[ Инструменты и система ]${NC}               ${CYAN}[ Управление и политики ]${NC}"
                msg "${CYAN}11.${NC}  Панель инструментов                ${CYAN}16.${NC}  Сброс узлов и окружения"
                msg "${CYAN}12.${NC}  Просмотр параметров узлов          ${CYAN}17.${NC}  Лимит месячного трафика"
                msg "${CYAN}13.${NC}  Справка и руководство              ${CYAN}18.${NC}  Ещё протоколы"
                msg "${CYAN}14.${NC}  Обновление ядра и скрипта          ${CYAN}19.${NC}  Язык / Language"
                msg "${CYAN}15.${NC}  Оптимизация VPS             ${CYAN}20.${NC}  Полное удаление скрипта и ядер${NC}"
                msg "${CYAN}────────────────────────────────────────────────────────────────────────────────${NC}"
                msg "${CYAN}0.${NC}  Выход"
                msg "${CYAN}r/R.${NC}  Reality в один клик"
                ;;
            fa)
                _menu_info_display
                msg "${CYAN}[ نصب Xray ]${NC}                            ${CYAN}[ نصب sing-box ]${NC}"
                msg "${CYAN}1.${NC}  VLESS-Vision-Reality                ${CYAN}6.${NC}  VLESS-Vision-Reality"
                msg "${CYAN}2.${NC}  VLESS + SS-2022                     ${CYAN}7.${NC}  VLESS + SS-2022"
                msg "${CYAN}3.${NC}  Shadowsocks-2022                    ${CYAN}8.${NC}  Shadowsocks-2022"
                msg "${CYAN}4.${NC}  Hysteria 2 (رسمی)                   ${CYAN}9.${NC}  Hysteria 2 (sing-box)"
                msg "${CYAN}5.${NC}  همهٔ پروتکل‌ها، ۳ در ۱ (Xray+Hy2)   ${CYAN}10.${NC} همهٔ پروتکل‌ها، ۳ در ۱ (sing-box)"
                msg "${CYAN}────────────────────────────────────────────────────────────────────────────────${NC}"
                msg "${CYAN}[ ابزارها و سیستم ]${NC}                     ${CYAN}[ عملیات و سیاست‌ها ]${NC}"
                msg "${CYAN}11.${NC}  جعبه ابزار                         ${CYAN}16.${NC}  پاکسازی نودها و بازنشانی محیط"
                msg "${CYAN}12.${NC}  مشاهده تنظیمات و نودها             ${CYAN}17.${NC}  مدیریت و محدودیت ترافیک"
                msg "${CYAN}13.${NC}  راهنمای استفاده                    ${CYAN}18.${NC}  پروتکل‌های بیشتر"
                msg "${CYAN}14.${NC}  به‌روزرسانی هسته و اسکریپت         ${CYAN}19.${NC}  تنظیم زبان / Language"
                msg "${CYAN}15.${NC}  بهینه‌سازی VPS                     ${CYAN}20.${NC}  حذف کامل اسکریپت و هسته${NC}"
                msg "${CYAN}────────────────────────────────────────────────────────────────────────────────${NC}"
                msg "${CYAN}0.${NC}  خروج"
                msg "${CYAN}r/R.${NC}  Reality با یک کلیک"
                ;;
            zh-tw)
                _menu_info_display
                msg "${CYAN}[ Xray-core 部署 ]${NC}                      ${CYAN}[ sing-box 部署 ]${NC}"
                msg "${CYAN}1.${NC}  VLESS-Vision-Reality                ${CYAN}6.${NC}  VLESS-Vision-Reality"
                msg "${CYAN}2.${NC}  VLESS + SS-2022                     ${CYAN}7.${NC}  VLESS + SS-2022"
                msg "${CYAN}3.${NC}  Shadowsocks-2022                    ${CYAN}8.${NC}  Shadowsocks-2022"
                msg "${CYAN}4.${NC}  Hysteria 2 (官方)                   ${CYAN}9.${NC}  Hysteria 2 (sing-box)"
                msg "${CYAN}5.${NC}  全協議三合一 (Xray+Hy2)             ${CYAN}10.${NC} 全協議三合一 (sing-box)"
                msg "${CYAN}────────────────────────────────────────────────────────────────────────────────${NC}"
                msg "${CYAN}[ 工具與系統 ]${NC}                          ${CYAN}[ 運維與策略 ]${NC}"
                msg "${CYAN}11.${NC}  綜合工具箱                         ${CYAN}16.${NC}  清空節點與重置環境"
                msg "${CYAN}12.${NC}  查看節點配置與參數                 ${CYAN}17.${NC}  流量管控與額度限制"
                msg "${CYAN}13.${NC}  使用幫助與說明書                   ${CYAN}18.${NC}  更多協議"
                msg "${CYAN}14.${NC}  核心與腳本升級 (OTA)               ${CYAN}19.${NC}  多語言設置 / Language"
                msg "${CYAN}15.${NC}  VPS 一鍵優化                       ${CYAN}20.${NC}  徹底卸載腳本與核心${NC}"
                msg "${CYAN}────────────────────────────────────────────────────────────────────────────────${NC}"
                msg "${CYAN}0.${NC}  退出指令碼"
                msg "${CYAN}r/R.${NC}  一鍵 Reality"
                ;;
            ja)
                _menu_info_display
                msg "${CYAN}[ Xray-core デプロイ ]${NC}                ${CYAN}[ sing-box デプロイ ]${NC}"
                msg "${CYAN}1.${NC}  VLESS-Vision-Reality                ${CYAN}6.${NC}  VLESS-Vision-Reality"
                msg "${CYAN}2.${NC}  VLESS + SS-2022                     ${CYAN}7.${NC}  VLESS + SS-2022"
                msg "${CYAN}3.${NC}  Shadowsocks-2022                    ${CYAN}8.${NC}  Shadowsocks-2022"
                msg "${CYAN}4.${NC}  Hysteria 2（公式）                  ${CYAN}9.${NC}  Hysteria 2（sing-box）"
                msg "${CYAN}5.${NC}  全プロトコル・3-in-1（Xray+Hy2）  ${CYAN}10.${NC} 全プロトコル・3-in-1（sing-box）"
                msg "${CYAN}────────────────────────────────────────────────────────────────────────────────${NC}"
                msg "${CYAN}[ ツールとシステム ]${NC}                    ${CYAN}[ 運用とポリシー ]${NC}"
                msg "${CYAN}11.${NC}  総合ツールボックス                 ${CYAN}16.${NC}  全ノード削除と環境初期化"
                msg "${CYAN}12.${NC}  ノード設定と情報の表示             ${CYAN}17.${NC}  月間通信量制限と管理"
                msg "${CYAN}13.${NC}  ヘルプとマニュアル                 ${CYAN}18.${NC}  追加のプロトコル"
                msg "${CYAN}14.${NC}  コアとスクリプト更新 (OTA)         ${CYAN}19.${NC}  言語設定 / Language"
                msg "${CYAN}15.${NC}  VPS 最適化                         ${CYAN}20.${NC}  スクリプトとコアの完全削除${NC}"
                msg "${CYAN}────────────────────────────────────────────────────────────────────────────────${NC}"
                msg "${CYAN}0.${NC}  スクリプトを終了します"
                msg "${CYAN}r/R.${NC}  ワンクリック Reality"
                ;;
            *)
                _menu_info_display
                msg "${CYAN}[ Xray-core 部署 ]${NC}                      ${CYAN}[ sing-box 部署 ]${NC}"
                msg "${CYAN}1.${NC}  VLESS-Vision-Reality                ${CYAN}6.${NC}  VLESS-Vision-Reality"
                msg "${CYAN}2.${NC}  VLESS + SS-2022                     ${CYAN}7.${NC}  VLESS + SS-2022"
                msg "${CYAN}3.${NC}  Shadowsocks-2022                    ${CYAN}8.${NC}  Shadowsocks-2022"
                msg "${CYAN}4.${NC}  Hysteria 2 (官方)                   ${CYAN}9.${NC}  Hysteria 2 (sing-box)"
                msg "${CYAN}5.${NC}  全协议三合一 (Xray+Hy2)             ${CYAN}10.${NC} 全协议三合一 (sing-box)"
                msg "${CYAN}────────────────────────────────────────────────────────────────────────────────${NC}"
                msg "${CYAN}[ 工具与系统 ]${NC}                          ${CYAN}[ 运维与策略 ]${NC}"
                msg "${CYAN}11.${NC}  综合工具箱                         ${CYAN}16.${NC}  清空节点与重置环境"
                msg "${CYAN}12.${NC}  查看节点配置与参数                 ${CYAN}17.${NC}  流量管控与额度限制"
                msg "${CYAN}13.${NC}  使用帮助与说明书                   ${CYAN}18.${NC}  更多协议"
                msg "${CYAN}14.${NC}  核心与脚本升级 (OTA)               ${CYAN}19.${NC}  多语言设置 / Language"
                msg "${CYAN}15.${NC}  VPS 一键优化                       ${CYAN}20.${NC}  彻底卸载脚本与核心${NC}"
                msg "${CYAN}────────────────────────────────────────────────────────────────────────────────${NC}"
                msg "${CYAN}0.${NC}  退出脚本"
                msg "${CYAN}r/R.${NC}  一键 Reality"
                ;;
        esac
        msg "${CYAN}────────────────────────────────────────────────────────────────────────────────${NC}"
        _menu_lock_released=0
        if [[ "${ABOX_RUNTIME_LOCK_MODE:-}" == flock ]] && [[ -e /proc/$$/fd/9 ]]; then
            flock -u 9 2>/dev/null && _menu_lock_released=1 || true
        fi
        read -r -p "$(tr_msg main_command)" choice || exit 0
        choice=$(normalize_fa_ar_digits "${choice:-}")
        if [[ "${_menu_lock_released:-0}" == 1 ]]; then
            # A-07: Wait up to 15s for lock (cron helpers hold it briefly); -n caused spurious menu exits.
            # M-03: a failed re-lock must not kill the session (die used to
            # drop the first session while the second kept running); warn
            # and redraw the menu instead, the next prompt retries.
            if ! _abox_flock_wait 15 9; then
                msg "${YELLOW}[!] $(tr_msg main_loop_relock_failed)${NC}"
                sleep 2
                continue
            fi
        fi
        unset _menu_lock_released
        case "$choice" in
            1) deploy_xray VISION || pause_return ;;
            2) deploy_xray VLESS_SS || pause_return ;;
            3) deploy_xray SS || pause_return ;;
            4) deploy_official_hy2 NORMAL || pause_return ;;
            5) deploy_xray ALL || pause_return ;;
            6) deploy_singbox VISION || pause_return ;;
            7) deploy_singbox VLESS_SS || pause_return ;;
            8) deploy_singbox SS || pause_return ;;
            9) deploy_singbox HY2 || pause_return ;;
            10) deploy_singbox ALL || pause_return ;;
            11) vps_benchmark_menu ;;
            12) view_config manual ;;
            13) show_usage ;;
            14) ota_and_geo_menu ;;
            15) tune_vps ;;
            16) cleanup_protocols_menu ;;
            17) traffic_management_menu ;;
            18) other_protocols_menu ;;
            19) language_menu ;;
            20) clean_uninstall_menu ;;
            r|R) one_click_reality_deploy ;;
            0) clear; exit 0 ;;
            *) msg "${RED}$(tr_msg invalid_input): $choice${NC}"; sleep 1 ;;
        esac
        # A3: keep the 15s TTL menu-info cache across read-only
        # choices (12 view, 13 guide) and invalid input; invalidate
        # after anything that can change state (deploys, toolbox,
        # OTA, tuning, cleanup, traffic, other protocols, language,
        # uninstall, one-click) so the next panel is never stale
        # about our own actions.
        case "$choice" in
            12|13) : ;;
            1|2|3|4|5|6|7|8|9|10|11|14|15|16|17|18|19|20|r|R) unset _MI_COLLECTED _MI_COLLECTED_SEC ;;
            *) : ;;
        esac
    done
}

# SYD-B E0: dumb/unknown TERM or non-tty output makes ncurses clear emit
# junk into logs. Shadow clear for the whole main script; a real terminal
# still delegates to the system clear, everything else becomes a no-op.
clear() {
    [[ -t 1 ]] || return 0
    case "${TERM:-}" in ''|dumb|unknown) return 0 ;; esac
    command clear "$@" 2>/dev/null || :
}

main "$@"
