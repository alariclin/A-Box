#!/bin/bash
# M3c harness4: traffic-state / .env fixtures for Q2-part2.
# Sources harness3 (05 module + mocks), then defines the cross-module
# helpers that live in other modules (faithful copies where the real
# code is a pure predicate; recording/working stubs where it has effects).
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/m3b2-harness.sh"

ensure_abox_dir_owned() { return 0; }
path_tree_has_mountpoint() { [[ -n "${MOUNTPOINT_TRUE:-}" ]] && return 0; return 1; }
path_is_mountpoint() { return 1; }
path_owned_by_root() { return 0; }
path_mode_has_no_group_other_write() { return 0; }
load_abox_env() { return 0; }
now_iso() { printf '2026-11-30T00:00:00Z'; }
# Faithful pure predicates (copied from install-main.sh).
valid_interface_name() { local iface="${1:-}"; [[ "$iface" =~ ^[a-zA-Z0-9_.:-]+$ && ${#iface} -le 15 ]]; }
valid_traffic_limit_gb() { local input="${1:-}"; [[ "$input" =~ ^[1-9][0-9]{0,9}$ ]] || return 1; (( 10#$input <= 8589934591 )); }
# get_active_interface is stubbed per-test (default: eth0).
get_active_interface() { printf '%s\n' "${GET_ACTIVE_IFACE:-eth0}"; return "${GET_ACTIVE_IFACE_RC:-0}"; }

# Working atomic writer (mktemp + mv -fT), with failure injection.
WRITE_ATOMIC_N=0
write_file_atomically_from_stdin() {
    local dest="$1" mode="${2:-600}" dir tmp
    WRITE_ATOMIC_N=$((WRITE_ATOMIC_N + 1))
    if [[ -n "${WRITE_ATOMIC_FAIL:-}" ]]; then return 1; fi
    if [[ -n "${WRITE_ATOMIC_FAIL_AT:-}" && "$WRITE_ATOMIC_N" == "$WRITE_ATOMIC_FAIL_AT" ]]; then return 1; fi
    [[ ! -e "$dest" && ! -L "$dest" || -f "$dest" ]] || return 1
    [[ ! -L "$dest" && ! -d "$dest" ]] || return 1
    dir=$(dirname -- "$dest")
    tmp=$(mktemp "$dir/.atomic.XXXXXX") || return 1
    cat > "$tmp" || { rm -f -- "$tmp"; return 1; }
    chmod "$mode" "$tmp" || { rm -f -- "$tmp"; return 1; }
    mv -fT -- "$tmp" "$dest" || { rm -f -- "$tmp"; return 1; }
    return 0
}
