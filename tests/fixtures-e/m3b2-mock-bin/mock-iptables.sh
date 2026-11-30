#!/bin/bash
# Mock iptables/ip6tables binary (family from argv[0] basename).
# State dir: $FW_MOCK_DIR. NEVER touches the host firewall.
# Files: <fam>filter.txt (-P line + -A INPUT lines), <fam>nat.txt.
# Env injection (read at call time):
#   MOCK_V4_S_FAIL / MOCK_V6_S_FAIL      : -S fails rc 1, no output
#   MOCK_V4_S_FAIL_ONCE / MOCK_V6_S_FAIL_ONCE : first -S fails (flag file consumed)
#   MOCK_V4_C_RC / MOCK_V6_C_RC         : -C forced rc
#   MOCK_V4_I_FAIL_ONCE / MOCK_V6_I_FAIL_ONCE : first -I fails rc 1
#   MOCK_V4_DO_FAIL / MOCK_V6_DO_FAIL    : every mutating op fails rc 1
#   MOCK_VER_FAIL                        : --version prints nothing, rc 1
#   MOCK_VER_NFT                         : --version claims nf_tables
set -u
D="${FW_MOCK_DIR:?FW_MOCK_DIR unset}"
fam=v4; case "$(basename "$0")" in ip6tables*) fam=v6;; esac
printf 'IPT%s:%s\n' "$fam" "$*" >> "$D/calls.log"
F="$D/${fam}filter.txt"; N="$D/${fam}nat.txt"
[[ -f "$F" ]] || printf -- '-P INPUT ACCEPT\n' > "$F"
[[ -f "$N" ]] || printf -- '-P PREROUTING ACCEPT\n' > "$N"
# strip leading -w [N] (real _iptables_q/_iptables_do add it)
if [[ "${1:-}" == -w ]]; then shift; [[ "${1:-}" =~ ^[0-9]+$ ]] && shift; fi
[[ $# -ge 1 ]] || exit 0
_norm() { local l="$1"; l="${l#-A INPUT }"; l="${l#-A PREROUTING }"; l="${l//\"/}"; printf '%s' "$l" | tr -s ' '; }
_fail_once() { local ff="$D/$1"; if [[ -f "$ff" ]]; then rm -f "$ff"; return 0; fi; return 1; }
table=filter
while [[ "${1:-}" == -t ]]; do table="$2"; shift 2; done
op="${1:-}"; shift
case "$op" in
    --version)
        if [[ -n "${MOCK_VER_FAIL:-}" ]]; then exit 1; fi
        if [[ -n "${MOCK_VER_NFT:-}" ]]; then printf '%s v1.8.7 (nf_tables)\n' "$(basename "$0")"; else printf '%s v1.8.7 (legacy)\n' "$(basename "$0")"; fi
        exit 0 ;;
    -S)
        _sc=$(cat "$D/${fam}s-count" 2>/dev/null || echo 0); _sc=$(( _sc + 1 )); printf '%s\n' "$_sc" > "$D/${fam}s-count"
        _fat="$(eval "printf '%s' \"\${MOCK_${fam^^}_S_FAIL_AT:-}\"")"
        if [[ -n "$(eval "printf '%s' \"\${MOCK_${fam^^}_S_FAIL:-}\"")" ]] || _fail_once "${fam}s-fail-once" || [[ -n "$_fat" && "$_sc" == "$_fat" ]]; then
            _err="$(eval "printf '%s' \"\${MOCK_${fam^^}_S_ERR:-}\"")"
            [[ -n "$_err" ]] && printf '%s\n' "$_err" >&2
            exit 1
        fi
        if [[ "$table" == nat ]]; then cat -- "$N"; else cat -- "$F"; fi
        exit 0 ;;
    -C)
        _crc="$(eval "printf '%s' \"\${MOCK_${fam^^}_C_RC:-}\"")"
        [[ -n "$_crc" ]] && exit "$_crc"
        _chain="${1:-INPUT}"; shift
        _spec=""; _line=""; _file=""
        _spec="$(_norm "$*")"
        _file="$F"; [[ "$table" == nat ]] && _file="$N"
        while IFS= read -r _line; do
            [[ "$_line" == -A* ]] && [[ "$(_norm "$_line")" == "$_spec" ]] && exit 0
        done < "$_file"
        exit 1 ;;
    -I)
        if [[ -n "$(eval "printf '%s' \"\${MOCK_${fam^^}_I_NOOP:-}\"")" ]]; then exit 0; fi
        if _fail_once "${fam}i-fail-once"; then exit 1; fi
        if [[ -n "$(eval "printf '%s' \"\${MOCK_${fam^^}_DO_FAIL:-}\"")" ]]; then exit 1; fi
        _chain="${1:-INPUT}"; shift
        _pos=1; _spec=""; _file=""; _tmp=""; _ln=0; _ins=0; _line=""
        if [[ "${1:-}" =~ ^[0-9]+$ ]]; then _pos="$1"; shift; fi
        _spec="$*"
        _file="$F"; [[ "$table" == nat ]] && _file="$N"
        _tmp="$D/.ins.tmp"; : > "$_tmp"
        while IFS= read -r _line; do
            if [[ "$_line" == -A* ]]; then
                _ln=$(( _ln + 1 ))
                if (( _ins == 0 && _ln == _pos )); then printf -- '-A %s %s\n' "$_chain" "$_spec" >> "$_tmp"; _ins=1; fi
            fi
            printf '%s\n' "$_line" >> "$_tmp"
        done < "$_file"
        (( _ins == 0 )) && printf -- '-A %s %s\n' "$_chain" "$_spec" >> "$_tmp"
        mv -- "$_tmp" "$_file"
        exit 0 ;;
    -D)
        if [[ -n "$(eval "printf '%s' \"\${MOCK_${fam^^}_DO_FAIL:-}\"")" ]]; then exit 1; fi
        _chain="${1:-INPUT}"; shift
        _spec=""; _file=""; _tmp=""; _found=0; _line=""
        _spec="$(_norm "$*")"
        _file="$F"; [[ "$table" == nat ]] && _file="$N"
        _tmp="$D/.del.tmp"; : > "$_tmp"
        while IFS= read -r _line; do
            if (( _found == 0 )) && [[ "$_line" == -A* ]] && [[ "$(_norm "$_line")" == "$_spec" ]]; then _found=1; continue; fi
            printf '%s\n' "$_line" >> "$_tmp"
        done < "$_file"
        mv -- "$_tmp" "$_file"
        (( _found == 1 )) ;;
    -P)
        if [[ -n "$(eval "printf '%s' \"\${MOCK_${fam^^}_DO_FAIL:-}\"")" ]]; then exit 1; fi
        _chain="${1:-INPUT}"; _pol="${2:-ACCEPT}"; _file=""; _tmp=""; _done=0; _line=""
        _file="$F"; [[ "$table" == nat ]] && _file="$N"
        _tmp="$D/.pol.tmp"; : > "$_tmp"
        while IFS= read -r _line; do
            if [[ "$_line" == -P* ]]; then printf -- '-P %s %s\n' "$_chain" "$_pol" >> "$_tmp"; _done=1; continue; fi
            printf '%s\n' "$_line" >> "$_tmp"
        done < "$_file"
        (( _done == 0 )) && printf -- '-P %s %s\n' "$_chain" "$_pol" >> "$_tmp"
        mv -- "$_tmp" "$_file"
        exit 0 ;;
    -L)
        if [[ "$table" == nat ]]; then cat -- "$N"; else cat -- "$F"; fi
        exit 0 ;;
    *) exit 0 ;;
esac
