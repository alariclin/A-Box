#!/bin/bash
# Mock iptables-save/ip6tables-save binary (family from argv[0] basename).
# Prints *filter + *nat from $FW_MOCK_DIR state. Supports -t <table>.
# Env: MOCK_V4_SAVE_FAIL / MOCK_V6_SAVE_FAIL -> rc 1, no output.
set -u
D="${FW_MOCK_DIR:?FW_MOCK_DIR unset}"
fam=v4; case "$(basename "$0")" in ip6tables*) fam=v6;; esac
printf 'SAVE%s:%s\n' "$fam" "$*" >> "$D/calls.log"
if [[ -n "$(eval "printf '%s' \"\${MOCK_${fam^^}_SAVE_FAIL:-}\"")" ]]; then exit 1; fi
F="$D/${fam}filter.txt"; N="$D/${fam}nat.txt"
[[ -f "$F" ]] || printf -- '-P INPUT ACCEPT\n' > "$F"
[[ -f "$N" ]] || printf -- '-P PREROUTING ACCEPT\n' > "$N"
want="${2:-}"
emit_filter() {
    local _pol _line
    _pol=$(awk '/^-P / {print $3; exit}' "$F")
    printf '*filter\n:INPUT %s [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n' "$_pol"
    while IFS= read -r _line; do [[ "$_line" == -A* ]] && printf '%s\n' "$_line"; done < "$F"
    printf 'COMMIT\n'
}
emit_nat() {
    local _pol _line
    _pol=$(awk '/^-P / {print $3; exit}' "$N")
    printf '*nat\n:PREROUTING %s [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n' "$_pol"
    while IFS= read -r _line; do [[ "$_line" == -A* ]] && printf '%s\n' "$_line"; done < "$N"
    printf 'COMMIT\n'
}
case "$want" in
    filter) emit_filter ;;
    nat) emit_nat ;;
    *) emit_filter; emit_nat ;;
esac
exit 0
