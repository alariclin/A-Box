#!/bin/bash
# Mock iptables-restore/ip6tables-restore binary (family from argv[0] basename).
# Reads a restore payload from stdin. Records each input under
# $FW_MOCK_DIR/restore-inputs/N. --test validates only (rc $MOCK_RESTORE_TEST_RC,
# default 0). --noflush applies -A/-D/-I ops to live state; without it the
# affected tables are flushed first. -w N ignored. --help prints usage
# (mentions --test only if MOCK_RESTORE_HELP_HAS_TEST=1).
# Env: MOCK_RESTORE_FAIL -> apply returns 1.
set -u
D="${FW_MOCK_DIR:?FW_MOCK_DIR unset}"
fam=v4; case "$(basename "$0")" in ip6tables*) fam=v6;; esac
mkdir -p "$D/restore-inputs"
printf 'RESTORE%s:%s\n' "$fam" "$*" >> "$D/calls.log"
n=$(cat "$D/restore-count" 2>/dev/null || echo 0); n=$((n+1)); printf '%s\n' "$n" > "$D/restore-count"
_in="$D/restore-inputs/$n"
has_test=0; has_noflush=0
for a in "$@"; do
    case "$a" in
        --version)
            if [[ -n "${MOCK_VER_FAIL:-}" ]]; then exit 1; fi
            if [[ -n "${MOCK_VER_NFT:-}" ]]; then printf '%s v1.8.7 (nf_tables)\n' "$(basename "$0")"; else printf '%s v1.8.7 (legacy)\n' "$(basename "$0")"; fi
            exit 0 ;;
        --test) has_test=1 ;;
        --noflush) has_noflush=1 ;;
        --help)
            printf 'Usage: %s [options]\n' "$(basename "$0")"
            [[ -n "${MOCK_RESTORE_HELP_HAS_TEST:-}" ]] && printf '  --test    test mode, no changes\n'
            printf '  --noflush do not flush tables\n'
            exit 0 ;;
    esac
done
(( has_test == 1 )) && exit "${MOCK_RESTORE_TEST_RC:-0}"
[[ -n "${MOCK_RESTORE_FAIL:-}" ]] && exit 1
cat > "$_in"
_norm() { local l="$1"; l="${l#-A INPUT }"; l="${l#-A PREROUTING }"; l="${l//\"/}"; printf '%s' "$l" | tr -s ' '; }
F="$D/${fam}filter.txt"; N="$D/${fam}nat.txt"
[[ -f "$F" ]] || printf -- '-P INPUT ACCEPT\n' > "$F"
[[ -f "$N" ]] || printf -- '-P PREROUTING ACCEPT\n' > "$N"
if (( has_noflush == 0 )); then
    # flush mode: drop all -A lines (keep -P), then apply ops below
    grep '^[^ -]' "$F" > "$D/.flush.tmp" 2>/dev/null || true
    grep '^-P ' "$F" > "$D/.flush.tmp" || printf -- '-P INPUT ACCEPT\n' > "$D/.flush.tmp"
    mv "$D/.flush.tmp" "$F"
    grep '^-P ' "$N" > "$D/.flush.tmp" || printf -- '-P PREROUTING ACCEPT\n' > "$D/.flush.tmp"
    mv "$D/.flush.tmp" "$N"
fi
table=filter
while IFS= read -r line; do
    case "$line" in
        '*filter') table=filter ;;
        '*nat') table=nat ;;
        COMMIT) table='' ;;
        :INPUT\ *) pol="${line#:INPUT }"; pol="${pol%% *}"; sed -i "s/^-P INPUT .*/-P INPUT $pol/" "$F" ;;
        :PREROUTING\ *) pol="${line#:PREROUTING }"; pol="${pol%% *}"; sed -i "s/^-P PREROUTING .*/-P PREROUTING $pol/" "$N" ;;
        -A\ *)
            if [[ "$table" == filter ]]; then printf '%s\n' "$line" >> "$F";
            elif [[ "$table" == nat ]]; then printf '%s\n' "$line" >> "$N"; fi ;;
        -D\ *)
            _f="$F"; [[ "$table" == nat ]] && _f="$N"
            _spec="$(_norm "$line")"; _spec="${_spec#-D INPUT }"; _spec="${_spec#-D PREROUTING }"
            _tmp="$D/.rdel.tmp"; : > "$_tmp"; _found=0
            while IFS= read -r _l; do
                if (( _found == 0 )) && [[ "$_l" == -A* ]] && [[ "$(_norm "$_l")" == "$_spec" ]]; then _found=1; continue; fi
                printf '%s\n' "$_l" >> "$_tmp"
            done < "$_f"
            mv "$_tmp" "$_f" ;;
        -I\ *)
            _f="$F"; [[ "$table" == nat ]] && _f="$N"
            _rest="${line#-I INPUT }"; _rest="${_rest#-I PREROUTING }"
            _pos="${_rest%% *}"
            if [[ "$_pos" =~ ^[0-9]+$ ]]; then _spec="${_rest#* }"; else _pos=1; _spec="$_rest"; fi
            _chain=INPUT; [[ "$table" == nat ]] && _chain=PREROUTING
            _tmp="$D/.rins.tmp"; : > "$_tmp"; _ln=0; _ins=0
            while IFS= read -r _l; do
                if [[ "$_l" == -A* ]]; then
                    _ln=$(( _ln + 1 ))
                    if (( _ins == 0 && _ln == _pos )); then printf -- '-A %s %s\n' "$_chain" "$_spec" >> "$_tmp"; _ins=1; fi
                fi
                printf '%s\n' "$_l" >> "$_tmp"
            done < "$_f"
            (( _ins == 0 )) && printf -- '-A %s %s\n' "$_chain" "$_spec" >> "$_tmp"
            mv "$_tmp" "$_f" ;;
    esac
done < "$_in"
exit 0
