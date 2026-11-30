#!/usr/bin/env bash
# B5 P2-21 (fix verification): Wallos submenu "0/Enter goes back".
# Fixed behavior: an empty input (Enter) returns like `0` -- no
# invalid_input branch, no repeated title. FAILS on unfixed code
# (empty input hits invalid_input and loops).
# Method: drive the REAL wallos_menu with stdin "\n0\n".
set -u
source "$(dirname "$0")/b5-prelude.sh"

out="$TMP/menu21.log"
printf '\n0\n' | wallos_menu > "$out" 2>&1; rc=$?
title_count=$(grep -c 'Wallos' "$out" || true)
invalid_key=$(tr_msg invalid_input 2>/dev/null || true)

if [[ "$rc" == 0 ]] && (( title_count == 1 )) && ! grep -qF "$invalid_key" "$out"; then
    good "P2-21: empty input (Enter) returns at once (rc=0, menu title shown $title_count time, no invalid_input); the '0/Enter goes back' promise holds for Enter"
else
    bad "P2-21: rc=$rc title_count=$title_count invalid_key_present=$(grep -cF "$invalid_key" "$out" || true) out=$(head -c 400 "$out")"
fi

printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
