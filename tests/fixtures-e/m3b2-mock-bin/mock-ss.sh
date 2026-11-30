#!/bin/bash
# Mock `ss` binary. Prints per-family output from $SS_TCP_OUT / $SS_UDP_OUT.
# Env:
#   SS_TCP_OUT / SS_UDP_OUT: literal lines printed for -A tcp / -A udp.
#   SS_UDP_CONNECTED_ONLY_A=1: the UDP output is printed only when -a is
#     among the args (a connected UDP socket is invisible to `ss -l`).
#   SS_FAIL=1: exit 1 with no output.
# Every invocation is logged to $FW_MOCK_DIR/calls.log.
set -u
D="${FW_MOCK_DIR:?FW_MOCK_DIR unset}"
printf 'SS:%s\n' "$*" >> "$D/calls.log"
[[ -n "${SS_FAIL:-}" ]] && exit 1
has_a=0; has_l=0; fam=''
for a in "$@"; do
    [[ "$a" == -a ]] && has_a=1
    [[ "$a" == -l ]] && has_l=1
    [[ "$a" == udp ]] && fam=udp
    [[ "$a" == tcp ]] && fam=tcp
done
if [[ "$fam" == udp ]]; then
    if [[ -n "${SS_UDP_CONNECTED_ONLY_A:-}" && "$has_a" == 0 ]]; then exit 0; fi
    printf '%s\n' "${SS_UDP_OUT:-}"
elif [[ "$fam" == tcp ]]; then
    printf '%s\n' "${SS_TCP_OUT:-}"
fi
exit 0
