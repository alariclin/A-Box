#!/bin/bash
# M3-B2 batch 9: P2-1 (part1) i18n — save/clean/80 + SS rollback diagnostics.
# Mirror of M3 t16 P2, expectations inverted: assert TRANSLATED text at
# runtime (Japanese) and the English literals gone (static). Rollback
# diagnostics are static-only (M3 t16 precedent); every new key is also
# resolved in all 6 languages (part C).
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
source "$HERE/m3b2-harness.sh"
export ABOX_LANG='ja'  # runtime assertions check the Japanese text

echo "=== P2-1 save: nftables-unsupported refusal is translated ==="
fw_mock_init
export UFW_STATUS=inactive
mv "$BIN/firewall-cmd" "$BIN/firewall-cmd.off"; hash -r
cat > "$T/ruleset-nft.txt" <<'EOF'
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    tcp dport 443 accept
  }
}
EOF
export NFT_RULESET_FILE="$T/ruleset-nft.txt" NFT_RC=0
: > "$MSGLOG"
( save_firewall_rules ); rc=$?
check_rc "P2-1 save returns 1 on native nftables" 1 "$rc"
check "P2-1 save prints the translated refusal (Japanese)" grep -q '安全に保存・ロールバックできません' "$MSGLOG"
check_not_str "P2-1 save prints no English nftables literal" "$MSGLOG" 'Native nftables rules detected'
mv "$BIN/firewall-cmd.off" "$BIN/firewall-cmd"; hash -r

echo "=== P2-1 remove: protected-80 keep is translated ==="
: > "$MSGLOG"
export HY2_HTTP01_NEEDED=1
( remove_abox_native_firewall_rule 80 tcp ); rc=$?
check_rc "P2-1 remove 80/tcp returns 0 (kept)" 0 "$rc"
check "P2-1 remove prints the translated keep-80 (Japanese)" grep -q '80/tcp を維持します' "$MSGLOG"
check_not_str "P2-1 remove prints no English keep-80 literal" "$MSGLOG" 'Keeping 80/tcp'
unset HY2_HTTP01_NEEDED

echo "=== P2-1 clean: nftables-unsupported refusal is translated ==="
mv "$BIN/firewall-cmd" "$BIN/firewall-cmd.off"; hash -r
: > "$MSGLOG"
( clean_nat_rules ); rc=$?
check_rc "P2-1 clean_nat returns 1 on native nftables" 1 "$rc"
check "P2-1 clean_nat prints the translated refusal (Japanese)" grep -q '並行する iptables ルールセットを変更しません' "$MSGLOG"
: > "$MSGLOG"
( clean_input_rules ); rc=$?
check_rc "P2-1 clean_input returns 1 on native nftables" 1 "$rc"
check "P2-1 clean_input prints the translated refusal (Japanese)" grep -q '並行する iptables ルールセットを変更しません' "$MSGLOG"
check_not_str "P2-1 clean prints no English nftables literal" "$MSGLOG" 'Native nftables rules detected'
mv "$BIN/firewall-cmd.off" "$BIN/firewall-cmd"; hash -r
unset NFT_RULESET_FILE NFT_RC

echo "=== static: the part1 English literals are gone from src/05-firewall.sh ==="
F="$REPO_ROOT/src/05-firewall.sh"
check_not_str "P2-1-static save nft literal is gone" "$F" 'Native nftables rules detected; A-Box cannot safely persist'
check_not_str "P2-1-static clean nft literal is gone" "$F" 'refusing to mutate a parallel iptables ruleset'
check_not_str "P2-1-static keep-80 literal is gone" "$F" 'Keeping 80/tcp'
check_not_str "P2-1-static rollback conflict literal is gone" "$F" 'A-Box firewall rollback conflict'
check_not_str "P2-1-static rollback literal is gone" "$F" 'A-Box firewall rollback'
check_not_str "P2-1-static rollback incomplete literal is gone" "$F" 'firewall rollback incomplete; recovery snapshot'
check_not_str "P2-1-static no-lock warning literal is gone" "$F" 'pre-1.6.2 iptables has no file lock'
check_not_str "P2-1-static ss line-guard literal is gone" "$F" 'ERROR: internal error: restore payload failed strict line guard'
check_not_str "P2-1-static ss test-fail literal is gone" "$F" 'ERROR: restore payload failed --test pre-check'
check_not_str "P2-1-static ss incomplete literal is gone" "$F" 'ERROR: firewall rollback incomplete'
check_not_str "P2-1-static ss check-hint literal is gone" "$F" 'Check: iptables -S INPUT / ip6tables -S INPUT against snapshot'

echo "=== part C: every new key resolves in all 6 languages ==="
# Real tprintf extracted from src/03-validate.sh (harness tprintf is a stub).
TPRINTF_SRC="$T/real-tprintf.sh"
sed -n '/^tprintf() {/,/^}/p' "$REPO_ROOT/src/03-validate.sh" > "$TPRINTF_SRC"
# key:argcount (rb_inner_fail takes snapshot + full restore command)
while IFS=: read -r k n; do
    [[ -n "$k" ]] || continue
    args=()
    for ((i = 0; i < n; i++)); do args+=("ARG$((i + 1))"); done
    for lang in zh en ru fa zh-tw ja; do
        export ABOX_LANG="$lang"
        if (( n == 0 )); then
            out=$(tr_msg "$k" 2>&1) || { echo "FAIL partC $lang:$k rc=$?"; FAIL=$((FAIL + 1)); continue; }
        else
            out=$( ( source "$TPRINTF_SRC"; tprintf "$k" "${args[@]}" ) 2>&1) || { echo "FAIL partC $lang:$k rc=$? out=$out"; FAIL=$((FAIL + 1)); continue; }
        fi
        if [[ -z "$out" ]]; then echo "FAIL partC $lang:$k empty"; FAIL=$((FAIL + 1)); fi
        case "$out" in *"$k"*) echo "FAIL partC $lang:$k unresolved: $out"; FAIL=$((FAIL + 1));; esac
    done
done <<'KEYS'
sfr_nft_unsupported:0
rnfr_keep_80:0
clean_nft_unsupported:0
rb_conflict_target:1
rb_conflict_foreign:1
rb_conflict_order:1
rb_no_restore:0
rb_no_backend:0
rb_backend_mismatch:0
rb_line_guard:0
rb_test_fail:0
rb_no_lock_warn:0
rb_tx_fail:0
rb_clamp_fail:0
rb_policy_read_fail:0
rb_inner_fail:2
rb_policy_restore_fail:0
rb_incomplete:1
ss_rb_line_guard:0
ss_rb_test_fail:0
ss_rb_incomplete:1
ss_rb_check_hint:0
KEYS
if (( FAIL == 0 )); then echo "part C: all 22 keys x 6 languages resolve"; fi

report
[[ "$FAIL" == 0 ]]
