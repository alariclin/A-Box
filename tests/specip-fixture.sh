#!/bin/bash
# 指定 IP 连接 fixture: pure helpers extracted from src/09 + menu/i18n surface.
set -u
REPO="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
WORK=$(mktemp -d /tmp/specip-fx.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
FAIL=0
ok() { echo "ok - $1"; }
bad() { echo "FAIL - $1"; FAIL=1; }

python3 - "$REPO" "$WORK/helpers.sh" <<'PY' || { echo 'FAIL - extract helpers'; exit 1; }
import pathlib, sys
repo, out = sys.argv[1], sys.argv[2]
s = pathlib.Path(repo, 'src/09-units-deploy.sh').read_text()
names = ['specip_transport_for','specip_entries_from_inventory',
         'specip_ssh_source_ip','specip_confirm_timeout','_specip_protos',
         '_specip_proto_re','_specip_show_current']
chunks = []
for name in names:
    i = s.index(f'\n{name}() {{') + 1
    j = s.index('\n}\n', i) + 3
    chunks.append(s[i:j])
pathlib.Path(out).write_text('\n'.join(chunks))
PY
# shellcheck disable=SC1091
source "$WORK/helpers.sh"

# transport mapping per protocol (protocol names untranslated)
[[ "$(specip_transport_for xray vision-in vless)" == tcp ]] && ok vless-tcp || bad vless-tcp
[[ "$(specip_transport_for xray xhttp-in vless)" == tcp ]] && ok xhttp-tcp || bad xhttp-tcp
[[ "$(specip_transport_for sing-box hy2-in hysteria2)" == udp ]] && ok hy2-udp || bad hy2-udp
[[ "$(specip_transport_for hy2 hy2-official hysteria2)" == udp ]] && ok hy2official-udp || bad hy2official-udp
[[ "$(specip_transport_for sing-box tuic-in tuic)" == udp ]] && ok tuic-udp || bad tuic-udp
[[ "$(specip_transport_for sing-box anytls-in anytls)" == tcp ]] && ok anytls-tcp || bad anytls-tcp
[[ "$(specip_transport_for sing-box shadowtls-in shadowtls)" == tcp ]] && ok shadowtls-tcp || bad shadowtls-tcp
[[ "$(specip_transport_for sing-box snell-in snell)" == 'tcp+udp' ]] && ok snell-both || bad snell-both
[[ "$(specip_transport_for xray ss-in shadowsocks)" == 'tcp+udp' ]] && ok ss-both || bad ss-both
[[ "$(specip_transport_for shadowsocks ss shadowsocks)" == 'tcp+udp' ]] && ok ssstandalone-both || bad ssstandalone-both
[[ "$(specip_transport_for xray socks5-landing socks)" == 'tcp+udp' ]] && ok socks-both || bad socks-both
[[ "$(specip_transport_for xray trojan-landing trojan)" == tcp ]] && ok trojan-tcp || bad trojan-tcp
# internal / loopback inbounds excluded
[[ -z "$(specip_transport_for xray api dokodemo-door)" ]] && ok api-excluded || bad api-excluded
[[ -z "$(specip_transport_for sing-box shadowtls-ss shadowsocks)" ]] && ok shadowtls-inner-excluded || bad shadowtls-inner-excluded
[[ -z "$(specip_transport_for xray vmess-ws-in vmess)" ]] && ok argo-ws-excluded || bad argo-ws-excluded

# inventory -> entries: split multi-port, drop invalid/empty, keep shared
# port with different transports as separate entries
entries=$(printf '%s\n' \
  $'xray\tvision-in\tvless\t443' \
  $'hy2\thy2-official\thysteria2\t443' \
  $'xray\tss-in\tshadowsocks\t8443,9443' \
  $'sing-box\ttuic-in\ttuic\t10443' \
  $'xray\tapi\tdokodemo-door\t10085' \
  $'xray\tbad-in\tvless\t99999' \
  $'xray\tempty-in\tvless\t' \
  | specip_entries_from_inventory)
[[ $(printf '%s\n' "$entries" | grep -c .) == 5 ]] && ok entries-count || { bad entries-count; printf '%s\n' "$entries"; }
printf '%s\n' "$entries" | grep -qP '^xray\tvision-in\tvless\t443\ttcp$' && ok entry-vless || bad entry-vless
printf '%s\n' "$entries" | grep -qP '^hy2\thy2-official\thysteria2\t443\tudp$' && ok entry-hy2-shared-port || bad entry-hy2-shared-port
printf '%s\n' "$entries" | grep -qP '\t9443\ttcp\+udp$' && ok entry-ss-split || bad entry-ss-split

# SSH source auto-fill (documentation-range example only)
[[ "$(SSH_CONNECTION='203.0.113.7 51000 198.51.100.2 22' specip_ssh_source_ip)" == '203.0.113.7' ]] && ok ssh-src-v4 || bad ssh-src-v4
[[ "$(SSH_CONNECTION='2001:db8::7 51000 2001:db8::2 22' specip_ssh_source_ip)" == '2001:db8::7' ]] && ok ssh-src-v6 || bad ssh-src-v6
[[ -z "$(SSH_CONNECTION='' specip_ssh_source_ip)" ]] && ok ssh-src-empty || bad ssh-src-empty
[[ -z "$(SSH_CONNECTION='not-an-ip 1 2 22' specip_ssh_source_ip)" ]] && ok ssh-src-invalid || bad ssh-src-invalid

# trial-confirm timeout bounds
[[ "$(specip_confirm_timeout '')" == 60 ]] && ok timeout-default || bad timeout-default
[[ "$(specip_confirm_timeout 30)" == 30 ]] && ok timeout-30 || bad timeout-30
[[ "$(specip_confirm_timeout 1)" == 60 ]] && ok timeout-too-small || bad timeout-too-small
[[ "$(specip_confirm_timeout abc)" == 60 ]] && ok timeout-nan || bad timeout-nan

# menu surface: renamed in toolbox (6 langs), old SS-only label gone there
grep -q '指定 IP 连接' "$REPO/src/12-wallos.sh" && ok menu-zh || bad menu-zh
grep -q 'Specified-IP access' "$REPO/src/12-wallos.sh" && ok menu-en || bad menu-en
! grep -q 'SS-2022 来源 IP 白名单（仅 SS-2022）' "$REPO/src/12-wallos.sh" && ok menu-old-gone || bad menu-old-gone
grep -q '^manage_specified_ip()' "$REPO/src/09-units-deploy.sh" && ok menu-fn || bad menu-fn
grep -q '16) manage_specified_ip' "$REPO/src/12-wallos.sh" && ok menu-dispatch || bad menu-dispatch
# anti-lockout copy + trial rollback present in i18n (zh at least, 6-lang keys)
for k in specip_title specip_intro specip_chain_warn specip_ssh_add specip_trial_prompt specip_trial_rolled_back specip_backend_refuse specip_no_inbound specip_pick_port; do
  n=$(grep -c ":${k}']=" "$REPO/src/02-i18n.sh" || true)
  [[ "$n" == 6 ]] && ok "i18n-$k" || bad "i18n-$k count=$n"
done
grep -q '落地' "$REPO/src/02-i18n.sh" && grep -q '前置' "$REPO/src/02-i18n.sh" && ok chain-copy || bad chain-copy

# per-transport state/list: shared port, UDP protected only -> TCP view
# must read OFF and must not list the UDP-only IP (and vice versa)
msg() { printf '%s\n' "$*"; }
tr_msg() { printf '%s' "$1"; }
GREEN='' YELLOW='' NC=''
IPT=iptables IPT6=ip6tables
_iptables_q() {
  if [[ "$1" == ip6tables ]]; then printf '%s\n' '-P INPUT ACCEPT'; return 0; fi
  printf '%s\n' '-P INPUT ACCEPT' \
    '-A INPUT -p udp --dport 443 -s 203.0.113.9/32 -m comment --comment A-Box-443-udp-WL -j ACCEPT' \
    '-A INPUT -p udp --dport 443 -m comment --comment A-Box-443-udp-DROP -j DROP'
}
_tcp_view=$(_specip_show_current 443 tcp)
printf '%s\n' "$_tcp_view" | grep -q 'specip_state_off' && ok shared-tcp-off || bad shared-tcp-off
printf '%s\n' "$_tcp_view" | grep -q '203.0.113.9' && bad shared-tcp-list || ok shared-tcp-list
_udp_view=$(_specip_show_current 443 udp)
printf '%s\n' "$_udp_view" | grep -q 'specip_state_on' && ok shared-udp-on || bad shared-udp-on
printf '%s\n' "$_udp_view" | grep -q '203.0.113.9' && ok shared-udp-list || bad shared-udp-list
# enable empty-list warning must count only the selected transport
grep -q '_specip_proto_re' "$REPO/src/09-units-deploy.sh" && ok enable-per-transport || bad enable-per-transport

# firewall-cmd stopped prints "not running" to stderr (rc 252): backend
# probe must still classify iptables, not unknown (S2 real-machine find)
python3 - "$REPO" "$WORK/backend.sh" <<'PYEOF' || bad backend-extract
import pathlib, sys
s = pathlib.Path(sys.argv[1], 'src/05-firewall.sh').read_text()
i = s.index('\nfirewall_backend() {') + 1
j = s.index('\n}\n', i) + 3
pathlib.Path(sys.argv[2]).write_text(s[i:j])
PYEOF
mkdir -p "$WORK/bin"
cat > "$WORK/bin/firewall-cmd" <<'EOF'
#!/bin/bash
echo "not running" >&2; exit 252
EOF
chmod +x "$WORK/bin/firewall-cmd"
_backend=$(
  PATH="$WORK/bin:$PATH"
  ufw_is_active() { return 1; }
  nftables_native_rules_present() { return 1; }
  source "$WORK/backend.sh"
  firewall_backend
)
[[ "$_backend" == iptables ]] && ok backend-fwcmd-stopped || bad "backend-fwcmd-stopped got=$_backend"

exit "$FAIL"
