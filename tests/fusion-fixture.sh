#!/bin/bash
# Fusion fixture: extract fusion module + routing functions, stub the rest.
set -u
REPO="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
WORK=$(mktemp -d /tmp/fusion-fx.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
FAIL=0
ok() { echo "ok - $1"; }
bad() { echo "FAIL - $1"; FAIL=1; }

# stubs
msg() { printf '%s\n' "$*"; }
tr_msg() { printf '%s' "$1"; }
tprintf() { local k="$1"; shift; printf '%s %s' "$k" "$*"; }
confirm_yes_no() { return 1; }
normalize_fa_ar_digits() { printf '%s' "$1"; }
pause_return() { :; }
clear() { :; }
restart_service_soft() { return 0; }
is_service_running() { return 1; }
abox_owns_service() { return 1; }
jsonc_strip_comments() { cat "$1"; }
load_abox_env() { CORE=''; MODE=''; return 0; }
prepare_noninteractive_service_control() { :; }
routing_apply_all_managed() { return 0; }
install_file_atomically() { cp "$1" "$2" && chmod "$3" "$2"; }
RED='' GREEN='' YELLOW='' CYAN='' BOLD='' NC=''
ABOX_LANG=zh
declare -gA _TR_MSG=()

export ABOX_CN_POLICY_FILE="$WORK/.cn-block-policy.json"
export ABOX_CN_BLOCK_DIR="$WORK/cn-block"
export ABOX_FUSION_GEO_DIR="$WORK/geo"
export ABOX_CORE_HISTORY_DIR="$WORK/core-history"
ROUTING_STATE_FILE="$WORK/.routing-state"
ABOX_ENV="$WORK/.env"
cat > "$WORK/apnic-fake.txt" <<'EOF_APNIC'
apnic|CN|ipv4|59.192.0.0|4194304|20200101|allocated
apnic|CN|ipv6|2400:3200::|32|20200101|allocated
EOF_APNIC
export ABOX_APNIC_FILE="$WORK/apnic-fake.txt"
printf '17.0.0.0\t17.255.255.255\t714\tUS\tApple\n' > "$WORK/ip2asn-fake.tsv"
export ABOX_IP2ASN_FILE="$WORK/ip2asn-fake.tsv"
mkdir -p "$WORK/mm"
printf 'geoname_id,country_iso_code\n1814991,CN\n' > "$WORK/mm/GeoLite2-Country-Locations-en.csv"
printf 'network,geoname_id\n17.0.0.0/8,1814991\n43.0.0.0/8,1814991\n' > "$WORK/mm/GeoLite2-Country-Blocks-IPv4.csv"
export ABOX_MAXMIND_CSV="$WORK/mm"

# extract routing state functions from src/08
python3 - "$REPO" "$WORK/routing.sh" <<'PY'
import pathlib, sys
repo, out = sys.argv[1], sys.argv[2]
s = pathlib.Path(repo, 'src/08-argo-traffic.sh').read_text()
names = ['routing_state_init','routing_state_put','routing_outbound_has',
         '_routing_single_object_file','routing_outbound_add','routing_outbound_del',
         'routing_rule_add','decimal_fits_int64','routing_rule_del','routing_rules_clear']
chunks = []
for name in names:
    i = s.index(f'\n{name}() {{') + 1
    j = s.index('\n}\n', i) + 3
    chunks.append(s[i:j])
pathlib.Path(out).write_text('\n'.join(chunks))
PY
# extract fusion module body
sed -n '/^# FUSION-BEGIN$/,/^# FUSION-END$/p' "$REPO/install.sh" > "$WORK/fusion.sh"
[[ -s "$WORK/fusion.sh" ]] || { echo 'FAIL - fusion extract empty'; exit 1; }
# shellcheck disable=SC1091
source "$WORK/routing.sh"
# shellcheck disable=SC1091
source "$WORK/fusion.sh"
ROUTING_STATE_FILE="$WORK/.routing-state"

# --- fake Loyalsoldier dat pair ---
mkdir -p "$WORK/geo"
python3 - "$WORK/geo" <<'PY'
import ipaddress, pathlib, sys
geo = pathlib.Path(sys.argv[1])
def varint(n):
    out = b''
    while True:
        b = n & 0x7f; n >>= 7
        if n: out += bytes([b | 0x80])
        else: out += bytes([b]); return out
def field(num, payload):
    return varint((num << 3) | 2) + varint(len(payload)) + payload
def field_var(num, val):
    return varint((num << 3) | 0) + varint(val)
# geosite: CN entry with suffix/full/keyword/regex + whitelist full
domains = [(2,'example.cn'),(2,'baidu.com'),(3,'www.gstatic.com'),(0,'tracker'),(1,'^ads[0-9]+\\.example\\.cn$')]
entry = field(1, b'CN')
for t, v in domains:
    entry += field(2, field_var(1, t) + field(2, v.encode()))
entry_us = field(1, b'US') + field(2, field_var(1, 2) + field(2, b'example.com'))
(geo/'geosite.dat').write_bytes(field(1, entry) + field(1, entry_us))
# geoip: CN 1.2.3.0/24 + 2001:db8::/32
def cidr(ip, pfx):
    return field(2, field(1, ipaddress.ip_address(ip).packed) + field_var(2, pfx))
entry = field(1, b'CN') + cidr('1.2.3.0', 24) + cidr('2001:db8::', 32)
(geo/'geoip.dat').write_bytes(field(1, entry))
PY

# --- derivation ---
cn_derive_artifacts >/dev/null && ok derive || bad derive
jq -e '.rules[0].domain_suffix | index("baidu.com")' "$WORK/cn-block/abox-cn.json" >/dev/null \
  && ok derive-suffix || bad derive-suffix
# whitelist full names stay in the derived set (strict mode blocks them;
# the whitelist rule ahead of the block exempts them when on)
jq -e '.rules[0].domain | index("www.gstatic.com") != null' "$WORK/cn-block/abox-cn.json" >/dev/null \
  && ok derive-whitelist-in-set || bad derive-whitelist-in-set
grep -q '^\[outbound_block_list\]' "$WORK/cn-block/ss-cn.acl" && grep -q '^||baidu.com' "$WORK/cn-block/ss-cn.acl" \
  && grep -q '^59.192.0.0/10' "$WORK/cn-block/ss-cn.acl" && ok derive-ss-acl || bad derive-ss-acl
[[ -f "$WORK/cn-block/abox-hktwmo.json" && -f "$WORK/cn-block/ss-cn-hktwmo.acl" && -f "$WORK/cn-block/full.txt" ]] \
  && ok derive-artifacts || bad derive-artifacts
# derivation failure keeps old generation
cp "$WORK/cn-block/abox-cn.json" "$WORK/before.json"
mv "$WORK/geo/geosite.dat" "$WORK/geo/geosite.bak"
cn_derive_artifacts 2>/dev/null && bad derive-fail-should-fail || ok derive-fail-rc
cmp -s "$WORK/before.json" "$WORK/cn-block/abox-cn.json" && ok derive-fail-keeps-old || bad derive-fail-keeps-old
mv "$WORK/geo/geosite.bak" "$WORK/geo/geosite.dat"

# --- xray inject order + byte restore ---
cat > "$WORK/xray.json" <<'JSON'
{
  "routing": {
    "domainStrategy": "IPOnDemand",
    "rules": [
      {
        "type": "field",
        "inboundTag": [
          "api"
        ],
        "outboundTag": "api"
      },
      {
        "type": "field",
        "ip": [
          "127.0.0.0/8",
          "::1/128"
        ],
        "outboundTag": "block"
      },
      {
        "type": "field",
        "protocol": [
          "bittorrent"
        ],
        "outboundTag": "block"
      },
      {
        "type": "field",
        "domain": [
          "geosite:category-ads-all"
        ],
        "outboundTag": "block"
      },
      {
        "type": "field",
        "domain": [
          "domain:example.com"
        ],
        "outboundTag": "warp-out"
      }
    ]
  },
  "outbounds": [
    {
      "protocol": "freedom",
      "tag": "direct"
    },
    {
      "protocol": "blackhole",
      "tag": "block"
    }
  ]
}
JSON
cp "$WORK/xray.json" "$WORK/xray.orig"
cn_policy_write true
cn_sync_json_config xray "$WORK/xray.json" && ok xray-inject || bad xray-inject
python3 - "$WORK/xray.json" <<'PY' && ok xray-order || bad xray-order
import json, sys
rules = json.load(open(sys.argv[1]))['routing']['rules']
def find(pred):
    return next(i for i, r in enumerate(rules) if pred(r))
priv = find(lambda r: '10.0.0.0/8' in (r.get('ip') or []))
bt = find(lambda r: r.get('protocol') == ['bittorrent'])
wl = find(lambda r: 'full:www.gstatic.com' in (r.get('domain') or []))
cn_dom = find(lambda r: r.get('domain') == ['geosite:cn'])
cn_ip = find(lambda r: r.get('ip') == ['geoip:cn'])
user = find(lambda r: r.get('outboundTag') == 'warp-out')
assert priv < bt < wl < cn_dom < cn_ip < user, [priv, bt, wl, cn_dom, cn_ip, user]
PY
# idempotent
cp "$WORK/xray.json" "$WORK/xray.on1"
cn_sync_json_config xray "$WORK/xray.json"
cmp -s "$WORK/xray.on1" "$WORK/xray.json" && ok xray-idempotent || bad xray-idempotent
cn_policy_write false
cn_sync_json_config xray "$WORK/xray.json"
cmp -s "$WORK/xray.orig" "$WORK/xray.json" && ok xray-byte-restore || bad xray-byte-restore

# --- singbox inject + restore ---
jq -n '{route:{rules:[{network:["tcp"],action:"sniff"},{action:"resolve"},
  {ip_cidr:["127.0.0.0/8","::1/128"],action:"reject"},{protocol:"bittorrent",action:"reject"},
  {domain_suffix:["example.com"],outbound:"warp-out"}]},
  outbounds:[{type:"direct",tag:"direct"}]}' > "$WORK/sb.json"
cp "$WORK/sb.json" "$WORK/sb.orig"
cn_policy_write true
cn_sync_json_config singbox "$WORK/sb.json" && ok sb-inject || bad sb-inject
jq -e '.route.rule_set[] | select(.tag=="abox-cn" and .type=="local")' "$WORK/sb.json" >/dev/null \
  && ok sb-local-ruleset || bad sb-local-ruleset
python3 - "$WORK/sb.json" <<'PY' && ok sb-order || bad sb-order
import json, sys
rules = json.load(open(sys.argv[1]))['route']['rules']
def find(pred):
    return next(i for i, r in enumerate(rules) if pred(r))
priv = find(lambda r: '10.0.0.0/8' in (r.get('ip_cidr') or []))
bt = find(lambda r: r.get('protocol') == 'bittorrent')
wl = find(lambda r: 'www.gstatic.com' in (r.get('domain') or []))
cn = find(lambda r: r.get('rule_set') == ['abox-cn'])
user = find(lambda r: r.get('outbound') == 'warp-out')
assert priv < bt < wl < cn < user
PY
cn_policy_write false
cn_sync_json_config singbox "$WORK/sb.json"
cmp -s "$WORK/sb.orig" "$WORK/sb.json" && ok sb-byte-restore || bad sb-byte-restore

# --- hy2/ss sync ---
printf 'listen: :443\nauth:\n  type: password\n' > "$WORK/hy2.yaml"
export ABOX_HY2_CONFIG="$WORK/hy2.yaml"
cn_policy_write true; cn_sync_hy2_config
grep -q 'acl:' "$WORK/hy2.yaml" && grep -q "geoip: $WORK/cn-block/geoip-merged.dat" "$WORK/hy2.yaml" \
  && ok hy2-acl-block || bad hy2-acl-block
cn_policy_write false; cn_sync_hy2_config
printf 'listen: :443\nauth:\n  type: password\n' | cmp -s - "$WORK/hy2.yaml" \
  && ok hy2-byte-restore || bad hy2-byte-restore
jq -n '{server:"0.0.0.0",server_port:8443}' > "$WORK/ss.json"
export ABOX_SS_CONFIG="$WORK/ss.json"
cn_policy_write true; cn_sync_ss_config
jq -e '.acl | endswith("ss-effective.acl")' "$WORK/ss.json" >/dev/null && ok ss-acl-field || bad ss-acl-field
cn_policy_write false; cn_sync_ss_config
jq -e 'has("acl") | not' "$WORK/ss.json" >/dev/null && ok ss-acl-removed || bad ss-acl-removed

# --- editor v2: migration, typed validation, owner presets ---
routing_state_init
# legacy v1 state
jq -n '{version:1,outbounds:[{tag:"warp-out",xray:{tag:"warp-out"},singbox:{tag:"warp-out"}}],
  rules:[{domains:["example.com"],outbound:"warp-out",
    xray_rule:{type:"field",domain:["domain:example.com"],outboundTag:"warp-out"},
    singbox_rule:{outbound:"warp-out",domain_suffix:["example.com"]}}]}' \
  | routing_state_put
routing_state_migrate_v2
jq -e '.rules[0].owner=="custom" and .rules[0].id=="r1" and .rules[0].match[0].type=="domain_suffix"
  and .presets.warp==null' "$ROUTING_STATE_FILE" >/dev/null && ok migrate-v2 || bad migrate-v2
routing_rule_add 'geosite:openai,geoip:us,full:api.example.com,10.0.0.0/8' warp-out \
  && ok typed-add || bad typed-add
jq -e '.rules[-1].singbox_rule.rule_set == ["geosite-openai","geoip-us"]
  and .rules[-1].xray_rule.ip == ["geoip:us","10.0.0.0/8"]' "$ROUTING_STATE_FILE" >/dev/null \
  && ok typed-rules || bad typed-rules
routing_rule_add 'https://bad.example/path' warp-out 2>/dev/null && bad validate-url || ok validate-url
routing_rule_add 'geosite:Bad_Name!' warp-out 2>/dev/null && bad validate-geosite || ok validate-geosite
routing_rule_add '999.1.1.0/24' warp-out 2>/dev/null && bad validate-cidr || ok validate-cidr
routing_rule_add 'example.org' block && ok block-action || bad block-action
jq -e '.rules[-1].singbox_rule.action=="reject"' "$ROUTING_STATE_FILE" >/dev/null \
  && ok block-singbox-reject || bad block-singbox-reject
# owner replacement keeps custom
ABOX_RULE_OWNER='preset:warp' routing_rule_add 'geosite:netflix' warp-out
routing_rules_del_owner 'preset:warp'
jq -e '([.rules[] | select(.owner=="preset:warp")] | length == 0)
  and ([.rules[] | select(.owner=="custom")] | length >= 2)' "$ROUTING_STATE_FILE" >/dev/null \
  && ok owner-replace || bad owner-replace
routing_preset_record warp streaming
jq -e '.presets.warp=="streaming"' "$ROUTING_STATE_FILE" >/dev/null && ok preset-record || bad preset-record
# move
_before=$(jq -r '.rules[0].id' "$ROUTING_STATE_FILE")
routing_rule_move 0 down
_after=$(jq -r '.rules[1].id' "$ROUTING_STATE_FILE")
[[ "$_before" == "$_after" ]] && ok rule-move || bad rule-move

# --- core history retain/prune/rollback/pin ---
mkdir -p "$WORK/bin"
for v in 1.0.0 2.0.0 3.0.0; do
  printf '#!/bin/sh\necho "xray %s"\n' "$v" > "$WORK/bin/xray-$v"; chmod 755 "$WORK/bin/xray-$v"
done
# retain via direct generation dirs (path-based retain needs /usr/local/bin)
core_history_retain /usr/local/bin/xray >/dev/null 2>&1 || true
for v in 1.0.0 2.0.0 3.0.0; do
  _d="$WORK/core-history/xray/$v-100$v"; mkdir -p "$_d"
  cp "$WORK/bin/xray-$v" "$_d/binary"
  jq -n --arg v "$v" --arg sha "$(sha256sum "$_d/binary" | awk '{print $1}')" \
    '{core:"xray",version:$v,sha256:$sha,retained_at:1}' > "$_d/meta.json"
  sleep 1.1
done
core_history_prune xray
_n=$(ls "$WORK/core-history/xray" | wc -l)
[[ "$_n" == '2' ]] && ok history-prune-2 || bad "history-prune-2 n=$_n"
core_candidate_precheck xray "$WORK/core-history/xray/3.0.0-1003.0.0/binary" \
  && ok candidate-precheck || bad candidate-precheck
core_pin_set xray 2.0.0
[[ "$(core_pin_get xray)" == '2.0.0' ]] && ok pin || bad pin
core_pin_clear xray
core_pin_get xray >/dev/null 2>&1 && bad pin-clear || ok pin-clear

# --- CLI manifest validation / plan / apply policy ---
jq -n '{version:1,policy:{cn_block:false,rules:[{match:"geosite:openai",action:"warp-out"}]}}' \
  > "$WORK/manifest.json"
fusion_cli policy --manifest "$WORK/manifest.json" --plan --json > "$WORK/plan.out"; _rc=$?
[[ $_rc == 0 ]] && jq -e '.ok==true' "$WORK/plan.out" >/dev/null && ok cli-plan || bad cli-plan
fusion_cli policy --manifest "$WORK/manifest.json" --apply --json > "$WORK/apply.out"; _rc=$?
# live apply has no core: state rule ensure is idempotent, rc 0 or 5
[[ $_rc == 0 || $_rc == 5 ]] && ok cli-apply || bad "cli-apply rc=$_rc"
_n1=$(jq '.rules | length' "$ROUTING_STATE_FILE")
fusion_cli policy --manifest "$WORK/manifest.json" --apply --json >/dev/null; _rc=$?
_n2=$(jq '.rules | length' "$ROUTING_STATE_FILE")
[[ "$_n1" == "$_n2" ]] && ok cli-apply-idempotent || bad cli-apply-idempotent
jq -n '{version:1,deploy:{core:"xray",mode:"ALL",password:"x"}}' > "$WORK/bad.json"
fusion_cli deploy --manifest "$WORK/bad.json" --plan >/dev/null 2>&1; _rc=$?
[[ $_rc == 2 ]] && ok cli-secret-in-manifest-rejected || bad "cli-secret rc=$_rc"
fusion_cli bogus --manifest "$WORK/manifest.json" --plan >/dev/null 2>&1; _rc=$?
[[ $_rc == 2 ]] && ok cli-bad-argv || bad "cli-bad-argv rc=$_rc"
fusion_cli policy --manifest "$WORK/manifest.json" >/dev/null 2>&1; _rc=$?
[[ $_rc == 2 ]] && ok cli-no-mode || bad "cli-no-mode rc=$_rc"
# secrets file must be 0600
jq -n '{hy2_acme_cf_token:"x"}' > "$WORK/secrets.json"; chmod 644 "$WORK/secrets.json"
jq -n --arg sf "$WORK/secrets.json" '{version:1,secrets_file:$sf,policy:{}}' > "$WORK/m2.json"
fusion_cli policy --manifest "$WORK/m2.json" --plan >/dev/null 2>&1; _rc=$?
[[ $_rc == 2 ]] && ok cli-secrets-mode || bad "cli-secrets-mode rc=$_rc"
chmod 600 "$WORK/secrets.json"
fusion_cli policy --manifest "$WORK/m2.json" --plan >/dev/null 2>&1; _rc=$?
[[ $_rc == 0 ]] && ok cli-secrets-0600 || bad "cli-secrets-0600 rc=$_rc"
# cn-direct conflict plan rc3
jq -n '{version:1,policy:{cn_block:true,preset:{warp:"cn-direct"}}}' > "$WORK/m3.json"
fusion_cli policy --manifest "$WORK/m3.json" --plan >/dev/null 2>&1; _rc=$?
[[ $_rc == 3 ]] && ok cli-conflict-rc3 || bad "cli-conflict rc=$_rc"

# --- audit fixes: rollback oldest, unmanaged ACL, manifest types ---
# rollback to the OLDEST of two generations must not be pruned away by
# the retain of the outgoing binary during install.
mkdir -p "$WORK/rb-bin" "$WORK/core-history/xray"
for v in 1.0.0 2.0.0 3.0.0; do
  printf '#!/bin/sh\necho "xray %s"\n' "$v" > "$WORK/rb-bin/xray-$v"; chmod 755 "$WORK/rb-bin/xray-$v"
done
cp "$WORK/rb-bin/xray-3.0.0" "$WORK/rb-bin/xray"; chmod 755 "$WORK/rb-bin/xray"
rm -rf "$WORK/core-history/xray"; mkdir -p "$WORK/core-history/xray"
for v in 1.0.0 2.0.0; do
  _d="$WORK/core-history/xray/$v-100"; mkdir -p "$_d"; cp "$WORK/rb-bin/xray-$v" "$_d/binary"
  jq -n --arg v "$v" --arg sha "$(sha256sum "$_d/binary" | awk '{print $1}')" \
    '{core:"xray",version:$v,sha256:$sha}' > "$_d/meta.json"; sleep 1.1
done
core_name_for_path() { case "$1" in "$WORK/rb-bin/xray") printf 'xray';; *) return 1;; esac; }
core_path_for_name() { printf '%s' "$WORK/rb-bin/xray"; }
install_binary_atomically() {
    if core_name_for_path "$2" >/dev/null 2>&1 && [[ -f "$2" && ! -L "$2" ]]; then
        core_history_retain "$2" || return 1
    fi
    install_file_atomically "$1" "$2" 755
}
core_rollback xray "1.0.0-100" >/dev/null 2>&1 && [[ "$("$WORK/rb-bin/xray" version)" == 'xray 1.0.0' ]] \
  && ok rollback-oldest || bad rollback-oldest
# unmanaged ACLs are preserved / refused, never overwritten or deleted
mkdir -p "$WORK/acl-ss" "$WORK/acl-hy2"
printf '{"server_port":8443,"acl":"/etc/shadowsocks/user-own.acl"}' > "$WORK/acl-ss/config.json"
cn_policy_write false
ABOX_SS_CONFIG="$WORK/acl-ss/config.json" cn_sync_ss_config
[[ "$(jq -r .acl "$WORK/acl-ss/config.json")" == '/etc/shadowsocks/user-own.acl' ]] \
  && ok ss-unmanaged-acl-preserved || bad ss-unmanaged-acl-preserved
cn_policy_write true
ABOX_SS_CONFIG="$WORK/acl-ss/config.json" cn_sync_ss_config 2>/dev/null && bad ss-unmanaged-acl-refused || ok ss-unmanaged-acl-refused
printf 'listen: :443\nauth:\n  type: password\n  password: x\nacl:\n  file: /etc/hysteria/user-own.acl\n' > "$WORK/acl-hy2/config.yaml"
ABOX_HY2_CONFIG="$WORK/acl-hy2/config.yaml" cn_sync_hy2_config 2>/dev/null && bad hy2-unmanaged-acl-refused || ok hy2-unmanaged-acl-refused
[[ "$(grep -c '^acl:' "$WORK/acl-hy2/config.yaml")" == '1' ]] && ok hy2-no-duplicate-acl || bad hy2-no-duplicate-acl
cn_policy_write false
# manifest type validation
for _bad in '{"version":1,"deploy":{"cn_block":"yes"}}' \
            '{"version":1,"upgrade":{"cores":["bogus"]}}' \
            '{"version":1,"deploy":{"ports":{"vless":"x"}}}' \
            '{"version":1,"deploy":{"ports":{"vless":70000}}}' \
            '{"version":1,"policy":{"rules":[{"match":"example.com","action":"bad action!"}]}}'; do
  printf '%s' "$_bad" > "$WORK/bad-type.json"
  fusion_manifest_validate "$WORK/bad-type.json" && bad "manifest-type: $_bad" || ok "manifest-type-rejected"
done

# whitelist: 27 exact domains, present in every core segment form
_n=$(printf '%s' "$ABOX_CN_WHITELIST" | wc -w)
[[ "$_n" == '198' ]] && ok whitelist-198 || bad "whitelist-198 n=$_n"
_n=$(printf '%s' "$ABOX_CN_WHITELIST_ESSENTIAL" | wc -w)
[[ "$_n" == '60' ]] && ok whitelist-essential-60 || bad "whitelist-essential-60 n=$_n"
_n=$(printf '%s' "$ABOX_CN_WHITELIST_SUGGESTED" | wc -w)
[[ "$_n" == '138' ]] && ok whitelist-suggested-138 || bad "whitelist-suggested-138 n=$_n"
for _d in bag.itunes.apple.com ocsp.apple.com safebrowsing.googleapis.com recaptcha.net officecdn.microsoft.com; do
  case " $ABOX_CN_WHITELIST " in *" $_d "*) ok "whitelist-has-$_d";; *) bad "whitelist-has-$_d";; esac
done
cn_policy_write true
printf '%s' '{"routing":{"rules":[]},"outbounds":[]}' | jq . > "$WORK/wl-xray.json"
cn_sync_json_config xray "$WORK/wl-xray.json"
jq -e '[.routing.rules[] | select(.domain | index("full:ocsp.apple.com"))] | length == 1' "$WORK/wl-xray.json" >/dev/null \
  && ok whitelist-xray-segment || bad whitelist-xray-segment
cn_policy_write false
# deploy prompt is zh/zh-tw only
ABOX_LANG=en cn_block_deploy_prompt && [[ ! -f "$ABOX_CN_POLICY_FILE" || "$(jq -r .cn_block "$ABOX_CN_POLICY_FILE")" == 'false' ]] \
  && ok deploy-prompt-en-skipped || bad deploy-prompt-en-skipped

# strict mode: whitelist off removes exemptions everywhere, toggle preserves cn_block
cn_policy_write true false
cn_whitelist_enabled && bad strict-whitelist-off || ok strict-whitelist-off
printf '%s' '{"routing":{"rules":[]},"outbounds":[]}' | jq . > "$WORK/strict-xray.json"
cn_sync_json_config xray "$WORK/strict-xray.json"
jq -e '[.routing.rules[] | select(.domain and (.domain | index("full:www.gstatic.com")))] | length == 0' "$WORK/strict-xray.json" >/dev/null \
  && jq -e '[.routing.rules[] | select(.domain == ["geosite:cn"])] | length == 1' "$WORK/strict-xray.json" >/dev/null \
  && ok strict-xray-no-whitelist || bad strict-xray-no-whitelist
cn_derive_artifacts >/dev/null 2>&1
cn_hy2_write_acl
grep -q 'direct(full:' "$ABOX_CN_BLOCK_DIR/hy2-effective.acl" && bad hy2-strict-no-whitelist || ok hy2-strict-no-whitelist
mkdir -p "$WORK/strict-hy2"
printf 'listen: :443\nauth:\n  type: password\n  password: x\n' > "$WORK/strict-hy2/config.yaml"
ABOX_HY2_CONFIG="$WORK/strict-hy2/config.yaml" cn_sync_hy2_config
grep -q 'hy2-effective.acl' "$WORK/strict-hy2/config.yaml" && ok hy2-sync-effective-file || bad hy2-sync-effective-file
cn_whitelist_toggle >/dev/null 2>&1
cn_whitelist_enabled && cn_block_enabled && ok whitelist-toggle-preserves-cn || bad whitelist-toggle-preserves-cn
ABOX_HY2_CONFIG="$WORK/strict-hy2/config.yaml" cn_sync_hy2_config
grep -q 'direct(www.gstatic.com)' "$ABOX_CN_BLOCK_DIR/hy2-effective.acl" \
  && ok hy2-acl-has-whitelist || bad hy2-acl-has-whitelist
cn_policy_write false
cn_whitelist_enabled && ok policy-write-preserves-whitelist || bad policy-write-preserves-whitelist
printf '%s' '{"version":1,"policy":{"whitelist_enabled":"no"}}' > "$WORK/bad-wl.json"
fusion_manifest_validate "$WORK/bad-wl.json" && bad manifest-whitelist-type || ok manifest-whitelist-type

# final list: packs default off, hktwmo default off, toggles converge
cn_policy_write true true
[[ "$(cn_whitelist_tier)" == 'full' ]] && ok tier-default-full || bad tier-default-full
cn_block_hktwmo_enabled && bad hktwmo-default-off || ok hktwmo-default-off
case " $(cn_effective_whitelist) " in *" p00.upd.kaspersky.com "*) bad pack-disabled-not-in-full;; *) ok pack-disabled-not-in-full;; esac
cn_pack_toggle kaspersky
case " $(cn_effective_whitelist) " in *" p00.upd.kaspersky.com "*) ok pack-enabled-in-full;; *) bad pack-enabled-in-full;; esac
cn_whitelist_tier_set essential
case " $(cn_effective_whitelist) " in *" p00.upd.kaspersky.com "*) ok pack-enabled-in-essential;; *) bad pack-enabled-in-essential;; esac
cn_pack_toggle kaspersky
case " $(cn_effective_whitelist) " in *" music.apple.com "*) bad suggested-not-in-essential;; *) ok suggested-not-in-essential;; esac
cn_whitelist_tier_set full
cn_policy_toggle block_hktwmo >/dev/null
printf '%s' '{"routing":{"rules":[]},"outbounds":[]}' | jq . > "$WORK/hk-xray.json"
cn_sync_json_config xray "$WORK/hk-xray.json"
jq -e '[.routing.rules[] | select(.ip == ["geoip:hk","geoip:tw","geoip:mo"])] | length == 1' "$WORK/hk-xray.json" >/dev/null \
  && ok hktwmo-xray-segment || bad hktwmo-xray-segment
cn_policy_toggle block_hktwmo >/dev/null
cn_sync_json_config xray "$WORK/hk-xray.json"
jq -e '[.routing.rules[] | select(.ip == ["geoip:hk","geoip:tw","geoip:mo"])] | length == 0' "$WORK/hk-xray.json" >/dev/null \
  && ok hktwmo-xray-removed || bad hktwmo-xray-removed
case " $(cn_effective_whitelist) " in *" music.apple.com "*) ok suggested-in-full;; *) bad suggested-in-full;; esac
# full-entry alert: new full domain in next derive is recorded
[[ -f "$ABOX_CN_BLOCK_DIR/full.txt" ]] && ok full-txt || bad full-txt
printf '%s' '{"version":1,"policy":{"optional_packs":["bogus"]}}' > "$WORK/bad-pack.json"
fusion_manifest_validate "$WORK/bad-pack.json" && bad manifest-pack-type || ok manifest-pack-type
cn_policy_write false

# APNIC merge pipeline (default off): fake delegated file, merged artifacts
cn_ip_merge_enabled && ok ip-merge-default-on || bad ip-merge-default-on
cat > "$WORK/apnic.txt" <<'EOF'
2.3|apnic|20261210|100|20261210|20261210|+0000
apnic|CN|ipv4|59.192.0.0|4194304|20200101|allocated
apnic|CN|ipv6|2400:3200::|32|20200101|allocated
apnic|HK|ipv4|1.32.205.0|256|20200101|allocated
EOF
cn_policy_set_bool ip_merge_apnic true
ABOX_APNIC_FILE="$WORK/apnic.txt" cn_derive_artifacts >/dev/null 2>&1 \
  && [[ -f "$ABOX_CN_BLOCK_DIR/geoip-merged.dat" && -f "$ABOX_CN_BLOCK_DIR/ip-merge-stats.json" ]] \
  && ok ip-merge-artifacts || bad ip-merge-artifacts
grep -q '^59.192.0.0/10' "$ABOX_CN_BLOCK_DIR/ss-cn.acl" && ok ip-merge-ss-acl || bad ip-merge-ss-acl
grep -q '^1.32.205.0/24' "$ABOX_CN_BLOCK_DIR/ss-cn.acl" && bad ip-merge-no-hk || ok ip-merge-no-hk
grep -q '^43.0.0.0/8' "$ABOX_CN_BLOCK_DIR/ss-cn.acl" && ok fusion-c-geo-fill || bad fusion-c-geo-fill
grep -q '^17.0.0.0/8' "$ABOX_CN_BLOCK_DIR/ss-cn.acl" && bad fusion-c-cloud-exempt || ok fusion-c-cloud-exempt
grep -q '"mode": "fusion-c"' "$ABOX_CN_BLOCK_DIR/ip-merge-stats.json" && ok fusion-c-mode || bad fusion-c-mode
cn_policy_set_bool ip_merge_apnic false
cn_derive_artifacts
grep -q '^59.192.0.0/10' "$ABOX_CN_BLOCK_DIR/ss-cn.acl" && bad ip-merge-off-restores || ok ip-merge-off-restores

# --- whitelist is ONE rule with a domain array (cold-start red line) ---
printf '{"routing":{"rules":[]}}' > "$WORK/xray-wl.json"
cn_policy_write true
cn_inject_xray "$WORK/xray-wl.json" on
_wl_rules=$(jq '[.routing.rules[] | select(.domain != null and (.domain[0] // "" | startswith("full:")))] | length' "$WORK/xray-wl.json")
_wl_len=$(jq '[.routing.rules[] | select(.domain != null and (.domain[0] // "" | startswith("full:")))][0].domain | length' "$WORK/xray-wl.json")
[[ "$_wl_rules" == '1' && "$_wl_len" == 198 ]] && ok whitelist-single-rule-array || bad "whitelist-single-rule-array rules=$_wl_rules len=$_wl_len"
# --- fail2ban hardening ---
grep -q 'bantime.factor = 1' "$REPO/install.sh" && ok f2b-factor1 || bad f2b-factor1
grep -q 'bantime.factor = 2' "$REPO/install.sh" && bad f2b-no-factor2 || ok f2b-no-factor2
grep -q '\[sshd\]' "$REPO/install.sh" && grep -q 'maxretry = 5' "$REPO/install.sh" && grep -q 'bantime.maxtime = 604800' "$REPO/install.sh" && ok f2b-sshd-jail || bad f2b-sshd-jail
grep -q 'nftables\[type=multiport' "$REPO/install.sh" && ok f2b-nftables-first || bad f2b-nftables-first
grep -q 'SSH_CLIENT' "$REPO/install.sh" && ok f2b-ignoreip-source || bad f2b-ignoreip-source
# --- y/n input cases (extract is_yes/is_no from install.sh) ---
eval "$(sed -n '/^is_yes()/,/^is_no()/p' "$REPO/install.sh")"
for _v in y Y yes YES Yes; do is_yes "$_v" && ok "is-yes-$_v" || bad "is-yes-$_v"; done
for _v in n N no NO No '' x; do is_yes "$_v" && bad "is-not-yes-$_v" || ok "is-not-yes-$_v"; done
for _v in n N no NO No; do is_no "$_v" && ok "is-no-$_v" || bad "is-no-$_v"; done
grep -q '\[Y/N\]' "$REPO/install.sh" && bad yn-format-unified || ok yn-format-unified
# --- Neon-B regressions ---
# optional packs: disabled pack must not exempt, enabled pack must
printf '{"version":1,"cn_block":true,"whitelist_tier":"full","optional_packs":[]}' > "$ABOX_CN_POLICY_FILE"
case " $(cn_effective_whitelist) " in *" geetest.com "*) bad neonb-pack-disabled-exempt ;; *) ok neonb-pack-disabled-not-exempt ;; esac
printf '{"version":1,"cn_block":true,"whitelist_tier":"essential","optional_packs":["geetest"]}' > "$ABOX_CN_POLICY_FILE"
case " $(cn_effective_whitelist) " in *" geetest.com "*) ok neonb-pack-enabled-essential ;; *) bad neonb-pack-enabled-essential ;; esac
# whitelist_enabled=false from full converges in ONE apply, re-run is no-op
printf '{"version":1,"cn_block":false,"whitelist_tier":"full"}' > "$ABOX_CN_POLICY_FILE"
jq -n '{version:1,policy:{whitelist_enabled:false}}' > "$WORK/neonb-m.json"
fusion_cli policy --manifest "$WORK/neonb-m.json" --apply --json >/dev/null; _rc=$?
[[ $_rc == 0 && "$(cn_whitelist_tier)" == 'off' ]] && ok neonb-wl-converges-once || bad "neonb-wl-converges-once rc=$_rc tier=$(cn_whitelist_tier)"
fusion_cli policy --manifest "$WORK/neonb-m.json" --apply --json >/dev/null; _rc=$?
[[ $_rc == 0 && "$(cn_whitelist_tier)" == 'off' ]] && ok neonb-wl-idempotent || bad neonb-wl-idempotent
# contradictory whitelist fields rejected
jq -n '{version:1,policy:{whitelist_enabled:false,suggested_enabled:true}}' > "$WORK/neonb-bad.json"
fusion_cli policy --manifest "$WORK/neonb-bad.json" --plan >/dev/null 2>&1; _rc=$?
[[ $_rc == 2 ]] && ok neonb-wl-contradiction-rejected || bad "neonb-wl-contradiction rc=$_rc"
# die() inside apply is contained: rc 4 + JSON, process survives
die() { echo "die: $*" >&2; exit 1; }
_cn_block_enable_orig=$(declare -f cn_block_enable)
cn_block_enable() { die "boom"; }
printf '{"version":1,"cn_block":false}' > "$ABOX_CN_POLICY_FILE"
jq -n '{version:1,policy:{cn_block:true}}' > "$WORK/neonb-die.json"
fusion_cli policy --manifest "$WORK/neonb-die.json" --apply --json > "$WORK/neonb-die.out" 2>/dev/null; _rc=$?
[[ $_rc == 4 ]] && jq -e '.ok==false and .exit_code==4' "$WORK/neonb-die.out" >/dev/null \
  && ok neonb-die-contained || bad "neonb-die-contained rc=$_rc out=$(cat "$WORK/neonb-die.out")"
eval "$_cn_block_enable_orig"
# JSONC live configs inject cleanly (real stripper, not the cat stub)
eval "$(sed -n '/^jsonc_strip_comments() {/,/^}/p' "$REPO/install.sh")"
printf '{"version":1,"cn_block":true,"whitelist_tier":"off"}' > "$ABOX_CN_POLICY_FILE"
printf '{\n  // operator comment\n  "routing": {"rules": []},\n  "outbounds": [{"tag":"direct","protocol":"freedom"}]\n}\n' > "$WORK/neonb-xray.json"
cn_inject_xray "$WORK/neonb-xray.json" on && jq -e '[.routing.rules[] | select(.domain == ["geosite:cn"])] | length == 1' "$WORK/neonb-xray.json" >/dev/null \
  && ok neonb-jsonc-xray || bad neonb-jsonc-xray
printf '{ /* c */ "route": {"rules": []}, "outbounds": [{"type":"direct","tag":"direct"}] }' > "$WORK/neonb-sb.json"
mkdir -p "$ABOX_CN_BLOCK_DIR"; echo '{}' > "$ABOX_CN_BLOCK_DIR/abox-cn.json"
cn_inject_singbox "$WORK/neonb-sb.json" on && jq -e '[.route.rules[] | select(.rule_set == ["abox-cn"])] | length == 1' "$WORK/neonb-sb.json" >/dev/null \
  && ok neonb-jsonc-singbox || bad neonb-jsonc-singbox
jsonc_strip_comments() { cat "$1"; }
echo "FAIL=$FAIL"
exit $FAIL
