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
jq -e '.rules[0].domain | index("www.gstatic.com") == null' "$WORK/cn-block/abox-cn.json" >/dev/null \
  && ok derive-whitelist-excluded || bad derive-whitelist-excluded
grep -q '^\[outbound_block_list\]' "$WORK/cn-block/ss-cn.acl" && grep -q '^||baidu.com' "$WORK/cn-block/ss-cn.acl" \
  && grep -q '^1.2.3.0/24' "$WORK/cn-block/ss-cn.acl" && ok derive-ss-acl || bad derive-ss-acl
grep -q '^direct(full:www.gstatic.com)' "$WORK/cn-block/hy2-cn.acl" \
  && grep -q '^reject(geosite:cn)' "$WORK/cn-block/hy2-cn.acl" && ok derive-hy2-acl || bad derive-hy2-acl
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
grep -q 'acl:' "$WORK/hy2.yaml" && grep -q "geoip: $WORK/geo/geoip.dat" "$WORK/hy2.yaml" \
  && ok hy2-acl-block || bad hy2-acl-block
cn_policy_write false; cn_sync_hy2_config
printf 'listen: :443\nauth:\n  type: password\n' | cmp -s - "$WORK/hy2.yaml" \
  && ok hy2-byte-restore || bad hy2-byte-restore
jq -n '{server:"0.0.0.0",server_port:8443}' > "$WORK/ss.json"
export ABOX_SS_CONFIG="$WORK/ss.json"
cn_policy_write true; cn_sync_ss_config
jq -e '.acl | endswith("ss-cn.acl")' "$WORK/ss.json" >/dev/null && ok ss-acl-field || bad ss-acl-field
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

echo "FAIL=$FAIL"
exit $FAIL
