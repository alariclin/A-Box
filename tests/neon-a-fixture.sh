#!/bin/bash
# Neon batch A fixture: shadowsocks uninstall/mapping, geo manifest state.
# Pure helpers extracted from src/04 + src/05; no live paths touched.
set -u
REPO="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
WORK=$(mktemp -d /tmp/neon-a-fx.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
FAIL=0
ok() { echo "ok - $1"; }
bad() { echo "FAIL - $1"; FAIL=1; }

python3 - "$REPO" "$WORK/helpers.sh" <<'PY' || { echo 'FAIL - extract helpers'; exit 1; }
import pathlib, sys
repo, out = sys.argv[1], sys.argv[2]
want = {
 'src/04-registry.sh': ['core_family_binary_of', 'core_family_residue_paths',
                        'remove_all_owned_core_families', 'build_status_str'],
 'src/05-firewall.sh': ['geo_mirror_manifest_check'],
}
chunks = []
for rel, names in want.items():
    s = pathlib.Path(repo, rel).read_text()
    for name in names:
        i = s.index(f'\n{name}() {{') + 1
        j = s.index('\n}\n', i) + 3
        chunks.append(s[i:j])
# Optional post-fix helper: present only after the geo state fix.
s = pathlib.Path(repo, 'src/05-firewall.sh').read_text()
if '\ngeo_mirror_record_accepted_generation() {' in s:
    i = s.index('\ngeo_mirror_record_accepted_generation() {') + 1
    j = s.index('\n}\n', i) + 3
    chunks.append(s[i:j])
pathlib.Path(out).write_text('\n'.join(chunks))
PY
# shellcheck disable=SC1091
source "$WORK/helpers.sh"

# --- shadowsocks mapping: binary + residue paths must resolve ---
[[ "$(core_family_binary_of shadowsocks 2>/dev/null)" == /usr/local/bin/ssserver ]] \
  && ok ss-binary-of || bad ss-binary-of
[[ "$(core_family_residue_paths shadowsocks 2>/dev/null)" == $'/usr/local/bin/ssserver\n/etc/shadowsocks' ]] \
  && ok ss-residue-paths || bad ss-residue-paths
# existing families unchanged
[[ "$(core_family_binary_of xray)" == /usr/local/bin/xray ]] && ok xray-binary-of || bad xray-binary-of
core_family_binary_of bogus >/dev/null 2>&1 && bad bogus-binary-of || ok bogus-binary-of

# --- shadowsocks uninstall: remove_all_owned_core_families must visit it ---
_removed=''
remove_owned_core_family() { _removed+=" $1"; return 0; }
abox_owns_service() { return 1; }
abox_owns_config_only_core_dir() { return 1; }
_hy2hop_history_has_entries() { return 1; }
remove_hy2_official_hop_rules() { return 0; }
remove_all_owned_core_families 1 || bad remove-all-rc
case " $_removed " in *' shadowsocks '*) ok ss-uninstall-visited ;; *) bad "ss-uninstall-visited (got:$_removed)" ;; esac
[[ "$_removed" == ' xray sing-box hysteria shadowsocks xray-latest' ]] && ok remove-all-order || bad "remove-all-order (got:$_removed)" 

# --- status line: a running shadowsocks must be visible, not "Stopped" ---
GREEN=''; CYAN=''; RED=''; YELLOW=''; NC=''
ABOX_LANG=en
service_active_states_batch() { printf '%s\n' 'shadowsocks:1'; }
abox_owns_service() { [[ "$1" == shadowsocks ]]; }
service_active_state_value() { printf '%s\n' 1; }
_status=$(build_status_str)
case "$_status" in *Shadowsocks*) ok ss-status-visible ;; *) bad "ss-status-visible (got: $_status)" ;; esac

# --- geo manifest: check must not advance the accepted-generation state
#     before the asset itself is downloaded and hash-verified ---
abox_signing_timestamp_ok() { return 0; }
_now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
_ip_sha=$(printf 'ip' | sha256sum | awk '{print $1}')
_site_sha=$(printf 'site' | sha256sum | awk '{print $1}')
{
  printf 'upstream_repo=Loyalsoldier/v2ray-rules-dat\n'
  printf 'upstream_tag=202612110000\n'
  printf 'retrieved_at_utc=%s\n' "$_now"
  printf 'geoip.dat.sha256=%s\n' "$_ip_sha"
  printf 'geosite.dat.sha256=%s\n' "$_site_sha"
} > "$WORK/geo-manifest.txt"
_mf_sha=$(sha256sum "$WORK/geo-manifest.txt" | awk '{print $1}')
printf '%s  geoip.dat\n%s  geosite.dat\n%s  geo-manifest.txt\n' "$_ip_sha" "$_site_sha" "$_mf_sha" > "$WORK/SHA256SUMS"
ABOX_GEO_MIRROR_STATE_FILE="$WORK/geo-state"
printf '202612100000\n' > "$ABOX_GEO_MIRROR_STATE_FILE"
geo_mirror_manifest_check "$WORK/geo-manifest.txt" "$WORK/SHA256SUMS" \
  && ok geo-manifest-fresh || bad geo-manifest-fresh
[[ "$(cat "$ABOX_GEO_MIRROR_STATE_FILE")" == 202612100000 ]] \
  && ok geo-state-not-advanced-by-check || bad geo-state-not-advanced-by-check
# duplicate signed record for either asset must be refused by the check
printf '%s  geosite.dat\n' "$_ip_sha" >> "$WORK/SHA256SUMS"
geo_mirror_manifest_check "$WORK/geo-manifest.txt" "$WORK/SHA256SUMS" 2>/dev/null \
  && bad geo-duplicate-record-refused || ok geo-duplicate-record-refused
# recording is a separate step, after asset verification
if declare -F geo_mirror_record_accepted_generation >/dev/null; then
  geo_mirror_record_accepted_generation 202612110000 \
    && [[ "$(cat "$ABOX_GEO_MIRROR_STATE_FILE")" == 202612110000 ]] \
    && ok geo-state-recorded-after-accept || bad geo-state-recorded-after-accept
  geo_mirror_record_accepted_generation bogus 2>/dev/null \
    && bad geo-state-record-bogus || ok geo-state-record-bogus
else
  bad geo-state-record-helper-missing
fi

# --- Alpine BusyBox: cert inventory must parse openssl dates via the
#     BusyBox-safe helper, not GNU-only `date -d` on the openssl format ---
if grep -Fq '_epoch=$(date -d "$_end"' "$REPO/src/16-optbatch.sh"; then
  bad busybox-cert-date-gnu-only
else
  ok busybox-cert-date-gnu-only
fi
grep -Fq '_abox_openssl_date_to_epoch "$_end"' "$REPO/src/16-optbatch.sh" \
  && ok busybox-cert-date-helper || bad busybox-cert-date-helper

exit "$FAIL"
