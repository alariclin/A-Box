#!/usr/bin/env bash
set -Eeuo pipefail
command -v file >/dev/null 2>&1 || { echo "::error::The file utility is required for architecture validation."; exit 1; }
# B-C34: RUNNER_TEMP required (never rm -rf /core-mirror).
[[ -n "${RUNNER_TEMP:-}" && "$RUNNER_TEMP" == /* ]] || { echo "::error::RUNNER_TEMP must be set to an absolute path"; exit 1; }
root="$RUNNER_TEMP/core-mirror"
out="$root/new"
existing="$root/existing"
rm -rf -- "$out" "$existing"
mkdir -p "$out" "$existing"

gh release view core-binaries >/dev/null
gh release download core-binaries --pattern SHA256SUMS --dir "$existing"
test -s "$existing/SHA256SUMS"
# Download existing CORE-VERSIONS for the API-failure fallback (previous
# mirror version when the latest release cannot be fetched).
gh release download core-binaries --pattern CORE-VERSIONS --dir "$existing"
test -s "$existing/CORE-VERSIONS"
# D-1-FIX: Verify CORE-VERSIONS against SHA256SUMS before trusting it for fallback.
# Without this, a tampered mirror could inject a malicious prev_tag.
# U56: a mismatch no longer deadlocks re-runs. It means either a previous
# publish was interrupted (new CORE-VERSIONS, old SHA256SUMS) or the mirror
# metadata was tampered with. Either way the existing file is untrusted:
# it must not feed fallback/skip decisions (the guard below refuses an
# API-failure fallback when this metadata is untrusted). Fresh latest tags
# still validate normally,
# so an interrupted publish self-heals on re-run.
EXISTING_UNTRUSTED=0
( cd "$existing" && sha256sum -c --status --ignore-missing <(awk '$2 == "CORE-VERSIONS"' SHA256SUMS) ) || {
  echo "::warning::CORE-VERSIONS hash mismatch against SHA256SUMS; existing mirror metadata will not be trusted for fallback"
  EXISTING_UNTRUSTED=1
}

# Per-core skip list (associative array). A core is skipped only when its
# upstream API request fails; the existing mirror tag is used instead.
declare -A SKIP_CORES=()

validate_release_tag() {
  local file="$1" regex="$2" tag
  jq -e --arg regex "$regex" '
    type == "object"
    and .draft == false
    and .prerelease == false
    and ((.tag_name // "") | type == "string")
    and ((.tag_name // "") | test($regex))
  ' "$file" >/dev/null || return 1
  tag="$(jq -er '.tag_name' "$file")" || return 1
  printf '%s\n' "$tag"
}

if ! gh api repos/XTLS/Xray-core/releases/latest > "$root/xray.json" 2>/dev/null; then
  echo "::warning::Xray latest API request failed; using existing mirror tag"
  SKIP_CORES["Xray"]=1
fi
if ! gh api repos/SagerNet/sing-box/releases/latest > "$root/sing-box.json" 2>/dev/null; then
  echo "::warning::sing-box latest API request failed; using existing mirror tag"
  SKIP_CORES["sing-box"]=1
fi
if ! gh api repos/HyNetworks/hysteria/releases/latest > "$root/hysteria.json" 2>/dev/null; then
  echo "::warning::Hysteria latest API request failed; using existing mirror tag"
  SKIP_CORES["Hysteria"]=1
fi
if ! gh api repos/shadowsocks/shadowsocks-rust/releases/latest > "$root/shadowsocks.json" 2>/dev/null; then
  echo "::warning::Shadowsocks latest API request failed; using existing mirror tag"
  SKIP_CORES["Shadowsocks"]=1
fi

# For skipped cores (upstream API failed), use the existing mirror tag.
# Read a core's tag from existing CORE-VERSIONS for the API-failure /
# invalid-metadata fallback. Trust-gated (U56): refuses when the metadata
# hash check above found it untrusted; requires exactly one matching key
# and a tag matching the core's release regex.
existing_mirror_tag() {
  local key="$1" regex="$2" tag count
  if [[ "${EXISTING_UNTRUSTED:-0}" == 1 ]]; then
    echo "::error::existing mirror metadata is untrusted; refusing to fall back to previous $key tag (repair the mirror manually)" >&2
    return 1
  fi
  count="$(grep -c "^$key=" "$existing/CORE-VERSIONS" || true)"
  [[ "$count" == 1 ]] || { echo "::error::existing mirror tag for $key is missing or ambiguous (matches=$count)" >&2; return 1; }
  tag="$(grep "^$key=" "$existing/CORE-VERSIONS" | cut -d= -f2-)"
  [[ -n "$tag" && "$tag" =~ $regex ]] || { echo "::error::existing mirror tag for $key is invalid: ${tag:-<empty>}" >&2; return 1; }
  printf '%s\n' "$tag"
}

# API-failure fallback reads tags from existing CORE-VERSIONS; refuse when
# the metadata hash check above found it untrusted (fail-closed, U56).
if [[ -n "${SKIP_CORES[Xray]:-}${SKIP_CORES[sing-box]:-}${SKIP_CORES[Hysteria]:-}${SKIP_CORES[Shadowsocks]:-}" && "${EXISTING_UNTRUSTED:-0}" == 1 ]]; then
  echo "::error::existing mirror metadata is untrusted; refusing to fall back to previous tags (repair the mirror manually)"
  exit 1
fi
if [[ -n "${SKIP_CORES[Xray]:-}" ]]; then
  xray_tag="$(existing_mirror_tag Xray '^v[0-9]+\.[0-9]+\.[0-9]+$')" || exit 1
  echo "::notice::Using existing mirror Xray tag: $xray_tag (upstream unavailable)"
elif ! xray_tag="$(validate_release_tag "$root/xray.json" '^v[0-9]+\.[0-9]+\.[0-9]+$')"; then
  echo "::warning::Xray latest release metadata invalid; falling back to existing mirror tag"
  SKIP_CORES["Xray"]=1
  xray_tag="$(existing_mirror_tag Xray '^v[0-9]+\.[0-9]+\.[0-9]+$')" || exit 1
  echo "::notice::Using existing mirror Xray tag: $xray_tag (latest metadata invalid)"
fi
if [[ -n "${SKIP_CORES[sing-box]:-}" ]]; then
  singbox_tag="$(existing_mirror_tag sing-box '^v[0-9]+\.[0-9]+\.[0-9]+$')" || exit 1
  echo "::notice::Using existing mirror sing-box tag: $singbox_tag (upstream unavailable)"
elif ! singbox_tag="$(validate_release_tag "$root/sing-box.json" '^v[0-9]+\.[0-9]+\.[0-9]+$')"; then
  echo "::warning::sing-box latest release metadata invalid; falling back to existing mirror tag"
  SKIP_CORES["sing-box"]=1
  singbox_tag="$(existing_mirror_tag sing-box '^v[0-9]+\.[0-9]+\.[0-9]+$')" || exit 1
  echo "::notice::Using existing mirror sing-box tag: $singbox_tag (latest metadata invalid)"
fi
if [[ -n "${SKIP_CORES[Hysteria]:-}" ]]; then
  hysteria_tag="$(existing_mirror_tag Hysteria '^app/v[0-9]+\.[0-9]+\.[0-9]+$')" || exit 1
  echo "::notice::Using existing mirror Hysteria tag: $hysteria_tag (upstream unavailable)"
elif ! hysteria_tag="$(validate_release_tag "$root/hysteria.json" '^app/v[0-9]+\.[0-9]+\.[0-9]+$')"; then
  echo "::warning::Hysteria latest release metadata invalid; falling back to existing mirror tag"
  SKIP_CORES["Hysteria"]=1
  hysteria_tag="$(existing_mirror_tag Hysteria '^app/v[0-9]+\.[0-9]+\.[0-9]+$')" || exit 1
  echo "::notice::Using existing mirror Hysteria tag: $hysteria_tag (latest metadata invalid)"
fi

if [[ -n "${SKIP_CORES[Shadowsocks]:-}" ]]; then
  shadowsocks_tag="$(existing_mirror_tag Shadowsocks '^v[0-9]+\.[0-9]+\.[0-9]+$')" || exit 1
  echo "::notice::Using existing mirror Shadowsocks tag: $shadowsocks_tag (upstream unavailable)"
elif ! shadowsocks_tag="$(validate_release_tag "$root/shadowsocks.json" '^v[0-9]+\.[0-9]+\.[0-9]+$')"; then
  echo "::warning::Shadowsocks latest release metadata invalid; falling back to existing mirror tag"
  SKIP_CORES["Shadowsocks"]=1
  shadowsocks_tag="$(existing_mirror_tag Shadowsocks '^v[0-9]+\.[0-9]+\.[0-9]+$')" || exit 1
  echo "::notice::Using existing mirror Shadowsocks tag: $shadowsocks_tag (latest metadata invalid)"
fi

# Pinned utilities: cloudflared (Argo) is pinned; the single source of
# truth is the pin in install.sh. wgcf (WARP) tracks the upstream latest
# release (install.sh resolves it at runtime), so the mirror refresh
# resolves it here too and hosts the same version.
[[ -f install.sh ]] || { echo "::error::install.sh not found (run from repo root)"; exit 1; }
CLOUDFLARED_VERSION="$(sed -n "s/^CLOUDFLARED_VERSION='\([0-9.]*\)'$/\1/p" install.sh | head -1)"
[[ "$CLOUDFLARED_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "::error::Cannot parse CLOUDFLARED_VERSION pin from install.sh"; exit 1; }
gh api "repos/cloudflare/cloudflared/releases/tags/$CLOUDFLARED_VERSION" > "$root/cloudflared.json"
jq -e --arg t "$CLOUDFLARED_VERSION" '.draft == false and .prerelease == false and .tag_name == $t' "$root/cloudflared.json" >/dev/null || {
  echo "::error::cloudflared pinned release $CLOUDFLARED_VERSION invalid or not found"; exit 1; }
gh api "repos/ViRb3/wgcf/releases/latest" > "$root/wgcf.json"
jq -e '.draft == false and .prerelease == false and (.tag_name | test("^v[0-9]+\\.[0-9]+\\.[0-9]+$"))' "$root/wgcf.json" >/dev/null || {
  echo "::error::wgcf latest release invalid or not found"; exit 1; }
WGCF_VERSION="$(jq -er '.tag_name | ltrimstr("v")' "$root/wgcf.json")"
[[ "$WGCF_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "::error::Cannot parse wgcf latest version"; exit 1; }

declare -a mirror_names=()
declare -a mirror_paths=()
declare -a mirror_digests=()
declare -a upload_paths=()

# R9C19-N1 / R6C19-01: file(1) text greps alone accept Mach-O
# binaries (a Mach-O arm64 description contains "arm64"). Require
# ELF magic plus the e_machine field, as little-endian hex bytes:
# 3e00 = 62 (x86-64), b700 = 183 (AArch64). Endian-explicit, so
# the host od endianness does not matter.
assert_elf_arch() {
  local path="$1" kind="$2" want magic machine
  if [[ "$kind" == "arm64" ]]; then want="b700"; else want="3e00"; fi
  magic="$(head -c 4 -- "$path" 2>/dev/null | od -An -tx1 | tr -d ' \n')"
  [[ "$magic" == "7f454c46" ]] || { echo "::error::Not an ELF binary: $path"; return 1; }
  machine="$(od -An -tx1 -j 18 -N 2 -- "$path" 2>/dev/null | tr -d ' \n')"
  [[ "$machine" == "$want" ]] || { echo "::error::ELF machine $machine != $want: $path"; return 1; }
}
# B-C05: full paginated asset list for a release id.
fetch_release_assets() { # $1=repo $2=release_id -> stdout JSON array
  gh api "repos/$1/releases/$2/assets?per_page=100" --paginate --slurp \
    | jq '[.[][]]'
}
download_verified_asset() {
  local repo="$1" release_file="$2" upstream_name="$3" mirror_name="$4" kind="$5"
  local tag asset_json url digest expected actual path bin member version_output arch_kind file_description expected_version libc_kind
  tag="$(jq -er '.tag_name' "$release_file")"
  local rel_id assets_json
  rel_id="$(jq -er '.id | select(type == "number")' "$release_file")"
  assets_json="$(fetch_release_assets "$repo" "$rel_id")"
  asset_json="$(jq -cer --arg name "$upstream_name" '
    [.[] | select(.name == $name)]
    | if length == 1 then .[0] else empty end
  ' <<< "$assets_json")"
  url="$(jq -er '.browser_download_url | select(type == "string" and length > 0)' <<< "$asset_json")"
  digest="$(jq -er '.digest | select(type == "string")' <<< "$asset_json")"
  # GitHub may return the tag slash percent-encoded (app%2Fv... for
  # Hysteria) or raw (app/v...). Accept exactly those two full-equality
  # forms; anything else (wrong host/repo/tag/asset, prefix, extra
  # segments) still fails. No substring/prefix matching.
  url_slash_decoded="${url//%2F//}"
  url_slash_decoded="${url_slash_decoded//%2f//}"
  if [[ "$url" != "https://github.com/$repo/releases/download/$tag/$upstream_name" && "$url_slash_decoded" != "https://github.com/$repo/releases/download/$tag/$upstream_name" ]]; then
    echo "::error::Unexpected official asset URL for $repo:$tag/$upstream_name"
    return 1
  fi
  [[ "$digest" =~ ^sha256:[A-Fa-f0-9]{64}$ ]] || {
    echo "::error::Official asset lacks a valid SHA-256 digest: $repo:$tag/$upstream_name"
    return 1
  }
  expected="${digest#sha256:}"
  path="$out/$mirror_name"
  if [[ "$upstream_name" == *arm64* || "$mirror_name" == *arm64* || "$upstream_name" == *aarch64* || "$mirror_name" == *aarch64* ]]; then arch_kind="arm64"; else arch_kind="amd64"; fi
  if [[ "$mirror_name" == *-musl.tar.gz || "$mirror_name" == *-musl.tar.xz ]]; then libc_kind="musl"; else libc_kind="glibc"; fi
  curl -fL --proto '=https' --proto-redir '=https' --retry 3 --retry-all-errors --connect-timeout 15 --max-time 300 --max-filesize 536870912 "$url" -o "$path"
  actual="$(sha256sum "$path" | awk '{print $1}')"
  [[ "${actual,,}" == "${expected,,}" ]] || {
    echo "::error::SHA-256 mismatch for $repo:$tag/$upstream_name"
    return 1
  }

  case "$kind" in
    xray)
      unzip -tq "$path" >/dev/null
      member="$(unzip -Z1 "$path" | awk '$0 == "xray" {print; n++} END {if (n != 1) exit 1}')"
      bin="$root/xray-check"
      unzip -p "$path" "$member" > "$bin"
      chmod 700 "$bin"
      file_description="$(file -b "$bin")"
      assert_elf_arch "$bin" "$arch_kind" || return 1
      if [[ "$arch_kind" == "arm64" ]]; then
        grep -Eqi 'ARM aarch64|ARM64' <<< "$file_description" || {
          echo "::error::Xray archive does not contain an AArch64 binary: $mirror_name"
          return 1
        }
      else
        grep -Eqi 'x86-64' <<< "$file_description" || {
          echo "::error::Xray archive does not contain an x86-64 binary: $mirror_name"
          return 1
        }
        version_output="$("$bin" version 2>&1)" || {
          echo "::error::Xray binary failed its version probe: $mirror_name"
          return 1
        }
        version_line="$(grep -m1 -E '^Xray ' <<< "$version_output" || true)"
        # F-05 fix: parse the version field exactly; substring matching
        # would accept e.g. "26.7.280" for expected "26.7.28".
        if [[ "$version_line" =~ ^Xray\ ([0-9]+\.[0-9]+\.[0-9]+)([[:space:]]|$) ]]; then
          [[ "${BASH_REMATCH[1]}" == "${tag#v}" ]] || {
            echo "::error::Xray binary version does not match $tag (got ${BASH_REMATCH[1]})"
            return 1
          }
        else
          echo "::error::Could not parse Xray version from probe output"
          return 1
        fi
      fi
      ;;
    sing-box)
      tar -tzf "$path" >/dev/null
      member="$(tar -tzf "$path" | awk '/(^|\/)sing-box$/ {print; n++} END {if (n != 1) exit 1}')"
      bin="$root/sing-box-check"
      tar -xOzf "$path" -- "$member" > "$bin"
      chmod 700 "$bin"
      file_description="$(file -b "$bin")"
      assert_elf_arch "$bin" "$arch_kind" || return 1
      if [[ "$arch_kind" == "arm64" ]]; then
        grep -Eqi 'ARM aarch64|ARM64' <<< "$file_description" || {
          echo "::error::sing-box archive does not contain an AArch64 binary: $mirror_name"
          return 1
        }
      else
        grep -Eqi 'x86-64' <<< "$file_description" || {
          echo "::error::sing-box archive does not contain an x86-64 binary: $mirror_name"
          return 1
        }
        if [[ "$libc_kind" == "glibc" ]]; then
          version_output="$("$bin" version 2>&1)" || {
            echo "::error::sing-box binary failed its version probe: $mirror_name"
            return 1
          }
          expected_version="${tag#v}"
          version_line="$(grep -m1 -E '^sing-box version ' <<< "$version_output" || true)"
          # F-05 fix: exact version-field parse, not substring matching.
          if [[ "$version_line" =~ ^sing-box\ version\ ([0-9]+\.[0-9]+\.[0-9]+)([[:space:]]|$) ]]; then
            [[ "${BASH_REMATCH[1]}" == "$expected_version" ]] || {
              echo "::error::sing-box binary version does not match $tag (got ${BASH_REMATCH[1]})"
              return 1
            }
          else
            echo "::error::Could not parse sing-box version from probe output"
            return 1
          fi
        fi
      fi
      ;;
    hysteria)
      chmod 700 "$path"
      file_description="$(file -b "$path")"
      assert_elf_arch "$path" "$arch_kind" || return 1
      if [[ "$arch_kind" == "arm64" ]]; then
        grep -Eqi 'ARM aarch64|ARM64' <<< "$file_description" || {
          echo "::error::Hysteria asset is not an AArch64 binary: $mirror_name"
          return 1
        }
      else
        grep -Eqi 'x86-64' <<< "$file_description" || {
          echo "::error::Hysteria asset is not an x86-64 binary: $mirror_name"
          return 1
        }
        version_output="$("$path" version 2>&1)" || {
          echo "::error::Hysteria binary failed its version probe: $mirror_name"
          return 1
        }
        expected_version="${tag#app/}"
        # F-05 fix: exact version-field parse, not substring matching.
        # Hysteria prints "Version:<TAB>v2.13.0" (tab, not space); accept
        # any whitespace after the label and compare the normalized
        # "v<digits>" token exactly.
        if [[ "$version_output" =~ Version:[[:space:]]+v?([0-9]+\.[0-9]+\.[0-9]+)([[:space:]]|$) ]]; then
          [[ "v${BASH_REMATCH[1]}" == "$expected_version" ]] || {
            echo "::error::Hysteria binary version does not match $tag (got v${BASH_REMATCH[1]})"
            return 1
          }
        else
          echo "::error::Could not parse Hysteria version from probe output"
          return 1
        fi
      fi
      ;;
    shadowsocks)
      tar -tJf "$path" >/dev/null
      member="$(tar -tJf "$path" | awk '$0 == "ssserver" {print; n++} END {if (n != 1) exit 1}')"
      bin="$root/ssserver-check"
      tar -xOJf "$path" -- "$member" > "$bin"
      chmod 700 "$bin"
      file_description="$(file -b "$bin")"
      assert_elf_arch "$bin" "$arch_kind" || return 1
      if [[ "$arch_kind" == "arm64" ]]; then
        grep -Eqi 'ARM aarch64|ARM64' <<< "$file_description" || {
          echo "::error::Shadowsocks archive does not contain an AArch64 binary: $mirror_name"
          return 1
        }
      else
        grep -Eqi 'x86-64' <<< "$file_description" || {
          echo "::error::Shadowsocks archive does not contain an x86-64 binary: $mirror_name"
          return 1
        }
        if [[ "$libc_kind" == "glibc" ]]; then
          version_output="$("$bin" --version 2>&1)" || {
            echo "::error::Shadowsocks binary failed its version probe: $mirror_name"
            return 1
          }
          if [[ "$version_output" =~ ^shadowsocks\ ([0-9]+\.[0-9]+\.[0-9]+)([[:space:]]|$) ]]; then
            [[ "${BASH_REMATCH[1]}" == "${tag#v}" ]] || {
              echo "::error::Shadowsocks binary version does not match $tag (got ${BASH_REMATCH[1]})"
              return 1
            }
          else
            echo "::error::Could not parse Shadowsocks version from probe output"
            return 1
          fi
        fi
      fi
      ;;
    cloudflared)
      chmod 700 "$path"
      file_description="$(file -b "$path")"
      assert_elf_arch "$path" "$arch_kind" || return 1
      if [[ "$arch_kind" == "arm64" ]]; then
        grep -Eqi 'ARM aarch64|ARM64' <<< "$file_description" || {
          echo "::error::cloudflared asset is not an AArch64 binary: $mirror_name"
          return 1
        }
      else
        grep -Eqi 'x86-64' <<< "$file_description" || {
          echo "::error::cloudflared asset is not an x86-64 binary: $mirror_name"
          return 1
        }
        version_output="$("$path" --version 2>&1)" || {
          echo "::error::cloudflared binary failed its version probe: $mirror_name"
          return 1
        }
        if [[ "$version_output" =~ cloudflared\ version\ ([0-9]+\.[0-9]+\.[0-9]+)([[:space:]]|$) ]]; then
          [[ "${BASH_REMATCH[1]}" == "$tag" ]] || {
            echo "::error::cloudflared binary version does not match $tag (got ${BASH_REMATCH[1]})"
            return 1
          }
        else
          echo "::error::Could not parse cloudflared version from probe output"
          return 1
        fi
      fi
      ;;
    wgcf)
      # wgcf has no reliable version probe; the upstream-attested GitHub
      # digest above (exact tag + asset name) is the verification anchor,
      # plus the ELF architecture check here.
      file_description="$(file -b "$path")"
      assert_elf_arch "$path" "$arch_kind" || return 1
      if [[ "$arch_kind" == "arm64" ]]; then
        grep -Eqi 'ARM aarch64|ARM64' <<< "$file_description" || {
          echo "::error::wgcf asset is not an AArch64 binary: $mirror_name"
          return 1
        }
      else
        grep -Eqi 'x86-64' <<< "$file_description" || {
          echo "::error::wgcf asset is not an x86-64 binary: $mirror_name"
          return 1
        }
      fi
      ;;
    *) echo "::error::Unknown asset validation type: $kind"; return 1 ;;
  esac
  mirror_names+=("$mirror_name")
  mirror_paths+=("$path")
  mirror_digests+=("$actual")
  echo "Verified $repo:$tag/$upstream_name -> $mirror_name"
}

xray_amd64_name="Xray-$xray_tag-linux-64.zip"
xray_arm64_name="Xray-$xray_tag-linux-arm64-v8a.zip"
singbox_version="${singbox_tag#v}"
# B-13: constructed names for skipped cores must exist in the manifest (fail-closed).
# Only skipped cores are checked: their names are built from the
# existing mirror tag, so they must already be in the manifest. A
# non-skipped core's names carry the NEW upstream tag by definition
# and only enter the manifest through this run's downloads — checking
# them against the old manifest would fail every legitimate update.
declare -a _b13_names=()
if [[ -n "${SKIP_CORES[Xray]:-}" ]]; then
  _b13_names+=("$xray_amd64_name" "$xray_arm64_name")
fi
if [[ -n "${SKIP_CORES[sing-box]:-}" ]]; then
  _b13_names+=("sing-box-$singbox_version-linux-amd64-glibc.tar.gz" "sing-box-$singbox_version-linux-amd64-musl.tar.gz" \
    "sing-box-$singbox_version-linux-arm64-glibc.tar.gz" "sing-box-$singbox_version-linux-arm64-musl.tar.gz")
fi
if [[ -n "${SKIP_CORES[Hysteria]:-}" ]]; then
  _b13_names+=("hysteria-$(tr '/' '-' <<< "$hysteria_tag" | tr -d '\n')-linux-amd64" \
    "hysteria-$(tr '/' '-' <<< "$hysteria_tag" | tr -d '\n')-linux-arm64")
fi
if [[ -n "${SKIP_CORES[Shadowsocks]:-}" ]]; then
  _b13_names+=("shadowsocks-$shadowsocks_tag.x86_64-unknown-linux-gnu.tar.xz" \
    "shadowsocks-$shadowsocks_tag.x86_64-unknown-linux-musl.tar.xz" \
    "shadowsocks-$shadowsocks_tag.aarch64-unknown-linux-gnu.tar.xz" \
    "shadowsocks-$shadowsocks_tag.aarch64-unknown-linux-musl.tar.xz")
fi
if (( ${#_b13_names[@]} > 0 )); then
  for _b13_name in "${_b13_names[@]}"; do
    grep -qF "  $_b13_name" "$existing/SHA256SUMS" || {
      echo "::error::B-13: constructed asset name not in SHA256SUMS manifest: $_b13_name"
      exit 1
    }
  done
fi
unset _b13_name _b13_names
hysteria_leaf="$(tr '/' '-' <<< "$hysteria_tag" | tr -d '\n')"

# Skip downloads for skipped cores (assets already in mirror).
if [[ -z "${SKIP_CORES[Xray]:-}" ]]; then
  download_verified_asset XTLS/Xray-core "$root/xray.json" Xray-linux-64.zip "$xray_amd64_name" xray
  download_verified_asset XTLS/Xray-core "$root/xray.json" Xray-linux-arm64-v8a.zip "$xray_arm64_name" xray
else
  echo "::notice::Skipping Xray downloads (using existing mirror version)"
fi

if [[ -z "${SKIP_CORES[sing-box]:-}" ]]; then
  download_verified_asset SagerNet/sing-box "$root/sing-box.json" "sing-box-$singbox_version-linux-amd64-glibc.tar.gz" "sing-box-$singbox_version-linux-amd64-glibc.tar.gz" sing-box
  download_verified_asset SagerNet/sing-box "$root/sing-box.json" "sing-box-$singbox_version-linux-amd64-musl.tar.gz" "sing-box-$singbox_version-linux-amd64-musl.tar.gz" sing-box
  download_verified_asset SagerNet/sing-box "$root/sing-box.json" "sing-box-$singbox_version-linux-arm64-glibc.tar.gz" "sing-box-$singbox_version-linux-arm64-glibc.tar.gz" sing-box
  download_verified_asset SagerNet/sing-box "$root/sing-box.json" "sing-box-$singbox_version-linux-arm64-musl.tar.gz" "sing-box-$singbox_version-linux-arm64-musl.tar.gz" sing-box
else
  echo "::notice::Skipping sing-box downloads (using existing mirror version)"
fi

if [[ -z "${SKIP_CORES[Hysteria]:-}" ]]; then
  download_verified_asset HyNetworks/hysteria "$root/hysteria.json" hysteria-linux-amd64 "hysteria-$hysteria_leaf-linux-amd64" hysteria
  download_verified_asset HyNetworks/hysteria "$root/hysteria.json" hysteria-linux-arm64 "hysteria-$hysteria_leaf-linux-arm64" hysteria
else
  echo "::notice::Skipping Hysteria downloads (using existing mirror version)"
fi

if [[ -z "${SKIP_CORES[Shadowsocks]:-}" ]]; then
  download_verified_asset shadowsocks/shadowsocks-rust "$root/shadowsocks.json" "shadowsocks-$shadowsocks_tag.x86_64-unknown-linux-gnu.tar.xz" "shadowsocks-$shadowsocks_tag.x86_64-unknown-linux-gnu.tar.xz" shadowsocks
  download_verified_asset shadowsocks/shadowsocks-rust "$root/shadowsocks.json" "shadowsocks-$shadowsocks_tag.x86_64-unknown-linux-musl.tar.xz" "shadowsocks-$shadowsocks_tag.x86_64-unknown-linux-musl.tar.xz" shadowsocks
  download_verified_asset shadowsocks/shadowsocks-rust "$root/shadowsocks.json" "shadowsocks-$shadowsocks_tag.aarch64-unknown-linux-gnu.tar.xz" "shadowsocks-$shadowsocks_tag.aarch64-unknown-linux-gnu.tar.xz" shadowsocks
  download_verified_asset shadowsocks/shadowsocks-rust "$root/shadowsocks.json" "shadowsocks-$shadowsocks_tag.aarch64-unknown-linux-musl.tar.xz" "shadowsocks-$shadowsocks_tag.aarch64-unknown-linux-musl.tar.xz" shadowsocks
else
  echo "::notice::Skipping Shadowsocks downloads (using existing mirror version)"
fi

# Pinned utilities: cloudflared is always fetched at the install.sh pin;
# wgcf is always fetched at the resolved latest release (no skip),
# no skip). Already-mirrored identical bytes are not re-uploaded (the
# immutability merge below handles that).
download_verified_asset cloudflare/cloudflared "$root/cloudflared.json" cloudflared-linux-amd64 "cloudflared-$CLOUDFLARED_VERSION-linux-amd64" cloudflared
download_verified_asset cloudflare/cloudflared "$root/cloudflared.json" cloudflared-linux-arm64 "cloudflared-$CLOUDFLARED_VERSION-linux-arm64" cloudflared
download_verified_asset ViRb3/wgcf "$root/wgcf.json" "wgcf_${WGCF_VERSION}_linux_amd64" "wgcf_${WGCF_VERSION}_linux_amd64" wgcf
download_verified_asset ViRb3/wgcf "$root/wgcf.json" "wgcf_${WGCF_VERSION}_linux_arm64" "wgcf_${WGCF_VERSION}_linux_arm64" wgcf

cat > "$out/CORE-VERSIONS" <<EOF
schema=1
updated_at_utc=$(date -u +'%Y-%m-%dT%H:%M:%SZ')
Xray=$xray_tag
Xray-amd64=$xray_amd64_name
Xray-arm64=$xray_arm64_name
sing-box=$singbox_tag
sing-box-amd64-glibc=sing-box-$singbox_version-linux-amd64-glibc.tar.gz
sing-box-amd64-musl=sing-box-$singbox_version-linux-amd64-musl.tar.gz
sing-box-arm64-glibc=sing-box-$singbox_version-linux-arm64-glibc.tar.gz
sing-box-arm64-musl=sing-box-$singbox_version-linux-arm64-musl.tar.gz
Hysteria=$hysteria_tag
Hysteria-amd64=hysteria-$hysteria_leaf-linux-amd64
Hysteria-arm64=hysteria-$hysteria_leaf-linux-arm64
Shadowsocks=$shadowsocks_tag
Shadowsocks-x86_64-gnu=shadowsocks-$shadowsocks_tag.x86_64-unknown-linux-gnu.tar.xz
Shadowsocks-x86_64-musl=shadowsocks-$shadowsocks_tag.x86_64-unknown-linux-musl.tar.xz
Shadowsocks-aarch64-gnu=shadowsocks-$shadowsocks_tag.aarch64-unknown-linux-gnu.tar.xz
Shadowsocks-aarch64-musl=shadowsocks-$shadowsocks_tag.aarch64-unknown-linux-musl.tar.xz
cloudflared=$CLOUDFLARED_VERSION
cloudflared-amd64=cloudflared-$CLOUDFLARED_VERSION-linux-amd64
cloudflared-arm64=cloudflared-$CLOUDFLARED_VERSION-linux-arm64
wgcf=$WGCF_VERSION
wgcf-amd64=wgcf_${WGCF_VERSION}_linux_amd64
wgcf-arm64=wgcf_${WGCF_VERSION}_linux_arm64
EOF

# C2 (Q6): locally trimmed manifest. The new manifest lists only
# current-version assets, retained assets that were not superseded, and
# the new CORE-VERSIONS -- never the full merged history. An old row is
# dropped only when it is a known versioned asset whose version differs
# from the new CORE-VERSIONS version for the same core, the new
# CORE-VERSIONS gives a replacement file for the same core+slot, and
# that replacement was downloaded and verified in this run
# (mirror_names). Unknown rows are always kept. The filename grammar
# must stay in sync with scripts/prune-core-mirror.sh (authoritative
# for deletion) and scripts/verify-publish-gate.sh (R14).
manifest_row_superseded() {
  local name="$1" core='' slot='' ver='' new_ver='' repl='' _m
  if [[ "$name" =~ ^Xray-(v[0-9]+\.[0-9]+\.[0-9]+)-linux-(64|arm64-v8a)\.zip$ ]]; then
    core='Xray'; ver="${BASH_REMATCH[1]}"
    [[ "${BASH_REMATCH[2]}" == '64' ]] && slot='amd64' || slot='arm64'
    repl="$(awk -F= -v k="Xray-$slot" '$1 == k {sub(/^[^=]*=/, ""); print; exit}' "$out/CORE-VERSIONS")"
  elif [[ "$name" =~ ^sing-box-([0-9]+\.[0-9]+\.[0-9]+)-linux-(amd64|arm64)-(glibc|musl)\.tar\.gz$ ]]; then
    core='sing-box'; ver="v${BASH_REMATCH[1]}"; slot="${BASH_REMATCH[2]}-${BASH_REMATCH[3]}"
    repl="$(awk -F= -v k="sing-box-$slot" '$1 == k {sub(/^[^=]*=/, ""); print; exit}' "$out/CORE-VERSIONS")"
  elif [[ "$name" =~ ^hysteria-app-(v[0-9]+\.[0-9]+\.[0-9]+)-linux-(amd64|arm64)$ ]]; then
    core='Hysteria'; ver="app/${BASH_REMATCH[1]}"; slot="${BASH_REMATCH[2]}"
    repl="$(awk -F= -v k="Hysteria-$slot" '$1 == k {sub(/^[^=]*=/, ""); print; exit}' "$out/CORE-VERSIONS")"
  elif [[ "$name" =~ ^shadowsocks-(v[0-9]+\.[0-9]+\.[0-9]+)\.(x86_64|aarch64)-unknown-linux-(gnu|musl)\.tar\.xz$ ]]; then
    core='Shadowsocks'; ver="${BASH_REMATCH[1]}"; slot="${BASH_REMATCH[2]}-${BASH_REMATCH[3]}"
    repl="$(awk -F= -v k="Shadowsocks-$slot" '$1 == k {sub(/^[^=]*=/, ""); print; exit}' "$out/CORE-VERSIONS")"
  elif [[ "$name" =~ ^cloudflared-([0-9]+\.[0-9]+\.[0-9]+)-linux-(amd64|arm64)$ ]]; then
    core='cloudflared'; ver="${BASH_REMATCH[1]}"; slot="${BASH_REMATCH[2]}"
    repl="$(awk -F= -v k="cloudflared-$slot" '$1 == k {sub(/^[^=]*=/, ""); print; exit}' "$out/CORE-VERSIONS")"
  elif [[ "$name" =~ ^wgcf_([0-9]+\.[0-9]+\.[0-9]+)_linux_(amd64|arm64)$ ]]; then
    core='wgcf'; ver="${BASH_REMATCH[1]}"; slot="${BASH_REMATCH[2]}"
    repl="$(awk -F= -v k="wgcf-$slot" '$1 == k {sub(/^[^=]*=/, ""); print; exit}' "$out/CORE-VERSIONS")"
  else
    return 1
  fi
  new_ver="$(awk -F= -v k="$core" '$1 == k {sub(/^[^=]*=/, ""); print; exit}' "$out/CORE-VERSIONS")"
  [[ -n "$new_ver" && "$ver" != "$new_ver" ]] || return 1
  [[ -n "$repl" ]] || return 1
  for _m in "${mirror_names[@]}"; do
    [[ "$_m" == "$repl" ]] && return 0
  done
  return 1
}


# Validate the previous manifest against GitHub's per-asset digest metadata.
# The new manifest is built trimmed below (superseded rows dropped);
# versioned filenames are immutable, never overwritten with other bytes.
release_json="$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/core-binaries")"
release_assets="$(fetch_release_assets "$GITHUB_REPOSITORY" "$(jq -er '.id' <<< "$release_json")")"
awk 'NF { if (NF != 2 || $1 !~ /^[A-Fa-f0-9]{64}$/ || $2 !~ /^[A-Za-z0-9._-]+$/ || seen[$2]++) exit 1 }' "$existing/SHA256SUMS"
while read -r old_sum old_name extra || [[ -n "${old_sum:-}" ]]; do
  [[ -n "${old_sum:-}" ]] || continue
  # F03: CORE-VERSIONS is a mutable pointer (regenerated every run
  # with a new updated_at_utc). After an interrupted publish its
  # digest legitimately differs; requiring a match would deadlock
  # every re-run. Skip it here (the rebuild below replaces its
  # line anyway); immutable versioned assets stay strictly checked.
  [[ "$old_name" == "CORE-VERSIONS" ]] && continue
  [[ -z "${extra:-}" ]] || { echo "::error::Malformed existing SHA256SUMS line"; exit 1; }
  actual_digest="$(jq -er --arg name "$old_name" '
    [.[] | select(.name == $name)]
    | if length == 1 then .[0].digest // empty else empty end
  ' <<< "$release_assets")"
  [[ "${actual_digest,,}" == "sha256:${old_sum,,}" ]] || {
    echo "::error::Existing manifest digest does not match GitHub asset metadata: $old_name"
    exit 1
  }
done < "$existing/SHA256SUMS"

# C2 (Q6): build the new manifest TRIMMED -- keep every old row except
# superseded versioned assets (manifest_row_superseded) and the old
# CORE-VERSIONS pointer row (replaced below with the new digest).
: > "$out/SHA256SUMS"
while read -r old_sum old_name extra || [[ -n "${old_sum:-}" ]]; do
  [[ -n "${old_sum:-}" ]] || continue
  [[ -z "${extra:-}" ]] || { echo "::error::Malformed existing SHA256SUMS line"; exit 1; }
  [[ "$old_name" == "CORE-VERSIONS" ]] && continue
  if manifest_row_superseded "$old_name"; then
    echo "::notice::Dropping superseded manifest record: $old_name"
    continue
  fi
  printf '%s  %s\n' "$old_sum" "$old_name" >> "$out/SHA256SUMS"
done < "$existing/SHA256SUMS"

release_asset_digest() {
  jq -r --arg name "$1" '
    [.[] | select(.name == $name)]
    | if length == 1 then .[0].digest // "" else "" end
  ' <<< "$release_assets"
}

for i in "${!mirror_names[@]}"; do
  name="${mirror_names[$i]}"
  digest="${mirror_digests[$i]}"
  prior_digest="$(release_asset_digest "$name")"
  if [[ -n "$prior_digest" ]]; then
    _pd="${prior_digest#sha256:}"; [[ "${_pd,,}" == "${digest,,}" ]] || {
      echo "::error::Refusing to overwrite an immutable versioned asset with different bytes: $name"
      exit 1
    }
  else
    upload_paths+=("${mirror_paths[$i]}")
  fi

  manifest_sum="$(awk -v name="$name" '$2 == name {print $1}' "$out/SHA256SUMS")"
  if [[ -n "$manifest_sum" ]]; then
    [[ "${manifest_sum,,}" == "${digest,,}" ]] || {
      echo "::error::Existing manifest entry conflicts with verified asset: $name"
      exit 1
    }
  else
    printf '%s  %s\n' "$digest" "$name" >> "$out/SHA256SUMS"
  fi
done

# B-C34: script-level monotonicity (direct publish path).
if [[ "${EXISTING_UNTRUSTED:-0}" != 1 ]]; then
  for _k in Xray sing-box Hysteria Shadowsocks cloudflared wgcf; do
    _old="$(awk -F= -v k="$_k" '$1 == k {print $2; exit}' "$existing/CORE-VERSIONS")"
    _new="$(awk -F= -v k="$_k" '$1 == k {print $2; exit}' "$out/CORE-VERSIONS")"
    python3 - "$_old" "$_new" <<'PYEOF' || { echo "::error::downgrade refused: $_k $_old -> $_new"; exit 1; }
import re, sys
def v(s):
    s = s.removeprefix("app/").removeprefix("v")
    return tuple(int(x) for x in s.split(".")) if re.fullmatch(r"\d+\.\d+\.\d+", s) else None
old, new = v(sys.argv[1]), v(sys.argv[2])
sys.exit(0 if old is None or (new is not None and new >= old) else 1)
PYEOF
  done
fi
versions_digest="$(sha256sum "$out/CORE-VERSIONS" | awk '{print $1}')"
printf '%s  CORE-VERSIONS\n' "$versions_digest" >> "$out/SHA256SUMS"
sort -k2,2 "$out/SHA256SUMS" -o "$out/SHA256SUMS"
# R15C19-01: the publish job rejects malformed manifests; catch
# them here (both dry-run and publish) instead of deadlocking
# the refresh after the merge.
awk 'NF==0 || /\r$/ || NF != 2 || $1 !~ /^[A-Fa-f0-9]{64}$/ || $2 !~ /^[A-Za-z0-9._-]+$/ || seen[$2]++ { exit 1 }' "$out/SHA256SUMS" || {
  echo "::error::Generated SHA256SUMS fails the publish-side format check"
  exit 1
}

# F-01 fix: the full SHA256SUMS above lists historical assets that are NOT
# present in out/. Generate a separate incoming manifest listing ONLY the
# files actually present in out/ (new binaries + CORE-VERSIONS), so the
# publish job can verify exactly the artifact contents.
: > "$out/SHA256SUMS.incoming"
for name in "${mirror_names[@]}" CORE-VERSIONS; do
  incoming_sum="$(awk -v name="$name" '$2 == name {print $1}' "$out/SHA256SUMS")"
  [[ -n "$incoming_sum" ]] || {
    echo "::error::Missing manifest entry for incoming file: $name"
    exit 1
  }
  printf '%s  %s\n' "$incoming_sum" "$name" >> "$out/SHA256SUMS.incoming"
done
sort -k2,2 "$out/SHA256SUMS.incoming" -o "$out/SHA256SUMS.incoming"

# A manual dispatch defaults to dry-run. All upstream downloads, digests,
# binary probes, existing asset digests and the merged manifest are validated
# before any Release mutation.
if [[ "${CORE_MIRROR_DRY_RUN:-0}" == '1' ]]; then
  echo "Dry-run complete; no Release assets were changed."
  printf 'Verified tags: Xray=%s sing-box=%s Hysteria=%s Shadowsocks=%s cloudflared=%s wgcf=%s\n' "$xray_tag" "$singbox_tag" "$hysteria_tag" "$shadowsocks_tag" "$CLOUDFLARED_VERSION" "$WGCF_VERSION"
  if (( ${#upload_paths[@]} )); then
    printf 'Would upload new versioned asset: %s\n' "${upload_paths[@]}"
  else
    echo "No new versioned binary assets need uploading."
  fi
  echo "Would update CORE-VERSIONS and publish SHA256SUMS last."
  echo "Prune plan for the publish (superseded assets deleted after publish + verification):"
  bash scripts/prune-core-mirror.sh --repo "$GITHUB_REPOSITORY" --tag core-binaries \
    --core-versions "$out/CORE-VERSIONS" --new-manifest "$out/SHA256SUMS" \
    --old-manifest "$existing/SHA256SUMS" --dry-run || \
    echo "::warning::Could not compute the prune plan in dry-run; the post-publish prune will report it."
  exit 0
fi

# F05: direct publish cannot sign (no private key here). If the
# Release still carries .sig assets, uploading new unsigned
# manifests would leave stale signatures mismatching the new
# manifests. Refuse; use the signed workflow publish path.
if jq -e '[.[] | select(.name == "CORE-VERSIONS.sig" or .name == "SHA256SUMS.sig")] | length > 0' <<< "$release_assets" >/dev/null; then
  echo "::error::Release still carries manifest signatures; direct publish would leave stale .sig files. Use the signed workflow publish path."
  exit 1
fi
for path in "${upload_paths[@]}"; do
  gh release upload core-binaries "$path"
done
# Re-fetch remote list and confirm every needed asset digest before
# switching metadata pointers.
release_json="$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/core-binaries")" || {
  echo "::error::could not re-fetch release assets before metadata publish"; exit 1; }
release_assets="$(fetch_release_assets "$GITHUB_REPOSITORY" "$(jq -er '.id' <<< "$release_json")")"
for i in "${!mirror_names[@]}"; do
  _rd="$(release_asset_digest "${mirror_names[$i]}")"
  _rd="${_rd#sha256:}"; [[ "${_rd,,}" == "${mirror_digests[$i],,}" ]] || {
    echo "::error::remote asset digest mismatch before metadata publish: ${mirror_names[$i]}"; exit 1; }
done
# Publish metadata first and the manifest last. Until the new manifest is
# visible, clients reject the new metadata and continue to fail closed.
# U56: if either metadata upload fails, roll the pair back to the previous
# files so the release never sits in new-metadata/old-manifest state; the
# next run then re-enters the repair path instead of deadlocking.
if ! gh release upload core-binaries "$out/CORE-VERSIONS" --clobber ||
   ! gh release upload core-binaries "$out/SHA256SUMS" --clobber; then
  echo "::error::metadata publish failed; rolling back to previous CORE-VERSIONS/SHA256SUMS"
  _rb=0
  gh release upload core-binaries "$existing/CORE-VERSIONS" --clobber || _rb=1
  gh release upload core-binaries "$existing/SHA256SUMS" --clobber || _rb=1
  if (( _rb == 0 )); then
    _rb_dir="$(mktemp -d)"
    if gh release download core-binaries --pattern CORE-VERSIONS --pattern SHA256SUMS --dir "$_rb_dir" 2>/dev/null \
       && cmp -s "$_rb_dir/CORE-VERSIONS" "$existing/CORE-VERSIONS" \
       && cmp -s "$_rb_dir/SHA256SUMS" "$existing/SHA256SUMS"; then
      echo "::error::rollback verified; previous metadata restored"
    else
      echo "::error::ROLLBACK FAILED to restore previous metadata (readback mismatch)"
    fi
    rm -rf -- "$_rb_dir"
  else
    echo "::error::ROLLBACK FAILED: re-upload of previous metadata failed"
  fi
  exit 1
fi
# U56: re-verify the published pair; a mismatch here is loud, and the next
# run recovers through the repair path above instead of deadlocking.
verify_dir="$(mktemp -d)"
trap 'rm -rf -- "$verify_dir"' EXIT
gh release download core-binaries --pattern CORE-VERSIONS --pattern SHA256SUMS --dir "$verify_dir"
if ! cmp -s "$verify_dir/CORE-VERSIONS" "$out/CORE-VERSIONS" \
  || ! cmp -s "$verify_dir/SHA256SUMS" "$out/SHA256SUMS"; then
  echo "::error::post-publish verification failed: published metadata differs from this run's files"
  exit 1
fi
( cd "$verify_dir" && sha256sum -c --status --ignore-missing <(awk '$2 == "CORE-VERSIONS"' SHA256SUMS) ) || {
  echo "::error::post-publish verification failed: published CORE-VERSIONS does not match published SHA256SUMS"
  exit 1
}
rm -rf -- "$verify_dir"; trap - EXIT

# C2 (Q6): prune superseded old-version assets AFTER the new metadata
# pair is published and verified. A prune failure does NOT roll the
# manifest back: the new version stays current; re-run to finish cleanup.
if ! bash scripts/prune-core-mirror.sh --repo "$GITHUB_REPOSITORY" --tag core-binaries \
    --core-versions "$out/CORE-VERSIONS" --new-manifest "$out/SHA256SUMS" \
    --old-manifest "$existing/SHA256SUMS" \
    --expected-core-versions-digest "$versions_digest"; then
  echo "::error::New mirror version published, but cleanup of superseded assets is incomplete; re-run to finish pruning."
  exit 1
fi

echo "Published latest official stable mirror versions:"
printf '  Xray: %s\n  sing-box: %s\n  Hysteria: %s\n  Shadowsocks: %s\n  cloudflared: %s\n  wgcf: %s\n' "$xray_tag" "$singbox_tag" "$hysteria_tag" "$shadowsocks_tag" "$CLOUDFLARED_VERSION" "$WGCF_VERSION"
echo "Superseded old-version assets pruned after the new metadata was verified; no historical rollback assets are retained."

