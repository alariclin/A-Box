//! A-Box (Rust): proxy deployment and management binary -- the
//! production successor of the Bash install.sh, with the same
//! menus, state layout (/etc/ddr), CLI aliases and six languages.
//!
//! Safety gates (both must be opened explicitly, neither opens
//! by environment alone):
//! - Writing to the live host root (`--root /`, the default)
//!   requires ABOX_RS_ALLOW_PROD_APPLY=1; `--root DIR` targets a
//!   staging/test root instead and needs no approval.
//! - Host actions (service control, firewall, downloads) run
//!   for real only with `--live` AND ABOX_RS_ALLOW_LIVE=1;
//!   otherwise the exact would-run argv is recorded/reported.
//!
//! CLI contract replicated from Bash fusion_cli (15-fusion):
//!   deploy|policy|upgrade --manifest FILE --plan|--apply [--json]
//!   emit {"ok":bool,"exit_code":n,"action":"plan","detail":"..."}
//!   exit 0 ok / 2 argv-or-manifest invalid / 3 conflict.
//! Globals: --root DIR, --state-dir DIR (default /etc/ddr),
//! --lang zh|zh-tw|en|ja|ru|fa, --json, --live.

mod apply;
mod argo_cdn;
mod autorecover;
mod bootstrap_guard;
mod cert;
mod cn_whitelist;
mod cnblock;
mod core;
mod dns;
mod domain;
mod ed25519;
mod envfile;
mod health;
mod i18n;
mod i18n_data;
mod i18n_v202;
mod inflate;
mod jsonc;
mod manifest;
mod menu;
mod menu_info;
mod menu_pages;
mod ops;
mod ota_download;
mod probe;
mod proto;
mod proto2;
mod safe_open;
mod schema;
mod service;
mod singbox_geo;
mod sni_library;
mod state;
mod toolbox;
mod tx;
mod uninstall;
mod users;
mod wallos_acme;

use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::ExitCode;

const LANGS: &[&str] = i18n::LANGS;
/// 2193 keys x 6 languages (02-i18n + 15/16 inline tables), zero missing.
/// Verified against baseline src/02-i18n.sh by scripts/check-i18n.py.
const I18N_KEYS_PER_LANG: usize = i18n::KEYS_PER_LANG;

/// Single now_epoch (ABOX_RS_NOW_EPOCH override) lives in
/// bootstrap_guard; main reuses it instead of a second copy.
use bootstrap_guard::now_epoch;

struct Global {
    root: PathBuf,
    root_explicit: bool,
    state_dir: PathBuf,
    state_explicit: bool,
    json: bool,
    lang: String,
    lang_explicit: bool,
    force_fallback: bool,
    allow_nonroot: bool,
    live: bool,
    suppress_output: bool,
}

impl Global {
    /// The state dir load_state actually reads: explicit sandbox
    /// root implies <root>/etc/ddr unless --state-dir overrides.
    fn effective_state_dir(&self) -> PathBuf {
        if self.root_explicit && !self.state_explicit {
            self.root.join("etc/ddr")
        } else {
            self.state_dir.clone()
        }
    }

    fn load_state(&self) -> Result<state::State, String> {
        // --root mapping: an explicit sandbox root implies state at
        // <root>/etc/ddr (unless --state-dir overrides) and core
        // configs/certs/binaries under <root>/usr/local/etc/xray,
        // <root>/etc/sing-box, ... Without --root, /etc/ddr maps to
        // fs root / (production paths); any other --state-dir is a
        // shadow sample root mapped onto itself.
        let state_dir = self.effective_state_dir();
        let fs_root = if self.root_explicit {
            self.root.clone()
        } else if state_dir.ends_with("etc/ddr") {
            state_dir
                .parent()
                .and_then(|p| p.parent())
                .map(|p| {
                    if p.as_os_str().is_empty() {
                        PathBuf::from("/")
                    } else {
                        p.to_path_buf()
                    }
                })
                .unwrap_or_else(|| PathBuf::from("/"))
        } else {
            state_dir.clone()
        };
        state::load(
            &state_dir,
            &state::LoadOpts {
                force_fallback: self.force_fallback,
                allow_nonroot_state: self.allow_nonroot,
                now_epoch: now_epoch(),
                fs_root,
            },
        )
    }
}

fn emit(json_out: bool, rc: i32, action: &str, detail: &str) -> i32 {
    emit_data(json_out, rc, action, detail, None)
}

/// One machine-readable envelope for every `--json` command:
/// `{ok, exit_code, action, detail, data?}`. `detail` stays for
/// humans/back-compat; structured payloads live in `data`, never
/// as JSON escaped inside the detail string.
fn emit_data(json_out: bool, rc: i32, action: &str, detail: &str, data: Option<Value>) -> i32 {
    if json_out {
        let mut out = json!({"ok": rc == 0, "exit_code": rc, "action": action, "detail": detail});
        if let Some(data) = data {
            out["data"] = data;
        }
        println!("{out}");
    } else {
        println!("[{action}] {detail}");
    }
    rc
}

fn emit_lines(json_out: bool, rc: i32, action: &str, lines: &[String]) -> i32 {
    // health diag carries its typed report as one internal marker
    // line; lift it into data.diag instead of double-encoding it.
    let mut clean: Vec<String> = Vec::new();
    let mut diag: Option<Value> = None;
    for line in lines {
        if let Some(raw) = line.strip_prefix("diag_json=") {
            if let Ok(v) = serde_json::from_str::<Value>(raw) {
                diag = Some(v);
                continue;
            }
        }
        clean.push(line.clone());
    }
    let detail = clean.join("; ");
    let mut data = json!({"lines": clean});
    if let Some(diag) = diag {
        data["diag"] = diag;
    }
    emit_data(json_out, rc, action, &detail, Some(data))
}

/// status/inspect/menu keep their established top-level payload
/// fields and gain the same envelope fields as every other command.
fn emit_payload(json_out: bool, rc: i32, action: &str, detail: &str, mut payload: Value) -> i32 {
    if json_out {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("ok".into(), json!(rc == 0));
            obj.insert("exit_code".into(), json!(rc));
            obj.insert("action".into(), json!(action));
            obj.insert("detail".into(), json!(detail));
        }
        println!("{payload}");
        rc
    } else {
        emit(false, rc, action, detail)
    }
}

fn suppressed(g: &Global) -> Global {
    Global {
        root: g.root.clone(),
        root_explicit: g.root_explicit,
        state_dir: g.state_dir.clone(),
        state_explicit: g.state_explicit,
        json: g.json,
        lang: g.lang.clone(),
        lang_explicit: g.lang_explicit,
        force_fallback: g.force_fallback,
        allow_nonroot: g.allow_nonroot,
        live: g.live,
        suppress_output: true,
    }
}

fn help_text() -> String {
    "A-Box -- proxy deployment and management (Rust)\n\
         Usage:\n\
         \x20 abox-rs deploy|policy|upgrade --manifest FILE --plan [--json] [--state-dir DIR]\n\
         \x20 abox-rs status|inspect|audit [--json] [--state-dir DIR]  (alias: --status)\n\
         \x20 abox-rs menu [--lang zh|zh-tw|en|ja|ru|fa] [--json]\n\
         \x20 abox-rs --version | --help\n\
         Writes go to --root DIR (default / = this host; writing to / needs ABOX_RS_ALLOW_PROD_APPLY=1).\n         abox-rs backup --dest DIR | restore --src DIR | service --cores xray,sing-box\n         abox-rs firewall --ports 443,8443 --allow 203.0.113.7/32 | ota check|update [--live] | ota --pkg F --meta F\n         abox-rs rollback-legacy | recover | --self-test | --start | --stop   (all with [--root DIR] [--json])\n         abox-rs core --name xray --version X.Y.Z [--archive F|--live] | svc --action start --unit NAME\n         firewall --backend iptables|nftables|ufw|firewalld [--remove]; live needs --live + ABOX_RS_ALLOW_LIVE=1\n\
         abox-rs ownership record|verify --family xray [--init systemd|openrc]\n\
         abox-rs uninstall --family xray|all|full [--force] [--force-family] [--keep-state]\n\
         abox-rs core-rollback --name xray [--to SHA16|VERSION]\n\
         abox-rs cn-block on|off|status|derive|sync [--tier full|essential|off] [--hktwmo on|off]\n\
         abox-rs users list|add|remove|disable|enable|sync|links --core xray --tag vless-in --name alice\n\
         abox-rs deploy-stack --core xray --mode ALL|XHTTP --server HOST [--sni D] [--xhttp-port N] [--init systemd|openrc]\n\
         abox-rs tr --key KEY [--lang L] [args...] | lang [get|set L]\n\
         abox-rs dns status|providers|auto [plain|dot|doh] [--apply]|set --provider cloudflare|google|quad9|adguard|opendns [--dot|--doh] | dns set --v4 A,B [--v6 C] [--dot --dot-name D] | dns off|rollback\n\
         abox-rs trojan --core xray|sing-box --port N --sni D --server HOST [--password P] [--private-key K --public-key K] [--short-id HEX] | trojan remove --core xray\n\
         abox-rs socks5 --core xray|sing-box --port N [--user U --pass P] [--proto socks|mixed] --server HOST | socks5 remove --core xray\n\
         abox-rs backup [create] [--dest DIR] (default /root/A-Box-backups) | backup list [--dest DIR] | backup verify --dest DIR | uninstall --family F --dry-run\n\
         abox-rs tuic|anytls|shadowtls|snell|vless-enc [--port N --sni D --server HOST] | <proto> remove\n\
         abox-rs --vless-enc enable|disable|status | --export-backup-key PATH | --convert-legacy-backup OLD [OUTDIR]\n\
         abox-rs argo status|temp|fixed|remove|install|upa|register [--from-file F --version V --sha256 H] | xhttp-cdn status|on|off --domain D --cert F --key F\n\
         abox-rs warp status|deploy|register [--yes] [--preset global|streaming] | warp preset NAME|split NAME|rule --match CSV --outbound TAG [--profile wgcf.conf]\n\
         abox-rs guard tick|probe|geo|traffic|periodic|patrol [--force]|hy2-quota|autoupdate status|on|off|trial-begin|trial-confirm|trial-check|trial-rollback-now|ssh-key-only-trial\n\
         abox-rs health diag|gate|sni-rank|traffic|speed | ops clash|qr [--qr-light]|swap|audit|cron|notify\n\
         ops qr renders for a dark terminal by default; --qr-light keeps the light-terminal polarity\n\
         abox-rs health probe-sni --domain D [--ip IP] [--timeout S] [--no-asn] | health sni-run [--mini] [--write] [--candidates FILE] [--limit N] [--concurrency N] [--timeout S] [--verify N] [--top N] [--no-asn]\n\
         abox-rs inbound list | inbound remove --core xray|sing-box|hysteria --tag vless-in|xhttp|ss-in|hy2-in\n\
         abox-rs wallos status|install|rollback|remove|backup-verify | acme plan|apply --domain D [--type dns --provider cloudflare --token T]\n\
         (host actions -- service/firewall/downloads incl. ota check|update -- need --live + ABOX_RS_ALLOW_LIVE=1)\n\
         --json always emits one envelope {ok,exit_code,action,detail,data?} (status/inspect/menu keep payload fields).\n\
         health diag exit: 0 pass/warn, 1 fault found, 3 inconclusive; findings include next_action."
    .to_string()
}

fn help() {
    println!("{}", help_text());
}

/// Flags that consume the next argv token as their value. A
/// global-looking token in that position is the value, never a
/// global: `--pass --live` used to extract --live, silently
/// rewriting the password to the following token (best-v196
/// leg1). Keep in sync with every value-taking flag, including
/// indirect ones (pick/num/flag closures: --telegram-token,
/// --top, --tls, ...; leg4 sweep found eight missing).
/// (`--version` is excluded: it is also a standalone command,
/// and swallowing a following `--json` would break it.)
const VALUE_FLAGS: &[&str] = &[
    "--acme-provider",
    "--acme-token",
    "--acme-type",
    "--action",
    "--allow",
    "--alpn",
    "--api-port",
    "--arch",
    "--archive",
    "--backend",
    "--bind",
    "--bind6",
    "--body",
    "--bytes",
    "--candidates",
    "--cap-drop",
    "--cert",
    "--cfhost",
    "--concurrency",
    "--connect-timeout",
    "--config-ok",
    "--congestion",
    "--convert-legacy-backup",
    "--core",
    "--cores",
    "--country",
    "--decryption",
    "--dest",
    "--domain",
    "--dot-name",
    "--email",
    "--encryption",
    "--exact-release-json",
    "--export-backup-key",
    "--family",
    "--file",
    "--from-dir",
    "--from-file",
    "--fs",
    "--geo-dir",
    "--hhmm",
    "--hktwmo",
    "--host",
    "--hy2-domain",
    "--hy2-fixture",
    "--hy2-port",
    "--iface",
    "--image",
    "--init",
    "--inner-password",
    "--ip",
    "--key",
    "--label",
    "--limit",
    "--limit-gb",
    "--libc",
    "--link-index",
    "--listen",
    "--manifest",
    "--match",
    "--max-filesize",
    "--meta",
    "--minutes",
    "--mode",
    "--month",
    "--name",
    "--ntfy-url",
    "--oneline",
    "--outbound",
    "--owner",
    "--packs",
    "--pass",
    "--password",
    "--path",
    "--period",
    "--pkg",
    "--port",
    "--ports",
    "--preset",
    "--private-key",
    "--profile",
    "--proto",
    "--protocol",
    "--provider",
    "--psk",
    "--public-key",
    "--pubport",
    "--quota-gb",
    "--release-json",
    "--samples",
    "--seconds",
    "--secret",
    "--security-opt",
    "--server",
    "--service",
    "--sha256",
    "--short-id",
    "--since",
    "--sni",
    "--src",
    "--ssh-port",
    "--ss-port",
    "--ssl-mode",
    "--stats-fixture",
    "--tag",
    "--target",
    "--telegram-chat-id",
    "--telegram-token",
    "--text",
    "--tier",
    "--timeout",
    "--title",
    "--tls",
    "--to",
    "--token",
    "--top",
    "--traffic",
    "--traffic-fixture",
    "--transfers",
    "--tz",
    "--unit",
    "--type",
    "--user",
    "--uuid",
    "--v4",
    "--v6",
    "--verify",
    "--vision-port",
    "--vless-domain",
    "--vless-log",
    "--vless-port",
    "--vmess-domain",
    "--vmess-log",
    "--vmess-port",
    "--vnstat",
    "--wait-secs",
    "--webhook-url",
    "--xhttp-path",
    "--xhttp-port",
    "--year",
];

/// `--json` present as a flag, not as some other flag's value.
fn has_json_flag(args: &[String]) -> bool {
    let mut prev_was_value_flag = false;
    for a in args {
        if prev_was_value_flag {
            prev_was_value_flag = false;
            continue;
        }
        if a == "--" {
            // Everything after `--` is positional, never a flag.
            return false;
        }
        if a == "--json" {
            return true;
        }
        prev_was_value_flag = VALUE_FLAGS.contains(&a.as_str());
    }
    false
}

/// Canonical form of a root/state path for the prod gate
/// (N-21): `--root //`, `--root /tmp/../`, `--root .` from `/`,
/// and a symlink to `/` all ARE the production root, whatever
/// the spelling. Existing prefix is canonicalized (symlinks
/// resolved); the non-existing tail is normalized lexically.
fn normalize_root_path(path: &std::path::Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    // Longest existing prefix -> canonical; append the rest.
    let mut prefix = abs.clone();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = std::fs::canonicalize(&prefix) {
            let mut out = canon;
            for comp in tail.iter().rev() {
                if comp == ".." {
                    out.pop();
                } else if comp != "." {
                    out.push(comp);
                }
            }
            return out;
        }
        match prefix.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                prefix.pop();
            }
            // Trailing `..`/`.` has no file_name: keep walking
            // up lexically instead of returning the raw spelling
            // (`/tmp/missing/../../..` IS `/` for the prod gate
            // even before `missing` exists -- ds75).
            None => match prefix.components().next_back() {
                Some(std::path::Component::ParentDir) => {
                    tail.push(std::ffi::OsString::from(".."));
                    prefix.pop();
                }
                Some(std::path::Component::CurDir) => {
                    tail.push(std::ffi::OsString::from("."));
                    prefix.pop();
                }
                _ => return abs,
            },
        }
    }
}

/// Value-aware flag presence: a flag spelling in value position
/// (`--family --dry-run`) or after `--` is data, not a flag.
fn has_flag(args: &[String], flag: &str) -> bool {
    let mut prev_was_value_flag = false;
    for a in args {
        if prev_was_value_flag {
            prev_was_value_flag = false;
            continue;
        }
        if a == "--" {
            return false;
        }
        if a == flag {
            return true;
        }
        prev_was_value_flag = VALUE_FLAGS.contains(&a.as_str())
            || matches!(a.as_str(), "--root" | "--state-dir" | "--lang");
    }
    false
}

/// Parse shadow-global flags out of argv; returns remaining positionals.
/// Unknown flags are kept in `rest` so the fusion parser can reject them
/// with rc 2 exactly like Bash.
fn extract_globals(args: &[String]) -> (Global, Vec<String>) {
    let env_root = std::env::var("ABOX_RS_ROOT").ok().map(PathBuf::from);
    let mut g = Global {
        root_explicit: env_root.is_some(),
        root: env_root.unwrap_or_else(|| PathBuf::from("/")),
        state_dir: std::env::var("ABOX_RS_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/etc/ddr")),
        json: false,
        lang: "zh".to_string(),
        lang_explicit: false,
        force_fallback: std::env::var("ABOX_RS_FORCE_FALLBACK").is_ok_and(|v| v == "1"),
        allow_nonroot: std::env::var("ABOX_RS_ALLOW_NONROOT_STATE").is_ok_and(|v| v == "1"),
        // Live defaults OFF: the env alone must never open it.
        // Only an explicit --live flag sets this; live_allowed()
        // additionally requires ABOX_RS_ALLOW_LIVE=1 as second factor.
        live: false,
        suppress_output: false,
        state_explicit: std::env::var("ABOX_RS_STATE_DIR").is_ok(),
    };
    let mut rest = Vec::new();
    let mut i = 0;
    let mut positional_only = false;
    // N-21: sensitive globals (--root/--state-dir/--live) stop
    // being honoured once argv leaves the known grammar: after
    // an unknown flag (whose value we cannot know -- a --root
    // there is that flag's data) or past the second positional
    // (command + subcommand; further positionals are data).
    // Known value/boolean flags keep the established trailing
    // forms working (`health traffic --period X --live`,
    // `guard probe --root / --live` cron lines). --json/--lang
    // stay position-independent (display-only, value-protected).
    const KNOWN_BOOL_FLAGS: &[&str] = &[
        "--allow-downgrade",
        "--allow-legacy-v3",
        "--allow-unverified-archive",
        "--apply",
        "--cn-block",
        "--cn-block-refresh",
        "--doh",
        "--dot",
        "--dry-run",
        "--force",
        "--force-family",
        "--help",
        "--import-recovery-key",
        "--keep-state",
        "--mini",
        "--no-asn",
        "--no-cn-block",
        "--now",
        "--plan",
        "--qr-light",
        "--remove",
        "--restart",
        "--self-test",
        "--skip-tls",
        "--sni-test",
        "--start",
        "--status",
        "--stop",
        "--system",
        "--user-guard-tick",
        "--version",
        "--vless-enc",
        "--write",
        "--xray-config-autorecover",
        "--yes",
    ];
    let mut positionals = 0usize;
    let mut positional_words: Vec<String> = Vec::new();
    let mut seen_unknown_flag = false;
    // Three-level commands (`ops cron apply`, `guard autoupdate
    // on`) take their action as the third positional; a trailing
    // --live there is the established form, not data -- dropping
    // it silently made `ops cron apply --live` report "needs
    // --live" (live OpenRC verification 2026-12-16).
    let sensitive_ok = |positionals: usize, seen_unknown_flag: bool, words: &[String]| {
        !seen_unknown_flag
            && (positionals <= 2
                || (positionals == 3
                    && (words.first().map(|s| s.as_str()) == Some("ops")
                        || (words.first().map(|s| s.as_str()) == Some("guard")
                            && words.get(1).map(|s| s.as_str()) == Some("autoupdate"))
                        // Documented three-word forms (ds75):
                        // `dns auto plain`, `warp preset NAME`,
                        // `warp split NAME`, `lang set L` take
                        // trailing globals like ops/guard forms.
                        || (words.first().map(|s| s.as_str()) == Some("dns")
                            && words.get(1).map(|s| s.as_str()) == Some("auto"))
                        || (words.first().map(|s| s.as_str()) == Some("warp")
                            && matches!(
                                words.get(1).map(|s| s.as_str()),
                                Some("preset") | Some("split")
                            ))
                        || (words.first().map(|s| s.as_str()) == Some("lang")
                            && words.get(1).map(|s| s.as_str()) == Some("set")))))
    };
    while i < args.len() {
        if positional_only {
            rest.push(args[i].clone());
            i += 1;
            continue;
        }
        if args[i] == "--" {
            positional_only = true;
            rest.push(args[i].clone());
            i += 1;
            continue;
        }
        // A value-flag's next token is its value verbatim, even
        // when it spells a global flag (--pass --live).
        // --version is a standalone command first, a value flag
        // after a command (`wallos install --version 1.0.0`):
        // its value must not count as a positional/global.
        if (VALUE_FLAGS.contains(&args[i].as_str()) || (args[i] == "--version" && positionals >= 1))
            && i + 1 < args.len()
        {
            rest.push(args[i].clone());
            rest.push(args[i + 1].clone());
            i += 2;
            continue;
        }
        match args[i].as_str() {
            "--root"
                if i + 1 < args.len()
                    && sensitive_ok(positionals, seen_unknown_flag, &positional_words) =>
            {
                g.root = PathBuf::from(&args[i + 1]);
                g.root_explicit = true;
                i += 2;
            }
            "--state-dir"
                if i + 1 < args.len()
                    && sensitive_ok(positionals, seen_unknown_flag, &positional_words) =>
            {
                g.state_dir = PathBuf::from(&args[i + 1]);
                g.state_explicit = true;
                i += 2;
            }
            "--lang" if i + 1 < args.len() => {
                g.lang = args[i + 1].clone();
                g.lang_explicit = true;
                i += 2;
            }
            a if a.starts_with("--lang=") => {
                g.lang = a["--lang=".len()..].to_string();
                g.lang_explicit = true;
                i += 1;
            }
            "--live" if sensitive_ok(positionals, seen_unknown_flag, &positional_words) => {
                g.live = true;
                i += 1;
            }
            "--json" => {
                // Stripped in every position (N-08): --json before
                // or between command/subcommand used to be parsed
                // as the command itself. Value position is safe:
                // the VALUE_FLAGS branch above consumes it first.
                g.json = true;
                i += 1;
            }
            "--force-fallback" => {
                g.force_fallback = true;
                i += 1;
            }
            _ => {
                if args[i].starts_with('-') && args[i].len() > 1 {
                    if !KNOWN_BOOL_FLAGS.contains(&args[i].as_str()) {
                        seen_unknown_flag = true;
                    }
                } else {
                    positionals += 1;
                    positional_words.push(args[i].clone());
                }
                rest.push(args[i].clone());
                i += 1;
            }
        }
    }
    g.root = normalize_root_path(&g.root);
    g.state_dir = normalize_root_path(&g.state_dir);
    (g, rest)
}

fn fusion(cmd: &str, args: &[String], g: &mut Global) -> i32 {
    // Exact fusion_cli argv grammar: --manifest FILE, --plan|--apply,
    // --json, any order; duplicates/unknown/missing -> 2. Non-JSON
    // argv errors stay silent like Bash; with --json anywhere the
    // caller always gets the standard envelope (JSON consistency).
    let mut manifest_path: Option<String> = None;
    let mut mode: Option<String> = None;
    // extract_globals already stripped --json into g.json; the
    // strict grammar still accepts it here for direct callers.
    let mut json_out = g.json || has_json_flag(args);
    let argv_err = |json_out: bool| {
        if json_out {
            emit(
                true,
                2,
                cmd,
                "invalid arguments: expected --manifest FILE --plan|--apply [--json]",
            )
        } else {
            2
        }
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" => {
                if i + 1 >= args.len() || manifest_path.is_some() {
                    return argv_err(json_out);
                }
                manifest_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--plan" | "--apply" => {
                if mode.is_some() {
                    return argv_err(json_out);
                }
                mode = Some(args[i][2..].to_string());
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            // N-10: unknown parameter goes through argv_err
            // too (was a silent rc2 even with --json).
            _ => return argv_err(json_out),
        }
    }
    let (Some(manifest_path), Some(mode)) = (manifest_path, mode) else {
        return argv_err(json_out);
    };
    g.json = json_out;

    let apply_mode = mode == "apply";
    if apply_mode && !prod_apply_allowed(g) {
        return emit(
            json_out,
            2,
            "apply",
            "writing to the live host root (/) requires ABOX_RS_ALLOW_PROD_APPLY=1 (or use --root DIR for a staging root)",
        );
    }

    // Manifest: regular file, not a symlink (fusion_manifest_validate).
    let mpath = PathBuf::from(&manifest_path);
    let meta = match std::fs::symlink_metadata(&mpath) {
        Ok(m) if m.file_type().is_file() => m,
        _ => return emit(json_out, 2, &mode, "manifest invalid"),
    };
    if meta.len() > (4 << 20) {
        return emit(json_out, 2, &mode, "manifest invalid");
    }
    let text =
        match crate::safe_open::read_capped_string(&mpath, crate::safe_open::CAP_CONFIG_BYTES) {
            Ok(t) => t,
            Err(_) => return emit(json_out, 2, &mode, "manifest invalid"),
        };
    // Bash manifest is strict JSON via jq (no JSONC). Keep strict.
    let m: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => return emit(json_out, 2, &mode, "manifest invalid"),
    };
    let (problems, unknown) = manifest::validate(&m);
    if !problems.is_empty() {
        if !json_out && std::env::var("ABOX_RS_VERBOSE").is_ok_and(|v| v == "1") {
            for p in &problems {
                eprintln!("manifest: {p}");
            }
        }
        // Surface the precise problems (N-62: e.g. the SOCKS
        // legacy-shape explanation) instead of a bare refusal.
        return emit(
            json_out,
            2,
            &mode,
            &format!("manifest invalid: {}", problems.join("; ")),
        );
    }
    // secrets_file: regular non-symlink 0600 JSON object (validate only;
    // the shadow never reads the secret values into output).
    // Present-but-empty/non-string is invalid, not "absent"
    // (b23-2): silently ignoring it generated fresh credentials.
    if let Some(sf) = m.get("secrets_file") {
        match sf.as_str() {
            Some(sf) if !sf.is_empty() && secrets_file_ok(sf) => {}
            _ => return emit(json_out, 2, &mode, "manifest invalid"),
        }
    }

    if apply_mode {
        return do_apply(cmd, &m, g, json_out);
    }
    let st = match g.load_state() {
        Ok(s) => s,
        Err(e) => {
            // Only a genuinely missing state dir = nothing
            // deployed (Bash plan reads defaults). Permission,
            // ENOTDIR, symlink-loop etc. must not silently plan
            // against empty state (ds75) -- JSON included.
            let missing = matches!(
                std::fs::symlink_metadata(g.effective_state_dir()),
                Err(ref me) if me.kind() == std::io::ErrorKind::NotFound
            );
            if !missing {
                return emit(json_out, 2, &mode, &format!("state load failed: {e}"));
            }
            if !json_out && std::env::var("ABOX_RS_VERBOSE").is_ok_and(|v| v == "1") {
                eprintln!("state: {e}");
            }
            return plan_with_empty(cmd, &m, json_out, &unknown);
        }
    };
    let mut core_versions = Vec::new();
    if let Some(cores) = m.pointer("/upgrade/cores").and_then(|v| v.as_array()) {
        for c in cores.iter().filter_map(|v| v.as_str()) {
            // Bash core_pin_get uses the name as given (singbox != sing-box
            // pin file); version lookup maps to the canonical core.
            let canon = match c {
                "singbox" => "sing-box",
                "ssserver" => "shadowsocks",
                other => other,
            };
            let (ver, pin) = st
                .cores
                .iter()
                .find(|e| e.get("core").and_then(|v| v.as_str()) == Some(canon))
                .map(|e| {
                    (
                        e.get("version")
                            .and_then(|v| v.as_str())
                            .unwrap_or("-")
                            .to_string(),
                        e.get("pin")
                            .and_then(|v| v.as_str())
                            .unwrap_or("-")
                            .to_string(),
                    )
                })
                .unwrap_or(("-".into(), "-".into()));
            core_versions.push((c.to_string(), ver, pin));
        }
    }
    let cur = manifest::PlanCurrent {
        cn_block: st.cn_block_enabled(),
        core: if st.env_problems.is_empty() {
            st.env.get("CORE").to_string()
        } else {
            // Bash load_abox_env failure clears CORE/MODE.
            String::new()
        },
        mode: if st.env_problems.is_empty() {
            st.env.get("MODE").to_string()
        } else {
            String::new()
        },
        core_versions,
    };
    let (rc, mut detail) = manifest::plan(cmd, &m, &cur);
    if !unknown.is_empty() && std::env::var("ABOX_RS_VERBOSE").is_ok_and(|v| v == "1") {
        detail.push_str(&format!("; unknown_keys={}", unknown.join(",")));
    }
    emit(json_out, rc, "plan", &detail)
}

fn plan_with_empty(cmd: &str, m: &Value, json_out: bool, _unknown: &[String]) -> i32 {
    let cores: Vec<(String, String, String)> = m
        .pointer("/upgrade/cores")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .map(|c| (c.to_string(), "-".to_string(), "-".to_string()))
                .collect()
        })
        .unwrap_or_default();
    let cur = manifest::PlanCurrent {
        cn_block: false,
        core: String::new(),
        mode: String::new(),
        core_versions: cores,
    };
    let (rc, detail) = manifest::plan(cmd, m, &cur);
    emit(json_out, rc, "plan", &detail)
}

fn secrets_file_ok(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.mode() & 0o777 != 0o600 {
        return false;
    }
    match crate::safe_open::read_capped_string(path, crate::safe_open::CAP_CONFIG_BYTES) {
        Ok(text) => serde_json::from_str::<Value>(&text)
            .map(|v| v.is_object())
            .unwrap_or(false),
        Err(_) => false,
    }
}

fn prod_apply_allowed(g: &Global) -> bool {
    // Path comparison (not PathBuf == str, which needs a newer
    // std than the MSRV in Cargo.toml).
    g.root.as_path() != std::path::Path::new("/")
        || std::env::var("ABOX_RS_ALLOW_PROD_APPLY").ok().as_deref() == Some("1")
}

/// Live system actions (systemctl/firewall/curl) run for real only
/// when BOTH --live AND ABOX_RS_ALLOW_LIVE=1 are set (the env alone
/// never opens live: extract_globals defaults live=false).
/// Root=/ live additionally needs the prod-apply approval env.
/// A sandbox root (root != /) is staging: live actions there act
/// on the HOST (sysctl --system, swapoff /swapfile, systemctl,
/// firewall) while files land in the sandbox, so they need the
/// explicit ABOX_RS_ALLOW_SANDBOX_LIVE=1 approval (N-27, test
/// machines that intentionally live-apply a sandbox root).
/// Default = record only.
fn live_allowed(g: &Global) -> bool {
    g.live
        && std::env::var("ABOX_RS_ALLOW_LIVE").ok().as_deref() == Some("1")
        && prod_apply_allowed(g)
        && (g.root.as_path() == std::path::Path::new("/")
            || std::env::var("ABOX_RS_ALLOW_SANDBOX_LIVE").ok().as_deref() == Some("1"))
}

/// True when the operator asked for live on a sandbox root but
/// the sandbox-live approval is missing (for the warning line).
fn sandbox_live_unapproved(g: &Global) -> bool {
    g.live
        && std::env::var("ABOX_RS_ALLOW_LIVE").ok().as_deref() == Some("1")
        && g.root.as_path() != std::path::Path::new("/")
        && std::env::var("ABOX_RS_ALLOW_SANDBOX_LIVE").ok().as_deref() != Some("1")
}

fn make_executor(g: &Global) -> Box<dyn apply::Executor> {
    if live_allowed(g) {
        Box::new(apply::RealExecutor::with_timeout(
            std::time::Duration::from_secs(240),
        ))
    } else {
        Box::new(apply::RecordExecutor(Vec::new()))
    }
}

/// Live vnStat month query (`vnstat --json` through the Executor
/// whitelist). This replaces the old cache-dump read: usage is
/// either queried live under the dual gate or reported unknown --
/// a stale etc/ddr/optbatch/vnstat.json is never presented as
/// current usage.
fn vnstat_live_month(
    g: &Global,
    iface: Option<&str>,
    year: i64,
    month: u32,
) -> Result<health::MonthTraffic, String> {
    if !live_allowed(g) {
        return Err(
            "vnstat live query needs --live + ABOX_RS_ALLOW_LIVE=1 (no cache fallback)".to_string(),
        );
    }
    // Short timeout: vnstat is a local DB read; a hung daemon must
    // not block the menu on the 240s download executor budget.
    // N-46: no explicit --iface means the default-route
    // interface, pinned with -i and selected by name in the
    // document; without a default route the parser only accepts
    // a single-interface document and otherwise errors visibly
    // instead of reporting interfaces[0].
    let resolved;
    let iface = match iface {
        Some(name) => Some(name),
        None => {
            resolved = health::default_route_iface(&g.root);
            resolved.as_deref()
        }
    };
    let mut exec = apply::RealExecutor::with_timeout(std::time::Duration::from_secs(15));
    let out = match iface {
        Some(name) => apply::Executor::run_stdin(&mut exec, &["vnstat", "-i", name, "--json"], b""),
        None => apply::Executor::run_stdin(&mut exec, &["vnstat", "--json"], b""),
    }
    .map_err(|e| format!("vnstat live query failed: {e}"))?;
    health::parse_vnstat_month(&out, iface, year, month).map_err(|e| e.to_string())
}

/// Generate X25519 reality keys in pure Rust (no openssl dependency,
/// minimal containers lack it). Seed from /dev/urandom.
fn gen_reality_keys(secrets: &mut core::Secrets) -> std::io::Result<()> {
    use std::io::Read;
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let b64url = |b: &[u8]| {
        core::base64_encode(b)
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_string()
    };
    secrets.reality_private_key = b64url(&seed);
    secrets.reality_public_key = b64url(&ed25519::x25519_public(&seed));
    Ok(())
}

/// Atomic deploy: state files (.env/policy/routing-state), core
/// configs, subscription, secrets and cn-block artifacts are all
/// computed in memory first, then written in ONE Tx. Any failure
/// before commit leaves the tree untouched (the old flow committed
/// .env/policy, then configs, then sync — a late failure left a
/// half-applied deploy while claiming "rolled back"). Two
/// pre-Tx exceptions, both after the full pure-generation
/// preflight: the hy2 self-signed pair is ensured (its own
/// atomic pair-write, same as core::apply_configs) so the
/// subscription link can embed pinSHA256 -- a reused pair is
/// untouched and a regenerated one only replaces a
/// missing/expired/mismatched pair whose pin was already
/// unusable; and a missing geo pair is auto-installed on live
/// deploys (signed-mirror verified prerequisite data, like a
/// core binary -- a later Tx failure leaves valid geo data
/// the next deploy reuses, never a half-written config).
/// Ownership recording and SS unit --acl wiring run after commit
/// and are reported as notes, never as rollback.
/// Bash .env CORE vocabulary: singbox, never sing-box (the unit /
/// binary name). Every manifest entering a deploy is normalized
/// here so .env, envfile validation and the orphan check agree.
fn env_core_name(core: &str) -> &str {
    match core {
        "sing-box" => "singbox",
        other => other,
    }
}

fn normalize_deploy_manifest(m: &Value) -> Value {
    let mut m = m.clone();
    if let Some(core) = m
        .pointer("/deploy/core")
        .and_then(|v| v.as_str())
        .map(|c| env_core_name(c).to_string())
    {
        m["deploy"]["core"] = json!(core);
    }
    m
}

fn deploy_atomic(g: &Global, m: &Value) -> std::io::Result<Vec<String>> {
    deploy_converge(g, m, None, false, schema::Init::detect(&g.root))
}

/// ds76-6: pre-existing core configs enter cfg_files as raw disk
/// bytes; decoding them lossily would rewrite non-UTF8 bytes as
/// U+FFFD inside the deploy Tx. Strict decode aborts pre-commit
/// with the original file untouched.
fn strict_config_text(rel: &str, data: &[u8]) -> std::io::Result<String> {
    String::from_utf8(data.to_vec()).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "existing {rel} is not valid UTF-8 ({e}); deploy aborted before commit, file left untouched"
            ),
        )
    })
}

/// The one deploy path (manifest deploy and deploy-stack/menu):
/// atomic Tx for state+configs, then units, prune of other core
/// families, firewall openings, restart, Reality e2e verification.
/// `password_override` is the menu/CLI SS/Hy2 secret (never echoed);
/// `sni_explicit` forbids auto SNI swap on handshake failure.
fn deploy_converge(
    g: &Global,
    m: &Value,
    password_override: Option<&str>,
    sni_explicit: bool,
    init: schema::Init,
) -> std::io::Result<Vec<String>> {
    let m_owned = normalize_deploy_manifest(m);
    let m = &m_owned;
    let root: &std::path::Path = &g.root;
    let mut changed: Vec<String> = Vec::new();
    // ds76-6: a pre-existing .env that is not valid UTF-8 (or is
    // otherwise unreadable) must abort before any write. The
    // lossless .env merge downstream reads it with
    // unwrap_or_default() in places, which would silently drop
    // every existing key and rewrite the file from empty.
    match crate::safe_open::read_capped_string(
        root.join("etc/ddr/.env"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(std::io::Error::new(
                e.kind(),
                format!(
                    "etc/ddr/.env is unreadable or not valid UTF-8 ({e}); deploy aborted before any write, .env left untouched"
                ),
            ));
        }
    }
    let mut spec = core::DeploySpec::from_manifest(m)?;
    // Hy2 bandwidth/masquerade persist in .env (Bash HY2_UP /
    // HY2_DOWN / HY2_MASQ_URL); a redeploy without manifest
    // overrides must keep the operator's values, not defaults.
    {
        let dep = m.get("deploy");
        // Only a missing .env means defaults; an unreadable /
        // oversize one must abort instead of silently resetting
        // HY2_UP/HY2_DOWN/HY2_MASQ_URL (ds75). Deploy state
        // always lives at <root>/etc/ddr; --state-dir is the
        // plan/status shadow override and does not relocate it.
        let env_text = match crate::safe_open::read_capped_string(
            root.join("etc/ddr/.env"),
            crate::safe_open::CAP_CONFIG_BYTES,
        ) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("existing etc/ddr/.env unreadable ({e}); deploy aborted before any write so HY2 settings are not silently reset"),
                ))
            }
        };
        let env = crate::envfile::parse_env(&env_text);
        if dep.and_then(|d| d.get("hy2_up_mbps")).is_none() {
            if let Ok(n) = env.get("HY2_UP").parse::<u32>() {
                if n > 0 {
                    spec.hy2_up_mbps = n;
                }
            }
        }
        if dep.and_then(|d| d.get("hy2_down_mbps")).is_none() {
            if let Ok(n) = env.get("HY2_DOWN").parse::<u32>() {
                if n > 0 {
                    spec.hy2_down_mbps = n;
                }
            }
        }
        if dep.and_then(|d| d.get("hy2_masq_url")).is_none() && !env.get("HY2_MASQ_URL").is_empty()
        {
            spec.hy2_masq_url = env.get("HY2_MASQ_URL").to_string();
        }
        spec.validate()?;
    }
    // Xray API port resolution (leg4 10085 conflict): explicit
    // manifest port wins; otherwise preserve the existing
    // config's api port (redeploy must not move it); otherwise,
    // on a live deploy where 10085 is already bound by another
    // process (second xray / sandbox on a host running xray),
    // pick a free loopback port and say so. Offline generation
    // stays deterministic at 10085.
    if spec.core == core::CoreKind::Xray
        && m.get("deploy")
            .and_then(|d| d.get("ports"))
            .and_then(|p| p.get("api"))
            .is_none()
    {
        let existing = core::xray_api_port(root);
        let cfg_exists = root.join("usr/local/etc/xray/config.json").is_file();
        if cfg_exists && existing != core::XRAY_API_PORT {
            spec.api_port = existing;
            changed.push(format!(
                "note:xray api port preserved at {existing} (existing config)"
            ));
        } else if live_allowed(g)
            && std::net::TcpListener::bind(("127.0.0.1", core::XRAY_API_PORT)).is_err()
            && !cfg_exists
        {
            match std::net::TcpListener::bind(("127.0.0.1", 0)).and_then(|l| l.local_addr()) {
                Ok(addr) => {
                    spec.api_port = addr.port();
                    changed.push(format!(
                        "note:xray api port {} already in use on this host; \
                         using free loopback port {} for this deployment \
                         (override with --api-port)",
                        core::XRAY_API_PORT,
                        spec.api_port
                    ));
                }
                Err(e) => {
                    changed.push(format!(
                        "note:xray api port {} in use and no free port probe ({e}); \
                         keeping {} (bind may fail)",
                        core::XRAY_API_PORT,
                        core::XRAY_API_PORT
                    ));
                }
            }
        }
        spec.validate()?;
    }
    if spec.server.is_empty() {
        spec.server =
            std::env::var("ABOX_RS_SERVER").unwrap_or_else(|_| "server.example.invalid".into());
        changed.push("note:deploy.server unset, subscription links use placeholder".into());
    }
    let mut secrets = core::load_secrets(root);
    if let Some(sf_value) = m.get("secrets_file") {
        // Explicit secrets_file is fail-closed (b23-2): a read/
        // parse failure here (TOCTOU after the fusion check, or
        // a direct deploy caller) must abort, never silently
        // fall through to freshly generated credentials.
        let sf = sf_value.as_str().filter(|v| !v.is_empty()).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "secrets_file must be a non-empty path string",
            )
        })?;
        let t = crate::safe_open::read_capped_string(sf, crate::safe_open::CAP_CONFIG_BYTES)
            .map_err(|e| {
                std::io::Error::new(
                    e.kind(),
                    format!("secrets_file unreadable, deploy aborted before any write: {e}"),
                )
            })?;
        let v: Value = serde_json::from_str(&t).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("secrets_file is not valid JSON, deploy aborted before any write: {e}"),
            )
        })?;
        if !v.is_object() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "secrets_file must contain a JSON object, deploy aborted before any write",
            ));
        }
        let from_file = core::Secrets::from_json(&v);
        if secrets.uuid.is_empty() {
            secrets.uuid = from_file.uuid;
        }
        if secrets.password.is_empty() {
            secrets.password = from_file.password;
        }
        if secrets.hy2_password.is_empty() {
            secrets.hy2_password = from_file.hy2_password;
        }
        if secrets.hy2_obfs.is_empty() {
            secrets.hy2_obfs = from_file.hy2_obfs;
        }
        if secrets.reality_private_key.is_empty() {
            secrets.reality_private_key = from_file.reality_private_key;
            secrets.reality_public_key = from_file.reality_public_key;
        }
        if secrets.reality_short_id.is_empty() {
            secrets.reality_short_id = from_file.reality_short_id;
        }
    }
    if let Some(pw) = password_override.filter(|p| !p.trim().is_empty()) {
        // Menu prompt is the SS-2022 PSK when SS is served, else
        // the Hy2 password; never one value for both (Bash keeps
        // SS_PASS and HY2_PASS independent).
        if spec.wants_ss() {
            secrets.password = pw.trim().to_string();
        } else if spec.wants_hy2() {
            secrets.hy2_password = pw.trim().to_string();
        }
    }
    let want_vless = spec.wants_vless() || spec.wants_xhttp();
    if want_vless && secrets.reality_private_key.is_empty() {
        let _ = gen_reality_keys(&mut secrets);
    }
    let filled = secrets.fill_missing_for(want_vless, spec.wants_ss(), spec.wants_hy2())?;
    // Bare-machine preflight (live v199 verification): deploy
    // never installs core binaries, and the generated xray
    // config always references geosite:/geoip: routing rules --
    // committing configs + Restart=always units without them
    // crash-loops on first start. Live: a missing core binary
    // refuses BEFORE any write with the exact install step.
    // Missing geo data is only NOTED here; the signed-mirror
    // geo install itself runs after the whole pure-generation
    // preflight, just before cn-block injection/Tx (ds75), so
    // a generation failure never leaves geo files modified.
    // Offline/sandbox generation stays allowed but names both
    // gaps instead of claiming a runnable stack.
    let mut geo_install_needed = false;
    {
        let mut deploy_cores = vec![spec.core];
        if spec.core == core::CoreKind::Xray && matches!(spec.mode.as_str(), "ALL" | "HY2") {
            deploy_cores.push(core::CoreKind::Hysteria);
        }
        let missing: Vec<core::CoreKind> = deploy_cores
            .iter()
            .copied()
            .filter(|k| {
                let rel = match k {
                    core::CoreKind::Xray => "usr/local/bin/xray",
                    core::CoreKind::SingBox => "usr/local/bin/sing-box",
                    core::CoreKind::Hysteria => "usr/local/bin/hysteria",
                    core::CoreKind::Shadowsocks => "usr/local/bin/ssserver",
                };
                !root.join(rel).is_file()
            })
            .collect();
        if !missing.is_empty() {
            let names = missing
                .iter()
                .map(|k| k.name())
                .collect::<Vec<_>>()
                .join(",");
            if live_allowed(g) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "deploy refused before any write: core binary missing for {names}; install first (abox-rs core --name <core> --version X.Y.Z --live), then re-run deploy"
                    ),
                ));
            }
            changed.push(format!(
                "note: core binary missing for {names}; configs generated only -- install before starting (abox-rs core --name <core> --version X.Y.Z --live)"
            ));
        }
        if spec.core == core::CoreKind::Xray
            && (!root.join("usr/local/share/xray/geosite.dat").is_file()
                || !root.join("usr/local/share/xray/geoip.dat").is_file())
        {
            if live_allowed(g) {
                geo_install_needed = true;
            } else {
                changed.push(
                    "note: geo data missing (usr/local/share/xray/geosite.dat+geoip.dat); xray routing references geosite:/geoip: and will not start without it -- run `abox-rs guard geo --live` before starting"
                        .into(),
                );
            }
        }
    }
    // --- compute the whole file set before any write ---
    let (mut files, policy_out) = apply::config_state_files(root, "deploy", m)?;
    let policy = policy_out.unwrap_or_else(|| schema::load_policy(root));
    let cn_on = schema::policy_enabled(&policy);
    // Pure preflight first: spec/secrets/link generation failures
    // must surface before the hy2 cert pair is touched.
    core::config_files(&spec, &secrets)?;
    // Service identities BEFORE the hy2 cert pair, the ACME dir
    // and the config Tx (live verification 2026-12-16, twice):
    // every ownership normalization (config chown, cert dir/key
    // root:group 0750/0640, ACME dir 0700 chown) is a no-op when
    // the abox-* account does not exist yet, so a fresh deploy
    // that created the user later in apply_units left root-owned
    // 0600/0700 paths the service user could not read -- hysteria
    // FATALed "open /etc/hysteria/config.yaml: permission denied"
    // on first start (dir 0700 root) under both OpenRC and
    // systemd, and only a redeploy self-healed it.
    {
        let mut cores = vec![spec.core.name()];
        if spec.core == core::CoreKind::Xray && matches!(spec.mode.as_str(), "ALL" | "HY2") {
            cores.push("hysteria");
        }
        for core_name in cores {
            let svc = service::core_service(core_name)?;
            let (_, notes) = service::ensure_service_identity(root, &svc)?;
            changed.extend(notes);
        }
    }
    let cert_before = crate::safe_open::read_capped(
        root.join(core::HY2_CERT_REL),
        crate::safe_open::CAP_LARGE_BYTES,
    )
    .ok();
    let hy2_pin = core::ensure_hy2_self_signed_cert(root, &spec)?;
    if hy2_pin.is_some()
        && cert_before.as_deref()
            != crate::safe_open::read_capped(
                root.join(core::HY2_CERT_REL),
                crate::safe_open::CAP_LARGE_BYTES,
            )
            .ok()
            .as_deref()
    {
        changed.push(core::HY2_KEY_REL.to_string());
        changed.push(core::HY2_CERT_REL.to_string());
    }
    let mut cfg_files = core::config_files_with_pin(&spec, &secrets, hy2_pin.as_deref())?;
    // Shared-state preservation: add-on inbounds, registry users,
    // hy2 acme/auth blocks and every non-main subscription link
    // survive the redeploy (same rules as core::apply_configs).
    changed.extend(core::preserve_existing(root, &mut cfg_files)?);
    // Renewal check only for native hysteria ACME: `acme renew`
    // reads the hysteria config, while sing-box builtin ACME
    // (CertMagic) renews in-process -- installing the periodic/
    // timer for sing-box made it error every day ("no acme block
    // in hysteria config", live OpenRC verification 2026-12-16).
    let renew_wanted = spec.acme_active() && spec.core != core::CoreKind::SingBox;
    if renew_wanted {
        // N-65: renewal check follows the host init -- OpenRC
        // gets the daily periodic script (0755), systemd the
        // unit+timer (0600 via cfg_files, as before). Never both.
        if init == schema::Init::OpenRc {
            let (rel, data, mode) = core::acme_periodic_file();
            files.retain(|(r, _, _)| r != &rel);
            files.push((rel, data, mode));
        } else {
            cfg_files.extend(core::acme_timer_files());
        }
    }
    if let Some(rel) = core::ensure_acme_dir(root, &spec)? {
        // 0700 + chown to the reading core's abox-* account in
        // production; a root-owned 0700 dir locks the service out
        // of its own ACME storage.
        let owned = apply::ensure_acme_dir_owned(root, &rel)?;
        changed.push(format!(
            "acme {} {} dir={owned} (issuance on service start; verify with `acme status`)",
            spec.acme_challenge(),
            spec.hy2_domain
        ));
    }
    // b23-1: any secret in hand (file-supplied, loaded, or
    // generated -- incl. a fresh Reality pair, which `filled`
    // does not name) must land in .env. Gating on `filled`
    // alone left a fresh root whose secrets_file supplied
    // everything with no UUID/SS_PASS/HY2_PASS on disk, so the
    // next deploy without the file silently rotated them.
    if !filled.is_empty()
        || !core::secrets_env_pairs(&secrets).is_empty()
        || password_override.is_some_and(|p| !p.trim().is_empty())
        || root.join("etc/ddr/.env").exists()
    {
        // Bash truth: secrets persist as .env keys (UUID /
        // PUBLIC_KEY / SHORT_ID / SS_PASS / HY2_PASS), merged
        // losslessly over the deploy .env set computed above;
        // never a Rust-only .secrets.json.
        let cur_env = match files.iter().find(|(r, _, _)| r == "etc/ddr/.env") {
            Some((_, d, _)) => String::from_utf8(d.clone()).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("generated etc/ddr/.env is not valid UTF-8: {e}"),
                )
            })?,
            None => match crate::safe_open::read_capped_string(
                root.join("etc/ddr/.env"),
                crate::safe_open::CAP_CONFIG_BYTES,
            ) {
                Ok(t) => t,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                Err(e) => return Err(e),
            },
        };
        let mut pairs = core::secrets_env_pairs(&secrets);
        if spec.wants_hy2() {
            pairs.push(("HY2_UP".into(), spec.hy2_up_mbps.to_string()));
            pairs.push(("HY2_DOWN".into(), spec.hy2_down_mbps.to_string()));
            pairs.push(("HY2_MASQ_URL".into(), spec.hy2_masq_url.clone()));
        }
        cfg_files.push((
            "etc/ddr/.env".to_string(),
            apply::env_lossless_edit_checked(&cur_env, &pairs)?.into_bytes(),
        ));
    }
    // Pre-existing core configs outside the generated set also sync
    // (old sync_configs behavior), inside the same Tx.
    for rel in [
        "usr/local/etc/xray/config.json",
        "etc/sing-box/config.json",
        "etc/hysteria/config.yaml",
        "etc/shadowsocks/config.json",
    ] {
        if !cfg_files.iter().any(|(r, _)| r == rel) && root.join(rel).is_file() {
            cfg_files.push((
                rel.to_string(),
                crate::safe_open::read_capped(root.join(rel), crate::safe_open::CAP_LARGE_BYTES)?,
            ));
        }
    }
    // Geo prerequisite install (ds75): after every pure
    // generation/preservation step above, before cn-block
    // injection (which may read the geo pair) and the Tx.
    // Failure refuses before commit; success leaves verified
    // geo data even if the Tx later fails (see deploy_atomic
    // doc -- prerequisite data, not config state).
    if geo_install_needed {
        let mut exec = make_executor(g);
        match toolbox::geo_update(root, &mut *exec) {
            Ok(notes) => changed.extend(
                notes
                    .into_iter()
                    .map(|n| format!("geo auto-installed before deploy: {n}")),
            ),
            Err(e) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!(
                        "deploy refused before commit: geo data missing and auto geo update failed ({e}); run `abox-rs guard geo --live` (signed mirror) and re-run deploy -- starting xray without geosite.dat/geoip.dat crash-loops"
                    ),
                ));
            }
        }
    }
    // cn-block injection in memory.
    let mut need_artifacts = false;
    let mut geo_rule_set_files: Vec<(String, Vec<u8>, u32)> = Vec::new();
    for (rel, data) in cfg_files.iter_mut() {
        match rel.as_str() {
            "usr/local/etc/xray/config.json" => {
                let text = strict_config_text(rel, data)?;
                let mut cfg = jsonc::parse_jsonc(&text)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                cnblock::inject_xray(&mut cfg, cn_on, &policy)?;
                *data = format!(
                    "{}\n",
                    serde_json::to_string_pretty(&cfg).map_err(std::io::Error::other)?
                )
                .into_bytes();
            }
            "etc/sing-box/config.json" => {
                if cn_on && !root.join("etc/ddr/cn-block/abox-cn.json").is_file() {
                    need_artifacts = true;
                }
                let text = strict_config_text(rel, data)?;
                let mut cfg = jsonc::parse_jsonc(&text)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                cnblock::inject_singbox(&mut cfg, cn_on, &policy, "/etc/ddr/cn-block")?;
                // Stock-config migration (sing-box 1.14): a
                // pre-existing config carried verbatim may hold
                // the legacy WireGuard outbound shape and/or
                // geosite/geoip rule-set references with no
                // definitions -- both crash 1.14 at startup.
                // Migrate the endpoint, derive definitions
                // from the Loyalsoldier dat, clean up what
                // cannot be derived (notes, never silent).
                changed.extend(singbox_geo::migrate_legacy_warp(&mut cfg)?);
                let ensured = singbox_geo::ensure_geo_rule_sets(
                    root,
                    &mut cfg,
                    &std::collections::BTreeSet::new(),
                )?;
                geo_rule_set_files.extend(ensured.files);
                changed.extend(ensured.notes);
                *data = format!(
                    "{}\n",
                    serde_json::to_string_pretty(&cfg).map_err(std::io::Error::other)?
                )
                .into_bytes();
            }
            "etc/hysteria/config.yaml" => {
                if cn_on {
                    cnblock::check_hy2_geo_readable(root)?;
                }
                let text = strict_config_text(rel, data)?;
                *data = cnblock::inject_hy2_yaml(&text, cn_on, &policy)?.into_bytes();
            }
            "etc/shadowsocks/config.json"
                if cn_on && !root.join(cnblock::ss_acl_rel(&policy)).is_file() =>
            {
                need_artifacts = true;
            }
            _ => {}
        }
    }
    if need_artifacts {
        let derived = cnblock::derived_files(root, "usr/local/share/xray").map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!(
                    "cn_block is on but its derived artifacts are unavailable ({e}); deploy aborted before commit, cn_block policy preserved -- install geo data / run cn-block derive, or turn cn_block off explicitly"
                ),
            )
        })?;
        for (rel, data) in derived.0 {
            files.push((rel, data, 0o644));
        }
    }
    for (rel, data) in cfg_files {
        files.retain(|(r, _, _)| r != &rel);
        files.push((rel, data, 0o600));
    }
    for (rel, data, mode) in geo_rule_set_files {
        files.retain(|(r, _, _)| r != &rel);
        files.push((rel, data, mode));
    }
    // --- one Tx for everything ---
    let mut tx = tx::Tx::begin(root)?;
    let r = (|| -> std::io::Result<()> {
        for (rel, data, mode) in &files {
            tx.write_owned(rel, data, *mode, tx::owned_for_rel(root, rel))?;
            changed.push(rel.clone());
        }
        Ok(())
    })();
    match r {
        Ok(()) => tx.commit()?,
        Err(e) => {
            let _ = tx.rollback();
            return Err(e);
        }
    }
    for (rel, _, _) in &files {
        let _ = tx::chown_service_config(root, rel);
    }
    // ds76-2/5: post-commit steps that fail must not ride a plain
    // success; collect them and return PARTIAL(rc5) at the end,
    // after units/prune/firewall/restart have still run.
    let mut partials: Vec<String> = Vec::new();
    {
        // ds76-3: a previous native-ACME deploy's renew file is
        // stale when ACME is off (or sing-box serves it) AND when
        // the host init switched (systemd timer vs OpenRC periodic:
        // never both). Remove only marker-carrying files; foreign
        // same-name files are kept. ds76-5: a stale path that
        // cannot even be checked (unreadable, a directory, a
        // symlink) or whose removal fails is a partial failure,
        // never silently kept behind a success.
        let stale: &[&str] = if !renew_wanted {
            &[
                core::ACME_PERIODIC_REL,
                "etc/systemd/system/abox-acme-renew.service",
                "etc/systemd/system/abox-acme-renew.timer",
            ]
        } else if init == schema::Init::OpenRc {
            &[
                "etc/systemd/system/abox-acme-renew.service",
                "etc/systemd/system/abox-acme-renew.timer",
            ]
        } else {
            &[core::ACME_PERIODIC_REL]
        };
        for rel in stale {
            let abs = root.join(rel);
            match crate::safe_open::read_capped_string_nofollow(
                &abs,
                crate::safe_open::CAP_CONFIG_BYTES,
            ) {
                Ok(t) if t.contains("# Managed by A-Box") => match std::fs::remove_file(&abs) {
                    Ok(()) => changed.push(format!(
                        "removed stale {rel} (renewal follows current init/ACME state)"
                    )),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => partials.push(format!("removing stale {rel} failed: {e}")),
                },
                Ok(_) => {} // foreign same-name file: kept
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => partials.push(format!(
                    "stale renew file {rel} could not be checked or removed: {e}"
                )),
            }
        }
    }
    // Post-commit: SS unit --acl wiring (idempotent sync) and
    // ownership records. With cn-block ON a sync failure is a
    // partial failure (N-04): the deploy committed but the
    // mainland block may not be enforced -- never report ordinary
    // success. With cn-block off it stays a note.
    match cnblock::sync_configs(root) {
        Ok(notes) => changed.extend(notes),
        Err(e) if cn_on => {
            // b23-4: aggregate and keep going (units/prune/
            // firewall/restart still run); the PARTIAL(rc5)
            // verdict is returned once at the end.
            partials.push(format!(
                "cn-block sync failed: {e}; mainland block may not be enforced on every core"
            ));
        }
        Err(e) => changed.push(format!("cn-block sync after commit: {e}")),
    }
    // Registry users (incl. legacy Bash tags) must have live
    // subscription links after a deploy, not only links that
    // happened to survive in the old uri-list.
    if root.join("etc/ddr/users.d").is_dir() {
        // ds76-2: a rebuild failure after commit leaves stale
        // subscription links; that is PARTIAL(rc5), not a note on
        // a success. (A corrupt registry never reaches here:
        // preserve_existing fail-closes pre-commit.)
        match users::list_registries(root) {
            Ok(r) if r.is_empty() => {}
            Ok(_) => match toolbox::rebuild_subscription(root, &spec.server) {
                Ok(notes) => changed.extend(notes),
                Err(e) => partials.push(format!("subscription rebuild after deploy failed: {e}")),
            },
            Err(e) => partials.push(format!(
                "user registry unreadable after deploy, subscription not rebuilt: {e}"
            )),
        }
    }
    let mut cores = vec![spec.core.name()];
    if spec.core == core::CoreKind::Xray && matches!(spec.mode.as_str(), "ALL" | "HY2") {
        cores.push("hysteria");
    }
    // Bash fusion deploy converges through deploy_xray/deploy_singbox:
    // unit write + service_manager start on the merged config, not
    // config files alone. apply_units also records ownership.
    match service::apply_units(root, &cores, init) {
        Ok(notes) => changed.extend(notes),
        Err(e) => partials.push(format!("apply_units failed: {e}")),
    }
    // Belt-and-braces chown pass now that identities certainly
    // exist; a failure here means the service user cannot read
    // its config, so surface it instead of restarting into FATAL.
    for (rel, _, _) in &files {
        if let Err(e) = tx::chown_service_config(root, rel) {
            partials.push(format!("chown {rel} to service user failed: {e}"));
        }
    }
    // Same belt for the hy2 cert pair: re-running ensure reuses
    // the pair and re-normalizes dir/key ownership now that the
    // account certainly exists (fresh-deploy ordering above is
    // the primary fix; this closes any other late-identity path).
    if hy2_pin.is_some() {
        if let Err(e) = core::ensure_hy2_self_signed_cert(root, &spec) {
            partials.push(format!("hy2 cert ownership normalization failed: {e}"));
        }
    }
    if root.join("etc/ddr/cn-block").is_dir() {
        match schema::record_family(root, "cn-block", init) {
            Ok(notes) => changed.extend(notes),
            Err(e) => changed.push(format!("ownership cn-block: {e}")),
        }
    }
    // The hy2 self-signed cert pair lives under /etc/hysteria
    // whichever core serves hy2. Record exactly those rows under
    // hysteria (never the whole family: a sing-box deploy must not
    // claim a native config/unit/binary), and preserve them
    // through the prune below so a xray->sing-box switch does not
    // delete the cert the new hy2-in references (Sydney
    // 2026-12-14 bugs 1+3).
    let hy2_cert_paths: &[&str] = if hy2_pin.is_some() {
        &[
            "/etc/hysteria",
            "/etc/hysteria/server.crt",
            "/etc/hysteria/server.key",
        ]
    } else {
        &[]
    };
    if !hy2_cert_paths.is_empty() {
        match schema::record_specific_paths(root, "hysteria", hy2_cert_paths) {
            Ok(notes) => changed.extend(notes),
            Err(e) => changed.push(format!("ownership hy2 cert: {e}")),
        }
    }
    // Mode/core switch: prune every other recorded core family
    // (Bash prune_owned_core_families_except) so the old core does
    // not keep serving the previous stack alongside the new one.
    {
        let mut exec = make_executor(g);
        match uninstall::prune_families_except(root, &cores, hy2_cert_paths, init, &mut *exec) {
            Ok(notes) => changed.extend(notes),
            Err(e) => partials.push(format!("prune failed: {e}")),
        }
    }
    // Open the deploy ports on the host firewall (Bash allowPort).
    // Live-gated; offline the exact openings are named.
    {
        let allows = spec.deploy_port_allows();
        if live_allowed(g) {
            let mut exec = make_executor(g);
            let detect = apply::live::detect_backend(&mut *exec);
            match detect.backend {
                Some(backend) => {
                    match apply::live::allow_ports_live(root, backend, &allows, &mut *exec) {
                        Ok(notes) => changed.extend(notes),
                        Err(e) => partials.push(format!("firewall allow failed: {e}")),
                    }
                }
                None => {
                    partials.push(format!(
                        "no firewall backend detected to open {}; open them manually",
                        allows
                            .iter()
                            .map(|(s, p)| format!("{s}/{p}"))
                            .collect::<Vec<_>>()
                            .join(",")
                    ));
                }
            }
        } else if !allows.is_empty() {
            changed.push(i18n::trf(
                &g.lang,
                "v202_live_skipped_firewall",
                &[&allows
                    .iter()
                    .map(|(s, p)| format!("{s}/{p}"))
                    .collect::<Vec<_>>()
                    .join(",")],
            ));
        }
    }
    if let Err(e) = restart_deployed_services(g, &cores, init, &mut changed) {
        partials.push(format!("service restart failed: {e}"));
    }
    // Reality end-to-end verification (Bash FAIL-1): real handshake
    // through the deployed inbound. The inbound tag is vless-in /
    // xhttp (core.rs), never the menu word "vision". A failed or
    // unverifiable handshake is a deploy failure, not a note riding
    // an Ok (reality_verify_deploy returns notes only, so the
    // verdict is read back from them here).
    if spec.wants_vless() || spec.wants_xhttp() {
        let (tag, transport, port) = if spec.wants_xhttp() && !spec.wants_vless() {
            ("xhttp", "xhttp", spec.xhttp_port)
        } else {
            ("vless-in", "tcp", spec.vless_port)
        };
        if live_allowed(g) {
            let mut exec = make_executor(g);
            let verify = bootstrap_guard::reality_verify_deploy(
                root,
                &mut *exec,
                init == schema::Init::Systemd,
                spec.core.name(),
                tag,
                transport,
                port,
                &spec.sni,
                sni_explicit,
                &secrets.reality_public_key,
                &secrets.reality_short_id,
                &secrets.uuid,
            );
            // N-42: publish desired BEFORE propagating a verify
            // failure. The config is committed and running
            // (possibly SNI-switched by the verify loop); leaving
            // desired at the old generation silently forks
            // desired from live and autorecover then judges the
            // new live config against a stale desired. A publish
            // failure leaves the pending marker the probe tick
            // now retries.
            if spec.core == core::CoreKind::Xray && !autorecover::publish_desired_best_effort(root)
            {
                changed.push("note:desired-config publish pending (guard will retry)".into());
            }
            match verify {
                Ok(notes) => {
                    let failed = notes.iter().any(|n| {
                        n.contains("reality NOT ready") || n.contains("reality UNVERIFIED")
                    });
                    changed.extend(notes);
                    if failed {
                        partials.push(format!(
                            "reality verification did not pass: {}",
                            changed
                                .iter()
                                .filter(|n| n.contains("reality"))
                                .cloned()
                                .collect::<Vec<_>>()
                                .join("; ")
                        ));
                    }
                }
                Err(e) => {
                    partials.push(format!("reality verification failed: {e}"));
                }
            }
        } else {
            changed.push(i18n::trf(
                &g.lang,
                "v202_live_skipped_reality",
                &[&spec.sni],
            ));
        }
    }
    if spec.core == core::CoreKind::Xray && !autorecover::publish_desired_best_effort(root) {
        changed.push("note:desired-config publish pending (guard will retry)".into());
    }
    if !partials.is_empty() {
        return Err(std::io::Error::other(format!(
            "PARTIAL(rc5): deploy committed but {} post-commit step(s) failed: {}",
            partials.len(),
            partials.join("; ")
        )));
    }
    Ok(changed)
}

fn do_apply(cmd: &str, m: &Value, g: &Global, json_out: bool) -> i32 {
    let _lock = match tx::acquire_lock(&g.root) {
        Ok(l) => l,
        Err(e) => return emit(json_out, 4, "apply", &format!("lock: {e}")),
    };
    // Conflict check first (rc3), same as plan. ds76-1: feed the
    // real current state (as plan does) so the rc3 detail names
    // the actual current cn_block/core/mode instead of hardcoded
    // empties; an unloadable state falls back to empty, matching
    // plan_with_empty.
    let cur = match g.load_state() {
        Ok(st) => manifest::PlanCurrent {
            cn_block: st.cn_block_enabled(),
            core: if st.env_problems.is_empty() {
                st.env.get("CORE").to_string()
            } else {
                String::new()
            },
            mode: if st.env_problems.is_empty() {
                st.env.get("MODE").to_string()
            } else {
                String::new()
            },
            core_versions: Vec::new(),
        },
        Err(_) => manifest::PlanCurrent {
            cn_block: false,
            core: String::new(),
            mode: String::new(),
            core_versions: Vec::new(),
        },
    };
    let (prc, pdetail) = manifest::plan(cmd, m, &cur);
    if prc == 3 {
        return emit(json_out, 3, "apply", &pdetail);
    }
    let result = match cmd {
        "deploy" => deploy_atomic(g, m),
        "policy" | "upgrade" => apply::apply_config(&g.root, cmd, m),
        _ => Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "cmd")),
    };
    match result {
        Ok(changed) => emit(
            json_out,
            0,
            "apply",
            &format!("applied {} file(s): {}", changed.len(), changed.join(",")),
        ),
        Err(e) => emit(
            json_out,
            // ds76-4: a committed-but-partial apply is rc5, as its
            // PARTIAL(rc5) marker promises, not generic rc4.
            if e.to_string().contains("PARTIAL(rc5)") {
                5
            } else {
                4
            },
            "apply",
            // Post-commit unit/restart failures must not claim a
            // rollback that never happened.
            &if e.to_string().contains("committed") {
                format!("apply failed: {e}")
            } else {
                format!("apply failed, rolled back: {e}")
            },
        ),
    }
}

/// Backup source rels, mirroring apply::BACKUP_FILES (private
/// there) plus etc/ddr/users.d/*.json. Used only for the
/// empty-source pre-check below: if apply gains a source this
/// list lacks, the pre-check can refuse a backup whose only
/// source is the new file (fail-closed, dest untouched) --
/// keep the two lists in sync.
const BACKUP_SOURCE_RELS: &[&str] = &[
    "etc/ddr/.env",
    "etc/ddr/.lang",
    "etc/ddr/.desired_state",
    "etc/ddr/.cn-block-policy.json",
    "etc/ddr/.routing-state",
    "etc/ddr/.routing-state.applied-xray",
    "etc/ddr/.routing-state.applied-singbox",
    "etc/ddr/.managed-core-files.tsv",
    "etc/ddr/.firewall-native.rules",
    "etc/ddr/.dns-state",
    "etc/ddr/.notify.json",
    "etc/ddr/.argo-state",
    "etc/ddr/.argo-token",
    "etc/ddr/.abox-cf-protocol",
    "etc/ddr/.vless-enc-pair",
    "etc/ddr/.extra-uuids",
    "etc/ddr/.shortcut",
    "etc/ddr/subscribe/uri-list.txt",
    "etc/ddr/subscribe/subscription.base64",
    "etc/ddr/xhttp-cdn/state.env",
    "etc/ddr/xhttp-cdn/cert.pem",
    "etc/ddr/xhttp-cdn/key.pem",
    "etc/ddr/A-Box-clash.yaml",
    "usr/local/etc/xray/config.json",
    "etc/sing-box/config.json",
    "etc/hysteria/config.yaml",
    "etc/hysteria/server.crt",
    "etc/hysteria/server.key",
    "etc/shadowsocks/config.json",
    "etc/ddr/warp/wgcf-account.toml",
    "etc/ddr/warp/wgcf-profile.conf",
    "etc/ddr/.abox-wgcf-version",
    "etc/ddr/.abox-wgcf-owned",
];

fn backup_has_source(root: &std::path::Path) -> bool {
    if BACKUP_SOURCE_RELS
        .iter()
        .any(|rel| std::fs::symlink_metadata(root.join(rel)).is_ok())
    {
        return true;
    }
    std::fs::read_dir(root.join("etc/ddr/users.d"))
        .map(|rd| {
            rd.flatten()
                .any(|e| e.file_name().to_string_lossy().ends_with(".json"))
        })
        .unwrap_or(false)
}

/// Backup creation with the empty-bundle refusal on the main
/// side: apply::backup_create happily writes a manifest-only
/// bundle when no source file exists, which then "restores"
/// nothing while looking like a real backup. The empty check
/// runs BEFORE backup_create (b23-3): it swaps the new bundle
/// into dest and deletes the old one, so checking afterwards
/// destroyed a pre-existing good backup on an empty-source
/// attempt. Dest is never touched on refusal.
fn backup_create_nonempty(
    root: &std::path::Path,
    dest: &std::path::Path,
) -> std::io::Result<Vec<String>> {
    if !backup_has_source(root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "backup refused: no backup source files found (empty bundle not created)",
        ));
    }
    let files = apply::backup_create(root, dest)?;
    if files.is_empty() {
        // Source existed at pre-check but staged empty (raced
        // deletion / list drift): report, never delete dest --
        // it may hold the previous good bundle.
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "backup refused: no backup source files found (empty bundle not created)",
        ));
    }
    Ok(files)
}

/// Rollback generation content guard: the retained generation
/// apply::rollback_to_legacy would restore into
/// usr/local/bin/abox-rs must be an ELF binary. A legacy
/// generation seeded from the Bash era can hold A-Box.sh script
/// text; writing that over abox-rs would brick every cron /
/// shortcut / timer entry point. Candidate selection mirrors
/// apply::rollback_to_legacy exactly; no candidate delegates so
/// its NotFound error is preserved.
fn rollback_legacy_guarded(root: &std::path::Path) -> std::io::Result<Vec<String>> {
    let hist = root.join("etc/ddr/core-history/abox");
    let mut gens: Vec<i64> = std::fs::read_dir(&hist)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| e.file_name().to_string_lossy().parse::<i64>().ok())
                .filter(|g| hist.join(g.to_string()).join("binary").is_file())
                .collect()
        })
        .unwrap_or_default();
    gens.sort();
    // N-41: corrupt .ota-seq fails closed here too (shared
    // ota_current), never a guessed 0 candidate selection.
    let (cur_seq, _cur_version) = apply::ota_current(root)?;
    let cursor: Option<i64> = match crate::safe_open::read_capped_string(
        root.join("etc/ddr/.ota-rollback-gen"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) => Some(t.trim().parse::<i64>().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    ".ota-rollback-gen is corrupt ({:?}); refusing rollback until it is fixed or removed manually",
                    t.trim()
                ),
            )
        })?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    // ds15: mirror apply::rollback_to_legacy exactly, including
    // skipping blocklisted generations (fail-closed blocklist
    // read); otherwise the ELF guard could refuse on a blocked
    // non-ELF gen while an older good gen exists, or bless the
    // blocked gen apply would skip.
    let blocked = apply::ota_blocked_hashes(root)?;
    let gen = gens
        .iter()
        .rev()
        .find(|&&g| {
            cursor.is_none_or(|c| g < c)
                && (cur_seq == 0 || g < cur_seq)
                && !crate::safe_open::read_capped(
                    hist.join(g.to_string()).join("binary"),
                    crate::safe_open::CAP_LARGE_BYTES,
                )
                .map(|b| {
                    blocked
                        .iter()
                        .any(|h| h.eq_ignore_ascii_case(&crate::tx::sha256_hex(&b)))
                })
                .unwrap_or(false)
        })
        .copied();
    if let Some(gen) = gen {
        let bin = hist.join(gen.to_string()).join("binary");
        let is_symlink = std::fs::symlink_metadata(&bin)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        let head = crate::safe_open::read_capped(&bin, crate::safe_open::CAP_LARGE_BYTES)
            .unwrap_or_default();
        if is_symlink || !head.starts_with(b"\x7fELF") {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "rollback refused: retained generation {gen} is not an ELF binary \
                     (legacy script content must not be written into usr/local/bin/abox-rs)"
                ),
            ));
        }
    }
    apply::rollback_to_legacy(root)
}

/// SSH port(s) for the firewall anti-lockout accept (N-27):
/// explicit --ssh-port (comma list) wins; live runs probe
/// ss/sshd -T; otherwise the root's sshd_config (+ .d drop-ins)
/// Port lines; default 22 only when nothing says otherwise.
fn discover_ssh_ports(
    g: &Global,
    arg: &dyn Fn(&str) -> Option<String>,
    exec: &mut dyn apply::Executor,
) -> std::io::Result<Vec<u16>> {
    if let Some(raw) = arg("--ssh-port") {
        let mut ports = Vec::new();
        for tok in raw.split(',') {
            match tok.trim().parse::<u32>() {
                Ok(n) if (1..=65535).contains(&n) => ports.push(n as u16),
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("bad --ssh-port entry {tok:?} (want 1-65535)"),
                    ))
                }
            }
        }
        if ports.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "bad --ssh-port (empty)",
            ));
        }
        ports.sort_unstable();
        ports.dedup();
        return Ok(ports);
    }
    if live_allowed(g) {
        let ss = exec
            .run_status(&["ss", "-tlnp"], b"")
            .map(|(_, o)| o)
            .unwrap_or_default();
        let sshd_t = exec
            .run_status(&["sshd", "-T"], b"")
            .map(|(_, o)| o)
            .unwrap_or_default();
        let ports = probe::ssh_ports_discover(&ss, &sshd_t);
        if !ports.is_empty() {
            return Ok(ports);
        }
    }
    let mut ports = Vec::new();
    let mut files = vec![g.root.join("etc/ssh/sshd_config")];
    if let Ok(rd) = std::fs::read_dir(g.root.join("etc/ssh/sshd_config.d")) {
        let mut drop: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "conf"))
            .collect();
        drop.sort();
        files.extend(drop);
    }
    for f in files {
        if let Ok(text) =
            crate::safe_open::read_capped_string(&f, crate::safe_open::CAP_CONFIG_BYTES)
        {
            for p in probe::ssh_ports_from_config(&text) {
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
        }
    }
    if ports.is_empty() {
        ports.push(22);
    }
    ports.sort_unstable();
    Ok(ports)
}

fn domain_cmd(cmd: &str, args: &[String], g: &Global) -> i32 {
    domain_cmd_inner(cmd, args, g, false)
}
/// `lock_held`: caller already holds the root flock
/// (specip_commit spans env+firewall under one lock; the
/// flock is non-blocking and per-open-file, so re-acquiring
/// here would fail against our own hold).
fn domain_cmd_inner(cmd: &str, args: &[String], g: &Global, lock_held: bool) -> i32 {
    if !prod_apply_allowed(g) {
        return emit(
            g.json,
            2,
            cmd,
            "writing to the live host root (/) requires ABOX_RS_ALLOW_PROD_APPLY=1 (or use --root DIR for a staging root)",
        );
    }
    let _lock = if lock_held {
        None
    } else {
        match tx::acquire_lock(&g.root) {
            Ok(l) => Some(l),
            Err(e) => return emit(g.json, 4, cmd, &format!("lock: {e}")),
        }
    };
    let arg = |flag: &str| args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone());
    let mut exec = make_executor(g);
    let result: std::io::Result<Vec<String>> = match cmd {
        "recover" => tx::recover(&g.root).map(|n| vec![format!("recovered {n} journal(s)")]),
        // N-40: no --dest = default home root/A-Box-backups
        // (sandbox-mapped under --root); explicit --dest is the
        // operator's path, unchanged. list with no --dest covers
        // the default + legacy homes; verify needs an explicit
        // bundle.
        "backup" => match arg("--dest") {
            // ds15: `verify` is strict (unauthenticated v4 = error
            // exit); `list --dest` keeps the explicit auth= note.
            Some(d) if matches!(args.first().map(|s| s.as_str()), Some("verify")) => {
                apply::backup_verify_strict(&g.root, &PathBuf::from(d))
            }
            Some(d) if matches!(args.first().map(|s| s.as_str()), Some("list")) => {
                apply::backup_verify_with_root(&g.root, &PathBuf::from(d))
            }
            Some(d) => backup_create_nonempty(&g.root, &PathBuf::from(d)),
            None if matches!(args.first().map(|s| s.as_str()), Some("list")) => {
                apply::backup_list(&g.root)
            }
            None if matches!(args.first().map(|s| s.as_str()), Some("verify")) => {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "backup verify needs --dest DIR (the bundle to verify); backup list shows both homes",
                ))
            }
            None => {
                let dest = apply::unique_backup_dest(&g.root, "backup", now_epoch());
                backup_create_nonempty(&g.root, &dest).map(|files| {
                    let mut lines = vec![format!("backup created: {}", dest.display())];
                    lines.extend(files);
                    lines
                })
            }
        },
        "restore" => match arg("--src") {
            Some(d) => {
                let src = PathBuf::from(d);
                let opts = apply::BackupAuthOpts {
                    confirm_import: args.iter().any(|a| a == "--import-recovery-key"),
                    allow_legacy_v3: args.iter().any(|a| a == "--allow-legacy-v3"),
                    ..Default::default()
                };
                match apply::backup_restore_with_auth(&g.root, &src, &opts) {
                    Err(e)
                        if e.kind() == std::io::ErrorKind::PermissionDenied
                            // ds120: only the recovery-import gate
                            // prompts; the legacy-v3 refusal is also
                            // PermissionDenied and must not.
                            && e.to_string().contains("recovery key import")
                            && !g.json
                            && std::io::IsTerminal::is_terminal(&std::io::stdin()) =>
                    {
                        // Bash prepare_backup_auth_for_manual_restore:
                        // show fingerprint, require the exact phrase.
                        eprintln!("[!] {e}");
                        eprint!("Type IMPORT-RECOVERY-KEY to import this recovery key: ");
                        use std::io::Write;
                        let _ = std::io::stderr().flush();
                        let mut answer = String::new();
                        match std::io::stdin().read_line(&mut answer) {
                            Ok(n) if n > 0 && answer.trim() == "IMPORT-RECOVERY-KEY" => {
                                apply::backup_restore_with_auth(
                                    &g.root,
                                    &src,
                                    &apply::BackupAuthOpts {
                                        confirm_import: true,
                                        allow_legacy_v3: opts.allow_legacy_v3,
                                        ..Default::default()
                                    },
                                )
                            }
                            _ => Err(e),
                        }
                    }
                    other => other,
                }
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "--src required",
            )),
        },
        "service" => {
            let cores_owned: Vec<String> = arg("--cores")
                .map(|s| s.split(',').map(|x| x.to_string()).collect())
                .unwrap_or_else(|| vec!["xray".to_string()]);
            let cores: Vec<&str> = cores_owned.iter().map(|s| s.as_str()).collect();
            let init = match arg("--init") {
                Some(v) => match schema::Init::parse(&v) {
                    Ok(i) => i,
                    Err(e) => return emit(g.json, 2, cmd, &e.to_string()),
                },
                None => schema::Init::detect(&g.root),
            };
            apply::apply_service_units_init(&g.root, &cores, init, &mut *exec).and_then(|changed| {
                if live_allowed(g) {
                    let mut notes = Vec::new();
                    for c in &cores {
                        for action in ["enable", "start", "is-active"] {
                            // Route by init family: OpenRC hosts have
                            // no systemctl to call.
                            let rep = match init {
                                schema::Init::Systemd => {
                                    apply::live::systemctl(&g.root, &mut *exec, action, Some(c))
                                }
                                schema::Init::OpenRc => {
                                    apply::live::openrc(&g.root, &mut *exec, action, c)
                                }
                            };
                            match rep {
                                Ok(rep)
                                    if matches!(
                                        rep.outcome,
                                        apply::live::SvcOutcome::Skipped(_)
                                    ) =>
                                {
                                    return Err(std::io::Error::other(format!(
                                        "{c}:{action} skipped: {:?} (not claimed done)",
                                        rep.outcome
                                    )))
                                }
                                Ok(rep) => notes.push(format!("{c}:{action}={:?}", rep.outcome)),
                                Err(e) => return Err(e),
                            }
                        }
                    }
                    Ok([changed, notes].concat())
                } else {
                    Ok(changed)
                }
            })
        }
        "firewall" => {
            // Illegal ports are argv errors (rc2), never silently
            // dropped: 443,abc must not become just 443.
            let ports: Vec<u16> = match arg("--ports") {
                None => Vec::new(),
                Some(raw) => {
                    let mut v = Vec::new();
                    for tok in raw.split(',') {
                        match tok.trim().parse::<u32>() {
                            Ok(n) if (1..=65535).contains(&n) => v.push(n as u16),
                            _ => {
                                return emit(
                                    g.json,
                                    2,
                                    cmd,
                                    &format!("bad --ports entry {tok:?} (want 1-65535)"),
                                )
                            }
                        }
                    }
                    v
                }
            };
            let srcs: Vec<String> = arg("--allow")
                .unwrap_or_default()
                .split(',')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            (|| -> std::io::Result<Vec<String>> {
                let backend = match arg("--backend") {
                    Some(b) => apply::live::FwBackend::parse(&b).ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("bad backend {b}"),
                        )
                    })?,
                    // Removal must target the backend that was
                    // actually applied (registry), not whatever
                    // detection guesses today.
                    None if args.iter().any(|a| a == "--remove") => {
                        match apply::live::registry_backend(&g.root) {
                            Some(b) => b,
                            None if live_allowed(g) => {
                                apply::live::detect_backend(&mut *exec).backend.ok_or_else(
                                    || std::io::Error::other("no firewall backend detected"),
                                )?
                            }
                            None => apply::live::FwBackend::Iptables(
                                apply::live::IptablesVariant::Unknown,
                            ),
                        }
                    }
                    None if live_allowed(g) => apply::live::detect_backend(&mut *exec)
                        .backend
                        .ok_or_else(|| std::io::Error::other("no firewall backend detected"))?,
                    None => apply::live::FwBackend::Iptables(apply::live::IptablesVariant::Unknown),
                };
                // N-27: SSH accept follows the real sshd port(s),
                // never a hardcoded 22 that locks out non-22 SSH.
                let ssh_ports = discover_ssh_ports(g, &arg, &mut *exec)?;
                let spec = apply::live::FwSpec::with_ssh_ports(&ports, &srcs, &ssh_ports)?;
                if args.iter().any(|a| a == "--remove") {
                    apply::live::remove_firewall_live(&g.root, backend, &spec, &mut *exec)
                } else {
                    apply::live::apply_firewall_live(&g.root, backend, &spec, &mut *exec)
                }
            })()
        }
        "ota" if matches!(args.first().map(|s| s.as_str()), Some("check" | "update")) => {
            // Signed OTA downloader (ota_download.rs): meta +
            // package come from the fixed abox-ota release over
            // https; network actions share the --live dual gate
            // with every other download (core/geo/toolbox).
            if !live_allowed(g) {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "ota check/update downloads require --live + ABOX_RS_ALLOW_LIVE=1 (or use ota --pkg F --meta F offline)",
                ))
            } else if args[0] == "check" {
                ota_download::ota_check(&g.root, &mut *exec, now_epoch())
            } else {
                ota_download::ota_update(&g.root, &mut *exec, now_epoch())
            }
        }
        "ota" => match (arg("--pkg"), arg("--meta")) {
            (Some(p), Some(mf)) => {
                let meta: Value =
                    crate::safe_open::read_capped_string(&mf, crate::safe_open::CAP_CONFIG_BYTES)
                        .ok()
                        .and_then(|t| serde_json::from_str(&t).ok())
                        .unwrap_or(Value::Null);
                // Signature is mandatory, enforced inside
                // apply::apply_ota itself (Ed25519 over the
                // canonical meta, compiled-in trust root, plus
                // seq>0 / expires>0): there is no staged warning
                // path and no caller flag can admit an unsigned
                // package. --require-sig is accepted for CLI
                // compatibility and is now a no-op.
                apply::apply_ota(&g.root, &PathBuf::from(p), &meta, now_epoch())
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "usage: ota check|update [--live] | ota --pkg F --meta F",
            )),
        },
        "core" => {
            let name = arg("--name").unwrap_or_else(|| "xray".into());
            let version = arg("--version").unwrap_or_default();
            let arch = match arg("--arch") {
                Some(a) => match core::Arch::parse(&a) {
                    Ok(v) => v,
                    Err(e) => return emit(g.json, 2, cmd, &e.to_string()),
                },
                None => core::Arch::detect().unwrap_or(core::Arch::X86_64),
            };
            (|| -> std::io::Result<Vec<String>> {
                let kind = core::CoreKind::parse(&name)?;
                // Libc from the TARGET root, not the build env
                // (N-06); --libc overrides explicitly.
                let libc = match arg("--libc") {
                    Some(v) => core::Libc::parse(&v)?,
                    None => core::Libc::detect_at(&g.root)?,
                };
                let spec = core::asset_spec_libc(kind, &version, arch, libc)?;
                let allow_unverified = args.iter().any(|a| a == "--allow-unverified-archive");
                let mut sha = arg("--sha256");
                let mut notes: Vec<String> = Vec::new();
                let archive = match arg("--archive") {
                    Some(a) => {
                        if sha.is_none() && !allow_unverified {
                            return Err(werr(
                                "core install refused: --sha256 is required for a local                                  archive (or --allow-unverified-archive if you vouch for it)",
                            ));
                        }
                        PathBuf::from(a)
                    }
                    None => {
                        if !live_allowed(g) {
                            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied,
                                "core download requires --live + ABOX_RS_ALLOW_LIVE=1 (or --archive FILE)"));
                        }
                        if allow_unverified {
                            return Err(werr(
                                "--allow-unverified-archive never applies to downloads;                                  pass --sha256 or use the upstream digest",
                            ));
                        }
                        // No --sha256: fetch the upstream-published
                        // digest BEFORE downloading (fail-closed).
                        if sha.is_none() {
                            sha = Some(core::fetch_asset_digest(&mut *exec, &spec)?);
                            notes.push("archive sha256 taken from upstream release digest".into());
                        }
                        let dest = g.root.join("etc/ddr/.core-download").join(&spec.asset_name);
                        crate::safe_open::ensure_state_dir(&g.root)?;
                        crate::safe_open::ensure_private_dir(&g.root, "etc/ddr/.core-download")?;
                        core::download(&mut *exec, &spec, &dest)?;
                        dest
                    }
                };
                let rep = match &sha {
                    Some(sha) => core::install_core(&g.root, &spec, &archive, Some(sha))?,
                    None => {
                        notes.push(
                            "WARNING: installed from a local archive WITHOUT sha256                              verification (--allow-unverified-archive)"
                                .into(),
                        );
                        core::install_core_allow_unverified(&g.root, &spec, &archive)?
                    }
                };
                notes.push(format!(
                    "{} {} ({}) -> {} sha256={} unchanged={} history={} registry={}",
                    rep.core.name(),
                    rep.version,
                    spec.tag,
                    rep.bin_rel,
                    rep.sha256,
                    rep.unchanged,
                    rep.history_rel.as_deref().unwrap_or("-"),
                    rep.registry_rel
                ));
                // D2: a swapped binary is not a running upgrade.
                // Restart + health gate live (rollback to the
                // retained generation on red, like the menu
                // guarded path); offline says restart-required.
                if rep.unchanged {
                    notes.push(format!(
                        "note: {} binary unchanged; running process already executes it",
                        rep.core.name()
                    ));
                } else {
                    let init = match arg("--init") {
                        Some(v) => schema::Init::parse(&v)?,
                        None => schema::Init::detect(&g.root),
                    };
                    match restart_core_after_swap(g, &mut *exec, init, kind) {
                        Ok(n) => notes.extend(n),
                        Err(e) => {
                            let selector = rep
                                .history_rel
                                .as_deref()
                                .and_then(|h| h.split('/').nth(4))
                                .map(String::from);
                            if live_allowed(g) && selector.is_some() {
                                match service::rollback_core(
                                    &g.root,
                                    kind.name(),
                                    selector.as_deref(),
                                    init,
                                ) {
                                    Ok(rb) => {
                                        let unit =
                                            service::unit_name(kind.name()).unwrap_or(kind.name());
                                        let argv = core_restart_argv(init, unit);
                                        let refs: Vec<&str> =
                                            argv.iter().map(String::as_str).collect();
                                        let re = exec
                                            .run(&refs)
                                            .map(|_| "restarted".to_string())
                                            .unwrap_or_else(|e2| {
                                                format!("restart of rolled-back core FAILED: {e2}")
                                            });
                                        return Err(werr(format!(
                                            "{e}; rolled back {} ({}) and {re}",
                                            kind.name(),
                                            rb.join("; ")
                                        )));
                                    }
                                    Err(e2) => {
                                        return Err(werr(format!(
                                            "{e}; ROLLBACK FAILED ({e2}) -- new {} binary is still installed, manual recovery required",
                                            kind.name()
                                        )));
                                    }
                                }
                            }
                            return Err(e);
                        }
                    }
                }
                Ok(notes)
            })()
        }
        "svc" => {
            let action = arg("--action").unwrap_or_else(|| "is-active".into());
            let unit = arg("--unit");
            let init = match arg("--init") {
                Some(v) => match schema::Init::parse(&v) {
                    Ok(i) => i,
                    Err(e) => return emit(g.json, 2, cmd, &e.to_string()),
                },
                None => schema::Init::detect(&g.root),
            };
            match init {
                schema::Init::Systemd => apply::live::systemctl(
                    &g.root,
                    &mut *exec,
                    &action,
                    if action == "daemon-reload" {
                        None
                    } else {
                        unit.as_deref()
                    },
                )
                .and_then(|rep| {
                    if matches!(rep.outcome, apply::live::SvcOutcome::Skipped(_)) {
                        Err(std::io::Error::other(format!(
                            "{}:{} skipped: {:?} (not claimed done)",
                            rep.unit, rep.action, rep.outcome
                        )))
                    } else {
                        Ok(vec![format!(
                            "{}:{}={:?}",
                            rep.unit, rep.action, rep.outcome
                        )])
                    }
                }),
                schema::Init::OpenRc => {
                    if action == "daemon-reload" {
                        Ok(vec![
                            "openrc:daemon-reload=Skipped(no daemon to reload)".into()
                        ])
                    } else {
                        match unit.as_deref() {
                            Some(u) => apply::live::openrc(&g.root, &mut *exec, &action, u)
                                .and_then(|rep| {
                                    if matches!(rep.outcome, apply::live::SvcOutcome::Skipped(_)) {
                                        Err(std::io::Error::other(format!(
                                            "{}:{} skipped: {:?} (not claimed done)",
                                            rep.unit, rep.action, rep.outcome
                                        )))
                                    } else {
                                        Ok(vec![format!(
                                            "{}:{}={:?}",
                                            rep.unit, rep.action, rep.outcome
                                        )])
                                    }
                                }),
                            None => Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "--unit required",
                            )),
                        }
                    }
                }
            }
        }
        "rollback-legacy" => rollback_legacy_guarded(&g.root),
        _ => Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "cmd")),
    };
    if g.suppress_output {
        return match result {
            Ok(_) => 0,
            Err(e) if e.to_string().contains("PARTIAL(rc5)") => 5,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => 2,
            Err(_) => 4,
        };
    }
    match result {
        Ok(changed) => {
            let detail = format!(
                "{}: {}{}",
                cmd,
                changed.join(","),
                if exec.log().is_empty() {
                    String::new()
                } else {
                    format!("; exec=[{}]", exec.log().join("; "))
                }
            );
            emit_data(
                g.json,
                0,
                cmd,
                &detail,
                Some(json!({"lines": changed, "exec": exec.log()})),
            )
        }
        Err(e) if e.to_string().contains("PARTIAL(rc5)") => {
            emit(g.json, 5, cmd, &format!("{cmd} partial failure: {e}"))
        }
        // N-27: not every failure rolled back (invalid input never
        // started a transaction; a post-commit failure did not
        // roll back either). rc2 = argv/input, rc4 = operation.
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
            emit(g.json, 2, cmd, &format!("{cmd} invalid input: {e}"))
        }
        Err(e) => emit(g.json, 4, cmd, &format!("{cmd} failed: {e}")),
    }
}

/// Phase5A/5B domain commands. All mutating ones share the domain
/// gates: --root sandbox (or prod approval env) + dual-version lock.
// ---- Wiring leg 1: argo_cdn / health / ops / proto2 / wallos_acme ----
// Those modules are pure judgement/render layers; this section is
// their IO shell: sandbox --root writes via Tx, external processes
// only through live_step (dual gate --live + ABOX_RS_ALLOW_LIVE=1,
// otherwise the exact would-run argv is reported, never executed).
fn werr(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, msg.into())
}
/// Operational failure (restart/health/firewall/sysctl/...):
/// NOT InvalidInput, so dispatch maps it to rc4, not rc2
/// (N-27: rc2 = argv/input only).
fn wop(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::other(msg.into())
}
/// Roll back a failed Tx, surfacing a rollback failure as
/// PARTIAL(rc5) (b24-1): the tree may be half-changed and the
/// journal under etc/ddr/.tx is kept for `recover`, so the
/// caller must not see only the original (possibly rc2) error.
fn rollback_or_partial(tx: tx::Tx, e: std::io::Error) -> std::io::Error {
    match tx.rollback() {
        Ok(()) => e,
        Err(re) => std::io::Error::other(format!(
            "PARTIAL(rc5): {e}; rollback ALSO failed ({re}); tree may be half-changed, \
             journal kept under etc/ddr/.tx -- run recover before retrying"
        )),
    }
}
fn wwrite(
    root: &std::path::Path,
    files: &[(String, Vec<u8>, u32)],
) -> std::io::Result<Vec<String>> {
    let mut tx = tx::Tx::begin(root)?;
    let r = (|| -> std::io::Result<()> {
        for (rel, data, mode) in files {
            tx.write_owned(rel, data, *mode, tx::owned_for_rel(root, rel))?;
        }
        Ok(())
    })();
    match r {
        Ok(()) => tx.commit()?,
        Err(e) => return Err(rollback_or_partial(tx, e)),
    }
    Ok(files.iter().map(|(rel, _, _)| rel.clone()).collect())
}
fn wdelete(root: &std::path::Path, rels: &[&str]) -> std::io::Result<()> {
    let mut tx = tx::Tx::begin(root)?;
    let r = (|| -> std::io::Result<()> {
        for rel in rels {
            tx.delete(rel)?;
        }
        Ok(())
    })();
    match r {
        Ok(()) => tx.commit(),
        Err(e) => Err(rollback_or_partial(tx, e)),
    }
}

/// Pre-write snapshot of a file set (b26-2/b27-1): `None` = the
/// file did not exist, so restoring deletes it again. Only
/// regular files snapshot; anything else (symlink/dir) is an
/// error before any write, never silently replaced.
type FileSnapshot = Vec<(String, Option<(Vec<u8>, u32)>)>;

fn snapshot_files(root: &std::path::Path, rels: &[&str]) -> std::io::Result<FileSnapshot> {
    use std::os::unix::fs::MetadataExt;
    let mut out: FileSnapshot = Vec::new();
    for rel in rels {
        if out.iter().any(|(r, _)| r == rel) {
            continue;
        }
        match std::fs::symlink_metadata(root.join(rel)) {
            Ok(m) if m.file_type().is_file() => {
                let bytes = crate::safe_open::read_capped_nofollow(
                    root.join(rel),
                    crate::safe_open::CAP_LARGE_BYTES,
                )?;
                out.push((rel.to_string(), Some((bytes, m.mode() & 0o7777))));
            }
            Ok(_) => {
                return Err(werr(format!(
                    "{rel} is not a regular file; refusing to snapshot/replace it"
                )))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                out.push((rel.to_string(), None));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// Restore a snapshot in one Tx (write back prior bytes/modes,
/// delete files that did not exist before).
fn restore_files(root: &std::path::Path, snap: &FileSnapshot) -> std::io::Result<()> {
    let mut tx = tx::Tx::begin(root)?;
    let r = (|| -> std::io::Result<()> {
        for (rel, prior) in snap {
            match prior {
                Some((bytes, mode)) => {
                    tx.write_owned(rel, bytes, *mode, tx::owned_for_rel(root, rel))?
                }
                None => tx.delete(rel)?,
            }
        }
        Ok(())
    })();
    match r {
        Ok(()) => tx.commit(),
        Err(e) => Err(rollback_or_partial(tx, e)),
    }
}

/// Restart `units` in order; on any failure restore `snap`
/// (the pre-write file set) and restart every unit that was
/// already restarted plus the failed one, so persistent state
/// and running cores return to the pre-write configuration
/// together (b26-2). A restore/restart-back failure is
/// PARTIAL(rc5): the tree may be half-changed.
fn restart_or_restore(
    root: &std::path::Path,
    live: bool,
    exec: &mut dyn apply::Executor,
    init: schema::Init,
    units: &[&str],
    snap: &FileSnapshot,
    notes: &mut Vec<String>,
) -> std::io::Result<()> {
    let mut restarted: Vec<&str> = Vec::new();
    for unit in units {
        if let Err(e) = wsvc_live(live, exec, init, "restart", unit, notes) {
            let mut undo: Vec<&str> = restarted.clone();
            undo.push(unit);
            let mut problems: Vec<String> = Vec::new();
            if let Err(re) = restore_files(root, snap) {
                problems.push(format!("restoring previous files failed: {re}"));
            }
            for u in &undo {
                if let Err(re) = wsvc_live(live, exec, init, "restart", u, notes) {
                    problems.push(format!("restarting {u} on restored config failed: {re}"));
                }
            }
            return Err(if problems.is_empty() {
                wop(format!(
                    "restarting {unit} failed ({e}); previous config/state restored and {} restarted on it -- nothing claimed updated",
                    undo.join(", ")
                ))
            } else {
                std::io::Error::other(format!(
                    "PARTIAL(rc5): restarting {unit} failed ({e}); rollback incomplete: {}",
                    problems.join("; ")
                ))
            });
        }
        restarted.push(unit);
    }
    Ok(())
}

/// Reality/TLS SNI values named in a core config (serverNames /
/// server_name / dest host), for diagnosis only. Values are
/// validated by the caller; secrets are never collected.
fn collect_diag_snis(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                match k.as_str() {
                    "serverNames" => {
                        if let Some(arr) = val.as_array() {
                            out.extend(arr.iter().filter_map(|x| x.as_str().map(String::from)));
                        }
                    }
                    "server_name" | "serverName" => {
                        if let Some(x) = val.as_str() {
                            out.push(x.to_string());
                        }
                    }
                    "dest" => {
                        if let Some(x) = val.as_str() {
                            let host = x.rsplit_once(':').map(|(h, _)| h).unwrap_or(x);
                            out.push(host.trim_matches(['[', ']']).to_string());
                        }
                    }
                    _ => {}
                }
                collect_diag_snis(val, out);
            }
        }
        Value::Array(arr) => {
            for val in arr {
                collect_diag_snis(val, out);
            }
        }
        _ => {}
    }
}
fn wcfg(root: &std::path::Path, rel: &str, singbox: bool) -> std::io::Result<Value> {
    match crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES) {
        // Only a genuinely absent config gets the default object.
        // An existing-but-empty or unreadable config is an error:
        // treating it as absent let health report config_ok=true
        // for a broken file and let editors overwrite it from a
        // blank slate.
        Ok(t) if t.trim().is_empty() => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{rel}: config file is empty"),
        )),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        Ok(t) => {
            let cfg = jsonc::parse_jsonc(&t).map_err(|e| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{rel}: {e}"))
            })?;
            // A core config is a JSON object; an array/string/number
            // file is malformed input, not a reason to panic in the
            // callers that splice into it via as_object_mut().
            if cfg.is_object() {
                Ok(cfg)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{rel}: config is not a JSON object"),
                ))
            }
        }
        Err(_) if singbox => Ok(
            json!({"log":{"level":"warn","timestamp":true},"inbounds":[],
            // S2: no deprecated sing-box block outbound (unreferenced).
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"final":"direct","auto_detect_interface":true,"rules":[]}}),
        ),
        Err(_) => Ok(json!({"log":{"loglevel":"warning"},"inbounds":[],
            "outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],
            "routing":{"domainStrategy":"AsIs","rules":[]}})),
    }
}
/// Content-level config validity for health legs (shard-80):
/// existence/extension is never enough. YAML needs a top-level
/// listen port, JSON must be non-empty and parse as an object
/// (wcfg defaults would fake-pass empty/missing files), and a
/// native shadowsocks config needs a valid server_port.
/// shadowsocks server_port as number or numeric string (both
/// shapes occur in the wild). One parser for the content check
/// and the health-gate port list (b24-6): they drifted, and a
/// string-port config passed content yet yielded no ports, so
/// the health gate never went green for a healthy core.
fn parse_server_port(v: &Value) -> Option<u16> {
    let p = match v {
        Value::Number(n) => n.as_u64()?,
        Value::String(s) => s.trim().parse::<u64>().ok()?,
        _ => return None,
    };
    (1..=65535).contains(&p).then_some(p as u16)
}
fn core_config_content_ok(root: &std::path::Path, rel: &str) -> bool {
    let Ok(text) =
        crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES)
    else {
        return false;
    };
    if rel.ends_with(".yaml") {
        return !health::hy2_listen_ports(&text).is_empty();
    }
    if text.trim().is_empty() {
        return false;
    }
    let Ok(cfg) = wcfg(root, rel, rel.contains("sing-box")) else {
        return false;
    };
    if rel.ends_with("shadowsocks/config.json") {
        return cfg
            .get("server_port")
            .is_some_and(|v| parse_server_port(v).is_some());
    }
    true
}
/// DS81-7: strict config read for ops clash. Missing file is
/// None (MODE fallback); a present-but-unreadable/empty/corrupt/
/// non-object config is an error, never silently "no config"
/// (which generated nodes for a deployment that does not exist).
/// `wcfg` keeps its default-config semantics for other callers.
fn wcfg_strict_opt(root: &std::path::Path, rel: &str) -> std::io::Result<Option<Value>> {
    let text = match crate::safe_open::read_capped_string(
        root.join(rel),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(werr(format!("ops clash: cannot read {rel}: {e}"))),
    };
    if text.trim().is_empty() {
        return Err(werr(format!(
            "ops clash: {rel} is empty; refusing MODE fallback over a present config"
        )));
    }
    let cfg =
        jsonc::parse_jsonc(&text).map_err(|e| werr(format!("ops clash: {rel} is corrupt: {e}")))?;
    if !cfg.is_object() {
        return Err(werr(format!(
            "ops clash: {rel} is not a JSON object; refusing MODE fallback"
        )));
    }
    Ok(Some(cfg))
}

/// DS81-6: exact first-field match for fstab/proc-swaps lines.
/// Prefix matching mistook /swapfile.old and /swapfile2 for
/// /swapfile; comment lines have "#" as first field and never
/// match a path.
fn first_field_is(line: &str, path: &str) -> bool {
    line.split_whitespace().next() == Some(path)
}

/// b29-1: validate the A-Box swap fstab block structure exactly
/// before swap remove touches anything. Returns the stripped
/// fstab, or None when there is no block and no /swapfile entry
/// (nothing persistent points at the file). Any malformed marker
/// structure (END before BEGIN, duplicates, unclosed, substring-
/// only markers, foreign lines inside the block, a /swapfile
/// entry outside the block) refuses: the old substring gate plus
/// trim-match strip loop could discard every line after BEGIN
/// through EOF or keep a stale entry.
fn strip_abox_swap_block(fstab: &str) -> std::io::Result<Option<String>> {
    let refuse = |why: &str| {
        Err(werr(format!(
            "swap remove refused: fstab A-Box swap block {why}; fix /etc/fstab manually (nothing changed)"
        )))
    };
    let lines: Vec<&str> = fstab.lines().collect();
    let mut begins: Vec<usize> = Vec::new();
    let mut ends: Vec<usize> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t == "# A-Box swap BEGIN" {
            begins.push(i);
        } else if line.contains("# A-Box swap BEGIN") {
            return refuse("has a non-exact BEGIN marker line");
        }
        if t == "# A-Box swap END" {
            ends.push(i);
        } else if line.contains("# A-Box swap END") {
            return refuse("has a non-exact END marker line");
        }
    }
    let entry_outside = |skip: Option<(usize, usize)>| {
        lines.iter().enumerate().any(|(i, l)| {
            let inside = skip.is_some_and(|(b, e)| i > b && i < e);
            !inside && !l.trim().starts_with('#') && first_field_is(l, ops::SWAPFILE_PATH)
        })
    };
    match (begins.as_slice(), ends.as_slice()) {
        ([], []) => {
            if entry_outside(None) {
                return refuse("is absent but a /swapfile entry exists outside it");
            }
            Ok(None)
        }
        ([b], [e]) if b < e => {
            let interior: Vec<&str> = lines[b + 1..*e]
                .iter()
                .copied()
                .filter(|l| !l.trim().is_empty())
                .collect();
            if interior.len() != 1
                || interior[0].trim().starts_with('#')
                || !first_field_is(interior[0], ops::SWAPFILE_PATH)
            {
                return refuse("does not contain exactly the expected /swapfile entry");
            }
            if entry_outside(Some((*b, *e))) {
                return refuse("is present but another /swapfile entry exists outside it");
            }
            let kept: Vec<&str> = lines
                .iter()
                .enumerate()
                .filter(|(i, _)| i < b || i > e)
                .map(|(_, l)| *l)
                .collect();
            let mut out = kept.join("\n");
            if !out.is_empty() {
                out.push('\n');
            }
            Ok(Some(out))
        }
        _ => refuse("markers are duplicated, unclosed, or out of order"),
    }
}

/// DS81-1: read etc/fstab distinguishing missing from unreadable,
/// and compute fstab_safe (regular file, root-owned, not
/// group/other-writable) instead of hardcoding true. A read
/// error aborts before any swap action: treating it as an empty
/// fstab would let apply overwrite every mount entry with just
/// the swap block. Missing fstab has no entries to lose: safe.
fn read_fstab(root: &std::path::Path) -> std::io::Result<(String, bool)> {
    use std::os::unix::fs::MetadataExt;
    let path = root.join("etc/fstab");
    let text = match crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES)
    {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((String::new(), true)),
        Err(e) => {
            return Err(werr(format!(
                "ops swap: cannot read etc/fstab ({e}); refusing to treat it as empty"
            )))
        }
    };
    let safe = match std::fs::symlink_metadata(&path) {
        Ok(m) => m.is_file() && m.uid() == 0 && m.gid() == 0 && m.mode() & 0o022 == 0,
        Err(_) => false,
    };
    Ok((text, safe))
}

/// DS81-2: collect real zram facts from proc/swaps + sysfs
/// instead of planning Create from fabricated facts. No zram
/// state writer exists in-tree, so any active zram device is
/// foreign (refuse) rather than ours; unreadable proc/swaps
/// (other than missing) refuses via kernel_support=false,
/// since inactivity could not be proven.
fn collect_zram_facts(root: &std::path::Path, mem_kb: u64) -> ops::ZramFacts {
    let mut active_zram_devs: Vec<String> = Vec::new();
    let mut swaps_readable = true;
    match crate::safe_open::read_capped_string(
        root.join("proc/swaps"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(text) => {
            for line in text.lines().skip(1) {
                if let Some(dev) = line.split_whitespace().next() {
                    if dev.starts_with("/dev/zram")
                        && dev["/dev/zram".len()..].bytes().all(|b| b.is_ascii_digit())
                        && dev.len() > "/dev/zram".len()
                    {
                        active_zram_devs.push(dev.to_string());
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => swaps_readable = false,
    }
    let kernel_support = swaps_readable
        && (root.join("sys/module/zram").exists()
            || root.join("sys/block/zram0").exists()
            || root.join("sys/class/zram-control").exists());
    let supported_algos: Vec<String> = crate::safe_open::read_capped_string(
        root.join("sys/block/zram0/comp_algorithm"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .map(|t| {
        t.split_whitespace()
            .map(|a| a.trim_matches(|c| c == '[' || c == ']').to_string())
            .collect()
    })
    .unwrap_or_default();
    ops::ZramFacts {
        active_zram_devs,
        recorded_dev: None,
        recorded_boot: None,
        current_boot: None,
        kernel_support,
        mem_kb,
        supported_algos,
    }
}

/// Subscription text with only the named link identities
/// (scheme, fragment) stripped/replaced; every other protocol's
/// and every registry user's link is preserved verbatim.
fn wsub(root: &std::path::Path, strip: &[(&str, &str)], links: &[String]) -> String {
    core::subscription::merge(&core::subscription::read_existing(root), strip, links)
}
fn wlive(
    g: &Global,
    exec: &mut dyn apply::Executor,
    argv: &[&str],
    what: &str,
    notes: &mut Vec<String>,
) -> std::io::Result<()> {
    wlive_live(live_allowed(g), exec, argv, what, notes)
}
fn wlive_live(
    live: bool,
    exec: &mut dyn apply::Executor,
    argv: &[&str],
    what: &str,
    notes: &mut Vec<String>,
) -> std::io::Result<()> {
    wlive_bool(live, exec, argv, what, notes)
}

/// Executor-injected core of wlive (ds125): `live` is explicit
/// so unit tests can prove the live argv/order with a
/// RecordExecutor instead of opening the host live gates.
fn wlive_bool(
    live: bool,
    exec: &mut dyn apply::Executor,
    argv: &[&str],
    what: &str,
    notes: &mut Vec<String>,
) -> std::io::Result<()> {
    if live {
        exec.run(argv)?;
        notes.push(format!("live: {what} done"));
    } else {
        notes.push(format!(
            "live skipped ({what}): needs --live + ABOX_RS_ALLOW_LIVE=1; would run: {}",
            argv.join(" ")
        ));
    }
    Ok(())
}
/// Service action routed by init family (OpenRC hosts have no
/// systemctl): restart / enable-now / disable-now. Offline the
/// exact would-run argv for THIS init is reported.
/// H-18 argo deploy preflight: refuse foreign unit files,
/// ensure the abox-argo identity (production) and pre-create
/// unit logs root:abox-argo 0660 BEFORE any unit naming
/// User=abox-argo is written or started. A managed legacy
/// (root) unit is migrated by the caller's rewrite; note it.
/// DS-79: the unit's actual run user, parsed from the real
/// directive (systemd `[Service] User=` / OpenRC
/// `command_user=`), never from a substring anywhere in the
/// file (a comment or path mentioning abox-argo in a root unit
/// must not read as migrated). `None` = no explicit user
/// (init default: root). Conflicting or malformed directives
/// yield `Some("?unknown")`.
fn argo_unit_run_user(text: &str, init: schema::Init) -> Option<String> {
    let mut users: Vec<String> = Vec::new();
    match init {
        schema::Init::Systemd => {
            let mut in_service = false;
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                    continue;
                }
                if line.starts_with('[') {
                    in_service = line == "[Service]";
                    continue;
                }
                if in_service {
                    if let Some(v) = line.strip_prefix("User=") {
                        users.push(v.trim().to_string());
                    }
                }
            }
        }
        schema::Init::OpenRc => {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some(v) = line.strip_prefix("command_user=") {
                    let v = v.trim().trim_matches(|c| c == '"' || c == '\'');
                    users.push(v.split(':').next().unwrap_or_default().to_string());
                }
            }
        }
    }
    // An empty assignment resets to the default (root).
    if users.last().is_some_and(|u| u.is_empty()) {
        return None;
    }
    users.retain(|u| !u.is_empty());
    users.dedup();
    match users.len() {
        0 => None,
        1 => {
            let u = users.into_iter().next().unwrap();
            let sane = u.len() <= 64
                && u.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
            Some(if sane { u } else { "?unknown".into() })
        }
        _ => Some("?unknown".into()),
    }
}

fn argo_prepare(
    root: &std::path::Path,
    init: schema::Init,
    units: &[&str],
) -> std::io::Result<Vec<String>> {
    let mut notes = Vec::new();
    for u in units {
        let rel = match init {
            schema::Init::Systemd => format!("etc/systemd/system/{u}.service"),
            schema::Init::OpenRc => format!("etc/init.d/{u}"),
        };
        if service::check_argo_unit_ours(root, &rel)? {
            let text = crate::safe_open::read_capped_string(
                root.join(&rel),
                crate::safe_open::CAP_CONFIG_BYTES,
            )
            .unwrap_or_default();
            if argo_unit_run_user(&text, init).as_deref() != Some("abox-argo") {
                notes.push(format!(
                    "argo unit {u}: legacy root unit migrated to abox-argo"
                ));
            }
        }
    }
    let (gid, id_notes) = service::ensure_argo_identity(root)?;
    notes.extend(id_notes);
    for u in units {
        notes.push(service::ensure_argo_log(root, u, gid)?);
    }
    Ok(notes)
}

fn wsvc(
    g: &Global,
    exec: &mut dyn apply::Executor,
    init: schema::Init,
    action: &str,
    unit: &str,
    notes: &mut Vec<String>,
) -> std::io::Result<()> {
    wsvc_live(live_allowed(g), exec, init, action, unit, notes)
}

fn wsvc_live(
    live: bool,
    exec: &mut dyn apply::Executor,
    init: schema::Init,
    action: &str,
    unit: &str,
    notes: &mut Vec<String>,
) -> std::io::Result<()> {
    if init == schema::Init::OpenRc && unit.ends_with(".timer") {
        // systemd timers have no OpenRC equivalent in the rendered
        // file set (core::acme_timer_files is systemd-only): say so,
        // never rc-update a .timer name and claim renewal is armed.
        notes.push(format!(
            "{unit} is a systemd timer; OpenRC renewal runs via etc/periodic/daily/abox-acme-renew (installed by acme apply/deploy)"
        ));
        if live {
            return Err(werr(format!(
                "{unit}: systemd timer cannot be enabled on OpenRC; renewal not armed"
            )));
        }
        return Ok(());
    }
    let argvs: Vec<Vec<String>> = match (init, action) {
        (schema::Init::Systemd, "restart") => {
            vec![vec!["systemctl".into(), "restart".into(), unit.into()]]
        }
        (schema::Init::Systemd, "enable-now") => vec![vec![
            "systemctl".into(),
            "enable".into(),
            "--now".into(),
            unit.into(),
        ]],
        (schema::Init::Systemd, "disable-now") => vec![vec![
            "systemctl".into(),
            "disable".into(),
            "--now".into(),
            unit.into(),
        ]],
        (schema::Init::OpenRc, "restart") => {
            vec![vec!["rc-service".into(), unit.into(), "restart".into()]]
        }
        (schema::Init::OpenRc, "enable-now") => vec![
            vec![
                "rc-update".into(),
                "add".into(),
                unit.into(),
                "default".into(),
            ],
            vec!["rc-service".into(), unit.into(), "start".into()],
        ],
        (schema::Init::OpenRc, "disable-now") => vec![
            vec!["rc-service".into(), unit.into(), "stop".into()],
            vec![
                "rc-update".into(),
                "del".into(),
                unit.into(),
                "default".into(),
            ],
        ],
        _ => return Err(werr(format!("bad service action {action}"))),
    };
    // OpenRC two-step actions must not leave partial state:
    // enable-now start failure undoes the rc-update add;
    // disable-now stop failure still removes autostart, then
    // the stop failure is reported.
    if init == schema::Init::OpenRc && argvs.len() == 2 {
        let run = |exec: &mut dyn apply::Executor,
                   argv: &[String],
                   notes: &mut Vec<String>|
         -> std::io::Result<()> {
            let refs: Vec<&str> = argv.iter().map(|a| a.as_str()).collect();
            wlive_live(live, exec, &refs, &format!("{action} {unit}"), notes)
        };
        match action {
            "enable-now" => {
                run(exec, &argvs[0], notes)?;
                if let Err(e) = run(exec, &argvs[1], notes) {
                    let undo = vec![
                        "rc-update".to_string(),
                        "del".to_string(),
                        unit.to_string(),
                        "default".to_string(),
                    ];
                    return Err(match run(exec, &undo, notes) {
                        Ok(()) => e,
                        Err(ue) => wop(format!(
                            "{e}; undoing rc-update add also failed: {ue} ({unit} may still be enabled)"
                        )),
                    });
                }
                return Ok(());
            }
            "disable-now" => {
                let stop = run(exec, &argvs[0], notes);
                let del = run(exec, &argvs[1], notes);
                return match (stop, del) {
                    (Ok(()), Ok(())) => Ok(()),
                    (Err(e), Ok(())) => Err(e),
                    (Ok(()), Err(e)) => Err(e),
                    (Err(e), Err(de)) => Err(wop(format!(
                        "{e}; rc-update del also failed: {de} ({unit} may still be enabled)"
                    ))),
                };
            }
            _ => {}
        }
    }
    for argv in &argvs {
        let refs: Vec<&str> = argv.iter().map(|a| a.as_str()).collect();
        wlive_live(live, exec, &refs, &format!("{action} {unit}"), notes)?;
    }
    Ok(())
}

/// Config rel that proves a core is deployed under root.
fn core_unit_config_rel(unit: &str) -> Option<&'static str> {
    match unit {
        "xray" => Some("usr/local/etc/xray/config.json"),
        "sing-box" => Some("etc/sing-box/config.json"),
        "hysteria" => Some("etc/hysteria/config.yaml"),
        "shadowsocks" => Some("etc/shadowsocks/config.json"),
        _ => None,
    }
}

/// N-15: after writing a running core's config, restart every
/// affected core that is actually deployed (config present).
/// Writing the file alone left the old process serving the old
/// config -- worst for users remove/disable, where a revoked
/// user kept access until an unrelated restart. Offline the
/// exact would-run argv is reported; a live restart failure is
/// an error naming that the running core still uses the old
/// config, never a silent success.
fn restart_cores_present(
    g: &Global,
    exec: &mut dyn apply::Executor,
    init: schema::Init,
    units: &[&str],
    notes: &mut Vec<String>,
) -> std::io::Result<()> {
    restart_cores_present_live(&g.root, live_allowed(g), exec, init, units, notes)
}

fn restart_cores_present_live(
    root: &std::path::Path,
    live: bool,
    exec: &mut dyn apply::Executor,
    init: schema::Init,
    units: &[&str],
    notes: &mut Vec<String>,
) -> std::io::Result<()> {
    let mut seen: Vec<&str> = Vec::new();
    for unit in units {
        if seen.contains(unit) {
            continue;
        }
        seen.push(unit);
        match core_unit_config_rel(unit) {
            Some(rel) if root.join(rel).is_file() => {
                wsvc_live(live, exec, init, "restart", unit, notes).map_err(|e| {
                    wop(format!(
                        "config written but restarting {unit} failed (running core still uses the old config): {e}"
                    ))
                })?;
            }
            _ => notes.push(format!(
                "{unit} config absent under root; restart skipped (nothing deployed to restart)"
            )),
        }
    }
    Ok(())
}

/// Snapshot deployed core config bytes before a write, so the
/// restart leg can fire only for cores whose config actually
/// changed (a periodic cn-block refresh / geo tick that
/// changed nothing must not bounce every core).
fn core_config_snapshot(root: &std::path::Path, units: &[&str]) -> Vec<(String, Option<Vec<u8>>)> {
    units
        .iter()
        .map(|unit| {
            let bytes = core_unit_config_rel(unit).and_then(|rel| {
                crate::safe_open::read_capped(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES)
                    .ok()
            });
            (unit.to_string(), bytes)
        })
        .collect()
}

/// Restart exactly the cores whose config bytes differ from
/// `before` (and that are deployed now).
fn changed_cores(root: &std::path::Path, before: &[(String, Option<Vec<u8>>)]) -> Vec<String> {
    let after = core_config_snapshot(
        root,
        &before.iter().map(|(u, _)| u.as_str()).collect::<Vec<_>>(),
    );
    let mut changed: Vec<String> = Vec::new();
    for ((unit, old), (_, new)) in before.iter().zip(after.iter()) {
        if old != new && new.is_some() {
            changed.push(unit.clone());
        }
    }
    changed
}

fn restart_changed_cores(
    g: &Global,
    exec: &mut dyn apply::Executor,
    init: schema::Init,
    before: &[(String, Option<Vec<u8>>)],
    notes: &mut Vec<String>,
) -> std::io::Result<()> {
    let changed = changed_cores(&g.root, before);
    if changed.is_empty() {
        notes.push("core configs unchanged; restart not needed".into());
        return Ok(());
    }
    let refs: Vec<&str> = changed.iter().map(|u| u.as_str()).collect();
    restart_cores_present(g, exec, init, &refs, notes)
}

/// b30-4: derived cn-block artifacts are referenced by path from
/// the sing-box/shadowsocks configs, so a derive that changes
/// only the artifacts must still restart the consuming cores --
/// the config-byte snapshot alone sees no change and the running
/// processes keep stale block data.
fn cn_artifact_snapshot(root: &std::path::Path) -> Vec<(String, String, Option<Vec<u8>>)> {
    [
        ("sing-box", "etc/ddr/cn-block/abox-cn.json"),
        ("sing-box", "etc/ddr/cn-block/abox-hktwmo.json"),
        ("shadowsocks", "etc/ddr/cn-block/ss-cn.acl"),
        ("shadowsocks", "etc/ddr/cn-block/ss-cn-hktwmo.acl"),
    ]
    .iter()
    .map(|(unit, rel)| {
        (
            unit.to_string(),
            rel.to_string(),
            crate::safe_open::read_capped(root.join(rel), crate::safe_open::CAP_LARGE_BYTES).ok(),
        )
    })
    .collect()
}

/// (unit, rel) pairs whose artifact bytes changed to a present
/// file; disappearance does not restart (the core would fail to
/// load the referenced artifact).
fn cn_artifact_changed_units(
    before: &[(String, String, Option<Vec<u8>>)],
    after: &[(String, String, Option<Vec<u8>>)],
) -> Vec<(String, String)> {
    before
        .iter()
        .zip(after.iter())
        .filter(|((_, _, old), (_, _, new))| old != new && new.is_some())
        .map(|((unit, rel, _), _)| (unit.clone(), rel.clone()))
        .collect()
}

fn restart_cn_changed_cores(
    g: &Global,
    exec: &mut dyn apply::Executor,
    init: schema::Init,
    before_config: &[(String, Option<Vec<u8>>)],
    before_artifacts: &[(String, String, Option<Vec<u8>>)],
    notes: &mut Vec<String>,
) -> std::io::Result<()> {
    let mut changed = changed_cores(&g.root, before_config);
    let after = cn_artifact_snapshot(&g.root);
    for (unit, rel) in cn_artifact_changed_units(before_artifacts, &after) {
        notes.push(format!("cn-block artifact changed: {rel}"));
        if !changed.contains(&unit) {
            changed.push(unit);
        }
    }
    if changed.is_empty() {
        notes.push("core configs and cn-block artifacts unchanged; restart not needed".into());
        return Ok(());
    }
    let refs: Vec<&str> = changed.iter().map(|u| u.as_str()).collect();
    restart_cores_present(g, exec, init, &refs, notes)
}

// ---- DeepSeek shard-83 helpers ----
// Each is a pure/injected decision so fixtures can prove the
// failure behaviour without a live host (systemctl/userdel).

/// A recorded service identity may be deleted only when the
/// record carries a uid AND the current account still has that
/// exact uid. A missing/unparseable recorded uid is never a
/// licence to delete whatever same-named account exists now.
fn service_identity_removable(recorded: Option<u32>, current: Option<u32>) -> bool {
    matches!((recorded, current), (Some(want), Some(got)) if want == got)
}

/// The same-named group may be deleted only when its gid is
/// still the primary gid of the account being removed (uid and
/// gid are allocated independently, so comparing gid to the
/// recorded uid would keep legitimate groups / could match a
/// foreign one by coincidence).
fn service_group_removable(primary_gid: Option<u32>, group_gid: Option<u32>) -> bool {
    matches!((primary_gid, group_gid), (Some(want), Some(got)) if want == got)
}

/// Users mutation tail: restart and subscription refresh are
/// independent obligations. A restart failure must not skip
/// the refresh (a revoked user's link would keep serving from
/// the subscription), and a refresh failure must not hide the
/// restart result. Both are always attempted; errors aggregate.
fn restart_then_refresh(
    notes: &mut Vec<String>,
    restart: impl FnOnce(&mut Vec<String>) -> std::io::Result<()>,
    refresh: impl FnOnce(&mut Vec<String>) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let restart_res = restart(notes);
    let refresh_res = refresh(notes);
    match (restart_res, refresh_res) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) => Err(std::io::Error::new(
            e.kind(),
            format!("{e}; subscription was refreshed"),
        )),
        (Ok(()), Err(e)) => Err(e),
        (Err(re), Err(fe)) => Err(std::io::Error::new(
            re.kind(),
            format!("{re}; subscription refresh also failed: {fe}"),
        )),
    }
}

/// Restore the exact prior cn-block policy bytes (or absence).
/// Removing an already-absent file is a successful restore of
/// absence; every other failure is reported, never swallowed.
fn rollback_policy(policy_path: &std::path::Path, prior: &Option<Vec<u8>>) -> std::io::Result<()> {
    match prior {
        Some(bytes) => tx::atomic_write(policy_path, bytes, 0o600),
        None => match std::fs::remove_file(policy_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        },
    }
}

/// Honest cn-block sync-failure message: only claim the policy
/// was rolled back when the restore actually succeeded.
fn cn_block_sync_error(
    sub: &str,
    sync_err: &std::io::Error,
    rollback_res: std::io::Result<()>,
) -> std::io::Error {
    match rollback_res {
        Ok(()) => std::io::Error::new(
            sync_err.kind(),
            format!("cn-block {sub} sync failed, policy rolled back: {sync_err}"),
        ),
        Err(re) => std::io::Error::new(
            sync_err.kind(),
            format!(
                "cn-block {sub} sync failed: {sync_err}; policy rollback FAILED ({re}); \
                 etc/ddr/.cn-block-policy.json was NOT restored and may disagree with the configs"
            ),
        ),
    }
}

/// Is there still a registry row for core/tag/name? Used to
/// verify a users-add rollback: remove_user writes the registry
/// before its trailing live-config sync, so a remove error does
/// not by itself prove the row remains.
fn registry_row_present(
    root: &std::path::Path,
    core_name: &str,
    tag: &str,
    name: &str,
) -> std::io::Result<bool> {
    Ok(users::list_registries(root)?.iter().any(|reg| {
        reg.get("core").and_then(|v| v.as_str()) == Some(core_name)
            && reg.get("tag").and_then(|v| v.as_str()) == Some(tag)
            && reg["users"].as_array().is_some_and(|arr| {
                arr.iter()
                    .any(|u| u.get("name").and_then(|v| v.as_str()) == Some(name))
            })
    }))
}

/// Honest users-add sync-failure message: only claim the
/// registry row was rolled back when remove_user removed it.
fn users_add_sync_error(
    sync_err: &std::io::Error,
    rollback_res: std::io::Result<bool>,
) -> std::io::Error {
    match rollback_res {
        Ok(true) => std::io::Error::new(
            sync_err.kind(),
            format!("sync to live config failed, user add rolled back: {sync_err}"),
        ),
        Ok(false) => std::io::Error::new(
            sync_err.kind(),
            format!(
                "sync to live config failed: {sync_err}; registry rollback incomplete \
                 (new user row not found by rollback); check `users list` before retrying add"
            ),
        ),
        Err(re) => std::io::Error::new(
            sync_err.kind(),
            format!(
                "sync to live config failed: {sync_err}; registry rollback ALSO failed: {re} \
                 (the new user record may remain; run `users remove` for it before retrying add)"
            ),
        ),
    }
}

/// Roll back a failed live argo-temp boot/capture (b27-1):
/// stop/disable the quick-tunnel units (unless a prior argo
/// state existed, in which case they are re-enabled on the
/// restored units), restore the pre-boot sing-box config /
/// subscription / unit files, and restart sing-box on the
/// restored config when one existed before. Every step is
/// attempted; failures aggregate.
#[allow(clippy::too_many_arguments)]
fn argo_temp_rollback(
    root: &std::path::Path,
    exec: &mut dyn apply::Executor,
    init: schema::Init,
    live: bool,
    snap: &FileSnapshot,
    prior_state: bool,
    prior_sb: bool,
    notes: &mut Vec<String>,
) -> std::io::Result<()> {
    let mut problems: Vec<String> = Vec::new();
    if !prior_state {
        for u in ["argo-vmess", "argo-vless"] {
            if let Err(e) = wsvc_live(live, exec, init, "disable-now", u, notes) {
                problems.push(format!("disabling {u} failed: {e}"));
            }
        }
    }
    if let Err(e) = restore_files(root, snap) {
        problems.push(format!("restoring pre-boot files failed: {e}"));
    }
    if prior_sb {
        if let Err(e) = wsvc_live(live, exec, init, "restart", "sing-box", notes) {
            problems.push(format!(
                "restarting sing-box on restored config failed: {e}"
            ));
        }
    }
    if prior_state {
        for u in ["argo-vmess", "argo-vless"] {
            if let Err(e) = wsvc_live(live, exec, init, "enable-now", u, notes) {
                problems.push(format!("re-enabling {u} on restored unit failed: {e}"));
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(wop(problems.join("; ")))
    }
}

/// Argo tunnel removal (N-12), executor-injected (ds125) so
/// the genuine-disable-failure abort is unit-provable with a
/// RecordExecutor -- the integration leg used to open the host
/// live gates and run real systemctl on the test host.
fn argo_remove(
    root: &std::path::Path,
    exec: &mut dyn apply::Executor,
    init: schema::Init,
    live: bool,
) -> std::io::Result<Vec<String>> {
    // N-12 order: stop the tunnels first (a failure
    // here leaves a coherent still-configured
    // tunnel), then delete the WS inbounds and
    // restart sing-box so the running process drops
    // them (N-15), and delete state/token LAST --
    // the fixed-tunnel token is unrecoverable, so
    // it must survive every earlier failure and a
    // re-run can finish the removal.
    // b24-4: on the production root, offline removal would
    // delete the unrecoverable token while the tunnel and the
    // old sing-box config keep running. Refuse before any
    // change; a sandbox root keeps the file-layer behaviour.
    if !live && root == std::path::Path::new("/") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "argo remove on the production root requires live (--live + ABOX_RS_ALLOW_LIVE=1); \
             refusing to delete state/token while the tunnel may still be running",
        ));
    }
    // Preflight: state/token must be deletable
    // (regular files) before anything changes, so
    // a malformed token path cannot strand a
    // half-removed tunnel.
    for rel in ["etc/ddr/.argo-state", "etc/ddr/.argo-token"] {
        match std::fs::symlink_metadata(root.join(rel)) {
            Ok(m) if m.file_type().is_file() => {}
            Ok(_) => {
                return Err(werr(format!(
                    "argo remove: {rel} is not a regular file; refusing before any change (fix or remove it manually, then re-run)"
                )))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let mut notes = Vec::new();
    // b24-3 preflight: ownership of every unit is proven
    // before any disable runs, so a foreign unit aborts with
    // nothing touched (same discipline as argo_prepare).
    let mut installed_units: Vec<bool> = Vec::new();
    for u in ["argo-vmess", "argo-vless", "argo"] {
        let rel = match init {
            schema::Init::Systemd => format!("etc/systemd/system/{u}.service"),
            schema::Init::OpenRc => format!("etc/init.d/{u}"),
        };
        installed_units.push(service::check_argo_unit_ours(root, &rel)?);
    }
    for (u, installed) in ["argo-vmess", "argo-vless", "argo"]
        .into_iter()
        .zip(installed_units)
    {
        // Temp mode never creates argo.service (fixed
        // mode never creates the temp pair): disabling
        // a unit that was never installed fails live
        // ("Unit file argo.service does not exist")
        // and used to abort remove with state/inbounds
        // stranded and every re-run stuck. A missing
        // unit file skips the disable only once the
        // service is proven inactive (b24-2 below); a
        // genuine disable failure still aborts before
        // anything is deleted.
        if !installed {
            // b24-2: a missing unit file does not prove the
            // service is stopped (systemd keeps deleted units
            // loaded/running; the unit may live outside
            // etc/systemd/system; an OpenRC process outlives
            // its init script). Live, probe state first: only
            // inactive+disabled may skip the disable.
            if !live {
                notes.push(format!("{u} unit not installed; disable skipped"));
                continue;
            }
            let probes: Vec<Vec<&str>> = match init {
                schema::Init::Systemd => vec![
                    vec!["systemctl", "is-active", u],
                    vec!["systemctl", "is-enabled", u],
                ],
                schema::Init::OpenRc => vec![vec!["rc-service", u, "status"]],
            };
            let mut running_or_enabled = false;
            for probe in &probes {
                match exec.run_status(probe, b"") {
                    Ok((true, _)) => running_or_enabled = true,
                    Ok((false, _)) => {}
                    Err(e) => {
                        return Err(wop(format!(
                            "argo remove: cannot probe {u} state ({}: {e}); \
                             refusing to delete state/token while the tunnel may still be running",
                            probe.join(" ")
                        )));
                    }
                }
            }
            if !running_or_enabled {
                notes.push(format!(
                    "{u} unit not installed and not active/enabled; disable skipped"
                ));
                continue;
            }
            notes.push(format!(
                "{u} unit file missing but service active/enabled; disabling live"
            ));
        }
        // b24-5: disable failure is operational (rc4), not argv.
        wsvc_live(live, exec, init, "disable-now", u, &mut notes).map_err(|e| {
            wop(format!(
                "argo remove: disabling {u} failed ({e}); tunnel may still be running, nothing deleted yet -- fix and re-run remove"
            ))
        })?;
    }
    notes.extend(winbounds(
        root,
        "etc/sing-box/config.json",
        true,
        vec![],
        &["vmess-ws-in", "vless-ws-in"],
        &[("vmess", "VMess-Argo"), ("vless", "VLESS-Argo")],
        &[],
        &[],
    )?);
    restart_cores_present_live(root, live, exec, init, &["sing-box"], &mut notes)?;
    wdelete(root, &["etc/ddr/.argo-state", "etc/ddr/.argo-token"])?;
    notes.push(if live {
        "argo removed (units kept on disk, disabled live)".into()
    } else {
        "argo removed offline (files removed, tunnel not stopped)".into()
    });
    Ok(notes)
}

// ---- N23/N24/N25/N29 guarded menu legs (main.rs only) ----
// Each helper is executor-injected so fixtures can prove the
// argv/order/rollback behaviour with a RecordExecutor; the menu
// pages pass make_executor(g) + live_allowed(g).

fn valid_sha256_hex(s: &str) -> bool {
    let s = s.trim();
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn core_restart_argv(init: schema::Init, unit: &str) -> Vec<String> {
    match init {
        schema::Init::Systemd => vec!["systemctl".into(), "restart".into(), unit.into()],
        schema::Init::OpenRc => vec!["rc-service".into(), unit.into(), "restart".into()],
    }
}

/// Transport of one expected inbound socket (N-11). `Any` is
/// for inbounds whose config does not pin one transport
/// (snell, shadowsocks/socks without an explicit network):
/// either socket proves the core bound the port, and demanding
/// a specific one false-reds the upgrade health gate into
/// rolling back a good binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PortProto {
    Tcp,
    Udp,
    Any,
}

/// Inbound sockets from the core's own config under root:
/// (port, transport, specific listen IP). Empty = unknown,
/// never a pass. Protocol-aware like the health diag leg:
/// hysteria2/tuic/wireguard and kcp/quic transports are
/// UDP-only and must never be TCP-connect probed.
fn core_config_ports(
    root: &std::path::Path,
    kind: core::CoreKind,
) -> Vec<(u16, PortProto, Option<std::net::IpAddr>)> {
    let rel = kind.config_rel();
    let Ok(text) =
        crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES)
    else {
        return Vec::new();
    };
    let mut ports: Vec<(u16, PortProto, Option<std::net::IpAddr>)> = Vec::new();
    let mut seen: std::collections::HashSet<(u16, PortProto, Option<std::net::IpAddr>)> =
        std::collections::HashSet::new();
    let mut push = |p: u64, proto: PortProto, listen: Option<std::net::IpAddr>| {
        if (1..=65535).contains(&p) {
            let e = (p as u16, proto, listen);
            if seen.insert(e) {
                ports.push(e);
            }
        }
    };
    match kind {
        core::CoreKind::Hysteria => {
            // Shared parser (N-34): top-level listen only
            // (trafficStats excluded), quotes/comment/hopping.
            for p in health::hy2_listen_ports(&text) {
                push(p as u64, PortProto::Udp, None);
            }
        }
        core::CoreKind::Shadowsocks => {
            if let Ok(cfg) = jsonc::parse_jsonc(&text) {
                if let Some(p) = cfg.get("server_port").and_then(parse_server_port) {
                    let p = p as u64;
                    // shadowsocks-rust mode: tcp_only/udp_only/
                    // tcp_and_udp (default both).
                    let proto = match cfg.get("mode").and_then(|v| v.as_str()) {
                        Some("tcp_only") => PortProto::Tcp,
                        Some("udp_only") => PortProto::Udp,
                        _ => PortProto::Any,
                    };
                    push(p, proto, None);
                }
            }
        }
        _ => {
            if let Ok(cfg) = jsonc::parse_jsonc(&text) {
                if let Some(arr) = cfg.get("inbounds").and_then(|v| v.as_array()) {
                    for ib in arr {
                        let proto_name = ib
                            .get("protocol")
                            .or_else(|| ib.get("type"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let network = ib
                            .get("network")
                            .or_else(|| ib.pointer("/settings/network"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let transport = ib
                            .pointer("/streamSettings/network")
                            .or_else(|| ib.pointer("/streamSettings/method"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let proto = match proto_name.as_str() {
                            "hysteria2" | "hysteria" | "tuic" | "wireguard" => PortProto::Udp,
                            "snell" => PortProto::Any,
                            "shadowsocks" | "socks" | "mixed" | "dokodemo-door" => {
                                match network.as_str() {
                                    "udp" => PortProto::Udp,
                                    "tcp" => PortProto::Tcp,
                                    _ => PortProto::Any,
                                }
                            }
                            _ if matches!(
                                transport.as_str(),
                                "kcp" | "mkcp" | "quic" | "hysteria"
                            ) =>
                            {
                                PortProto::Udp
                            }
                            _ if network == "udp" => PortProto::Udp,
                            _ => PortProto::Tcp,
                        };
                        let listen = ib
                            .get("listen")
                            .and_then(|v| v.as_str())
                            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                            .filter(|ip| !ip.is_unspecified());
                        // Port may be a number or an xray range
                        // string ("443-445" / "443,8443"): every
                        // named port is expected to listen.
                        let raw = ib.get("port").or_else(|| ib.get("listen_port"));
                        match raw {
                            Some(v) if v.as_u64().is_some() => {
                                push(v.as_u64().unwrap_or(0), proto, listen)
                            }
                            Some(v) if v.as_str().is_some() => {
                                for part in v.as_str().unwrap_or("").split(',') {
                                    let part = part.trim();
                                    if let Some((a, b)) = part.split_once('-') {
                                        if let (Ok(a), Ok(b)) =
                                            (a.trim().parse::<u64>(), b.trim().parse::<u64>())
                                        {
                                            // Full declared range,
                                            // clamped to the legal
                                            // port domain (no
                                            // silent 1025 cap, no
                                            // a+1024 overflow).
                                            let lo = a.max(1);
                                            let hi = b.min(65535);
                                            if lo <= hi {
                                                for p in lo..=hi {
                                                    push(p, proto, listen);
                                                }
                                            }
                                        }
                                    } else if let Ok(p) = part.parse::<u64>() {
                                        push(p, proto, listen);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    ports
}

/// Health-gate observations for one core after a restart:
/// config parses, service active, inbound sockets listening
/// (TCP connect for TCP inbounds, `ss -uln` local column for
/// UDP inbounds -- N-11: TCP-probing a UDP-only hy2/tuic port
/// false-reds and rolls back a good upgrade). The TLS smoke
/// leg is skipped by design (health gate = config / service /
/// ports, never proxy traffic). Service+ports retry briefly:
/// a just-restarted core needs a moment to bind.
fn core_health_input(
    root: &std::path::Path,
    exec: &mut dyn apply::Executor,
    init: schema::Init,
    kind: core::CoreKind,
) -> health::HealthGateInput {
    let rel = kind.config_rel();
    let config_ok = Some(root.join(rel).is_file() && core_config_content_ok(root, rel));
    let unit = service::unit_name(kind.name()).unwrap_or(kind.name());
    let ports = core_config_ports(root, kind);
    let mut service_running = None;
    let mut ports_listening = None;
    for attempt in 0..5 {
        service_running = match init {
            schema::Init::Systemd => exec.run_status(&["systemctl", "is-active", unit], b""),
            schema::Init::OpenRc => exec.run_status(&["rc-service", unit, "status"], b""),
        }
        .map(|(ok, _)| ok)
        .ok();
        ports_listening = if ports.is_empty() {
            None
        } else {
            // One ss snapshot per attempt when any UDP/Any
            // socket is expected; only the Local column counts
            // (health::ss_local_ports, N-33/N-34: `ss -uln` has
            // no Netid column, Local is field 4 -- field 5 is
            // Peer and must never fake a listener). ss failure
            // = unknown for UDP legs.
            let udp_addrs: Option<Vec<(Option<std::net::IpAddr>, u16)>> =
                if ports.iter().any(|(_, pr, _)| *pr != PortProto::Tcp) {
                    exec.run_status(&["ss", "-uln"], b"")
                        .ok()
                        .and_then(|(ok, out)| {
                            if !ok {
                                return None;
                            }
                            Some(health::ss_local_addrs(&out))
                        })
                } else {
                    None
                };
            let tcp_ok = |p: u16, listen: Option<std::net::IpAddr>| {
                let addrs: Vec<std::net::IpAddr> = match listen {
                    Some(ip) => vec![ip],
                    None => vec![
                        std::net::IpAddr::from([127, 0, 0, 1]),
                        std::net::IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]),
                    ],
                };
                addrs.iter().any(|ip| {
                    std::net::TcpStream::connect_timeout(
                        &std::net::SocketAddr::new(*ip, p),
                        std::time::Duration::from_millis(300),
                    )
                    .is_ok()
                })
            };
            let mut any_false = false;
            let mut any_unknown = false;
            for (p, proto, listen) in &ports {
                let leg: Option<bool> = match proto {
                    PortProto::Tcp => Some(tcp_ok(*p, *listen)),
                    PortProto::Udp => udp_addrs
                        .as_ref()
                        .map(|a| health::udp_socket_listening(a, *p, *listen)),
                    PortProto::Any => {
                        if tcp_ok(*p, *listen) {
                            Some(true)
                        } else {
                            udp_addrs
                                .as_ref()
                                .map(|a| health::udp_socket_listening(a, *p, *listen))
                        }
                    }
                };
                match leg {
                    Some(false) => any_false = true,
                    None => any_unknown = true,
                    Some(true) => {}
                }
            }
            if any_false {
                Some(false)
            } else if any_unknown {
                None
            } else {
                Some(true)
            }
        };
        if service_running == Some(true) && ports_listening == Some(true) {
            break;
        }
        if attempt < 4 {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
    health::HealthGateInput {
        config_ok,
        service_running,
        ports_listening,
        tls_smoke_ok: None,
        skip_tls_probe: true,
    }
}

/// After a CLI core binary swap (core install / core-rollback):
/// the running process still executes the OLD binary until a
/// restart (live v199 verification: rollback left the pid
/// unchanged and said nothing). Live + deployed config:
/// restart the unit and require the health gate green; a red
/// gate is an error naming the legs (the caller rolls back a
/// fresh install). Live without a deployed config: nothing to
/// restart, said plainly. Offline: explicit restart-required
/// note, never silent success.
fn restart_core_after_swap(
    g: &Global,
    exec: &mut dyn apply::Executor,
    init: schema::Init,
    kind: core::CoreKind,
) -> std::io::Result<Vec<String>> {
    let unit = service::unit_name(kind.name()).unwrap_or(kind.name());
    if !live_allowed(g) {
        return Ok(vec![format!(
            "note: {unit} binary swapped on disk only; a running {unit} process still executes the old binary -- restart required (re-run with --live + ABOX_RS_ALLOW_LIVE=1, or systemctl restart {unit})"
        )]);
    }
    if !g.root.join(kind.config_rel()).is_file() {
        return Ok(vec![format!(
            "note: no deployed {} config; {unit} service not restarted",
            kind.name()
        )]);
    }
    let argv = core_restart_argv(init, unit);
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    exec.run(&refs).map_err(|e| {
        wop(format!(
            "restart {unit} after binary swap failed: {e}; running process may still be the old binary"
        ))
    })?;
    let input = core_health_input(&g.root, exec, init, kind);
    match health::health_gate(&input) {
        health::HealthVerdict::Green => Ok(vec![format!(
            "restarted {unit}; health gate green (config/service/ports)"
        )]),
        health::HealthVerdict::Red { failed, unknown } => Err(wop(format!(
            "health gate {unit} red after restart failed={failed:?} unknown={unknown:?}"
        ))),
    }
}

/// N23: core upgrade / try-latest, fail-closed end to end.
/// The expected archive SHA-256 is mandatory (no digest, no
/// install -- an unverified download must never become the
/// running core); the archive is digest-verified before any
/// write, the core is restarted, and health_gate must go
/// green or the retained previous generation is rolled back
/// (service::rollback_core) and restarted. Live is required:
/// offline there is no download, no restart and no health
/// observation, so claiming an upgrade would be fake success.
/// `archive` is the offline-fixture seam (menu passes None and
/// the asset is downloaded through the executor).
#[allow(clippy::too_many_arguments)]
fn core_upgrade_guarded(
    root: &std::path::Path,
    exec: &mut dyn apply::Executor,
    live: bool,
    init: schema::Init,
    core_name: &str,
    version: &str,
    sha256: &str,
    archive: Option<&std::path::Path>,
) -> std::io::Result<Vec<String>> {
    if !valid_sha256_hex(sha256) {
        return Err(werr(
            "core upgrade refused: expected archive SHA-256 (64 hex, from the upstream release) is required",
        ));
    }
    if !live {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "core upgrade requires --live + ABOX_RS_ALLOW_LIVE=1 (download + restart + health gate cannot run offline)",
        ));
    }
    let kind = core::CoreKind::parse(core_name)?;
    let arch = core::Arch::detect().unwrap_or(core::Arch::X86_64);
    let spec = core::asset_spec_libc(kind, version, arch, core::Libc::detect_at(root)?)?;
    let archive_path: PathBuf = match archive {
        Some(a) => a.to_path_buf(),
        None => {
            let dest = root.join("etc/ddr/.core-download").join(&spec.asset_name);
            crate::safe_open::ensure_state_dir(root)?;
            crate::safe_open::ensure_private_dir(root, "etc/ddr/.core-download")?;
            core::download(exec, &spec, &dest)?;
            dest
        }
    };
    // Digest gate before any write (install_core re-checks).
    core::verify_sha256(&archive_path, Some(sha256.trim()))?;
    let rep = core::install_core(root, &spec, &archive_path, Some(sha256.trim()))?;
    let unit = service::unit_name(kind.name()).unwrap_or(kind.name());
    let restart_argv = core_restart_argv(init, unit);
    let restart_refs: Vec<&str> = restart_argv.iter().map(|s| s.as_str()).collect();
    // Failure after the swap: roll back to the retained
    // generation and restart it; report both legs honestly.
    let rollback = |exec: &mut dyn apply::Executor, why: String| -> std::io::Error {
        if rep.unchanged {
            return wop(format!(
                "{why}; binary unchanged (identical to previous), nothing to roll back"
            ));
        }
        let selector = rep
            .history_rel
            .as_deref()
            .and_then(|h| h.split('/').nth(4))
            .map(String::from);
        match service::rollback_core(root, kind.name(), selector.as_deref(), init) {
            Ok(notes) => {
                let re = exec
                    .run(&restart_refs)
                    .map(|_| "restarted".to_string())
                    .unwrap_or_else(|e| format!("restart of rolled-back core FAILED: {e}"));
                wop(format!(
                    "{why}; rolled back {} ({}) and {re}",
                    kind.name(),
                    notes.join("; ")
                ))
            }
            Err(e) => wop(format!(
                "{why}; ROLLBACK FAILED ({e}) -- new {} binary is still installed, manual recovery required",
                kind.name()
            )),
        }
    };
    if let Err(e) = exec.run(&restart_refs) {
        return Err(rollback(
            exec,
            format!("restart {unit} after upgrade failed: {e}"),
        ));
    }
    let input = core_health_input(root, exec, init, kind);
    match health::health_gate(&input) {
        health::HealthVerdict::Green => Ok(vec![format!(
            "{} {} ({}) -> {} sha256={} unchanged={} history={}; restarted {unit}; health gate green (config/service/ports)",
            rep.core.name(),
            rep.version,
            spec.tag,
            rep.bin_rel,
            rep.sha256,
            rep.unchanged,
            rep.history_rel.as_deref().unwrap_or("-"),
        )]),
        health::HealthVerdict::Red { failed, unknown } => Err(rollback(
            exec,
            format!(
                "health gate {} red after upgrade failed={failed:?} unknown={unknown:?}",
                kind.name()
            ),
        )),
    }
}

/// N24: specified-IP commit. FwSpec pre-validates the exact
/// port+sources BEFORE .env is touched (a malformed CIDR can
/// no longer be persisted and only fail at firewall time);
/// if the firewall leg then fails, .env is rolled back to its
/// previous bytes so the saved list never claims a state the
/// firewall does not enforce. `run_fw` returns the firewall
/// command rc (menu: domain_cmd("firewall", ..)).
#[allow(clippy::too_many_arguments)]
fn specip_commit(
    lang: &str,
    root: &std::path::Path,
    port: u64,
    prev_allow: &[String],
    allow: &[String],
    enabled: bool,
    live: bool,
    run_fw: &mut dyn FnMut(&[String]) -> i32,
) -> std::io::Result<Vec<String>> {
    let port16 = u16::try_from(port)
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| werr(format!("specified-IP: bad port {port}")))?;
    // Pre-validate the enabling direction before any write.
    // N-57: disabling must always be possible, even with a dirty
    // saved list -- the firewall --remove leg then carries only
    // the entries that still parse, and the dirty remainder is
    // named in the note (its rules, if any were ever installed
    // from a then-valid list, may need manual removal).
    let mut dirty_prev: Vec<String> = Vec::new();
    let mut prev_valid: Vec<String> = if enabled {
        if allow.is_empty() {
            return Err(werr(i18n::tr(lang, "v202_specip_empty")));
        }
        apply::live::FwSpec::new(&[port16], allow)
            .map_err(|e| werr(i18n::trf(lang, "v202_specip_invalid", &[&(e).to_string()])))?;
        prev_allow.to_vec()
    } else {
        let mut valid = Vec::new();
        for entry in prev_allow {
            if apply::live::FwSpec::new(&[port16], std::slice::from_ref(entry)).is_ok() {
                valid.push(entry.clone());
            } else {
                dirty_prev.push(entry.clone());
            }
        }
        valid
    };
    // One lock across read-old -> write-env -> firewall ->
    // rollback: concurrent commits must not interleave and
    // roll back each other's enforced state.
    let _lock = tx::acquire_lock(root)?;
    let env_path = root.join("etc/ddr/.env");
    let env_existed = std::fs::symlink_metadata(&env_path).is_ok();
    // N-57: only NotFound means an empty .env; any other read
    // error (invalid UTF-8, directory, oversize) refuses instead
    // of overwriting the file with a one-key replacement.
    let cur_env =
        match crate::safe_open::read_capped_string(&env_path, crate::safe_open::CAP_CONFIG_BYTES) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                return Err(wop(i18n::trf(
                    lang,
                    "v202_specip_env_read",
                    &[&(e).to_string()],
                )))
            }
        };
    if !enabled {
        // b25-1: prev_allow is a pre-confirmation snapshot. A
        // concurrent session may have enabled a list after it
        // was taken; disabling from the stale (possibly empty)
        // snapshot skipped the firewall --remove and left the
        // rules behind a success note. Recompute from the .env
        // read under the lock, unioned with the caller's list.
        let cur_list = envfile::parse_env(&cur_env)
            .get("SS_WHITELIST_IP")
            .to_string();
        let mut entries: Vec<String> = cur_list.split_whitespace().map(String::from).collect();
        for entry in prev_allow {
            if !entries.contains(entry) {
                entries.push(entry.clone());
            }
        }
        prev_valid.clear();
        dirty_prev.clear();
        for entry in entries {
            if apply::live::FwSpec::new(&[port16], std::slice::from_ref(&entry)).is_ok() {
                prev_valid.push(entry);
            } else {
                dirty_prev.push(entry);
            }
        }
    }
    let whitelist = if enabled {
        allow.join(" ")
    } else {
        String::new()
    };
    let out_env =
        apply::env_lossless_edit_checked(&cur_env, &[("SS_WHITELIST_IP".to_string(), whitelist)])?;
    tx::atomic_write(&env_path, out_env.as_bytes(), 0o600)?;
    let port_s = port.to_string();
    let (argv, ok_note, offline_note): (Option<Vec<String>>, &str, &str) = if enabled {
        (
            Some(vec![
                "--ports".into(),
                port_s,
                "--allow".into(),
                allow.join(","),
            ]),
            i18n::tr(lang, "v202_specip_saved_fw"),
            i18n::tr(lang, "v202_specip_saved_no_fw"),
        )
    } else if prev_valid.is_empty() {
        (
            None,
            i18n::tr(lang, "v202_specip_off_empty"),
            i18n::tr(lang, "v202_specip_off_empty"),
        )
    } else {
        (
            Some(vec![
                "--ports".into(),
                port_s,
                "--allow".into(),
                prev_valid.join(","),
                "--remove".into(),
            ]),
            i18n::tr(lang, "v202_specip_open_all"),
            i18n::tr(lang, "v202_specip_cleared_fw_kept"),
        )
    };
    if let Some(argv) = argv {
        let rc = run_fw(&argv);
        if rc != 0 {
            // Roll .env back: saved state must match enforced
            // state. A rollback failure is reported, not hidden.
            let rb = if env_existed {
                tx::atomic_write(&env_path, cur_env.as_bytes(), 0o600)
            } else {
                std::fs::remove_file(&env_path)
            };
            return Err(wop(match rb {
                Ok(()) => i18n::trf(lang, "v202_specip_fw_fail_rollback", &[&(rc).to_string()]),
                Err(e) => i18n::trf(
                    lang,
                    "v202_specip_fw_fail_rb_fail",
                    &[&(rc).to_string(), &(e).to_string()],
                ),
            }));
        }
    }
    let _ = std::fs::remove_file(root.join("etc/ddr/specified-ip.json"));
    let mut notes = vec![if live {
        ok_note.to_string()
    } else {
        offline_note.to_string()
    }];
    if !dirty_prev.is_empty() {
        notes.push(i18n::trf(
            lang,
            "v202_specip_dirty_cleared",
            &[&(dirty_prev.join(" ")).to_string()],
        ));
    }
    Ok(notes)
}

const TUNE_REL: &str = "etc/sysctl.d/99-A-Box-tune.conf";
const TUNE_SNAP_REL: &str = "etc/ddr/tune-backup/sysctl.conf";
const TUNE_BODY: &str = "# A-Box tuning\nnet.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\nnet.ipv4.tcp_fastopen=3\nfs.file-max=1048576\n";

/// N25 (optimize): apply tuning. The pre-tuning snapshot is
/// written ONCE -- re-applying must never overwrite it with
/// the already-tuned body, or restore would restore tuning.
/// Live, `sysctl --system` actually loads it (argv whitelist
/// for `sysctl` lives in live.rs; until integration adds the
/// exact `sysctl --system` shape this fails closed here and
/// the tune file is rolled back, never claimed applied).
fn optimize_apply(
    lang: &str,
    root: &std::path::Path,
    exec: &mut dyn apply::Executor,
    live: bool,
) -> std::io::Result<Vec<String>> {
    let path = root.join(TUNE_REL);
    // Only NotFound means "no previous file". Any other read
    // error (non-UTF8, oversize, IO) must abort before the
    // snapshot/overwrite, or the original is destroyed and
    // an empty snapshot makes the loss permanent.
    let (prev_existed, prev) =
        match crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES) {
            Ok(t) => (true, t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (false, String::new()),
            Err(e) => return Err(e),
        };
    let snap_path = root.join(TUNE_SNAP_REL);
    if !snap_path.exists() {
        // If the current file already IS our tuning (snapshot
        // lost / old version), the pre-tuning state is "no
        // file", not the tuned body.
        let snap_body = if prev == TUNE_BODY { "" } else { &prev };
        tx::atomic_write(&snap_path, snap_body.as_bytes(), 0o600)?;
    }
    tx::atomic_write(&path, TUNE_BODY.as_bytes(), 0o644)?;
    if live {
        if let Err(e) = exec.run(&["sysctl", "--system"]) {
            let rb = if prev_existed {
                tx::atomic_write(&path, prev.as_bytes(), 0o644)
            } else {
                std::fs::remove_file(&path)
            };
            return Err(wop(match rb {
                Ok(()) => i18n::trf(lang, "v202_tune_sysctl_fail", &[&(e).to_string()]),
                Err(re) => i18n::trf(
                    lang,
                    "v202_tune_sysctl_rb_fail",
                    &[&(e).to_string(), &(re).to_string(), TUNE_REL],
                ),
            }));
        }
        Ok(vec![i18n::trf(lang, "v202_tune_applied", &[TUNE_REL])])
    } else {
        Ok(vec![i18n::trf(
            lang,
            "v202_tune_written_not_live",
            &[TUNE_REL],
        )])
    }
}

/// N25 (optimize): restore the pre-tuning snapshot (kept, so
/// a later re-apply still cannot overwrite the original).
/// Live, sysctl --system reloads; a reload failure is an
/// error even though the file was restored.
fn optimize_restore(
    lang: &str,
    root: &std::path::Path,
    exec: &mut dyn apply::Executor,
    live: bool,
) -> std::io::Result<Vec<String>> {
    let snap_path = root.join(TUNE_SNAP_REL);
    let prev = crate::safe_open::read_capped_string(&snap_path, crate::safe_open::CAP_CONFIG_BYTES)
        .map_err(|_| wop(i18n::tr(lang, "v202_tune_no_snapshot")))?;
    let path = root.join(TUNE_REL);
    if prev.is_empty() {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    } else {
        tx::atomic_write(&path, prev.as_bytes(), 0o644)?;
    }
    if live {
        exec.run(&["sysctl", "--system"]).map_err(|e| {
            wop(i18n::trf(
                lang,
                "v202_tune_restored_sysctl_fail",
                &[&(e).to_string()],
            ))
        })?;
        Ok(vec![i18n::tr(lang, "v202_tune_restored").into()])
    } else {
        Ok(vec![i18n::tr(lang, "v202_tune_restored_not_live").into()])
    }
}

/// N25 (swap): delete the managed swapfile. Live, swapoff
/// runs BEFORE the file/fstab/marker are touched and its
/// failure aborts the delete (deleting an active swapfile
/// and claiming removal is fake success). The managed
/// marker (etc/ddr/.swapfile.managed) is cleared with the
/// file; fstab rewrite errors propagate instead of being
/// swallowed.
fn swap_delete(
    lang: &str,
    root: &std::path::Path,
    exec: &mut dyn apply::Executor,
    live: bool,
) -> std::io::Result<Vec<String>> {
    let f = root.join("swapfile");
    let existed = f.exists();
    if live && existed {
        exec.run(&["swapoff", "/swapfile"])
            .map_err(|e| wop(i18n::trf(lang, "v202_swapoff_fail", &[&(e).to_string()])))?;
    }
    let fstab_path = root.join("etc/fstab");
    if fstab_path.exists() {
        let fstab =
            crate::safe_open::read_capped_string(&fstab_path, crate::safe_open::CAP_CONFIG_BYTES)?;
        // Exact match only: first fstab field == /swapfile
        // (not /swapfile2 or /swapfile.backup), or our exact
        // BEGIN/END marker lines. Unrelated lines merely
        // mentioning A-Box swap survive; leading-whitespace
        // entries are still recognised.
        let kept: Vec<&str> = fstab
            .lines()
            .filter(|l| {
                let t = l.trim();
                t != "# A-Box swap BEGIN"
                    && t != "# A-Box swap END"
                    && !(t.split_whitespace().next() == Some("/swapfile") && !t.starts_with('#'))
            })
            .collect();
        let body = if kept.is_empty() {
            String::new()
        } else {
            format!("{}\n", kept.join("\n"))
        };
        tx::atomic_write(&fstab_path, body.as_bytes(), 0o644)?;
    }
    if existed {
        std::fs::remove_file(&f)?;
    }
    // Clear the managed marker last; a marker left behind
    // would keep claiming a swapfile that no longer exists.
    match std::fs::remove_file(root.join("etc/ddr/.swapfile.managed")) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(wop(i18n::trf(
                lang,
                "v202_swap_marker_fail",
                &[&(e).to_string()],
            )))
        }
    }
    if !existed {
        return Ok(vec![i18n::tr(lang, "v202_swap_none").into()]);
    }
    Ok(vec![if live {
        i18n::tr(lang, "v202_swap_deleted").into()
    } else {
        i18n::tr(lang, "v202_swap_deleted_offline").into()
    }])
}

/// N29: quota GB -- finite, >= 0 (0 = unlimited). Illegal
/// input is rejected, never silently coerced to 0/unlimited.
fn parse_quota_gb(lang: &str, value: &str) -> std::io::Result<f64> {
    let q: f64 = value.trim().parse().map_err(|_| {
        werr(i18n::trf(
            lang,
            "v202_quota_invalid",
            &[&format!("{:?}", value)],
        ))
    })?;
    if !q.is_finite() || q < 0.0 {
        return Err(werr(i18n::trf(
            lang,
            "v202_quota_invalid_finite",
            &[&format!("{:?}", value)],
        )));
    }
    Ok(q)
}

/// N29: valid days -> expire_at epoch (0 days = forever ->
/// 0). Negative / non-numeric / overflowing input rejected,
/// never coerced to forever.
fn parse_valid_days(lang: &str, value: &str, now: i64) -> std::io::Result<i64> {
    let days: i64 = value.trim().parse().map_err(|_| {
        werr(i18n::trf(
            lang,
            "v202_days_invalid",
            &[&format!("{:?}", value)],
        ))
    })?;
    if !(0..=36500).contains(&days) {
        return Err(werr(i18n::trf(
            lang,
            "v202_days_invalid",
            &[&format!("{:?}", value)],
        )));
    }
    if days == 0 {
        return Ok(0);
    }
    days.checked_mul(86400)
        .and_then(|s| now.checked_add(s))
        .ok_or_else(|| {
            werr(i18n::trf(
                lang,
                "v202_days_overflow",
                &[&format!("{:?}", value)],
            ))
        })
}

/// N29: allowed window -- empty (all day) or HH:MM-HH:MM
/// with real clock values and start != end (an equal or
/// malformed window is never-inside in the guard, i.e. it
/// would silently block the user around the clock).
fn parse_user_window(lang: &str, value: &str) -> std::io::Result<String> {
    let v = value.trim();
    if v.is_empty() {
        return Ok(String::new());
    }
    // Digits only: parse::<u32> accepts a leading '+', so
    // "+1:00-01:00" slipped past both the format check and
    // the string-inequality start!=end check while being
    // semantically equal (never-inside window). Compare
    // parsed minutes, not strings.
    let parse_hhmm = |s: &str| -> Option<u32> {
        let b = s.as_bytes();
        if s.len() != 5
            || b[2] != b':'
            || !b
                .iter()
                .enumerate()
                .all(|(i, c)| i == 2 || c.is_ascii_digit())
        {
            return None;
        }
        let h: u32 = s[..2].parse().ok()?;
        let m: u32 = s[3..].parse().ok()?;
        if h < 24 && m < 60 {
            Some(h * 60 + m)
        } else {
            None
        }
    };
    let mut parts = v.split('-');
    let ok = match (parts.next(), parts.next(), parts.next()) {
        (Some(a), Some(b), None) => match (parse_hhmm(a), parse_hhmm(b)) {
            (Some(x), Some(y)) => x != y,
            _ => false,
        },
        _ => false,
    };
    if !ok {
        return Err(werr(i18n::trf(
            lang,
            "v202_window_invalid",
            &[&format!("{:?}", value)],
        )));
    }
    Ok(v.to_string())
}

/// ACME live steps through apply::acme_live_steps: HTTP-01 opens
/// 80/tcp via the detected firewall backend (never a hardcoded
/// `ufw allow`), the renew timer is armed only under systemd,
/// and hysteria restarts via the detected init. Offline the
/// exact step set is reported, never executed.
fn acme_live(
    g: &Global,
    exec: &mut dyn apply::Executor,
    root: &std::path::Path,
    http01: bool,
    enable_timer: bool,
    restart_hysteria: bool,
    notes: &mut Vec<String>,
) -> std::io::Result<()> {
    if live_allowed(g) {
        notes.extend(apply::acme_live_steps(
            root,
            exec,
            http01,
            enable_timer,
            restart_hysteria,
        )?);
    } else {
        notes.push(format!(
            "live skipped (acme steps http01={http01} timer={enable_timer} \
             restart_hysteria={restart_hysteria}): needs --live + ABOX_RS_ALLOW_LIVE=1; \
             would run via detected firewall backend / init"
        ));
    }
    Ok(())
}

/// HTTP-01 predicate shared by `acme status` and `acme renew`: an
/// explicit `type: http`, or no type at all with a domain
/// (hysteria's default challenge). Renew previously checked
/// `challenge == "http"` only, so a default-challenge config
/// restarted hysteria without opening 80/tcp and issuance
/// failed while status said port 80 was still needed (ds82).
fn acme_http01(facts: &wallos_acme::AcmeConfigFacts, domain: &str) -> bool {
    facts.challenge == "http" || (facts.challenge.is_empty() && !domain.is_empty())
}

/// Advisory lock serialising abox's own crontab read-modify-write
/// cycles (ds82): two concurrent `ops cron apply --live` runs
/// cannot interleave read/merge/install. External editors do not
/// take this lock; the CAS re-read inside cron_live_merge is the
/// guard for them, with a residual window between the CAS read
/// and `crontab -` that crontab(1) offers no atomic CAS to close.
fn cron_lock(root: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::io::AsRawFd;
    let dir = root.join("etc/ddr");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(".crontab.lock");
    if let Ok(m) = std::fs::symlink_metadata(&path) {
        if !m.file_type().is_file() {
            return Err(werr(format!(
                "crontab lock {} is not a regular file; refusing to follow it",
                path.display()
            )));
        }
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(file)
}

/// Live crontab merge (Bash commit_crontab_if_unchanged): read
/// (no-crontab = empty, other read failure aborts), strip
/// marked/bare A-Box lines keeping foreign lines verbatim,
/// re-read CAS check, install, re-read verify. Returns the
/// ORIGINAL crontab text so the caller can restore it if a later
/// step (cron.d removal) fails. A verify mismatch after install
/// restores the original before erroring, so a failed apply never
/// leaves the merged table half-committed (ds82).
fn cron_live_merge(
    exec: &mut dyn apply::Executor,
    install: &[ops::CronBlock],
) -> std::io::Result<String> {
    let read_cron = |exec: &mut dyn apply::Executor| {
        let (ok, out, err) = exec.run_status_stderr(&["crontab", "-l"], b"")?;
        ops::crontab_read_result(ok, &out, &err)
    };
    let current = read_cron(exec)?;
    let merged = ops::merge_crontab(&current, install, "/etc/ddr")?;
    if read_cron(exec)? != current {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "crontab changed concurrently before commit; aborted to protect external tasks",
        ));
    }
    exec.run_stdin(&["crontab", "-"], merged.as_bytes())?;
    if read_cron(exec)? != merged {
        let restored = exec.run_stdin(&["crontab", "-"], current.as_bytes());
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "crontab verification failed: installed content differs from the candidate; original crontab {}",
                if restored.is_ok() {
                    "restored"
                } else {
                    "RESTORE FAILED -- check `crontab -l` by hand"
                }
            ),
        ));
    }
    Ok(current)
}

/// Wallos previous-generation layout (rollback source): the
/// install leg saves the outgoing state/compose plus a db/logos
/// data snapshot here before overwriting, Bash
/// `wallos_rollback_to_version`'s pre-upgrade backup in Rust
/// form. Rollback swaps current <-> previous, so it is itself
/// reversible.
const WALLOS_PREV_STATE: &str = "opt/wallos/.abox-state.prev";
const WALLOS_PREV_COMPOSE: &str = "opt/wallos/docker-compose.yml.prev";
const WALLOS_PREV_DATA: &str = "opt/wallos/.prev-data";

/// The exact hardened `docker run` argv for a Wallos spec
/// (shared by install and rollback; live.rs whitelists only
/// this shape).
/// Host data dir for Wallos under this root (leg4): production
/// root=/ gives /opt/wallos exactly as Bash; a sandbox root
/// gives <root>/opt/wallos so docker volumes never leak onto
/// the host /opt/wallos during sandbox/test/multi-instance
/// runs. Always absolute (docker volume source).
fn wallos_dir_for_root(root: &std::path::Path) -> String {
    let dir = root.join("opt/wallos");
    let abs = if dir.is_absolute() {
        dir
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&dir))
            .unwrap_or(dir)
    };
    abs.to_string_lossy().into_owned()
}

fn wallos_run_argv(spec: &wallos_acme::WallosSpec) -> Vec<String> {
    let mut argv: Vec<String> = vec![
        "docker".into(),
        "run".into(),
        "-d".into(),
        "--name".into(),
        wallos_acme::WALLOS_CONTAINER.into(),
        "--restart".into(),
        "unless-stopped".into(),
        "--label".into(),
        wallos_acme::WALLOS_LABEL.into(),
    ];
    for cap in wallos_acme::WALLOS_CAP_DROP {
        argv.push("--cap-drop".into());
        argv.push(cap.to_string());
    }
    for opt in wallos_acme::WALLOS_SECURITY_OPT {
        argv.push("--security-opt".into());
        argv.push(opt.to_string());
    }
    argv.push("-e".into());
    argv.push(format!("TZ={}", spec.tz));
    for p in spec.port_specs() {
        argv.push("-p".into());
        argv.push(p);
    }
    argv.push("-v".into());
    argv.push(format!("{}/db:{}", spec.dir, wallos_acme::WALLOS_DB_VOLUME));
    argv.push("-v".into());
    argv.push(format!(
        "{}/logos:{}",
        spec.dir,
        wallos_acme::WALLOS_LOGOS_VOLUME
    ));
    argv.push(spec.image.clone());
    argv
}

/// Copy a data tree for the Wallos previous-generation snapshot
/// or a backup bundle. Symlinks and special files refuse the
/// whole copy (fail-closed, Bash backup validation口径);
/// member/byte caps are wallos_acme's backup caps. Modes are
/// preserved. When `manifest` is given (backup bundles), every
/// copied dir/file is recorded as a BackupMember under `rel`
/// (ds82: the old manifest listed only `db/` and `logos/`, so
/// backup-verify could not see a missing/truncated member and
/// db_bytes was always wrong); names the space-separated
/// manifest format cannot express (whitespace/control) refuse
/// the backup instead of producing an unverifiable bundle.
fn wallos_copy_tree(
    src: &std::path::Path,
    dst: &std::path::Path,
    rel: &str,
    members: &mut usize,
    total: &mut u64,
    manifest: &mut Option<&mut Vec<wallos_acme::BackupMember>>,
) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    // O_NOFOLLOW on the opened handle: check and copy hit the
    // same inode, so a symlink swapped in after a path check
    // cannot redirect the copy outside the data tree (ds78).
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(src)
        .map_err(|e| {
            werr(format!(
                "wallos data snapshot refuses {}: {e}",
                src.display()
            ))
        })?;
    wallos_copy_open(f, src, dst, rel, members, total, manifest)
}

fn wallos_copy_open(
    mut f: std::fs::File,
    src: &std::path::Path,
    dst: &std::path::Path,
    rel: &str,
    members: &mut usize,
    total: &mut u64,
    manifest: &mut Option<&mut Vec<wallos_acme::BackupMember>>,
) -> std::io::Result<()> {
    use std::io::{Read, Write};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    // Metadata from the held fd (ds78): the path is never
    // re-resolved, so a swapped symlink cannot redirect the copy.
    let meta = f.metadata()?;
    if manifest.is_some() && rel.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(werr(format!(
            "wallos backup refuses member name the manifest cannot express: {rel:?} (rename it and retry)"
        )));
    }
    *members += 1;
    if *members > wallos_acme::WALLOS_BACKUP_MAX_MEMBERS {
        return Err(werr("wallos data snapshot exceeds member cap"));
    }
    if meta.is_dir() {
        std::fs::create_dir_all(dst)?;
        if let Some(m) = manifest.as_deref_mut() {
            m.push(wallos_acme::BackupMember::dir(&format!("{rel}/")));
        }
        // Children are opened relative to this directory fd
        // (openat O_NOFOLLOW), never by re-walking the path;
        // sorted so manifest order is deterministic (ds82).
        let mut names = wallos_read_dir_names(&f)?;
        names.sort();
        for name in &names {
            let child = wallos_openat(&f, name)?;
            let child_rel = format!("{rel}/{}", name.to_string_lossy());
            wallos_copy_open(
                child,
                &src.join(name),
                &dst.join(name),
                &child_rel,
                members,
                total,
                manifest,
            )?;
        }
        std::fs::set_permissions(
            dst,
            std::fs::Permissions::from_mode(meta.permissions().mode() & 0o777),
        )?;
        Ok(())
    } else if meta.is_file() {
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(meta.permissions().mode() & 0o777)
            .open(dst)?;
        // Caps count actual bytes copied: a file growing after
        // its metadata was read cannot exceed them (ds78).
        let mut file_bytes = 0u64;
        let mut buf = [0u8; 65536];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            file_bytes += n as u64;
            if file_bytes > wallos_acme::WALLOS_BACKUP_MAX_FILE_BYTES {
                return Err(werr("wallos data snapshot file exceeds size cap"));
            }
            *total += n as u64;
            if *total > wallos_acme::WALLOS_BACKUP_MAX_TOTAL_BYTES {
                return Err(werr("wallos data snapshot exceeds total size cap"));
            }
            out.write_all(&buf[..n])?;
        }
        out.set_permissions(std::fs::Permissions::from_mode(
            meta.permissions().mode() & 0o777,
        ))?;
        if let Some(m) = manifest.as_deref_mut() {
            m.push(wallos_acme::BackupMember::file(rel, file_bytes));
        }
        Ok(())
    } else {
        Err(werr(format!(
            "wallos data snapshot refuses special file {}",
            src.display()
        )))
    }
}

fn wallos_openat(dir: &std::fs::File, name: &std::ffi::OsStr) -> std::io::Result<std::fs::File> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let cname = std::ffi::CString::new(name.as_bytes())
        .map_err(|_| werr("wallos data snapshot: bad entry name"))?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

fn wallos_read_dir_names(dir: &std::fs::File) -> std::io::Result<Vec<std::ffi::OsString>> {
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::io::AsRawFd;
    let dup = unsafe { libc::dup(dir.as_raw_fd()) };
    if dup < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let dp = unsafe { libc::fdopendir(dup) };
    if dp.is_null() {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(dup) };
        return Err(e);
    }
    let mut names = Vec::new();
    loop {
        // readdir returns null at EOF and on error; clear errno
        // first to tell them apart.
        unsafe { *libc::__errno_location() = 0 };
        let ent = unsafe { libc::readdir(dp) };
        if ent.is_null() {
            let errno = unsafe { *libc::__errno_location() };
            unsafe { libc::closedir(dp) };
            if errno != 0 {
                return Err(std::io::Error::from_raw_os_error(errno));
            }
            break;
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes != b"." && bytes != b".." {
            names.push(std::ffi::OsString::from_vec(bytes.to_vec()));
        }
    }
    names.sort();
    Ok(names)
}

/// Remove a tree, a plain file, or a symlink itself (never its
/// target). Missing path is Ok.
fn wallos_remove_tree(path: &std::path::Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// b29-3: outgoing generation staged but not yet committed as
/// the .prev rollback target. Install commits it only after the
/// new container starts; a failed install discards the staging
/// tree and the pre-existing .prev generation survives intact.
struct WallosPrevStaging {
    staging: std::path::PathBuf,
    cur_state: String,
    cur_compose: Option<Vec<u8>>,
    old_state: Option<Vec<u8>>,
    old_compose: Option<Vec<u8>>,
    had_prev_data: bool,
}

/// Stage the outgoing Wallos generation before install overwrites
/// it. No-op (Ok(None)) when there is no current state or the
/// new state is identical (idempotent reinstall keeps the older
/// rollback point). Data snapshot lands via a staging dir +
/// rename so a failed copy never destroys the previous one.
fn wallos_stage_prev(
    root: &std::path::Path,
    new_state: &str,
) -> std::io::Result<Option<WallosPrevStaging>> {
    let cur_state_path = root.join("opt/wallos").join(wallos_acme::WALLOS_STATE_FILE);
    // Only a genuinely absent state means "no current
    // generation"; unreadable/symlinked/oversize state fails
    // closed instead of silently skipping the rollback
    // snapshot and overwriting the install (ds78).
    let cur_state = match crate::safe_open::read_capped_string_nofollow(
        &cur_state_path,
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(werr(format!(
                "current wallos state unreadable, refusing overwrite: {e}"
            )))
        }
    };
    if cur_state == new_state {
        return Ok(None);
    }
    // Validate the outgoing generation before trusting it as a
    // rollback target later.
    wallos_acme::wallos_spec_from_state(&wallos_acme::wallos_parse_state(&cur_state)).map_err(
        |e| {
            werr(format!(
                "current wallos state invalid, refusing overwrite: {e}"
            ))
        },
    )?;
    let cur_compose = match crate::safe_open::read_capped_nofollow(
        root.join("opt/wallos/docker-compose.yml"),
        crate::safe_open::CAP_LARGE_BYTES,
    ) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(werr(format!(
                "current wallos compose unreadable, refusing overwrite: {e}"
            )))
        }
    };
    // Data snapshot first: if it fails, nothing has changed yet.
    // H-15: a symlinked opt/wallos must not redirect the snapshot.
    crate::safe_open::ensure_dir_mode(
        root,
        "opt/wallos",
        &crate::safe_open::EnsureDir {
            mode: 0o755,
            chmod_existing: false,
            chown_root: false,
        },
    )?;
    let staging = root.join(format!("opt/wallos/.prev-data.tmp-{}", std::process::id()));
    // A stale staging tree that cannot be cleared must abort
    // before any mutation (b25-2): copying over it could mix
    // generations, and renaming it in would install the mix.
    if let Err(e) = wallos_remove_tree(&staging) {
        return Err(wop(format!(
            "wallos snapshot: cannot clear stale staging {} ({e}); previous generation untouched",
            staging.display()
        )));
    }
    let mut members = 0usize;
    let mut total = 0u64;
    let snap = (|| -> std::io::Result<()> {
        for leaf in ["db", "logos"] {
            let src = root.join("opt/wallos").join(leaf);
            match std::fs::symlink_metadata(&src) {
                Ok(_) => wallos_copy_tree(
                    &src,
                    &staging.join(leaf),
                    leaf,
                    &mut members,
                    &mut total,
                    &mut None,
                )?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::create_dir_all(staging.join(leaf))?
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    })();
    if let Err(e) = snap {
        let _ = wallos_remove_tree(&staging);
        return Err(e);
    }
    // Replace the previous generation as one recoverable unit:
    // the old prev-data is renamed aside (not deleted) and the
    // old prev-state/compose bytes are saved, so any failure
    // below restores the old rollback point instead of leaving
    // new data with old state/compose (ds78).
    let prev_data = root.join(WALLOS_PREV_DATA);
    let read_prev = |rel: &str| -> std::io::Result<Option<Vec<u8>>> {
        match crate::safe_open::read_capped_nofollow(
            root.join(rel),
            crate::safe_open::CAP_LARGE_BYTES,
        ) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    };
    let (old_state, old_compose) =
        match (read_prev(WALLOS_PREV_STATE), read_prev(WALLOS_PREV_COMPOSE)) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
                let _ = wallos_remove_tree(&staging);
                return Err(werr(format!(
                    "previous wallos generation unreadable, refusing overwrite: {e}"
                )));
            }
        };
    let had_prev_data = match std::fs::symlink_metadata(&prev_data) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            let _ = wallos_remove_tree(&staging);
            return Err(werr(
                "previous wallos data path is not a real directory, refusing overwrite",
            ));
        }
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            let _ = wallos_remove_tree(&staging);
            return Err(e);
        }
    };
    Ok(Some(WallosPrevStaging {
        staging,
        cur_state,
        cur_compose,
        old_state,
        old_compose,
        had_prev_data,
    }))
}

/// Commit a staged outgoing generation as the .prev rollback
/// target (install calls this only after docker run succeeds).
fn wallos_commit_prev(root: &std::path::Path, staged: WallosPrevStaging) -> std::io::Result<()> {
    let WallosPrevStaging {
        staging,
        cur_state,
        cur_compose,
        old_state,
        old_compose,
        had_prev_data,
    } = staged;
    let prev_data = root.join(WALLOS_PREV_DATA);
    let old_data = root.join(format!("opt/wallos/.prev-data.old-{}", std::process::id()));
    // b25-2: a residual old_data that cannot be cleared aborts
    // before any mutation -- renaming prev_data onto a non-empty
    // residual fails, and the old recovery then deleted the
    // intact prev generation.
    if let Err(e) = wallos_remove_tree(&old_data) {
        let staging_note = match wallos_remove_tree(&staging) {
            Ok(()) => String::new(),
            Err(se) => format!("; staging cleanup also failed: {se}"),
        };
        return Err(wop(format!(
            "wallos snapshot: cannot clear residual {} ({e}); previous generation untouched{staging_note}",
            old_data.display()
        )));
    }
    // Track exactly how far the install got: recovery may only
    // delete prev_data when the staging tree was installed
    // there, and only rename old_data back when prev_data was
    // actually moved aside (b25-2).
    let mut moved_old = false;
    let mut installed_staging = false;
    let install = (|| -> std::io::Result<()> {
        if had_prev_data {
            std::fs::rename(&prev_data, &old_data)?;
            moved_old = true;
        }
        std::fs::rename(&staging, &prev_data)?;
        installed_staging = true;
        tx::atomic_write(&root.join(WALLOS_PREV_STATE), cur_state.as_bytes(), 0o600)?;
        match &cur_compose {
            Some(bytes) => {
                tx::atomic_write(&root.join(WALLOS_PREV_COMPOSE), bytes, 0o600)?;
            }
            None => match std::fs::remove_file(root.join(WALLOS_PREV_COMPOSE)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            },
        }
        Ok(())
    })();
    if let Err(e) = install {
        // Restore the old generation whole, aggregating every
        // recovery failure instead of swallowing it.
        let mut recovery: Vec<String> = Vec::new();
        if installed_staging {
            if let Err(re) = wallos_remove_tree(&prev_data) {
                recovery.push(format!("removing installed staging data: {re}"));
            }
        }
        if moved_old {
            // prev_data is absent here (moved aside, and the
            // staging tree either never landed or was just
            // removed); rename the old generation back.
            match std::fs::symlink_metadata(&prev_data) {
                Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => {
                    if let Err(re) = std::fs::rename(&old_data, &prev_data) {
                        recovery.push(format!(
                            "restoring previous data from {}: {re}",
                            old_data.display()
                        ));
                    }
                }
                Ok(_) => recovery.push(format!(
                    "previous data still parked at {} (prev path occupied); restore it manually",
                    old_data.display()
                )),
                Err(e2) => recovery.push(format!(
                    "checking prev data path before restore: {e2}; previous data parked at {}",
                    old_data.display()
                )),
            }
        }
        if installed_staging {
            for (rel, old) in [
                (WALLOS_PREV_STATE, &old_state),
                (WALLOS_PREV_COMPOSE, &old_compose),
            ] {
                let r = match old {
                    Some(bytes) => tx::atomic_write(&root.join(rel), bytes, 0o600),
                    None => match std::fs::remove_file(root.join(rel)) {
                        Ok(()) => Ok(()),
                        Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => Ok(()),
                        Err(e2) => Err(e2),
                    },
                };
                if let Err(re) = r {
                    recovery.push(format!("restoring {rel}: {re}"));
                }
            }
        }
        if !installed_staging {
            if let Err(re) = wallos_remove_tree(&staging) {
                recovery.push(format!("staging cleanup: {re}"));
            }
        }
        if recovery.is_empty() {
            return Err(e);
        }
        return Err(wop(format!(
            "{e}; restoring previous wallos generation ALSO failed: {}",
            recovery.join("; ")
        )));
    }
    if let Err(e) = wallos_remove_tree(&old_data) {
        return Err(wop(format!(
            "wallos snapshot installed but removing the superseded generation {} failed: {e}",
            old_data.display()
        )));
    }
    Ok(())
}

/// Stage + commit in one step (kept for existing tests).
#[cfg(test)]
fn wallos_snapshot_prev(root: &std::path::Path, new_state: &str) -> std::io::Result<bool> {
    match wallos_stage_prev(root, new_state)? {
        None => Ok(false),
        Some(staged) => {
            wallos_commit_prev(root, staged)?;
            Ok(true)
        }
    }
}

/// Discard a staged snapshot after a failed install; the
/// pre-existing .prev generation was never touched.
fn wallos_discard_staged(staged: Option<WallosPrevStaging>) -> std::io::Result<()> {
    match staged {
        None => Ok(()),
        Some(staged) => wallos_remove_tree(&staged.staging),
    }
}

/// Best-effort restart of the prior Wallos container after a
/// failed install/rollback step already removed it (ds82).
/// Returns a short outcome for the error message; offline it is
/// a no-op (wlive records only). An absent prior state means
/// there is nothing to restart.
fn wallos_restart_prior(
    g: &Global,
    exec: &mut dyn apply::Executor,
    root: &std::path::Path,
    prior_state: Option<&[u8]>,
) -> String {
    let Some(bytes) = prior_state else {
        return "no prior container to restart".into();
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return "prior state unreadable, container not restarted".into();
    };
    let Ok(mut spec) = wallos_acme::wallos_spec_from_state(&wallos_acme::wallos_parse_state(text))
    else {
        return "prior state invalid, container not restarted".into();
    };
    spec.dir = wallos_dir_for_root(root);
    let mut notes = Vec::new();
    // Tolerate rm failure (absent container / docker down): the
    // run below surfaces the real failure.
    let _ = wlive(
        g,
        exec,
        &["docker", "rm", "-f", wallos_acme::WALLOS_CONTAINER],
        "docker rm wallos (restore prior)",
        &mut notes,
    );
    let argv = wallos_run_argv(&spec);
    let argv_ref: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    match wlive(
        g,
        exec,
        &argv_ref,
        "docker run wallos (restore prior)",
        &mut notes,
    ) {
        Ok(()) if live_allowed(g) => "prior container restarted".into(),
        Ok(()) => "prior container restart skipped (offline)".into(),
        Err(e) => format!("prior container restart FAILED ({e}) -- start it by hand"),
    }
}

/// Swap one data leaf (db/logos) with its previous-generation
/// copy. Missing dirs are created empty first so both sides
/// always exist; the swap is three renames on one filesystem.
fn wallos_swap_data_leaf(root: &std::path::Path, leaf: &str) -> std::io::Result<()> {
    let cur_path = root.join(format!("opt/wallos/{leaf}"));
    let prev_path = root.join(format!("{WALLOS_PREV_DATA}/{leaf}"));
    let swap = root.join(format!("opt/wallos/.rollback-swap-{leaf}"));
    let exists = |p: &std::path::Path| -> std::io::Result<bool> {
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_symlink() => Err(werr(format!(
                "wallos rollback refuses symlinked data dir {leaf}: {}",
                p.display()
            ))),
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    };
    // Recover an interrupted exchange instead of deleting the
    // swap dir, which may hold the only copy of a generation
    // (ds78). The three-rename sequence has exactly two
    // crash states with swap present; anything else is
    // ambiguous and refused untouched.
    match (exists(&cur_path)?, exists(&prev_path)?, exists(&swap)?) {
        (true, false, true) => {
            // Crashed after prev->cur: cur already holds the
            // previous generation; completing is swap->prev
            // only, never a swap back.
            crate::safe_open::ensure_dir_mode(
                root,
                WALLOS_PREV_DATA,
                &crate::safe_open::EnsureDir {
                    mode: 0o755,
                    chmod_existing: false,
                    chown_root: false,
                },
            )?;
            std::fs::rename(&swap, &prev_path)?;
            return Ok(());
        }
        (false, true, true) => {
            // Crashed after cur->swap: put old cur back, then
            // run the normal exchange below.
            std::fs::rename(&swap, &cur_path)?;
        }
        (true, true, true) | (false, false, true) => {
            return Err(werr(format!(
                "wallos rollback: ambiguous leftover {} (inspect manually; nothing deleted)",
                swap.display()
            )));
        }
        _ => {}
    }
    // H-15: symlink leaf/ancestor refused before any rename.
    let cur = crate::safe_open::ensure_dir_mode(
        root,
        &format!("opt/wallos/{leaf}"),
        &crate::safe_open::EnsureDir {
            mode: 0o755,
            chmod_existing: false,
            chown_root: false,
        },
    )
    .map_err(|e| {
        werr(format!(
            "wallos rollback refuses symlinked data dir {leaf}: {e}"
        ))
    })?;
    let prev = crate::safe_open::ensure_dir_mode(
        root,
        &format!("{WALLOS_PREV_DATA}/{leaf}"),
        &crate::safe_open::EnsureDir {
            mode: 0o755,
            chmod_existing: false,
            chown_root: false,
        },
    )
    .map_err(|e| {
        werr(format!(
            "wallos rollback refuses symlinked data dir {leaf}: {e}"
        ))
    })?;
    std::fs::rename(&cur, &swap)?;
    if let Err(e) = std::fs::rename(&prev, &cur) {
        let _ = std::fs::rename(&swap, &cur);
        return Err(e);
    }
    // If this rename fails, the state (cur = previous gen,
    // prev missing, swap = old cur) is exactly the recoverable
    // crash state handled above on the next call.
    std::fs::rename(&swap, &prev)?;
    Ok(())
}

/// b31-1: an explicit --server "N/A" (or blank) means unset,
/// exactly like a LINK_IP of "N/A"; passing it through minted
/// links/subscriptions for the literal host N/A.
fn normalize_server_arg(v: Option<String>) -> String {
    match v {
        Some(s) if !s.trim().is_empty() && s.trim() != "N/A" => s.trim().to_string(),
        _ => String::new(),
    }
}

/// b31-3: `dns auto [--apply] [plain|dot|doh]` -- mode is the
/// first non-flag positional, defaulting to plain.
fn dns_auto_mode(args: &[String]) -> &str {
    args.iter()
        .skip(1)
        .map(|a| a.as_str())
        .find(|a| !a.starts_with('-'))
        .unwrap_or("plain")
}

/// b31-4: health diag verdict code. Missing/malformed diag_json
/// or an exit_code outside {0,1,3} is inconclusive (3), never
/// success: cron must not see rc 0 for an absent verdict.
fn diag_exit_code(lines: &[String]) -> i32 {
    lines
        .iter()
        .find_map(|l| l.strip_prefix("diag_json="))
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|v| v.get("exit_code").and_then(|x| x.as_i64()))
        .filter(|rc| matches!(rc, 0 | 1 | 3))
        .unwrap_or(3) as i32
}

fn wport(v: Option<String>, default: u16) -> std::io::Result<u16> {
    match v {
        None => Ok(default),
        Some(s) => s
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| werr(format!("bad port {s:?} (1-65535)"))),
    }
}
fn wgen_password() -> std::io::Result<String> {
    use std::io::Read;
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut pw = String::new();
    while pw.len() < 16 {
        let mut b = [0u8; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
        for x in b {
            if x < 248 && pw.len() < 16 {
                pw.push(A[(x % 62) as usize] as char);
            }
        }
    }
    Ok(pw)
}
fn wuuid(root: &std::path::Path, given: Option<String>) -> std::io::Result<String> {
    if let Some(u) = given.filter(|s| !s.is_empty()) {
        return Ok(u);
    }
    let saved = core::load_secrets(root).uuid;
    if !saved.is_empty() {
        return Ok(saved);
    }
    let mut s = core::Secrets::default();
    s.fill_missing()?;
    Ok(s.uuid)
}
/// (private, public, short_id): supplied pair, else saved secrets,
/// else fresh X25519 (same policy as trojan).
fn wreality(
    root: &std::path::Path,
    arg: &dyn Fn(&str) -> Option<String>,
) -> std::io::Result<(String, String, String)> {
    let saved = core::load_secrets(root);
    let (priv_k, pub_k) = match (arg("--private-key"), arg("--public-key")) {
        (Some(a), Some(b)) => (a, b),
        (None, None)
            if !saved.reality_private_key.is_empty() && !saved.reality_public_key.is_empty() =>
        {
            (
                saved.reality_private_key.clone(),
                saved.reality_public_key.clone(),
            )
        }
        (None, None) => {
            let mut s = core::Secrets::default();
            gen_reality_keys(&mut s)?;
            (s.reality_private_key, s.reality_public_key)
        }
        _ => {
            return Err(werr(
                "--private-key and --public-key must be given together",
            ))
        }
    };
    let short = arg("--short-id")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if saved.reality_short_id.is_empty() {
                "0123abcd".into()
            } else {
                saved.reality_short_id.clone()
            }
        });
    Ok((priv_k, pub_k, short))
}
/// Merge/remove inbounds in one core config + subscription, one Tx.
#[allow(clippy::too_many_arguments)]
fn winbounds(
    root: &std::path::Path,
    rel: &str,
    singbox: bool,
    add: Vec<Value>,
    remove_tags: &[&str],
    strip: &[(&str, &str)],
    links: &[String],
    extra: &[(String, Vec<u8>, u32)],
) -> std::io::Result<Vec<String>> {
    let mut cfg = wcfg(root, rel, singbox)?;
    for tag in remove_tags {
        proto::remove_inbound(&mut cfg, tag);
    }
    let target = if singbox {
        core::CoreKind::SingBox
    } else {
        core::CoreKind::Xray
    };
    let mut replaced = 0;
    for ib in add {
        // Cross-core bind collision gate (Sydney 2026-12-14 bug
        // 2): the other core's config is invisible to merge_inbound.
        proto::check_cross_core_collision(root, target, &ib)?;
        if proto::merge_inbound(&mut cfg, ib)? {
            replaced += 1;
        }
    }
    // cn-block sync on the merged config, in memory, same Tx
    // (v206): wcfg fabricates a bare default when the core has
    // no config yet, so adding e.g. a TUIC inbound (sing-box)
    // or standalone VLESS-ENC inbounds (Xray) under an enabled
    // policy used to write a config with no private reject, no
    // whitelist and no abox-cn rule-set -- the new inbound
    // bypassed the mainland block until some later sync.
    // Inject/strip here exactly as sync_configs would, before
    // anything is written: a corrupt policy refuses (never
    // reads as off), and a sing-box config that will reference
    // a missing derived rule-set derives it into the same Tx
    // or fails closed before commit (deploy-path precedent).
    if schema::cn_block_state(root) == "unknown" {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "cn-block policy exists but is unreadable/corrupt; refusing to merge inbounds",
        ));
    }
    let policy = schema::load_policy(root);
    let cn_on = schema::policy_enabled(&policy);
    if singbox {
        cnblock::inject_singbox(&mut cfg, cn_on, &policy, "/etc/ddr/cn-block")?;
    } else {
        cnblock::inject_xray(&mut cfg, cn_on, &policy)?;
    }
    let mut derived: Vec<(String, Vec<u8>, u32)> = Vec::new();
    if singbox
        && cn_on
        && (!root.join("etc/ddr/cn-block/abox-cn.json").is_file()
            || (schema::policy_bool(&policy, "block_hktwmo", false)
                && !root.join("etc/ddr/cn-block/abox-hktwmo.json").is_file()))
    {
        let (files, _summary) =
            cnblock::derived_files(root, "usr/local/share/xray").map_err(|e| {
                std::io::Error::new(
                    e.kind(),
                    format!(
                        "cn_block is on but its derived artifacts are unavailable ({e}); \
                         inbound merge aborted before commit, cn_block policy preserved -- \
                         install geo data / run cn-block derive, or turn cn_block off explicitly"
                    ),
                )
            })?;
        derived = files
            .into_iter()
            .map(|(rel, data)| (rel, data, 0o644))
            .collect();
    }
    let mut files = vec![
        (
            rel.to_string(),
            format!(
                "{}\n",
                serde_json::to_string_pretty(&cfg).map_err(std::io::Error::other)?
            )
            .into_bytes(),
            0o600,
        ),
        (
            core::subscription::TXT_REL.to_string(),
            wsub(root, strip, links).into_bytes(),
            0o600,
        ),
        (
            core::subscription::B64_REL.to_string(),
            format!(
                "{}\n",
                core::base64_encode(wsub(root, strip, links).as_bytes())
            )
            .into_bytes(),
            0o600,
        ),
    ];
    files.extend(extra.iter().cloned());
    for (rel, data, mode) in derived {
        if !files.iter().any(|(r, _, _)| r == &rel) {
            files.push((rel, data, mode));
        }
    }
    let mut notes = wwrite(root, &files)?;
    notes.push(format!("inbounds replaced={replaced}"));
    notes.push(format!(
        "{rel}: cn-block {}",
        if cn_on { "on" } else { "off" }
    ));
    let _ = tx::chown_service_config(root, rel);
    Ok(notes)
}

/// E2: real audit fact collection. Installed core binaries under
/// `<root>/usr/local/bin` are version-probed through the same
/// hardened probe as `inspect` (ELF + owner + mode checks, never
/// a planted script); a present-but-unprobeable binary reports
/// "unknown" so the floor check yields an Info finding instead
/// of silently passing. Wallos version comes from its recorded
/// state; cloudflared is probed like a core.
fn waudit_cores(root: &std::path::Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (core, bin) in [
        ("xray", "xray"),
        ("sing-box", "sing-box"),
        ("hysteria", "hysteria"),
        ("shadowsocks", "ssserver"),
        ("cloudflared", "cloudflared"),
    ] {
        if root.join("usr/local/bin").join(bin).is_file() {
            let ver = state::probe_binary_version(root, core, bin)
                .unwrap_or_else(|| "unknown".to_string());
            out.push((core.to_string(), ver));
        }
    }
    if let Ok(text) = crate::safe_open::read_capped_string(
        root.join("opt/wallos/.abox-state"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        let state = wallos_acme::wallos_parse_state(&text);
        let ver = state
            .get("VERSION")
            .cloned()
            .or_else(|| {
                state
                    .get("IMAGE")
                    .and_then(|i| i.rsplit(':').next().map(|t| t.to_string()))
                    // Only a version-shaped tag counts; a digest
                    // pin (…@sha256:<hex>) or `latest` is unknown,
                    // never a floor-comparable version.
                    .filter(|t| {
                        let t = t.strip_prefix('v').unwrap_or(t);
                        let parts: Vec<&str> = t.split('.').collect();
                        parts.len() == 3
                            && parts
                                .iter()
                                .all(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit()))
                    })
            })
            .unwrap_or_else(|| "unknown".to_string());
        out.push(("wallos".to_string(), ver));
    }
    out
}

/// E2: fail2ban presence + configured jails from
/// `<root>/etc/fail2ban/{jail.local,jail.d/*.conf}` section
/// headers (excluding DEFAULT and disabled jails). None only
/// when neither config dir nor client binary exists.
fn waudit_fail2ban(root: &std::path::Path) -> Option<Vec<String>> {
    let dir = root.join("etc/fail2ban");
    let present = dir.is_dir()
        || root.join("usr/bin/fail2ban-client").is_file()
        || root.join("usr/local/bin/fail2ban-client").is_file();
    if !present {
        return None;
    }
    // fail2ban's own read order (later overrides earlier):
    // jail.conf, jail.d/*.conf, jail.local, jail.d/*.local.
    let mut files = vec![dir.join("jail.conf")];
    if let Ok(rd) = std::fs::read_dir(dir.join("jail.d")) {
        let mut conf: Vec<_> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "conf"))
            .collect();
        conf.sort();
        files.extend(conf);
    }
    files.push(dir.join("jail.local"));
    if let Ok(rd) = std::fs::read_dir(dir.join("jail.d")) {
        let mut local: Vec<_> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "local"))
            .collect();
        local.sort();
        files.extend(local);
    }
    // A jail's effective enabled is its explicit value, else
    // [DEFAULT] enabled (later files override), else enabled
    // (a jail.d snippet naming a jail means to turn it on).
    // [INCLUDES] is fail2ban's include directive section, not
    // a jail (ds78).
    let mut default_enabled: Option<bool> = None;
    let mut jails: std::collections::BTreeMap<String, Option<bool>> = Default::default();
    for f in files {
        let Ok(text) = crate::safe_open::read_capped_string(&f, crate::safe_open::CAP_CONFIG_BYTES)
        else {
            continue;
        };
        let mut section = String::new();
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                if let Some(end) = line.find(']') {
                    section = line[1..end].trim().to_ascii_lowercase();
                    if !section.is_empty() && section != "default" && section != "includes" {
                        jails.entry(section.clone()).or_insert(None);
                    }
                    continue;
                }
            }
            if section.is_empty() || section == "includes" {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                if k.trim().eq_ignore_ascii_case("enabled") {
                    let v = v
                        .split([';', '#'])
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    let on = matches!(v.as_str(), "true" | "yes" | "1" | "on");
                    if section == "default" {
                        default_enabled = Some(on);
                    } else {
                        jails.insert(section.clone(), Some(on));
                    }
                }
            }
        }
    }
    Some(
        jails
            .into_iter()
            .filter(|(_, on)| on.unwrap_or_else(|| default_enabled.unwrap_or(true)))
            .map(|(name, _)| name)
            .collect(),
    )
}

/// E2: listening ports from `<root>/proc/net/{tcp,tcp6,udp,udp6}`
/// (TCP state 0A = LISTEN; UDP bound sockets). None when no
/// proc table is readable (unknown, not zero).
fn waudit_listening_ports(root: &std::path::Path) -> Option<Vec<u16>> {
    let mut ports = std::collections::BTreeSet::new();
    let mut read_any = false;
    for (name, tcp) in [
        ("tcp", true),
        ("tcp6", true),
        ("udp", false),
        ("udp6", false),
    ] {
        let Ok(text) = crate::safe_open::read_capped_string(
            root.join("proc/net").join(name),
            crate::safe_open::CAP_LARGE_BYTES,
        ) else {
            continue;
        };
        read_any = true;
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            // TCP 0A = LISTEN; UDP 07 = bound/unconnected
            // (01 = connected socket, not a listener).
            if (tcp && cols[3] != "0A") || (!tcp && cols[3] != "07") {
                continue;
            }
            if let Some((_, hex)) = cols[1].rsplit_once(':') {
                if let Ok(port) = u16::from_str_radix(hex, 16) {
                    if port != 0 {
                        ports.insert(port);
                    }
                }
            }
        }
    }
    if read_any {
        Some(ports.into_iter().collect())
    } else {
        None
    }
}

/// E2 (secondary): effective sshd values with OpenSSH semantics
/// -- Include directives expanded inline (relative to
/// `<root>/etc/ssh`), first obtained value wins, parsing stops
/// at the first Match block (conditional, not global).
fn waudit_sshd(root: &std::path::Path) -> Option<std::collections::BTreeMap<String, String>> {
    #[derive(PartialEq)]
    enum Parsed {
        Eof,
        /// First Match block reached: global parsing stops
        /// everywhere, including parent files (ds78).
        Match,
    }
    // OpenSSH lexical rules that matter here: '#' starts a
    // comment at line start or after whitespace (not inside
    // double quotes), arguments may be double-quoted with
    // \" and \\ escapes (ds78).
    fn strip_comment(line: &str) -> &str {
        let bytes = line.as_bytes();
        let mut in_quote = false;
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if in_quote => i += 1,
                b'"' => in_quote = !in_quote,
                b'#' if !in_quote && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                    return &line[..i];
                }
                _ => {}
            }
            i += 1;
        }
        line
    }
    fn tokenize(value: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut in_quote = false;
        let mut started = false;
        let mut chars = value.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    in_quote = !in_quote;
                    started = true;
                }
                '\\' if in_quote => match chars.next() {
                    Some(n @ ('"' | '\\')) => cur.push(n),
                    Some(n) => {
                        cur.push('\\');
                        cur.push(n);
                    }
                    None => cur.push('\\'),
                },
                c if c.is_whitespace() && !in_quote => {
                    if started || !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                        started = false;
                    }
                }
                c => cur.push(c),
            }
        }
        if started || !cur.is_empty() {
            out.push(cur);
        }
        out
    }
    // OpenSSH Include uses glob(3) (b26-3): `*`, `?` and
    // `[...]` classes in ANY path component, several per
    // component. One component matches one name (`*` never
    // crosses `/`); a leading dot needs an explicit dot.
    fn glob_component_match(pat: &[char], name: &[char]) -> bool {
        if name.first() == Some(&'.') && pat.first() != Some(&'.') {
            return false;
        }
        fn inner(pat: &[char], name: &[char]) -> bool {
            match pat.first() {
                None => name.is_empty(),
                Some('*') => inner(&pat[1..], name) || (!name.is_empty() && inner(pat, &name[1..])),
                Some('?') => !name.is_empty() && inner(&pat[1..], &name[1..]),
                Some('[') => {
                    if name.is_empty() {
                        return false;
                    }
                    let mut i = 1;
                    let neg = matches!(pat.get(i), Some('!') | Some('^'));
                    if neg {
                        i += 1;
                    }
                    let mut matched = false;
                    let mut first = true;
                    // `[]...]` / `[!]...]`: a `]` first is literal.
                    while i < pat.len() && (first || pat[i] != ']') {
                        first = false;
                        if pat[i] == '\\' && i + 1 < pat.len() {
                            i += 1;
                            matched |= name[0] == pat[i];
                            i += 1;
                        } else if i + 2 < pat.len() && pat[i + 1] == '-' && pat[i + 2] != ']' {
                            matched |= pat[i] <= name[0] && name[0] <= pat[i + 2];
                            i += 3;
                        } else {
                            matched |= name[0] == pat[i];
                            i += 1;
                        }
                    }
                    if i >= pat.len() {
                        // Unterminated class: `[` is literal.
                        return name[0] == '[' && inner(&pat[1..], &name[1..]);
                    }
                    matched != neg && inner(&pat[i + 1..], &name[1..])
                }
                Some('\\') if pat.len() > 1 => {
                    !name.is_empty() && name[0] == pat[1] && inner(&pat[2..], &name[1..])
                }
                Some(c) => !name.is_empty() && name[0] == *c && inner(&pat[1..], &name[1..]),
            }
        }
        inner(pat, name)
    }
    fn is_glob_component(comp: &str) -> bool {
        comp.contains(['*', '?', '['])
    }
    /// Expand one Include pattern under the audit root, sorted,
    /// regular files only. The root is an isolation boundary:
    /// `..` components and symlinked dirs/files never escape it
    /// (ds78/b26-3).
    fn expand_include(root: &std::path::Path, pat: &str) -> Vec<std::path::PathBuf> {
        if pat.split('/').any(|c| c == "..") {
            return Vec::new();
        }
        let (base, rel) = if let Some(stripped) = pat.strip_prefix('/') {
            (root.to_path_buf(), stripped)
        } else {
            (root.join("etc/ssh"), pat)
        };
        let comps: Vec<&str> = rel
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .collect();
        if comps.is_empty() {
            return Vec::new();
        }
        // The base itself must not be a symlink escape.
        if !pat.starts_with('/') {
            for anc in [root.join("etc"), root.join("etc/ssh")] {
                match std::fs::symlink_metadata(&anc) {
                    Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
                    _ => return Vec::new(),
                }
            }
        }
        let mut cur: Vec<std::path::PathBuf> = vec![base];
        for (idx, comp) in comps.iter().enumerate() {
            let last = idx + 1 == comps.len();
            let mut next: Vec<std::path::PathBuf> = Vec::new();
            for dir in &cur {
                if is_glob_component(comp) {
                    let pat_chars: Vec<char> = comp.chars().collect();
                    if let Ok(rd) = std::fs::read_dir(dir) {
                        let mut entries: Vec<_> = rd.flatten().collect();
                        entries.sort_by_key(|e| e.file_name());
                        for e in entries {
                            let name = e.file_name().to_string_lossy().into_owned();
                            let name_chars: Vec<char> = name.chars().collect();
                            if !glob_component_match(&pat_chars, &name_chars) {
                                continue;
                            }
                            let p = e.path();
                            match std::fs::symlink_metadata(&p) {
                                Ok(m) if m.file_type().is_symlink() => {}
                                Ok(m) if last && m.is_file() => next.push(p),
                                Ok(m) if !last && m.is_dir() => next.push(p),
                                _ => {}
                            }
                        }
                    }
                } else {
                    let p = dir.join(comp);
                    match std::fs::symlink_metadata(&p) {
                        Ok(m) if m.file_type().is_symlink() => {}
                        Ok(m) if last && m.is_file() => next.push(p),
                        Ok(m) if !last && m.is_dir() => next.push(p),
                        _ => {}
                    }
                }
            }
            next.sort();
            next.dedup();
            cur = next;
            if cur.is_empty() {
                break;
            }
        }
        cur
    }
    fn parse_into(
        root: &std::path::Path,
        path: &std::path::Path,
        depth: usize,
        out: &mut std::collections::BTreeMap<String, String>,
    ) -> Option<Parsed> {
        if depth > 4 {
            return Some(Parsed::Eof);
        }
        // O_NOFOLLOW: an included symlink must not read outside
        // the audit root (ds78).
        let text =
            crate::safe_open::read_capped_string_nofollow(path, crate::safe_open::CAP_CONFIG_BYTES)
                .ok()?;
        for line in text.lines() {
            let line = strip_comment(line).trim();
            if line.is_empty() {
                continue;
            }
            let key_end = line
                .find(|c: char| c.is_whitespace() || c == '=')
                .unwrap_or(line.len());
            let key = line[..key_end].to_ascii_lowercase();
            let value = line[key_end..]
                .trim_start()
                .strip_prefix('=')
                .unwrap_or(&line[key_end..])
                .trim();
            if key == "match" {
                return Some(Parsed::Match);
            }
            if key == "include" {
                for pat in tokenize(value) {
                    for n in expand_include(root, &pat) {
                        if parse_into(root, &n, depth + 1, out) == Some(Parsed::Match) {
                            return Some(Parsed::Match);
                        }
                    }
                }
                continue;
            }
            // First obtained value wins (OpenSSH semantics).
            // Case is preserved except for known enum values the
            // audit compares lowercased (ds78).
            let joined = tokenize(value).join(" ");
            let lower = joined.to_ascii_lowercase();
            let stored = if matches!(
                lower.as_str(),
                "yes"
                    | "no"
                    | "true"
                    | "false"
                    | "on"
                    | "off"
                    | "prohibit-password"
                    | "forced-commands-only"
                    | "without-password"
            ) {
                lower
            } else {
                joined
            };
            out.entry(key).or_insert(stored);
        }
        Some(Parsed::Eof)
    }
    let mut out = std::collections::BTreeMap::new();
    parse_into(root, &root.join("etc/ssh/sshd_config"), 0, &mut out).map(|_| out)
}

fn wcert_inventory(root: &std::path::Path) -> Vec<(String, Option<i64>)> {
    let mut out = Vec::new();
    for pat in ops::CERT_INVENTORY_ROOTS {
        let rel = pat.trim_start_matches('/');
        if let Some((dir, file)) = rel.rsplit_once('/') {
            if let Some((pre, suf)) = file.split_once('*') {
                if let Ok(rd) = std::fs::read_dir(root.join(dir)) {
                    for e in rd.flatten() {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if name.starts_with(pre) && name.ends_with(suf) {
                            let p = e.path();
                            let days = crate::safe_open::read_capped(
                                &p,
                                crate::safe_open::CAP_LARGE_BYTES,
                            )
                            .ok()
                            .and_then(|b| cert::cert_days_remaining(&b, now_epoch()));
                            out.push((format!("/{dir}/{name}"), days));
                        }
                    }
                }
                continue;
            }
        }
        let p = root.join(rel);
        if p.is_file() {
            let days = crate::safe_open::read_capped(&p, crate::safe_open::CAP_LARGE_BYTES)
                .ok()
                .and_then(|b| cert::cert_days_remaining(&b, now_epoch()));
            out.push((pat.to_string(), days));
        }
    }
    out.sort();
    out
}
fn wdisk(root: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(root.as_os_str().as_bytes()).ok()?;
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) != 0 {
            return None;
        }
        let fr = st.f_frsize as u64;
        if fr == 0 {
            return None;
        }
        Some((
            (st.f_blocks as u64).saturating_mul(fr),
            (st.f_bavail as u64).saturating_mul(fr),
        ))
    }
}
fn wmeminfo(root: &std::path::Path) -> (u64, u64) {
    // Sandbox root may carry proc/meminfo fixture; prod root=/ reads host.
    let text = crate::safe_open::read_capped_string(
        root.join("proc/meminfo"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .or_else(|_| {
        if root == std::path::Path::new("/") {
            crate::safe_open::read_capped_string(
                "/proc/meminfo",
                crate::safe_open::CAP_CONFIG_BYTES,
            )
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no meminfo",
            ))
        }
    })
    .unwrap_or_default();
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    };
    (get("MemTotal:"), get("SwapTotal:"))
}

/// Bootstrap opts from CLI seams (offline fixtures stay digest-gated).
fn bootstrap_opts(args: &[String], g: &Global) -> bootstrap_guard::BootstrapOpts {
    let arg = |flag: &str| args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone());
    bootstrap_guard::BootstrapOpts {
        arch: arg("--arch"),
        live: live_allowed(g),
        from_file: arg("--from-file").map(PathBuf::from),
        version: arg("--version"),
        sha256: arg("--sha256"),
        release_json: arg("--release-json").and_then(|f| {
            crate::safe_open::read_capped_string(f, crate::safe_open::CAP_CONFIG_BYTES).ok()
        }),
        exact_release_json: arg("--exact-release-json").and_then(|f| {
            crate::safe_open::read_capped_string(f, crate::safe_open::CAP_CONFIG_BYTES).ok()
        }),
        consent: args.iter().any(|a| a == "--yes"),
    }
}

/// Cron guard runner bodies (guard tick|probe|geo|traffic|...).
/// Cron lines invoke this binary itself with the dual env gates.
fn guard_cmd(
    args: &[String],
    g: &Global,
    exec: &mut dyn apply::Executor,
    init: schema::Init,
) -> std::io::Result<Vec<String>> {
    let arg = |flag: &str| args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone());
    let has = |flag: &str| has_flag(args, flag);
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    let root = &g.root;
    let live = live_allowed(g);
    let now = now_epoch();
    let systemd = init == schema::Init::Systemd;
    let path_arg = |flag: &str| arg(flag).map(PathBuf::from);
    match sub {
        "tick" | "user-guard" => bootstrap_guard::guard_tick(
            root,
            exec,
            live,
            now,
            systemd,
            arg("--period").as_deref(),
            arg("--hhmm").as_deref(),
            path_arg("--stats-fixture").as_deref(),
            path_arg("--hy2-fixture").as_deref(),
        ),
        "probe" => bootstrap_guard::probe_tick(root, exec, live, systemd),
        "geo" => bootstrap_guard::geo_tick(root, exec, live),
        "traffic" => bootstrap_guard::traffic_tick(
            root,
            exec,
            live,
            now,
            systemd,
            path_arg("--traffic-fixture").as_deref(),
        ),
        "periodic" => Ok(bootstrap_guard::periodic_checks(
            root,
            exec,
            live,
            now,
            systemd,
            path_arg("--hy2-fixture").as_deref(),
        )),
        "patrol" => {
            let mut tiers = std::collections::BTreeMap::new();
            if let Some(spec) = arg("--tier") {
                for pair in spec.split(',') {
                    if let Some((d, t)) = pair.split_once('=') {
                        tiers.insert(d.to_string(), t.to_string());
                    }
                }
            }
            bootstrap_guard::reality_patrol(
                root,
                exec,
                live,
                now,
                has("--force"),
                &tiers,
                systemd,
            )
        }
        "hy2-quota" => bootstrap_guard::hy2_quota_reconcile(
            root,
            exec,
            live,
            now,
            path_arg("--hy2-fixture").as_deref(),
        ),
        "autoupdate" => {
            let distro = bootstrap_guard::detect_distro(root);
            match args.get(1).map(|s| s.as_str()) {
                Some("status") | None => Ok(vec![format!(
                    "autoupdate distro={distro:?} enabled={}",
                    match bootstrap_guard::autoupdate_status(root, exec, live, distro) {
                        Some(true) => "on",
                        Some(false) => "off",
                        None => "unknown (needs live timer check)",
                    }
                )]),
                Some("on") => bootstrap_guard::autoupdate_set(root, exec, live, distro, true),
                Some("off") => {
                    bootstrap_guard::autoupdate_set(root, exec, live, distro, false)
                }
                _ => Err(werr("guard autoupdate status|on|off")),
            }
        }
        "trial-begin" => bootstrap_guard::trial_begin(
            root,
            exec,
            live,
            now,
            &arg("--label").unwrap_or_else(|| "trial".into()),
            &arg("--file").ok_or_else(|| werr("guard trial-begin --file /abs/path"))?,
            arg("--minutes").and_then(|v| v.parse().ok()).unwrap_or(10),
        ),
        "trial-confirm" => bootstrap_guard::trial_confirm(root),
        "trial-check" => bootstrap_guard::trial_check(root, exec, live, now),
        "trial-rollback-now" => {
            bootstrap_guard::trial_rollback_now(root, exec, live, now)
        }
        "ssh-key-only-trial" => {
            bootstrap_guard::ssh_key_only_trial(root, exec, live, now)
        }
        _ => Err(werr(
            "guard tick|probe|geo|traffic|periodic|patrol|hy2-quota|autoupdate|trial-begin|trial-confirm|trial-check|trial-rollback-now|ssh-key-only-trial",
        )),
    }
}

/// Full chain verification for an ACME candidate (b26-1):
/// `openssl verify` against the system trust store under
/// `root` (purpose sslserver + hostname), with the file's
/// extra PEM blocks as untrusted intermediates, and the
/// sibling `.key` proven to match the leaf. Anything missing
/// (trust store, openssl, key, PEM form) fails closed: a leaf
/// signed by a private CA must never read as ACME-issued.
/// Revocation (CRL/OCSP) is not checked -- no responder data
/// is available offline; chain+hostname+key is the gate.
fn acme_chain_verified(
    root: &std::path::Path,
    cert_path: &std::path::Path,
    cert_bytes: &[u8],
    domain: &str,
) -> bool {
    use std::os::unix::fs::PermissionsExt;
    if domain.is_empty() {
        return false;
    }
    let trust = [
        "etc/ssl/certs/ca-certificates.crt",
        "etc/pki/tls/certs/ca-bundle.crt",
        "etc/ssl/cert.pem",
        "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    ]
    .iter()
    .map(|rel| root.join(rel))
    .find(|p| {
        std::fs::symlink_metadata(p)
            .map(|m| m.is_file() && !m.file_type().is_symlink())
            .unwrap_or(false)
    });
    let Some(trust) = trust else { return false };
    // Sibling private key must match the leaf (CertMagic layout
    // domain.crt + domain.key).
    let key_path = cert_path.with_extension("key");
    match std::fs::symlink_metadata(&key_path) {
        Ok(m) if m.is_file() && !m.file_type().is_symlink() => {}
        _ => return false,
    }
    if !cert::key_matches_cert(&key_path, cert_path) {
        return false;
    }
    // Split PEM blocks: leaf first, rest intermediates.
    let Ok(text) = std::str::from_utf8(cert_bytes) else {
        return false;
    };
    let mut blocks: Vec<String> = Vec::new();
    let mut rest = text;
    while let Some(begin) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[begin..];
        let Some(end) = after.find("-----END CERTIFICATE-----") else {
            return false;
        };
        let block_end = end + "-----END CERTIFICATE-----".len();
        blocks.push(after[..block_end].to_string());
        rest = &after[block_end..];
    }
    if blocks.is_empty() {
        return false;
    }
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "abox-acme-verify-{}-{}-{}",
        std::process::id(),
        now_epoch(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    if std::fs::create_dir(&dir).is_err() {
        return false;
    }
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    let leaf = dir.join("leaf.pem");
    let inter = dir.join("inter.pem");
    let write = |p: &std::path::Path, body: &str| {
        std::fs::write(p, body).is_ok()
            && std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).is_ok()
    };
    let ok =
        write(&leaf, &blocks[0]) && (blocks.len() == 1 || write(&inter, &blocks[1..].join("\n")));
    let verified = ok && {
        let trust_s = trust.to_string_lossy().into_owned();
        let leaf_s = leaf.to_string_lossy().into_owned();
        let inter_s = inter.to_string_lossy().into_owned();
        let mut argv: Vec<&str> = vec!["verify", "-CAfile", &trust_s];
        if blocks.len() > 1 {
            argv.extend(["-untrusted", &inter_s]);
        }
        argv.extend(["-purpose", "sslserver", "-verify_hostname", domain, &leaf_s]);
        crate::safe_open::run_bounded(
            "openssl",
            &argv,
            None,
            std::time::Duration::from_secs(10),
            64 << 10,
            64 << 10,
        )
        .map(|(rc, out, _)| rc == 0 && String::from_utf8_lossy(&out).contains(": OK"))
        .unwrap_or(false)
    };
    let _ = std::fs::remove_dir_all(&dir);
    verified
}

/// Find the issued ACME cert for `domain` under the CertMagic
/// storage dirs (hysteria / sing-box layouts), newest valid first.
/// Returns (rel path, assessment, covers_domain).
fn acme_find_cert(
    root: &std::path::Path,
    domain: &str,
) -> Option<(String, wallos_acme::CertAssessment, bool, bool)> {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>, depth: usize) {
        // N-27: never follow symlinked dirs/files (a planted link
        // must not supply the "issued" cert), bounded depth.
        if depth > 6 {
            return;
        }
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                let Ok(m) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if m.file_type().is_symlink() {
                    continue;
                }
                if m.is_dir() {
                    walk(&p, out, depth + 1);
                } else if m.is_file() && p.extension().is_some_and(|x| x == "crt") {
                    out.push(p);
                }
            }
        }
    }
    let mut files = Vec::new();
    for rel in ["etc/hysteria/acme", "etc/sing-box/acme"] {
        // The entry and every ancestor under root must be real
        // directories: a symlinked acme entry must not redirect
        // the scan to a planted tree (ds78).
        let mut cur = root.to_path_buf();
        let mut ok = true;
        for part in rel.split('/') {
            cur.push(part);
            match std::fs::symlink_metadata(&cur) {
                Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            walk(&root.join(rel), &mut files, 0);
        }
    }
    files.sort();
    // Rank: covers domain, then currently valid, then latest
    // notAfter (N-27: an expired covering cert must not shadow a
    // valid one).
    let mut best: Option<(String, wallos_acme::CertAssessment, bool, bool, i64)> = None;
    for p in files {
        let Ok(bytes) = crate::safe_open::read_capped(&p, crate::safe_open::CAP_LARGE_BYTES) else {
            continue;
        };
        let der = match std::str::from_utf8(&bytes) {
            Ok(text) if text.contains("BEGIN CERTIFICATE") => match cert::pem_to_der(text) {
                Some(d) => d,
                None => continue,
            },
            _ => bytes.clone(),
        };
        let Some((nb, na)) = cert::validity_epochs(&der) else {
            continue;
        };
        let assessment = wallos_acme::assess_cert(Some(nb), Some(na), now_epoch());
        let covers = cert::cert_name_facts(&bytes)
            .map(|f| {
                let names: Vec<String> = if f.san_present {
                    f.san_dns.clone()
                } else {
                    vec![f.cn.clone()]
                };
                names.iter().any(|n| {
                    n == domain
                        || n.strip_prefix("*.").is_some_and(|suffix| {
                            domain.strip_suffix(suffix).is_some_and(|pre| {
                                pre.ends_with('.') && !pre.trim_end_matches('.').contains('.')
                            })
                        })
                })
            })
            .unwrap_or(false);
        // Issued = preliminary shape (not self-signed, TLS
        // server auth; ds78) AND full chain verification to
        // the system trust store with a matching sibling key
        // (b26-1). A leaf from a private CA fails the chain
        // leg even though issuer != subject.
        let preliminary = cert::cert_cdn_facts(&bytes)
            .map(|f| !f.issuer.is_empty() && f.issuer != f.subject && f.ssl_server_yes)
            .unwrap_or(false);
        let rel = p
            .strip_prefix(root)
            .map(|r| r.to_string_lossy().into_owned())
            .unwrap_or_else(|_| p.to_string_lossy().into_owned());
        let valid_now = matches!(
            assessment.status,
            wallos_acme::CertStatus::Valid | wallos_acme::CertStatus::RenewalDue
        );
        let issued_like =
            preliminary && covers && valid_now && acme_chain_verified(root, &p, &bytes, domain);
        let better = match &best {
            None => true,
            Some((_, ba, best_covers, best_issued, best_na)) => {
                let best_valid = matches!(
                    ba.status,
                    wallos_acme::CertStatus::Valid | wallos_acme::CertStatus::RenewalDue
                );
                (covers, valid_now, issued_like, na)
                    > (*best_covers, best_valid, *best_issued, *best_na)
            }
        };
        if better {
            best = Some((rel, assessment, covers, issued_like, na));
        }
    }
    best.map(|(rel, a, covers, issued, _)| (rel, a, covers, issued))
}

/// b30-1: renewal decision status. A certificate that does not
/// cover the configured domain, or is not issued-like (self-
/// signed), is not a valid cert for this domain however fresh it
/// is: treat it as Unknown so renew restarts and re-issues
/// instead of reporting "nothing to do".
fn acme_effective_status(
    cert: &Option<(String, wallos_acme::CertAssessment, bool, bool)>,
) -> wallos_acme::CertStatus {
    match cert {
        Some((_, a, true, true)) => a.status,
        _ => wallos_acme::CertStatus::Unknown,
    }
}

/// Verify issuance after a live restart: poll for a cert covering
/// the domain, valid now. Sandbox (not live) reports pending
/// instead of claiming issuance.
fn acme_verify(
    root: &std::path::Path,
    domain: &str,
    live: bool,
    wait_secs: u64,
) -> std::io::Result<Vec<String>> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait_secs);
    loop {
        if let Some((path, a, covers, issued)) = acme_find_cert(root, domain) {
            if covers
                && issued
                && matches!(
                    a.status,
                    wallos_acme::CertStatus::Valid | wallos_acme::CertStatus::RenewalDue
                )
            {
                return Ok(vec![format!(
                    "acme verified: cert {path} covers {domain}, days_remaining={}",
                    a.days_remaining.unwrap_or(0)
                )]);
            }
        }
        if !live {
            return Ok(vec![format!(
                "acme issuance pending: restart hysteria live, then `acme status` must show a valid cert covering {domain}"
            )]);
        }
        if std::time::Instant::now() >= deadline {
            return Err(werr(format!(
                "acme issuance not verified within {wait_secs}s: no valid cert covering {domain} (check 80/tcp reachability / DNS-01 token, then `acme status`)"
            )));
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
}

/// Full XHTTP-CDN origin-cert gate (N12): one cert::cert_cdn_facts
/// parse (SAN/CN/issuer/subject/validity/EKU/CA/SPKI hash) judged
/// by argo_cdn::validate_cdn_cert_facts. The pubkey-hash pair is
/// only filled after key_matches_cert has proven the pair, so the
/// equality check inside the validator rests on that proof, not
/// on two copies of one hash.
fn xhttp_cdn_validate_cert(
    domain: &str,
    cert_pem: &str,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> std::io::Result<Vec<String>> {
    // Bind cert_pem to cert_path: without this, facts parsed
    // from one cert and a key matching a different cert at
    // cert_path would validate as a pair (ds78).
    let on_disk =
        crate::safe_open::read_capped_nofollow(cert_path, crate::safe_open::CAP_CONFIG_BYTES)
            .map_err(|e| werr(format!("xhttp-cdn: cannot read certificate file: {e}")))?;
    if on_disk != cert_pem.as_bytes() {
        return Err(werr(
            "xhttp-cdn: certificate content does not match the certificate file",
        ));
    }
    let facts = cert::cert_cdn_facts(cert_pem.as_bytes())
        .ok_or_else(|| werr("xhttp-cdn: cannot parse certificate facts"))?;
    if !cert::key_matches_cert(key_path, cert_path) {
        return Err(werr("xhttp-cdn: certificate and key do not match"));
    }
    argo_cdn::validate_cdn_cert_facts(&argo_cdn::CdnCertFacts {
        domain: domain.to_string(),
        san_dns: facts.san_dns.clone(),
        cn: facts.cn.clone(),
        san_present: facts.san_present,
        outside_san_dns: facts.outside_san_dns.clone(),
        not_before_epoch: facts.not_before_epoch,
        not_after_epoch: facts.not_after_epoch,
        now_epoch: now_epoch(),
        ssl_server_yes: facts.ssl_server_yes,
        is_ca: facts.is_ca,
        issuer: facts.issuer.clone(),
        subject: facts.subject.clone(),
        signature_self_signed: facts.signature_self_signed,
        cert_pubkey_sha256: facts.cert_pubkey_sha256.clone(),
        key_pubkey_sha256: facts.cert_pubkey_sha256.clone(),
    })
    .map_err(werr)?;
    Ok(vec![
        format!(
            "cert validated (SAN coverage, validity, EKU, non-CA, key match) san={:?}",
            facts.san_dns
        ),
        format!(
            "cert days_remaining={}",
            health::cert_days_left(facts.not_after_epoch, now_epoch())
        ),
    ])
}

/// Splice a new managed routing-rule set into the live xray +
/// sing-box configs (foreign rules preserved, absorbed sets
/// persisted), write .routing-state + applied records in one Tx,
/// restart the cores that have configs. This is the same splice
/// the warp preset path uses; split-rule delete/move and WARP
/// removal must go through it too or the live cores keep routing
/// by the old rules while the menu claims success.
fn routing_sync(
    g: &Global,
    exec: &mut dyn apply::Executor,
    init: schema::Init,
    new_rules: Vec<Value>,
    retired_outbounds: &[&str],
    drop_warp_outbound: bool,
) -> std::io::Result<Vec<String>> {
    let root = &g.root;
    let xr = "usr/local/etc/xray/config.json";
    let sb = "etc/sing-box/config.json";
    let routing_state = schema::load_routing_state(root);
    let prev_state = schema::routing_rules(&routing_state);
    let prev_x: Vec<Value> = prev_state
        .iter()
        .filter_map(|r| r.get("xray_rule").cloned())
        .collect();
    let prev_s: Vec<Value> = prev_state
        .iter()
        .filter_map(|r| r.get("singbox_rule").cloned())
        .collect();
    let new_x: Vec<Value> = new_rules
        .iter()
        .filter_map(|r| r.get("xray_rule").cloned())
        .collect();
    let new_s: Vec<Value> = new_rules
        .iter()
        .filter_map(|r| r.get("singbox_rule").cloned())
        .collect();
    let mut xcfg = wcfg(root, xr, false)?;
    let mut scfg = wcfg(root, sb, true)?;
    let sb_present = root.join(sb).exists();
    let mut notes: Vec<String> = Vec::new();
    if drop_warp_outbound {
        // Both namespaces: xray outbound, sing-box endpoint
        // (and any legacy sing-box outbound).
        singbox_geo::remove_warp(&mut xcfg)?;
        singbox_geo::remove_warp(&mut scfg)?;
    } else if sb_present {
        // Stock sing-box config may still carry the pre-1.14
        // WireGuard outbound shape, which 1.14 refuses to
        // decode; migrate it to endpoints[] on every routing
        // rewrite instead of re-emitting a crashing config.
        notes.extend(singbox_geo::migrate_legacy_warp(&mut scfg)?);
    }
    let (abs_x, abs_s) = schema::load_absorbed(root);
    let cur_x: Vec<Value> = xcfg
        .get("routing")
        .and_then(|r| r.get("rules"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let cur_s: Vec<Value> = scfg
        .get("route")
        .and_then(|r| r.get("rules"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mx = proto2::merge_managed_config_rules(
        &cur_x,
        &prev_x,
        &new_x,
        &abs_x,
        retired_outbounds,
        "outboundTag",
    );
    let ms = proto2::merge_managed_config_rules(
        &cur_s,
        &prev_s,
        &new_s,
        &abs_s,
        retired_outbounds,
        "outbound",
    );
    xcfg.as_object_mut()
        .ok_or_else(|| werr("xray config not object"))?
        .entry("routing")
        .or_insert_with(|| json!({"domainStrategy":"AsIs","rules":[]}))
        .as_object_mut()
        .ok_or_else(|| werr("routing not object"))?
        .insert("rules".into(), json!(mx.rules));
    scfg.as_object_mut()
        .ok_or_else(|| werr("sing-box config not object"))?
        .entry("route")
        .or_insert_with(|| json!({"final":"direct","rules":[]}))
        .as_object_mut()
        .ok_or_else(|| werr("route not object"))?
        .insert("rules".into(), json!(ms.rules));
    // Every geosite/geoip rule-set the spliced sing-box rules
    // reference must be defined (local source derived from the
    // Loyalsoldier dat) or sing-box 1.14 dies at startup with
    // "rule-set not found" while `check` passes. Lenient here:
    // routing_sync replays existing state (delete/move/remove),
    // so underivable stock references are cleaned up with
    // notes rather than blocking the operation.
    let mut geo_files: Vec<(String, Vec<u8>, u32)> = Vec::new();
    if sb_present {
        let ensured =
            singbox_geo::ensure_geo_rule_sets(root, &mut scfg, &std::collections::BTreeSet::new())?;
        geo_files = ensured.files;
        notes.extend(ensured.notes);
    }
    let new_state = schema::routing_state_with_rules(routing_state, new_rules);
    let mut write_set: Vec<(String, Vec<u8>, u32)> = Vec::new();
    let mut restart: Vec<&str> = Vec::new();
    if root.join(xr).exists() {
        write_set.push((
            xr.into(),
            format!(
                "{}\n",
                serde_json::to_string_pretty(&xcfg).map_err(std::io::Error::other)?
            )
            .into_bytes(),
            0o600,
        ));
        restart.push("xray");
    }
    if root.join(sb).exists() {
        write_set.push((
            sb.into(),
            format!(
                "{}\n",
                serde_json::to_string_pretty(&scfg).map_err(std::io::Error::other)?
            )
            .into_bytes(),
            0o600,
        ));
        restart.push("sing-box");
    }
    write_set.push((
        schema::ROUTING_REL.into(),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&new_state).map_err(std::io::Error::other)?
        )
        .into_bytes(),
        0o600,
    ));
    for (rel, bytes) in schema::applied_records(&new_state, &mx.absorbed, &ms.absorbed) {
        write_set.push((rel, bytes, 0o600));
    }
    write_set.extend(geo_files);
    // b26-2: snapshot every file about to change BEFORE the
    // commit; a restart failure after the commit restores the
    // previous configs/state and restarts the cores on them,
    // instead of leaving persistent state claiming both cores
    // run the new rules while one still runs the old.
    let snap_rels: Vec<&str> = write_set.iter().map(|(rel, _, _)| rel.as_str()).collect();
    let snap = snapshot_files(root, &snap_rels)?;
    notes.extend(wwrite(root, &write_set)?);
    if restart.is_empty() {
        notes.push("routing state saved; no core config present to splice into".into());
    }
    restart_or_restore(
        root,
        live_allowed(g),
        exec,
        init,
        &restart,
        &snap,
        &mut notes,
    )?;
    Ok(notes)
}

/// ipinfo.io ASN lookup with per-run cache + 429 short-circuit
/// (Bash `asn_lookup_ip`). Any failure reads unknown, never a
/// fabricated ASN/country.
fn sni_asn_lookup(
    ip: std::net::IpAddr,
    cache: &mut std::collections::HashMap<String, (String, String, String)>,
    rate_limited: &mut bool,
) -> (String, String, String) {
    let unknown = || {
        (
            "unknown".to_string(),
            "unknown".to_string(),
            "unknown".to_string(),
        )
    };
    if *rate_limited {
        return unknown();
    }
    if let Some(hit) = cache.get(&ip.to_string()) {
        return hit.clone();
    }
    let url = format!("https://ipinfo.io/{ip}/json");
    let out = crate::safe_open::run_bounded(
        "curl",
        &[
            "-sS",
            "-w",
            "\n%{http_code}",
            "--connect-timeout",
            "2",
            "-m",
            "4",
            "--max-filesize",
            "65536",
            &url,
        ],
        None,
        std::time::Duration::from_secs(10),
        128 << 10,
        64 << 10,
    );
    let result = match out {
        Ok((_code, stdout, _stderr)) => {
            let text = String::from_utf8_lossy(&stdout).into_owned();
            let (body, code) = match text.rsplit_once('\n') {
                Some((b, c)) => (b.to_string(), c.trim().to_string()),
                None => (text, String::new()),
            };
            if code == "429" {
                *rate_limited = true;
                unknown()
            } else if code == "200" {
                probe::parse_ipinfo_json(&body)
            } else {
                unknown()
            }
        }
        Err(_) => unknown(),
    };
    cache.insert(ip.to_string(), result.clone());
    result
}

fn sni_check_of(v: Option<bool>) -> health::Check {
    match v {
        Some(true) => health::Check::Yes,
        Some(false) => health::Check::No,
        None => health::Check::Unknown,
    }
}

struct SniRadarOpts {
    mini: bool,
    write: bool,
    candidates_file: Option<String>,
    limit: Option<usize>,
    concurrency: usize,
    timeout_s: u64,
    verify_limit: usize,
    topn: usize,
    no_asn: bool,
    /// Suppress stderr progress (N-10: --json single envelope).
    quiet: bool,
}

/// Built-in SNI radar (Bash `run_builtin_sni_radar`): stage 1
/// curl-probes the candidate library concurrently (pinned,
/// all-public-screened), stage 2 openssl-verifies the fastest
/// `verify_limit` (TLS1.3 + ALPN + SAN) with ASN/topology
/// scoring, ranks by adjusted score, and with `write` persists
/// the 17-column TSV record the records page reads. Real
/// network probes throughout; a run with zero stage-1 results
/// is an error, never an empty success.
fn sni_radar(root: &std::path::Path, opts: &SniRadarOpts) -> std::io::Result<Vec<String>> {
    let profile = if opts.mini { "mini" } else { "full" };
    // Candidate seed: operator file, else on-disk cache(s) plus
    // the embedded library (Bash seed load order).
    let mut seed: Vec<String> = Vec::new();
    if let Some(file) = &opts.candidates_file {
        let text = crate::safe_open::read_capped_string(file, crate::safe_open::CAP_CONFIG_BYTES)?;
        seed.extend(text.lines().map(|s| s.to_string()));
    } else {
        for rel in [
            "etc/ddr/A-Box-sni-candidates.txt",
            "etc/ddr/sni-candidates.txt",
        ] {
            if let Ok(text) = crate::safe_open::read_capped_string(
                root.join(rel),
                crate::safe_open::CAP_CONFIG_BYTES,
            ) {
                seed.extend(text.lines().map(|s| s.to_string()));
            }
        }
        seed.extend(sni_library::SNI_LIBRARY.iter().map(|s| s.to_string()));
    }
    let cap_env = if opts.mini {
        "ABOX_SNI_MINI_MAX"
    } else {
        "ABOX_SNI_FULL_MAX"
    };
    let cap = match std::env::var(cap_env)
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
    {
        Some(0) | None if std::env::var(cap_env).is_ok_and(|v| v == "0") => 16384,
        Some(n) => n.min(16384),
        None => 8192,
    };
    let mut candidates = probe::sni_candidate_library(seed.iter().map(|s| s.as_str()), cap);
    if let Some(limit) = opts.limit {
        candidates.truncate(limit);
    }
    if candidates.is_empty() {
        return Err(werr("sni-run: candidate library is empty"));
    }
    let (tls13_flag, http2_flag) = probe::sni_curl_features();
    let total = candidates.len();
    if !opts.quiet {
        eprintln!(
            "[*] SNI {profile}: {total} candidates | concurrency={} | timeout={}s | deep-check={} | display={}",
            opts.concurrency, opts.timeout_s, opts.verify_limit, opts.topn
        );
    }
    // Stage 1: batched concurrency, Bash wait-per-batch shape.
    struct Stage1 {
        domain: String,
        ip: std::net::IpAddr,
        metrics: probe::SniMetrics,
        raw_score: i64,
    }
    let mut stage1: Vec<Stage1> = Vec::new();
    let mut processed = 0usize;
    for chunk in candidates.chunks(opts.concurrency.max(1)) {
        let results: Vec<Option<Stage1>> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|domain| {
                    scope.spawn(move || {
                        let (ip, metrics) = probe::sni_stage1_probe(
                            domain,
                            opts.timeout_s,
                            tls13_flag,
                            http2_flag,
                            None,
                            &|ip| health::valid_public_ip(&ip.to_string()),
                        )?;
                        let penalty = health::sni_probe_penalty(
                            domain,
                            &metrics.http_version,
                            metrics.http_code,
                        );
                        let raw_score = health::sni_raw_score(
                            metrics.app_s,
                            metrics.start_s,
                            metrics.total_s,
                            penalty,
                        )?;
                        Some(Stage1 {
                            domain: domain.clone(),
                            ip,
                            metrics,
                            raw_score,
                        })
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or(None))
                .collect()
        });
        processed += chunk.len();
        stage1.extend(results.into_iter().flatten());
        if !opts.quiet {
            eprintln!(
                "\r[*] Stage 1 progress: {processed}/{total} tested | valid={}",
                stage1.len()
            );
        }
    }
    if stage1.is_empty() {
        return Err(werr(format!(
            "sni-run {profile}: no valid HTTPS/TLS results from {total} candidates (check DNS, routing, firewall, curl/OpenSSL)"
        )));
    }
    stage1.sort_by(|a, b| a.raw_score.cmp(&b.raw_score).then(a.domain.cmp(&b.domain)));
    // Stage 2: openssl + ASN, sequential like Bash.
    let mut cache = std::collections::HashMap::new();
    let mut rate_limited = false;
    let (vps_asn, vps_country) = if opts.no_asn {
        ("unknown".to_string(), "unknown".to_string())
    } else {
        match toolbox::read_cached_public_ip(root, toolbox::read_ip_pref(root), now_epoch()) {
            Some(ip) => {
                let (asn, country, _) = sni_asn_lookup(ip, &mut cache, &mut rate_limited);
                (asn, country)
            }
            None => ("unknown".to_string(), "unknown".to_string()),
        }
    };
    if !opts.quiet {
        eprintln!(
            "[*] Stage 2: OpenSSL verification + ASN/topology scoring. VPS {vps_asn}/{vps_country}"
        );
    }
    struct Row {
        cand: health::SniCandidate,
        stage1: Stage1,
        asn: String,
        country: String,
        org: String,
    }
    let mut rows: Vec<Row> = Vec::new();
    for (i, s1) in stage1.into_iter().take(opts.verify_limit).enumerate() {
        if !opts.quiet && (i == 0 || (i + 1) % 20 == 0) {
            eprintln!("\r[*] Stage 2 progress: {}/{}", i + 1, opts.verify_limit);
        }
        let check = probe::sni_openssl_check(&s1.domain, s1.ip, opts.timeout_s);
        let (asn, country, org) = if opts.no_asn {
            (
                "unknown".to_string(),
                "unknown".to_string(),
                "unknown".to_string(),
            )
        } else {
            sni_asn_lookup(s1.ip, &mut cache, &mut rate_limited)
        };
        let cand = health::SniCandidate {
            domain: s1.domain.clone(),
            raw_score: s1.raw_score,
            tls13: sni_check_of(check.tls13),
            alpn: check.alpn.clone(),
            san: sni_check_of(check.san),
            asn_match: vps_asn != "unknown" && asn == vps_asn,
            same_country: vps_country != "unknown" && country == vps_country,
            cdn_penalty: health::sni_org_cdn_penalty(&s1.domain, &org),
        };
        rows.push(Row {
            cand,
            stage1: s1,
            asn,
            country,
            org,
        });
    }
    rows.sort_by(|a, b| {
        a.cand
            .adjusted_score()
            .cmp(&b.cand.adjusted_score())
            .then(a.cand.domain.cmp(&b.cand.domain))
    });
    // 17-column Bash TSV: adj domain app= ttfb= total= http=
    // code= ip= tls13= alpn= san= asn= country= asnmatch=
    // samecountry= org= cdnpenalty=
    let tsv: String = rows
        .iter()
        .map(|r| {
            format!(
                "{}\t{}\tapp={}s\tttfb={}s\ttotal={}s\thttp={}\tcode={}\tip={}\ttls13={}\talpn={}\tsan={}\tasn={}\tcountry={}\tasnmatch={}\tsamecountry={}\torg={}\tcdnpenalty={}\n",
                r.cand.adjusted_score(),
                r.cand.domain,
                r.stage1.metrics.app_s,
                r.stage1.metrics.start_s,
                r.stage1.metrics.total_s,
                r.stage1.metrics.http_version,
                r.stage1.metrics.http_code,
                r.stage1.ip,
                r.cand.tls13.as_str(),
                r.cand.alpn,
                r.cand.san.as_str(),
                r.asn,
                r.country,
                r.cand.asn_match as u8,
                r.cand.same_country as u8,
                r.org,
                r.cand.cdn_penalty,
            )
        })
        .collect();
    let mut notes = vec![format!(
        "sni-run {profile}: {total} candidates, {} verified (stage1+stage2)",
        rows.len()
    )];
    for (i, r) in rows.iter().take(opts.topn).enumerate() {
        notes.push(format!(
            "{}. [{} score={}] {} app={}s ttfb={}s total={}s http={} code={} tls13={} alpn={} san={} asn={} country={} cdnpenalty={} ip={}",
            i + 1,
            r.cand.tier().as_char(),
            r.cand.adjusted_score(),
            r.cand.domain,
            r.stage1.metrics.app_s,
            r.stage1.metrics.start_s,
            r.stage1.metrics.total_s,
            r.stage1.metrics.http_version,
            r.stage1.metrics.http_code,
            r.cand.tls13.as_str(),
            r.cand.alpn,
            r.cand.san.as_str(),
            r.asn,
            r.country,
            r.cand.cdn_penalty,
            r.stage1.ip,
        ));
    }
    match rows.iter().find(|r| r.cand.tier().is_safe_fit()) {
        Some(r) => notes.push(format!(
            "selected={} tier={} (first A/B/C safe fit)",
            r.cand.domain,
            r.cand.tier().as_char()
        )),
        None => notes.push(
            "selected=none (no A/B/C safe-fit candidate; R/U/D rows are not recommendations)"
                .into(),
        ),
    }
    if opts.write {
        let rel = format!("etc/ddr/A-Box-sni-{profile}.tsv");
        tx::atomic_write(&root.join(&rel), tsv.as_bytes(), 0o600)?;
        notes.push(format!("saved: {rel} ({} rows)", rows.len()));
    }
    Ok(notes)
}

fn wired_cmd(
    cmd: &str,
    args: &[String],
    g: &Global,
    exec: &mut dyn apply::Executor,
    init: schema::Init,
) -> std::io::Result<Vec<String>> {
    let arg = |flag: &str| args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone());
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    let root = &g.root;
    let sb = "etc/sing-box/config.json";
    let xr = "usr/local/etc/xray/config.json";
    match cmd {
        // ---------- proto2 ----------
        "tuic" | "anytls" | "shadowtls" | "snell" | "vless-enc" => {
            let server = arg("--server").unwrap_or_default();
            let sni = arg("--sni").unwrap_or_else(|| "www.microsoft.com".into());
            if sub == "remove" {
                let (rel, singbox, tags, strip): (&str, bool, Vec<&str>, Vec<(&str, &str)>) =
                    match cmd {
                        "tuic" => (sb, true, vec![proto2::TUIC_TAG], vec![("tuic", "TUIC")]),
                        "anytls" => (
                            sb,
                            true,
                            vec![proto2::ANYTLS_TAG],
                            vec![("anytls", "AnyTLS-Reality")],
                        ),
                        "shadowtls" => (
                            sb,
                            true,
                            vec![proto2::SHADOWTLS_TAG, "shadowtls-ss"],
                            vec![("ss", "ShadowTLS")],
                        ),
                        "snell" => (
                            sb,
                            true,
                            vec![proto2::SNELL_TAG],
                            vec![("snell", "Snell-V6")],
                        ),
                        _ => (
                            xr,
                            false,
                            vec!["vision-enc", "xhttp-enc"],
                            vec![("vless", "vision-enc-main"), ("vless", "xhttp-enc-main")],
                        ),
                    };
                let mut notes = winbounds(root, rel, singbox, vec![], &tags, &strip, &[], &[])?;
                // N-15: removal must reach the running core.
                restart_cores_present(
                    g,
                    exec,
                    init,
                    &[if singbox { "sing-box" } else { "xray" }],
                    &mut notes,
                )?;
                notes.push(format!("{cmd} removed (ENC pair file kept for vless-enc)"));
                return Ok(notes);
            }
            // DS-79: remove (above) never reads/generates a
            // password; vless-enc does not use one either.
            let password = if cmd == "vless-enc" {
                String::new()
            } else {
                match arg("--password").filter(|p| !p.is_empty()) {
                    Some(p) => p,
                    None => {
                        let saved = core::load_secrets(root).password;
                        if saved.is_empty() {
                            wgen_password()?
                        } else {
                            saved
                        }
                    }
                }
            };
            match cmd {
                "tuic" => {
                    let mut spec = proto2::TuicSpec::new(
                        wport(arg("--port"), 443)?,
                        wuuid(root, arg("--uuid"))?,
                        password,
                        sni,
                    );
                    spec.server = server;
                    if let Some(cc) = arg("--congestion") {
                        spec.congestion_control = cc;
                    }
                    spec.validate()?;
                    let (key_rel, crt_rel) = (
                        spec.key_path.trim_start_matches('/').to_string(),
                        spec.certificate_path.trim_start_matches('/').to_string(),
                    );
                    let mut notes = Vec::new();
                    if cert::existing_pair_pin(
                        &root.join(&key_rel),
                        &root.join(&crt_rel),
                        now_epoch(),
                    )
                    .is_none()
                    {
                        let pin = cert::generate_self_signed_cert_atomically(
                            &root.join(&key_rel),
                            &root.join(&crt_rel),
                            &spec.sni,
                            "",
                        )?;
                        notes.push(format!("tuic self-signed cert generated pin={pin}"));
                    }
                    // v206 TUIC decision: pin the self-signed
                    // cert in the share link (pcs=) and carry
                    // the SPKI pin for sing-box export. Pin
                    // verification coverage is client-dependent
                    // (Mihomo/Surge verify pcs; Shadowrocket /
                    // v2rayN link import unverified) -- say so,
                    // never claim every client is MITM-proof.
                    spec.cert_pin = cert::hy2_cert_pin_colon(&root.join(&crt_rel));
                    spec.spki_pin = cert::cert_file_spki_sha256_base64(&root.join(&crt_rel));
                    if spec.cert_pin.is_some() {
                        notes.push(
                            "tuic link carries pcs fingerprint pin (verified by Mihomo/Surge-class clients; other clients keep allow_insecure behaviour)"
                                .into(),
                        );
                    }
                    // sing-box client export carries the SPKI
                    // pin (certificate_public_key_sha256).
                    notes.push(format!(
                        "tuic sing-box outbound: {}",
                        spec.singbox_outbound()?
                    ));
                    let link = spec.link()?.into_iter().collect::<Vec<_>>();
                    notes.extend(winbounds(
                        root,
                        sb,
                        true,
                        vec![spec.inbound()?],
                        &[],
                        &[("tuic", "TUIC")],
                        &link,
                        &[],
                    )?);
                    wsvc(g, exec, init, "restart", "sing-box", &mut notes)?;
                    Ok(notes)
                }
                "anytls" => {
                    let (priv_k, pub_k, short) = wreality(root, &arg)?;
                    let spec = proto2::AnyTlsSpec {
                        tag: proto2::ANYTLS_TAG.into(),
                        port: wport(arg("--port"), 443)?,
                        password,
                        sni,
                        reality_private_key: priv_k,
                        reality_public_key: pub_k,
                        short_id: short,
                        listen: arg("--listen").unwrap_or_else(|| "::".into()),
                        server,
                    };
                    let link = spec.link()?.into_iter().collect::<Vec<_>>();
                    let mut notes = winbounds(
                        root,
                        sb,
                        true,
                        vec![spec.inbound()?],
                        &[],
                        &[("anytls", "AnyTLS-Reality")],
                        &link,
                        &[],
                    )?;
                    wsvc(g, exec, init, "restart", "sing-box", &mut notes)?;
                    Ok(notes)
                }
                "shadowtls" => {
                    let inner = match arg("--inner-password").filter(|p| !p.is_empty()) {
                        Some(p) => p,
                        None => {
                            use std::io::Read;
                            let mut b = [0u8; 16];
                            std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
                            core::base64_encode(&b)
                        }
                    };
                    let spec = proto2::ShadowTlsSpec {
                        tag: proto2::SHADOWTLS_TAG.into(),
                        port: wport(arg("--port"), 443)?,
                        password,
                        inner_password: inner,
                        sni,
                        listen: arg("--listen").unwrap_or_else(|| "::".into()),
                        server,
                    };
                    let link = spec.link()?.into_iter().collect::<Vec<_>>();
                    let mut notes = winbounds(
                        root,
                        sb,
                        true,
                        spec.inbounds()?,
                        &[],
                        &[("ss", "ShadowTLS")],
                        &link,
                        &[],
                    )?;
                    if let Some(cl) = spec.clash_line()? {
                        notes.push(cl);
                    }
                    wsvc(g, exec, init, "restart", "sing-box", &mut notes)?;
                    Ok(notes)
                }
                "snell" => {
                    let spec = proto2::SnellSpec {
                        tag: proto2::SNELL_TAG.into(),
                        port: wport(arg("--port"), 0).and_then(|p| {
                            if p == 0 {
                                Err(werr("--port required for snell"))
                            } else {
                                Ok(p)
                            }
                        })?,
                        psk: arg("--psk").filter(|p| !p.is_empty()).unwrap_or(password),
                        listen: arg("--listen").unwrap_or_else(|| "::".into()),
                        server,
                    };
                    let links = spec.links()?.map(|a| a.to_vec()).unwrap_or_default();
                    let mut notes = winbounds(
                        root,
                        sb,
                        true,
                        vec![spec.inbound()?],
                        &[],
                        &[("snell", "Snell-V6")],
                        &links,
                        &[],
                    )?;
                    notes.push(format!(
                        "snell v6 needs sing-box >= {}",
                        proto2::SNELL_MIN_SINGBOX
                    ));
                    wsvc(g, exec, init, "restart", "sing-box", &mut notes)?;
                    Ok(notes)
                }
                _ => {
                    // vless-enc: explicit opt-in, separate inbounds.
                    // DS-79: exactly one of the pair flags is an
                    // operator error, never silently ignored in
                    // favour of the saved/generated pair.
                    if arg("--decryption").is_some() != arg("--encryption").is_some() {
                        return Err(werr(
                            "vless-enc: --decryption and --encryption must be given together",
                        ));
                    }
                    let pair = if let (Some(d), Some(e)) =
                        (arg("--decryption"), arg("--encryption"))
                    {
                        proto2::EncPair {
                            decryption: d,
                            encryption: e,
                        }
                    } else if let Ok(t) = crate::safe_open::read_capped_string(
                        root.join("etc/ddr/.vless-enc-pair"),
                        crate::safe_open::CAP_CONFIG_BYTES,
                    ) {
                        proto2::EncPair::parse_pair_file(&t)?
                    } else if live_allowed(g) {
                        let out = exec.run_stdin(&["xray", "vlessenc"], b"")?;
                        proto2::EncPair::pick_from_vlessenc_output(&out)?
                    } else {
                        return Err(werr("vless-enc pair missing: pass --decryption/--encryption, or generate live (--live + ABOX_RS_ALLOW_LIVE=1 runs xray vlessenc)"));
                    };
                    pair.validate()?;
                    let (priv_k, pub_k, short) = wreality(root, &arg)?;
                    let vision = match arg("--vision-port") {
                        Some(v) => Some(wport(Some(v), 0)?),
                        None if has("--xhttp-port") => None,
                        None => Some(8444),
                    };
                    let xhttp = match arg("--xhttp-port") {
                        Some(v) => Some(wport(Some(v), 0)?),
                        None => None,
                    };
                    let spec = proto2::VlessEncSpec {
                        uuid: wuuid(root, arg("--uuid"))?,
                        sni,
                        reality_private_key: priv_k,
                        reality_public_key: pub_k,
                        short_id: short,
                        listen: arg("--listen").unwrap_or_else(|| "::".into()),
                        server,
                        pair: pair.clone(),
                        vision_port: vision,
                        xhttp_port: xhttp,
                        xhttp_path: arg("--xhttp-path").unwrap_or_else(|| "/xhttp".into()),
                    };
                    let links = spec.links("main")?.unwrap_or_default();
                    let extra = vec![(
                        "etc/ddr/.vless-enc-pair".to_string(),
                        pair.render_pair_file()?.into_bytes(),
                        0o600,
                    )];
                    // Bash clones the live vision/xhttp inbounds
                    // (exact Reality keypair/SNI/short-id) when
                    // they exist and carry the same client uuid
                    // as the links; otherwise build from spec so
                    // standalone vless-enc still deploys.
                    let want_legs = usize::from(spec.vision_port.is_some())
                        + usize::from(spec.xhttp_port.is_some());
                    let cloned = wcfg(root, xr, false).ok().and_then(|cfg| {
                        let uuid_ok = cfg
                            .get("inbounds")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter(|ib| {
                                        matches!(
                                            ib.get("tag").and_then(|v| v.as_str()),
                                            Some("vision" | "vless-in" | "xhttp")
                                        )
                                    })
                                    .all(|ib| {
                                        ib.pointer("/settings/clients/0/id")
                                            .and_then(|v| v.as_str())
                                            == Some(spec.uuid.as_str())
                                    })
                            })
                            .unwrap_or(false);
                        if !uuid_ok {
                            return None;
                        }
                        proto2::build_enc_inbounds_from_templates(
                            &cfg,
                            &pair,
                            spec.vision_port,
                            spec.xhttp_port,
                        )
                        .ok()
                        .filter(|v| v.len() == want_legs)
                    });
                    let enc_inbounds = match cloned {
                        Some(v) => v,
                        None => spec.inbounds()?,
                    };
                    let mut notes = winbounds(
                        root,
                        xr,
                        false,
                        enc_inbounds,
                        &[],
                        &[("vless", "vision-enc-main"), ("vless", "xhttp-enc-main")],
                        &links,
                        &extra,
                    )?;
                    wsvc(g, exec, init, "restart", "xray", &mut notes)?;
                    Ok(notes)
                }
            }
        }
        // ---------- argo_cdn: argo / xhttp-cdn / warp ----------
        "argo" => match sub {
            "status" | "" => {
                // Status of an unconfigured feature is a state
                // report (rc 0), not a failure -- same as Bash
                // wallos_status and the cn-block/dns status legs.
                let text = match crate::safe_open::read_capped_string(
                    root.join("etc/ddr/.argo-state"),
                    crate::safe_open::CAP_CONFIG_BYTES,
                ) {
                    Ok(t) => t,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(vec!["argo not configured (no etc/ddr/.argo-state)".into()]);
                    }
                    Err(e) => return Err(werr(e.to_string())),
                };
                let proto = argo_cdn::CfProtocol::parse_persisted(
                    &crate::safe_open::read_capped_string(
                        root.join("etc/ddr/.abox-cf-protocol"),
                        crate::safe_open::CAP_CONFIG_BYTES,
                    )
                    .unwrap_or_default(),
                );
                let cfg = argo_cdn::ArgoConfig::parse_state(&text, proto).map_err(werr)?;
                let (vm, vl) = match cfg.mode {
                    argo_cdn::ArgoMode::Temp => (
                        cfg.vmess_domain.clone().unwrap_or_default(),
                        cfg.vless_domain.clone().unwrap_or_default(),
                    ),
                    argo_cdn::ArgoMode::Fixed => {
                        let d = cfg.fixed_domain.clone().unwrap_or_default();
                        (d.clone(), d)
                    }
                };
                let (a, b) = argo_cdn::build_argo_links(&vm, &vl, &cfg.uuid).map_err(werr)?;
                let mut notes = vec![
                    format!(
                        "argo mode={} protocol={} vmess_port={} vless_port={}",
                        cfg.mode.as_str(),
                        proto.as_str(),
                        cfg.vmess_port,
                        cfg.vless_port
                    ),
                    a,
                    b,
                ];
                // H-18: report the unit run user; a legacy root
                // unit (pre-v202) is flagged for redeploy, a
                // foreign unit is named, never silently trusted.
                {
                    let units: Vec<&str> = match cfg.mode {
                        argo_cdn::ArgoMode::Temp => vec!["argo-vmess", "argo-vless"],
                        argo_cdn::ArgoMode::Fixed => vec!["argo"],
                    };
                    for u in units {
                        let rel = match init {
                            schema::Init::Systemd => {
                                format!("etc/systemd/system/{u}.service")
                            }
                            schema::Init::OpenRc => format!("etc/init.d/{u}"),
                        };
                        match crate::safe_open::read_capped_string(
                            root.join(&rel),
                            crate::safe_open::CAP_CONFIG_BYTES,
                        ) {
                            Ok(t) if !t.contains("# Managed by A-Box") => {
                                notes.push(format!("argo {u} unit is foreign (no A-Box marker)"));
                            }
                            Ok(t) => {
                                // DS-79: parse the actual User= /
                                // command_user= directive; a mere
                                // abox-argo substring (comment,
                                // path) proves nothing.
                                match argo_unit_run_user(&t, init).as_deref() {
                                    Some("abox-argo") => {
                                        notes.push(format!("argo {u} run_user=abox-argo"));
                                    }
                                    None | Some("root") => {
                                        notes.push(format!(
                                            "argo {u} run_user=root (legacy unit; redeploy argo to migrate to abox-argo)"
                                        ));
                                    }
                                    Some(other) => {
                                        notes.push(format!(
                                            "argo {u} run_user={other} (unexpected; redeploy argo to migrate to abox-argo)"
                                        ));
                                    }
                                }
                            }
                            Err(_) => {
                                notes.push(format!("argo {u} unit file missing"));
                            }
                        }
                    }
                }
                // Tunnel readiness from the cloudflared logs when
                // present: a stale log (previous run) must not
                // read as ready, hence the fresh-since anchor.
                // DS-79: only the current mode's logs count -- a
                // fixed tunnel must not inherit readiness from
                // leftover temp-mode logs (its own unit logs to
                // etc/ddr/argo.log).
                let readiness_logs: Vec<(&str, &str)> = match cfg.mode {
                    argo_cdn::ArgoMode::Temp => vec![
                        ("vmess", "etc/ddr/argo-vmess.log"),
                        ("vless", "etc/ddr/argo-vless.log"),
                    ],
                    argo_cdn::ArgoMode::Fixed => vec![("fixed", "etc/ddr/argo.log")],
                };
                for (label, rel) in readiness_logs {
                    match crate::safe_open::read_capped_string(
                        root.join(rel),
                        crate::safe_open::CAP_LARGE_BYTES,
                    ) {
                        Ok(log) => {
                            let ready = argo_cdn::tunnel_readiness(
                                &log,
                                argo_cdn::argo_capture_fresh_since(now_epoch()),
                            );
                            notes.push(format!("argo {label} tunnel readiness={ready:?}"));
                        }
                        Err(e)
                            if cfg.mode == argo_cdn::ArgoMode::Fixed
                                && e.kind() == std::io::ErrorKind::NotFound =>
                        {
                            notes.push(format!("argo {label} tunnel readiness=Unknown (no {rel})"));
                        }
                        Err(_) => {}
                    }
                }
                Ok(notes)
            }
            "temp" | "fixed" => {
                let proto = argo_cdn::CfProtocol::parse_strict(
                    &arg("--protocol").unwrap_or_else(|| "http2".into()),
                )
                .map_err(werr)?;
                let since: i64 = arg("--since")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| argo_cdn::argo_capture_fresh_since(now_epoch()));
                let from_log = |flag: &str| -> std::io::Result<Option<String>> {
                    match arg(flag) {
                        None => Ok(None),
                        Some(f) => argo_cdn::poll_capture_trycloudflare_domain_from_log_file(
                            std::path::Path::new(&f),
                            since,
                            argo_cdn::ARGO_CAPTURE_TRIES,
                            argo_cdn::ARGO_CAPTURE_INTERVAL,
                        ),
                    }
                };
                let mut cfg = if sub == "temp" {
                    argo_cdn::ArgoConfig {
                        mode: argo_cdn::ArgoMode::Temp,
                        uuid: wuuid(root, arg("--uuid"))?,
                        vmess_port: wport(arg("--vmess-port"), 28080)?,
                        vless_port: wport(arg("--vless-port"), 28081)?,
                        vmess_domain: match arg("--vmess-domain") {
                            Some(d) => Some(d),
                            None => from_log("--vmess-log")?,
                        },
                        vless_domain: match arg("--vless-domain") {
                            Some(d) => Some(d),
                            None => from_log("--vless-log")?,
                        },
                        fixed_domain: None,
                        protocol: proto,
                    }
                } else {
                    argo_cdn::ArgoConfig {
                        mode: argo_cdn::ArgoMode::Fixed,
                        uuid: wuuid(root, arg("--uuid"))?,
                        vmess_port: wport(arg("--vmess-port"), 28080)?,
                        vless_port: wport(arg("--vless-port"), 28081)?,
                        vmess_domain: None,
                        vless_domain: None,
                        fixed_domain: arg("--domain"),
                        protocol: proto,
                    }
                };
                let mut pre_notes: Vec<String> = Vec::new();
                if sub == "fixed" {
                    // Token is mandatory and validated before any
                    // write (menu asks it secret; never echoed).
                    argo_cdn::validate_fixed_token(&arg("--token").unwrap_or_default()).map_err(
                        |e| werr(format!("argo fixed: {e} (pass --token TUNNEL_TOKEN)")),
                    )?;
                }
                if sub == "temp" && (cfg.vmess_domain.is_none() || cfg.vless_domain.is_none()) {
                    // DS-79: validate everything except the
                    // to-be-captured domain(s) BEFORE any live
                    // side effect (install / unit+inbound writes
                    // / service starts). A supplied invalid
                    // domain, bad uuid or equal ports must fail
                    // here, not at the post-capture validate()
                    // with running units and no .argo-state.
                    {
                        let mut pre = cfg.clone();
                        if pre.vmess_domain.is_none() {
                            pre.vmess_domain = Some("placeholder.trycloudflare.com".into());
                        }
                        if pre.vless_domain.is_none() {
                            pre.vless_domain = Some("placeholder.trycloudflare.com".into());
                        }
                        pre.validate().map_err(werr)?;
                    }
                    if !live_allowed(g) {
                        return Err(werr(
                            "argo temp: trycloudflare domains come from live cloudflared quick tunnels; needs --live + ABOX_RS_ALLOW_LIVE=1 (or pass --vmess-domain/--vless-domain, or --vmess-log/--vless-log from a running tunnel)",
                        ));
                    }
                    // b27-1: snapshot everything the boot
                    // writes (sing-box config, subscription,
                    // units) BEFORE any side effect, so a
                    // capture/validate/restart failure rolls
                    // back instead of leaving live tunnels and
                    // WS inbounds with no .argo-state.
                    let unit_rels: Vec<String> = ["argo-vmess", "argo-vless"]
                        .iter()
                        .map(|u| match init {
                            schema::Init::Systemd => {
                                format!("etc/systemd/system/{u}.service")
                            }
                            schema::Init::OpenRc => format!("etc/init.d/{u}"),
                        })
                        .collect();
                    let mut snap_rels: Vec<&str> =
                        vec![sb, core::subscription::TXT_REL, core::subscription::B64_REL];
                    snap_rels.extend(unit_rels.iter().map(|r| r.as_str()));
                    let snap = snapshot_files(root, &snap_rels)?;
                    let prior_state = root.join("etc/ddr/.argo-state").is_file();
                    let prior_sb = root.join(sb).is_file();
                    let boot = (|| -> std::io::Result<()> {
                        // Live capture: install cloudflared if absent,
                        // write WS inbounds + units, start the quick
                        // tunnels, poll their logs for the domains.
                        if !root.join("usr/local/bin/cloudflared").is_file() {
                            pre_notes.extend(bootstrap_guard::install_cloudflared(
                                root,
                                exec,
                                &bootstrap_opts(args, g),
                                false,
                                init == schema::Init::Systemd,
                            )?);
                        }
                        let boot_inbounds: Vec<Value> = serde_json::from_str(
                            &argo_cdn::render_argo_ws_inbounds_json(&cfg).map_err(werr)?,
                        )
                        .map_err(|e| werr(e.to_string()))?;
                        let mut boot_extra: Vec<(String, Vec<u8>, u32)> = Vec::new();
                        for u in ["argo-vmess", "argo-vless"] {
                            let (rel, text, mode) = match init {
                                schema::Init::Systemd => (
                                    format!("etc/systemd/system/{u}.service"),
                                    argo_cdn::render_argo_systemd_unit(u, &cfg).map_err(werr)?,
                                    0o600,
                                ),
                                schema::Init::OpenRc => (
                                    format!("etc/init.d/{u}"),
                                    argo_cdn::render_argo_openrc_unit(u, &cfg).map_err(werr)?,
                                    0o755,
                                ),
                            };
                            boot_extra.push((rel, text.into_bytes(), mode));
                        }
                        pre_notes.extend(argo_prepare(root, init, &["argo-vmess", "argo-vless"])?);
                        pre_notes.extend(winbounds(
                            root,
                            sb,
                            true,
                            boot_inbounds,
                            &[],
                            &[("vmess", "VMess-Argo"), ("vless", "VLESS-Argo")],
                            &[],
                            &boot_extra,
                        )?);
                        wsvc(g, exec, init, "restart", "sing-box", &mut pre_notes)?;
                        let capture_since = now_epoch();
                        for u in ["argo-vmess", "argo-vless"] {
                            wsvc(g, exec, init, "enable-now", u, &mut pre_notes)?;
                        }
                        if cfg.vmess_domain.is_none() {
                            cfg.vmess_domain =
                                argo_cdn::poll_capture_trycloudflare_domain_from_log_file(
                                    &root.join("etc/ddr/argo-vmess.log"),
                                    capture_since,
                                    argo_cdn::ARGO_CAPTURE_TRIES,
                                    argo_cdn::ARGO_CAPTURE_INTERVAL,
                                )?;
                        }
                        if cfg.vless_domain.is_none() {
                            cfg.vless_domain =
                                argo_cdn::poll_capture_trycloudflare_domain_from_log_file(
                                    &root.join("etc/ddr/argo-vless.log"),
                                    capture_since,
                                    argo_cdn::ARGO_CAPTURE_TRIES,
                                    argo_cdn::ARGO_CAPTURE_INTERVAL,
                                )?;
                        }
                        if cfg.vmess_domain.is_none() || cfg.vless_domain.is_none() {
                            return Err(werr(
                                "argo temp: cloudflared started but no trycloudflare domain captured from etc/ddr/argo-*.log; tunnel not claimed ready",
                            ));
                        }
                        cfg.validate().map_err(werr)?;
                        Ok(())
                    })();
                    if let Err(e) = boot {
                        return Err(match argo_temp_rollback(
                            root,
                            exec,
                            init,
                            live_allowed(g),
                            &snap,
                            prior_state,
                            prior_sb,
                            &mut pre_notes,
                        ) {
                            Ok(()) => wop(format!(
                                "{e}; boot rolled back (tunnels stopped, pre-boot config/units restored)"
                            )),
                            Err(re) => std::io::Error::other(format!(
                                "PARTIAL(rc5): {e}; rollback incomplete: {re}"
                            )),
                        });
                    }
                }
                cfg.validate().map_err(werr)?;
                if !root.join("usr/local/bin/cloudflared").is_file() && !live_allowed(g) {
                    pre_notes.push(
                        "cloudflared binary not installed and live install skipped: config written, tunnel NOT running (run argo install live)"
                            .into(),
                    );
                }
                let inbounds: Vec<Value> = serde_json::from_str(
                    &argo_cdn::render_argo_ws_inbounds_json(&cfg).map_err(werr)?,
                )
                .map_err(|e| werr(e.to_string()))?;
                let units: Vec<&str> = if sub == "temp" {
                    vec!["argo-vmess", "argo-vless"]
                } else {
                    vec!["argo"]
                };
                pre_notes.extend(argo_prepare(root, init, &units)?);
                let mut extra: Vec<(String, Vec<u8>, u32)> = vec![
                    (
                        "etc/ddr/.argo-state".into(),
                        cfg.render_state().map_err(werr)?.into_bytes(),
                        0o600,
                    ),
                    (
                        "etc/ddr/.abox-cf-protocol".into(),
                        format!("{}\n", proto.as_str()).into_bytes(),
                        0o600,
                    ),
                ];
                for u in &units {
                    let (rel, text, mode) = match init {
                        schema::Init::Systemd => (
                            format!("etc/systemd/system/{u}.service"),
                            argo_cdn::render_argo_systemd_unit(u, &cfg).map_err(werr)?,
                            0o600,
                        ),
                        schema::Init::OpenRc => (
                            format!("etc/init.d/{u}"),
                            argo_cdn::render_argo_openrc_unit(u, &cfg).map_err(werr)?,
                            0o755,
                        ),
                    };
                    extra.push((rel, text.into_bytes(), mode));
                }
                if sub == "fixed" {
                    let token = arg("--token").unwrap_or_default();
                    extra.push((
                        "etc/ddr/.argo-token".into(),
                        argo_cdn::render_token_env_file(&token)
                            .map_err(werr)?
                            .into_bytes(),
                        0o600,
                    ));
                }
                let (vm, vl) = match cfg.mode {
                    argo_cdn::ArgoMode::Temp => (
                        cfg.vmess_domain.clone().unwrap_or_default(),
                        cfg.vless_domain.clone().unwrap_or_default(),
                    ),
                    argo_cdn::ArgoMode::Fixed => {
                        let d = cfg.fixed_domain.clone().unwrap_or_default();
                        (d.clone(), d)
                    }
                };
                let (a, b) = argo_cdn::build_argo_links(&vm, &vl, &cfg.uuid).map_err(werr)?;
                let mut notes = pre_notes;
                notes.extend(winbounds(
                    root,
                    sb,
                    true,
                    inbounds,
                    &[],
                    &[("vmess", "VMess-Argo"), ("vless", "VLESS-Argo")],
                    &[a, b],
                    &extra,
                )?);
                wsvc(g, exec, init, "restart", "sing-box", &mut notes)?;
                for u in &units {
                    wsvc(g, exec, init, "enable-now", u, &mut notes)?;
                }
                Ok(notes)
            }
            "remove" => argo_remove(root, exec, init, live_allowed(g)),
            "cfproto" => {
                // Persist the Cloudflare protocol and, when a
                // tunnel already exists, rewrite its units with
                // the new protocol + restart them. No redeploy,
                // no domain/token re-ask.
                let proto =
                    argo_cdn::CfProtocol::parse_strict(&arg("--protocol").unwrap_or_default())
                        .map_err(werr)?;
                let mut files: Vec<(String, Vec<u8>, u32)> = vec![(
                    "etc/ddr/.abox-cf-protocol".into(),
                    format!("{}\n", proto.as_str()).into_bytes(),
                    0o600,
                )];
                let mut units: Vec<&str> = Vec::new();
                // DS-79: only NotFound means "no tunnel yet".
                // Any other read failure (permission, cap,
                // symlink refusal, IO) must abort before the
                // protocol file is written, never masquerade
                // as unconfigured success.
                let state_text = match crate::safe_open::read_capped_string(
                    root.join("etc/ddr/.argo-state"),
                    crate::safe_open::CAP_CONFIG_BYTES,
                ) {
                    Ok(t) => Some(t),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => {
                        return Err(werr(format!(
                            "argo cfproto: cannot read etc/ddr/.argo-state: {e}"
                        )))
                    }
                };
                if let Some(text) = state_text {
                    let cfg = argo_cdn::ArgoConfig::parse_state(&text, proto).map_err(werr)?;
                    units = match cfg.mode {
                        argo_cdn::ArgoMode::Temp => vec!["argo-vmess", "argo-vless"],
                        argo_cdn::ArgoMode::Fixed => vec!["argo"],
                    };
                    for u in &units {
                        let (rel, text, mode) = match init {
                            schema::Init::Systemd => (
                                format!("etc/systemd/system/{u}.service"),
                                argo_cdn::render_argo_systemd_unit(u, &cfg).map_err(werr)?,
                                0o600,
                            ),
                            schema::Init::OpenRc => (
                                format!("etc/init.d/{u}"),
                                argo_cdn::render_argo_openrc_unit(u, &cfg).map_err(werr)?,
                                0o755,
                            ),
                        };
                        files.push((rel, text.into_bytes(), mode));
                    }
                }
                let mut notes = if units.is_empty() {
                    Vec::new()
                } else {
                    argo_prepare(root, init, &units)?
                };
                notes.extend(wwrite(root, &files)?);
                if units.is_empty() {
                    notes.push(format!(
                        "cf protocol={} saved for the next argo deploy (no tunnel configured yet)",
                        proto.as_str()
                    ));
                } else {
                    for u in &units {
                        wsvc(g, exec, init, "restart", u, &mut notes)?;
                    }
                    notes.push(format!(
                        "cf protocol={} applied to {} unit(s)",
                        proto.as_str(),
                        units.len()
                    ));
                }
                Ok(notes)
            }
            "install" | "upa" => bootstrap_guard::install_cloudflared(
                root,
                exec,
                &bootstrap_opts(args, g),
                sub == "upa",
                init == schema::Init::Systemd,
            ),
            "register" => bootstrap_guard::register_cloudflared(root, arg("--arch").as_deref()),
            _ => Err(werr(
                "argo status|temp|fixed|remove|install|upa|register|cfproto",
            )),
        },
        "xhttp-cdn" => match sub {
            "status" | "" => {
                let text = match crate::safe_open::read_capped_string(
                    root.join("etc/ddr/xhttp-cdn/state.env"),
                    crate::safe_open::CAP_CONFIG_BYTES,
                ) {
                    Ok(t) => t,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(vec!["xhttp-cdn not configured".into()]);
                    }
                    Err(e) => return Err(werr(e.to_string())),
                };
                let cfg = argo_cdn::XhttpCdnConfig::parse_state(&text).map_err(werr)?;
                Ok(vec![
                    format!(
                        "xhttp-cdn domain={} port={} path={} enabled={}",
                        cfg.domain, cfg.port, cfg.path, cfg.enabled
                    ),
                    cfg.client_link().map_err(werr)?,
                ])
            }
            "on" => {
                let domain = arg("--domain").unwrap_or_default();
                let mut cfg = argo_cdn::XhttpCdnConfig::new(&domain, &wuuid(root, arg("--uuid"))?);
                cfg.port = wport(arg("--port"), argo_cdn::XHTTP_CDN_DEFAULT_PORT)?;
                if let Some(p) = arg("--path") {
                    cfg.path = p;
                }
                if let Some(a) = arg("--alpn") {
                    cfg.alpn = a;
                }
                if let Some(m) = arg("--ssl-mode") {
                    cfg.ssl_mode = argo_cdn::CfSslMode::parse(&m).map_err(werr)?;
                }
                cfg.validate().map_err(werr)?;
                let cert_arg = arg("--cert").unwrap_or_default();
                let key_arg = arg("--key").unwrap_or_default();
                let cert_pem = crate::safe_open::read_capped_string(
                    &cert_arg,
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .map_err(|_| werr("--cert FILE (origin cert PEM) required"))?;
                let key_pem = crate::safe_open::read_capped_string(
                    &key_arg,
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .map_err(|_| werr("--key FILE (origin key PEM) required"))?;
                let mut notes = xhttp_cdn_validate_cert(
                    &domain,
                    &cert_pem,
                    std::path::Path::new(&cert_arg),
                    std::path::Path::new(&key_arg),
                )?;
                let inbound: Value = serde_json::from_str(
                    &argo_cdn::render_xhttp_cdn_inbound_json(&cfg, &cert_pem, &key_pem)
                        .map_err(werr)?,
                )
                .map_err(|e| werr(e.to_string()))?;
                let extra = vec![
                    (
                        "etc/ddr/xhttp-cdn/state.env".to_string(),
                        cfg.render_state().map_err(werr)?.into_bytes(),
                        0o600,
                    ),
                    (
                        "etc/ddr/xhttp-cdn/cert.pem".to_string(),
                        cert_pem.clone().into_bytes(),
                        0o600,
                    ),
                    (
                        "etc/ddr/xhttp-cdn/key.pem".to_string(),
                        key_pem.clone().into_bytes(),
                        0o600,
                    ),
                ];
                notes.extend(winbounds(
                    root,
                    xr,
                    false,
                    vec![inbound],
                    &[],
                    &[("vless", "XHTTP-CDN")],
                    &[cfg.client_link().map_err(werr)?],
                    &extra,
                )?);
                wsvc(g, exec, init, "restart", "xray", &mut notes)?;
                Ok(notes)
            }
            "enable" => {
                // Re-enable from the saved state + cert/key pair:
                // same full cert gate as `on`, inbound rebuilt,
                // ENABLED flips back to 1. Nothing is faked when
                // the saved pair is gone.
                let text = crate::safe_open::read_capped_string(
                    root.join("etc/ddr/xhttp-cdn/state.env"),
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .map_err(|_| werr("xhttp-cdn not configured (nothing to enable)"))?;
                let mut cfg = argo_cdn::XhttpCdnConfig::parse_state(&text).map_err(werr)?;
                let cert_path = root.join("etc/ddr/xhttp-cdn/cert.pem");
                let key_path = root.join("etc/ddr/xhttp-cdn/key.pem");
                let cert_pem = crate::safe_open::read_capped_string(
                    &cert_path,
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .map_err(|_| {
                    werr("xhttp-cdn enable: saved cert.pem missing; run xhttp-cdn on again")
                })?;
                let key_pem = crate::safe_open::read_capped_string(
                    &key_path,
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .map_err(|_| {
                    werr("xhttp-cdn enable: saved key.pem missing; run xhttp-cdn on again")
                })?;
                let mut notes =
                    xhttp_cdn_validate_cert(&cfg.domain, &cert_pem, &cert_path, &key_path)?;
                cfg.enabled = true;
                let inbound: Value = serde_json::from_str(
                    &argo_cdn::render_xhttp_cdn_inbound_json(&cfg, &cert_pem, &key_pem)
                        .map_err(werr)?,
                )
                .map_err(|e| werr(e.to_string()))?;
                notes.extend(winbounds(
                    root,
                    xr,
                    false,
                    vec![inbound],
                    &[],
                    &[("vless", "XHTTP-CDN")],
                    &[cfg.client_link().map_err(werr)?],
                    &[(
                        "etc/ddr/xhttp-cdn/state.env".to_string(),
                        cfg.render_state().map_err(werr)?.into_bytes(),
                        0o600,
                    )],
                )?);
                wsvc(g, exec, init, "restart", "xray", &mut notes)?;
                notes.push("xhttp-cdn enabled".into());
                Ok(notes)
            }
            "remove" => {
                let mut notes = winbounds(
                    root,
                    xr,
                    false,
                    vec![],
                    &[argo_cdn::XHTTP_CDN_TAG],
                    &[("vless", "XHTTP-CDN")],
                    &[],
                    &[],
                )?;
                wdelete(
                    root,
                    &[
                        "etc/ddr/xhttp-cdn/state.env",
                        "etc/ddr/xhttp-cdn/cert.pem",
                        "etc/ddr/xhttp-cdn/key.pem",
                    ],
                )?;
                wsvc(g, exec, init, "restart", "xray", &mut notes)?;
                notes.push("xhttp-cdn removed (state/cert/key deleted)".into());
                Ok(notes)
            }
            "off" => {
                // b27-3: read+parse state BEFORE touching the
                // live config; only NotFound is ignorable. A
                // corrupt/unreadable state aborts with the
                // inbound still in place, never Ok with
                // enabled=1 persisted. The disabled state
                // rides the same Tx as the inbound removal.
                let extra: Vec<(String, Vec<u8>, u32)> = match crate::safe_open::read_capped_string(
                    root.join("etc/ddr/xhttp-cdn/state.env"),
                    crate::safe_open::CAP_CONFIG_BYTES,
                ) {
                    Ok(text) => {
                        let mut cfg =
                                argo_cdn::XhttpCdnConfig::parse_state(&text).map_err(|e| {
                                    werr(format!(
                                        "xhttp-cdn off: state.env is corrupt ({e}); inbound left in place, fix or remove state.env then retry"
                                    ))
                                })?;
                        cfg.enabled = false;
                        vec![(
                            "etc/ddr/xhttp-cdn/state.env".into(),
                            cfg.render_state().map_err(werr)?.into_bytes(),
                            0o600,
                        )]
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                    Err(e) => {
                        return Err(werr(format!(
                            "xhttp-cdn off: cannot read state.env ({e}); inbound left in place"
                        )))
                    }
                };
                let mut notes = winbounds(
                    root,
                    xr,
                    false,
                    vec![],
                    &[argo_cdn::XHTTP_CDN_TAG],
                    &[("vless", "XHTTP-CDN")],
                    &[],
                    &extra,
                )?;
                wsvc(g, exec, init, "restart", "xray", &mut notes)?;
                Ok(notes)
            }
            _ => Err(werr("xhttp-cdn status|on|off|enable|remove")),
        },
        "warp" => {
            let policy = schema::load_policy(root);
            let cn_on = schema::policy_enabled(&policy);
            if sub == "status" || sub.is_empty() {
                let state = schema::load_routing_state(root);
                return Ok(vec![format!(
                    "cn_block={cn_on} routing_rules={}",
                    Value::Array(schema::routing_rules(&state))
                )]);
            }
            if sub == "register" {
                let (notes, _profile) =
                    bootstrap_guard::warp_register_profile(root, exec, &bootstrap_opts(args, g))?;
                return Ok(notes);
            }
            if sub == "deploy" {
                // Self-bootstrap: fetch wgcf, register (consent),
                // generate profile, then apply the preset routing
                // with that profile through the existing path.
                let (mut notes, profile) =
                    bootstrap_guard::warp_register_profile(root, exec, &bootstrap_opts(args, g))?;
                let preset = arg("--preset").unwrap_or_else(|| "global".into());
                let preset_args: Vec<String> = vec![
                    "preset".into(),
                    preset,
                    "--profile".into(),
                    profile.to_string_lossy().into_owned(),
                ];
                notes.extend(wired_cmd("warp", &preset_args, g, exec, init)?);
                return Ok(notes);
            }
            if sub == "remove" || sub == "uninstall" {
                // Full WARP removal: warp/split-owned rules out of
                // state AND live configs, warp-out outbound out of
                // both cores, wgcf profile/account deleted, cores
                // restarted. (Menu item 5 used to scrub only the
                // state file and claim removal.)
                let state = schema::load_routing_state(root);
                let kept: Vec<Value> = schema::routing_rules(&state)
                    .into_iter()
                    .filter(|r| {
                        let owner = r.get("owner").and_then(|v| v.as_str()).unwrap_or("");
                        // Exact managed owners only: a manual rule
                        // whose owner merely contains "warp" is
                        // foreign and must survive removal.
                        !proto2::is_warp_managed_owner(owner)
                    })
                    .collect();
                let mut notes = routing_sync(g, exec, init, kept, &["warp-out"], true)?;
                // Only the two known wgcf files are ours to
                // delete (shard-80): foreign files survive, a
                // failed delete of a credential file is an
                // error, never a silent "removed" claim, and
                // leftovers are named.
                let warp_dir = root.join("etc/ddr/warp");
                let mut removed_files = 0usize;
                for name in ["wgcf-account.toml", "wgcf-profile.conf"] {
                    match std::fs::remove_file(warp_dir.join(name)) {
                        Ok(()) => removed_files += 1,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(werr(format!(
                                "warp remove: failed to delete etc/ddr/warp/{name}: {e} (credential file may remain)"
                            )))
                        }
                    }
                }
                let mut leftovers: Vec<String> = Vec::new();
                match std::fs::read_dir(&warp_dir) {
                    Ok(rd) => {
                        for e in rd {
                            match e {
                                Ok(e) => {
                                    leftovers.push(e.file_name().to_string_lossy().into_owned())
                                }
                                Err(e) => {
                                    return Err(werr(format!(
                                        "warp remove: cannot list etc/ddr/warp: {e}"
                                    )))
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(werr(format!("warp remove: cannot list etc/ddr/warp: {e}")))
                    }
                }
                leftovers.sort();
                if leftovers.is_empty() {
                    let _ = std::fs::remove_dir(&warp_dir);
                    notes.push(format!(
                        "WARP removed: rules+warp-out outbound spliced out of live configs, {removed_files} wgcf profile file(s) deleted"
                    ));
                } else {
                    notes.push(format!(
                        "WARP removed: rules+warp-out outbound spliced out of live configs, {removed_files} wgcf profile file(s) deleted; leftover in etc/ddr/warp not removed: {}",
                        leftovers.join(", ")
                    ));
                }
                return Ok(notes);
            }
            let (pairs, owner): (Vec<(String, String)>, String) = match sub {
                "preset" => {
                    let name = args.get(1).map(|s| s.as_str()).unwrap_or("");
                    (
                        argo_cdn::warp_preset(name, cn_on).map_err(werr)?,
                        "preset:warp".into(),
                    )
                }
                "split" => {
                    let name = args.get(1).map(|s| s.as_str()).unwrap_or("");
                    let outbound = arg("--outbound").unwrap_or_else(|| "warp-out".into());
                    (
                        vec![argo_cdn::split_preset(name, &outbound).map_err(werr)?],
                        format!("preset:split:{name}"),
                    )
                }
                "rule" => {
                    let csv = arg("--match").unwrap_or_default();
                    let outbound = arg("--outbound").unwrap_or_default();
                    (
                        vec![(csv, outbound)],
                        arg("--owner").unwrap_or_else(|| "manual".into()),
                    )
                }
                _ => {
                    return Err(werr(
                        "warp status|deploy|register|preset NAME|split NAME|rule --match CSV --outbound TAG|remove",
                    ))
                }
            };
            // Existing rules of other owners survive; same owner replaced.
            let routing_state = schema::load_routing_state(root);
            let prev_state: Vec<Value> = schema::routing_rules(&routing_state);
            let prev_x: Vec<Value> = prev_state
                .iter()
                .filter_map(|r| r.get("xray_rule").cloned())
                .collect();
            let prev_s: Vec<Value> = prev_state
                .iter()
                .filter_map(|r| r.get("singbox_rule").cloned())
                .collect();
            let foreign: Vec<Value> = prev_state
                .iter()
                .filter(|r| r.get("owner").and_then(|v| v.as_str()) != Some(owner.as_str()))
                .cloned()
                .collect();
            let mut rules = Vec::new();
            // Rule ids must not collide across same-second calls.
            let seq_base = foreign
                .iter()
                .filter_map(|r| r.get("id").and_then(|v| v.as_str()))
                .filter_map(|id| id.strip_prefix('r'))
                .filter_map(|n| n.parse::<u64>().ok())
                .max()
                .map(|m| m + 1)
                .unwrap_or_else(|| (now_epoch() as u64) * 10);
            for (i, (csv, outbound)) in pairs.iter().enumerate() {
                let r = argo_cdn::build_routing_rule(
                    csv,
                    outbound,
                    &owner,
                    seq_base + i as u64,
                    foreign.len() + i,
                )
                .map_err(werr)?;
                rules.push(r);
            }
            // State-layer merge: splice the new owner set where
            // the first replaced rule sat, renumber order.
            let new_state_rules: Vec<Value> = rules
                .iter()
                .map(|r| {
                    serde_json::from_str(&r.render_state_json()).map_err(|e| werr(e.to_string()))
                })
                .collect::<std::io::Result<Vec<_>>>()?;
            let kept = proto2::merge_routing_state_rules(&prev_state, &owner, &new_state_rules);
            // N-13 existence discipline (same as routing_sync):
            // only cores with a config on disk are written or
            // restarted. The old path unconditionally created
            // xray+sing-box configs -- ghost deployments on a
            // machine with neither core, and a warp-out
            // reference spliced into a core that never had the
            // outbound.
            let x_present = root.join(xr).is_file();
            let s_present = root.join(sb).is_file();
            if !x_present && !s_present {
                return Err(werr(
                    "warp: no xray or sing-box config deployed under root; deploy a core first (refusing to create ghost core configs)",
                ));
            }
            let mut xcfg = wcfg(root, xr, false)?;
            let mut scfg = wcfg(root, sb, true)?;
            let mut notes = Vec::new();
            if !x_present {
                notes.push("xray config absent; warp rules applied to sing-box only".into());
            }
            if !s_present {
                notes.push("sing-box config absent; warp rules applied to xray only".into());
            }
            if s_present {
                // Stock pre-1.14 WireGuard outbound -> endpoint
                // before the presence check below, so an existing
                // WARP counts (and stops crashing sing-box 1.14)
                // without needing --profile again.
                notes.extend(singbox_geo::migrate_legacy_warp(&mut scfg)?);
            }
            if pairs.iter().any(|(_, o)| o == "warp-out") {
                match arg("--profile") {
                    Some(f) => {
                        let prof =
                            argo_cdn::parse_wgcf_profile(&crate::safe_open::read_capped_string(
                                &f,
                                crate::safe_open::CAP_CONFIG_BYTES,
                            )?)
                            .map_err(werr)?;
                        if x_present {
                            let xo: Value = serde_json::from_str(&prof.render_xray_outbound_json())
                                .map_err(|e| werr(e.to_string()))?;
                            let arr = xcfg
                                .as_object_mut()
                                .ok_or_else(|| werr("core config not object"))?
                                .entry("outbounds")
                                .or_insert_with(|| json!([]))
                                .as_array_mut()
                                .ok_or_else(|| werr("outbounds not array"))?;
                            arr.retain(|o| {
                                o.get("tag").and_then(|v| v.as_str()) != Some("warp-out")
                            });
                            arr.push(xo);
                        }
                        if s_present {
                            // sing-box 1.14: WireGuard lives in
                            // endpoints[], not outbounds[]; the
                            // splice clears any legacy warp-out
                            // outbound (duplicate-tag crash).
                            let so: Value =
                                serde_json::from_str(&prof.render_singbox_endpoint_json())
                                    .map_err(|e| werr(e.to_string()))?;
                            notes.extend(singbox_geo::splice_warp_endpoint(&mut scfg, so)?);
                        }
                        notes.push(format!(
                            "warp-out from wgcf profile endpoint={} (xray outbound / sing-box endpoint)",
                            prof.endpoint
                        ));
                    }
                    None => {
                        // Per present core: a warp-out in only
                        // one core must not splice a ghost
                        // reference into the other (and a
                        // sing-box-only warp-out is not
                        // "missing" just because xray lacks it).
                        // singbox_geo::has_warp reads endpoints[]
                        // too (sing-box 1.14) as well as the
                        // legacy outbound form.
                        let mut missing: Vec<&str> = Vec::new();
                        if x_present && !singbox_geo::has_warp(&xcfg) {
                            missing.push("xray");
                        }
                        if s_present && !singbox_geo::has_warp(&scfg) {
                            missing.push("sing-box");
                        }
                        if !missing.is_empty() {
                            return Err(werr(format!(
                                "warp-out outbound missing in {}: pass --profile wgcf.conf",
                                missing.join(" and ")
                            )));
                        }
                    }
                }
            }
            // Splice managed rules into live configs, preserving
            // foreign (hand-written) rules (Bash routing_apply_live).
            let new_x: Vec<Value> = kept
                .iter()
                .filter_map(|r| r.get("xray_rule").cloned())
                .collect();
            let new_s: Vec<Value> = kept
                .iter()
                .filter_map(|r| r.get("singbox_rule").cloned())
                .collect();
            let (abs_x, abs_s) = schema::load_absorbed(root);
            let cur_x: Vec<Value> = xcfg
                .get("routing")
                .and_then(|r| r.get("rules"))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let cur_s: Vec<Value> = scfg
                .get("route")
                .and_then(|r| r.get("rules"))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let mx = proto2::merge_managed_config_rules(
                &cur_x,
                &prev_x,
                &new_x,
                &abs_x,
                &[],
                "outboundTag",
            );
            let ms = proto2::merge_managed_config_rules(
                &cur_s,
                &prev_s,
                &new_s,
                &abs_s,
                &[],
                "outbound",
            );
            xcfg.as_object_mut()
                .ok_or_else(|| werr("xray config not object"))?
                .entry("routing")
                .or_insert_with(|| json!({"domainStrategy":"AsIs","rules":[]}))
                .as_object_mut()
                .ok_or_else(|| werr("routing not object"))?
                .insert("rules".into(), json!(mx.rules));
            scfg.as_object_mut()
                .ok_or_else(|| werr("sing-box config not object"))?
                .entry("route")
                .or_insert_with(|| json!({"final":"direct","rules":[]}))
                .as_object_mut()
                .ok_or_else(|| werr("route not object"))?
                .insert("rules".into(), json!(ms.rules));
            // Define every geosite/geoip rule-set the spliced
            // sing-box rules reference (local source derived
            // from the Loyalsoldier dat) or sing-box 1.14 dies
            // at startup ("rule-set not found") while `check`
            // passes. Strict for this owner's new rules: an
            // underivable category (dat missing / typo) refuses
            // before anything is written; stock foreign
            // references are cleaned up with notes.
            let mut geo_files: Vec<(String, Vec<u8>, u32)> = Vec::new();
            if s_present {
                let must_tags = singbox_geo::rule_set_refs_from_rules(
                    &new_state_rules
                        .iter()
                        .filter_map(|r| r.get("singbox_rule").cloned())
                        .collect::<Vec<_>>(),
                );
                let ensured = singbox_geo::ensure_geo_rule_sets(root, &mut scfg, &must_tags)?;
                geo_files = ensured.files;
                notes.extend(ensured.notes);
            }
            // Bash truth: .routing-state (outbounds/presets kept)
            // + per-core applied records carrying absorbed sets.
            let new_state = schema::routing_state_with_rules(routing_state, kept);
            let mut write_set: Vec<(String, Vec<u8>, u32)> = Vec::new();
            if x_present {
                write_set.push((
                    xr.into(),
                    format!(
                        "{}\n",
                        serde_json::to_string_pretty(&xcfg).map_err(std::io::Error::other)?
                    )
                    .into_bytes(),
                    0o600,
                ));
            }
            if s_present {
                write_set.push((
                    sb.into(),
                    format!(
                        "{}\n",
                        serde_json::to_string_pretty(&scfg).map_err(std::io::Error::other)?
                    )
                    .into_bytes(),
                    0o600,
                ));
            }
            write_set.push((
                schema::ROUTING_REL.into(),
                format!(
                    "{}\n",
                    serde_json::to_string_pretty(&new_state).map_err(std::io::Error::other)?
                )
                .into_bytes(),
                0o600,
            ));
            for (rel, bytes) in schema::applied_records(&new_state, &mx.absorbed, &ms.absorbed) {
                write_set.push((rel, bytes, 0o600));
            }
            write_set.extend(geo_files);
            // b26-2 (same splice shape as routing_sync):
            // snapshot before commit, restore + restart-back
            // on any restart failure.
            let snap_rels: Vec<&str> = write_set.iter().map(|(rel, _, _)| rel.as_str()).collect();
            let snap = snapshot_files(root, &snap_rels)?;
            notes.extend(wwrite(root, &write_set)?);
            notes.push(format!("warp rules owner={owner} count={} (managed rules rebuilt; foreign routing rules preserved)", rules.len()));
            let mut restart_units: Vec<&str> = Vec::new();
            if x_present {
                restart_units.push("xray");
            }
            if s_present {
                restart_units.push("sing-box");
            }
            restart_or_restore(
                root,
                live_allowed(g),
                exec,
                init,
                &restart_units,
                &snap,
                &mut notes,
            )?;
            Ok(notes)
        }
        "guard" => guard_cmd(args, g, exec, init),
        // ---------- health ----------
        "health" => match sub {
            "diag" | "" => {
                let mut rep = health::DiagReport::default();
                // Only deployed cores are diagnosed: an absent
                // optional core is not an unknown fault, and no
                // deployed core at all is an explicit failure.
                let deployed: Vec<(&str, &str)> = [
                    ("xray", xr),
                    ("sing-box", sb),
                    ("hysteria", "etc/hysteria/config.yaml"),
                    ("shadowsocks", "etc/shadowsocks/config.json"),
                ]
                .into_iter()
                .filter(|(_, rel)| root.join(rel).is_file())
                .collect();
                if deployed.is_empty() {
                    rep.items.push(health::DiagItem {
                        section: "deployment".into(),
                        name: "none".into(),
                        status: health::CheckStatus::Fail,
                        detail: "no core config deployed".into(),
                    });
                }
                let mut diag_snis: Vec<String> = Vec::new();
                for (name, rel) in &deployed {
                    let (status, detail) = if *name == "hysteria" {
                        match crate::safe_open::read_capped_string(
                            root.join(rel),
                            crate::safe_open::CAP_CONFIG_BYTES,
                        ) {
                            Ok(t) if !health::hy2_listen_ports(&t).is_empty() => (
                                health::CheckStatus::Pass,
                                format!("{rel} present with listen"),
                            ),
                            Ok(_) => (
                                health::CheckStatus::Fail,
                                format!("{rel} present but no listen line"),
                            ),
                            Err(e) => (health::CheckStatus::Fail, format!("{rel} unreadable: {e}")),
                        }
                    } else {
                        let empty = std::fs::metadata(root.join(rel))
                            .map(|m| m.len() == 0)
                            .unwrap_or(true);
                        if empty {
                            (health::CheckStatus::Fail, format!("{rel} is empty"))
                        } else {
                            match wcfg(root, rel, *name == "sing-box") {
                                Ok(cfg) => {
                                    collect_diag_snis(&cfg, &mut diag_snis);
                                    (
                                        health::CheckStatus::Pass,
                                        format!("{rel} parses as JSON object"),
                                    )
                                }
                                Err(e) => {
                                    (health::CheckStatus::Fail, format!("{rel} invalid: {e}"))
                                }
                            }
                        }
                    };
                    rep.items.push(health::DiagItem {
                        section: "config".into(),
                        name: (*name).into(),
                        status,
                        detail,
                    });
                    rep.services.push(health::ServiceCheck {
                        name: (*name).into(),
                        active: if live_allowed(g) {
                            match init {
                                schema::Init::Systemd => {
                                    exec.run_status(&["systemctl", "is-active", name], b"")
                                }
                                schema::Init::OpenRc => {
                                    exec.run_status(&["rc-service", name, "status"], b"")
                                }
                            }
                            .map(|(ok, _)| ok)
                            .ok()
                        } else {
                            None
                        },
                        enabled: if live_allowed(g) {
                            match init {
                                schema::Init::Systemd => exec
                                    .run_status(&["systemctl", "is-enabled", name], b"")
                                    .map(|(ok, _)| ok)
                                    .ok(),
                                schema::Init::OpenRc => None,
                            }
                        } else {
                            None
                        },
                    });
                }
                diag_snis.sort();
                diag_snis.dedup();
                for sni in diag_snis {
                    let valid = health::valid_sni(&sni);
                    rep.items.push(health::DiagItem {
                        section: "sni".into(),
                        name: sni.clone(),
                        status: if valid {
                            health::CheckStatus::Unknown
                        } else {
                            health::CheckStatus::Fail
                        },
                        detail: if valid {
                            "configured SNI not probed by local diagnosis".into()
                        } else {
                            "configured SNI has invalid shape".into()
                        },
                    });
                }
                if !deployed.is_empty() {
                    rep.items.push(health::DiagItem {
                        section: "firewall".into(),
                        name: "host_cloud".into(),
                        status: health::CheckStatus::Unknown,
                        detail:
                            "local listening does not prove host/cloud firewall allows the ports"
                                .into(),
                    });
                    rep.items.push(health::DiagItem {
                        section: "external".into(),
                        name: "reachability".into(),
                        status: health::CheckStatus::Unknown,
                        detail: "external reachability/blocking not tested from this host".into(),
                    });
                }
                // Expected ports from configs, with the real
                // transport: Hy2/TUIC are UDP, SS is TCP+UDP,
                // the rest TCP. Listening is only probed live,
                // and UDP is never "probed" with a TCP connect.
                // Port values are range-checked, never truncated
                // (70000 used to report as 4464), string/range/
                // comma forms count, the xray api inbound is not
                // a client port, and an unparseable port is a
                // config failure, not a silent skip (leg1).
                let mut ports: Vec<(u16, health::Proto, Option<std::net::IpAddr>)> = Vec::new();
                let parse_port_value = |v: &Value| -> Result<Vec<u16>, String> {
                    let one = |n: u64| -> Result<u16, String> {
                        u16::try_from(n)
                            .ok()
                            .filter(|p| *p >= 1)
                            .ok_or_else(|| format!("port {n} out of range 1-65535"))
                    };
                    match v {
                        Value::Number(n) => n
                            .as_u64()
                            .map(|n| one(n).map(|p| vec![p]))
                            .unwrap_or_else(|| Err(format!("port {n} is not an integer"))),
                        Value::String(s) => {
                            let mut out = Vec::new();
                            for part in s.split(',') {
                                let part = part.trim();
                                if let Some((lo, hi)) = part.split_once('-') {
                                    let lo: u64 = lo
                                        .trim()
                                        .parse()
                                        .map_err(|_| format!("bad port range {s:?}"))?;
                                    let hi: u64 = hi
                                        .trim()
                                        .parse()
                                        .map_err(|_| format!("bad port range {s:?}"))?;
                                    if lo > hi || hi - lo > 63 {
                                        return Err(format!(
                                            "port range {s:?} invalid or too wide to probe"
                                        ));
                                    }
                                    for n in lo..=hi {
                                        out.push(one(n)?);
                                    }
                                } else {
                                    let n: u64 =
                                        part.parse().map_err(|_| format!("bad port {s:?}"))?;
                                    out.push(one(n)?);
                                }
                            }
                            if out.is_empty() {
                                Err("empty port".into())
                            } else {
                                Ok(out)
                            }
                        }
                        _ => Err("port is not a number or string".into()),
                    }
                };
                for rel in [xr, sb] {
                    if let Ok(cfg) = wcfg(root, rel, rel == sb) {
                        if let Some(arr) = cfg.get("inbounds").and_then(|v| v.as_array()) {
                            for ib in arr {
                                if ib.get("tag").and_then(|v| v.as_str()) == Some("api") {
                                    continue;
                                }
                                let Some(raw) = ib.get("port").or_else(|| ib.get("listen_port"))
                                else {
                                    continue;
                                };
                                let proto = ib
                                    .get("protocol")
                                    .or_else(|| ib.get("type"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_ascii_lowercase();
                                let listen = ib
                                    .get("listen")
                                    .and_then(|v| v.as_str())
                                    .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                                    .filter(|ip| !ip.is_unspecified());
                                match parse_port_value(raw) {
                                    Ok(list) => {
                                        for p in list {
                                            match proto.as_str() {
                                                "hysteria2" | "hysteria" | "tuic" => {
                                                    ports.push((p, health::Proto::Udp, listen))
                                                }
                                                "shadowsocks" => {
                                                    ports.push((p, health::Proto::Tcp, listen));
                                                    ports.push((p, health::Proto::Udp, listen));
                                                }
                                                _ => ports.push((p, health::Proto::Tcp, listen)),
                                            }
                                        }
                                    }
                                    Err(e) => rep.items.push(health::DiagItem {
                                        section: "config".into(),
                                        name: format!(
                                            "port_{}",
                                            ib.get("tag")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("inbound")
                                        ),
                                        status: health::CheckStatus::Fail,
                                        detail: format!("{rel}: {e}"),
                                    }),
                                }
                            }
                        }
                    }
                }
                // Native shadowsocks-rust config: server_port,
                // TCP+UDP. Deployed-but-invalid server_port is a
                // config failure, never a silent skip (shard-80);
                // undeployed SS is gated by is_file first because
                // wcfg defaults a missing file to an empty object.
                if root.join("etc/shadowsocks/config.json").is_file() {
                    if let Ok(cfg) = wcfg(root, "etc/shadowsocks/config.json", false) {
                        match cfg.get("server_port") {
                            Some(raw) => match parse_port_value(raw) {
                                Ok(list) => {
                                    for p in list {
                                        ports.push((p, health::Proto::Tcp, None));
                                        ports.push((p, health::Proto::Udp, None));
                                    }
                                }
                                Err(e) => rep.items.push(health::DiagItem {
                                    section: "config".into(),
                                    name: "server_port".into(),
                                    status: health::CheckStatus::Fail,
                                    detail: format!("etc/shadowsocks/config.json: server_port {e}"),
                                }),
                            },
                            None => rep.items.push(health::DiagItem {
                                section: "config".into(),
                                name: "server_port".into(),
                                status: health::CheckStatus::Fail,
                                detail: "etc/shadowsocks/config.json: server_port missing".into(),
                            }),
                        }
                    }
                }
                // Hysteria core YAML: top-level `listen:` (UDP),
                // shared parser (N-34: trafficStats indented
                // listen excluded, single quotes / comments /
                // port-hopping anchor handled).
                if let Ok(yaml) = crate::safe_open::read_capped_string(
                    root.join("etc/hysteria/config.yaml"),
                    crate::safe_open::CAP_CONFIG_BYTES,
                ) {
                    for p in health::hy2_listen_ports(&yaml) {
                        ports.push((p, health::Proto::Udp, None));
                    }
                }
                // Sort key must include listen, else identical
                // triples separated by a different listen survive
                // dedup (shard-80).
                ports.sort_by(|a, b| {
                    (a.0, format!("{:?}", a.1), a.2).cmp(&(b.0, format!("{:?}", b.1), b.2))
                });
                ports.dedup();
                // Live UDP evidence from `ss -uln` (whitelisted
                // shape); absence of the tool = unknown, not down.
                // Only the Local column counts (N-33: `-uln` has
                // no Netid column, Local is field 4; field 5 is
                // Peer and must not fake a listener).
                let udp_addrs: Option<Vec<(Option<std::net::IpAddr>, u16)>> = if live_allowed(g) {
                    exec.run_status(&["ss", "-uln"], b"")
                        .ok()
                        .and_then(|(ok, out)| {
                            if !ok {
                                return None;
                            }
                            Some(health::ss_local_addrs(&out))
                        })
                } else {
                    None
                };
                for (p, proto, listen) in ports {
                    let listening = if !live_allowed(g) {
                        None
                    } else {
                        match proto {
                            health::Proto::Tcp => {
                                // Probe the configured listen IP
                                // when specific; loopback v4+v6
                                // otherwise (a ::1-only or
                                // LAN-IP-only listener is not
                                // "down" just because 127.0.0.1
                                // refuses).
                                let addrs: Vec<std::net::IpAddr> = match listen {
                                    Some(ip) => vec![ip],
                                    None => vec![
                                        std::net::IpAddr::from([127, 0, 0, 1]),
                                        std::net::IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]),
                                    ],
                                };
                                Some(addrs.iter().any(|ip| {
                                    std::net::TcpStream::connect_timeout(
                                        &std::net::SocketAddr::new(*ip, p),
                                        std::time::Duration::from_millis(300),
                                    )
                                    .is_ok()
                                }))
                            }
                            health::Proto::Udp => udp_addrs
                                .as_ref()
                                .map(|a| health::udp_socket_listening(a, p, listen)),
                        }
                    };
                    rep.ports.push(health::PortCheck {
                        port: p,
                        proto,
                        listening,
                        owner: None,
                    });
                }
                for (path, days) in wcert_inventory(root) {
                    rep.certs.push(health::CertCheck {
                        path,
                        days_left: days,
                        san: None,
                    });
                }
                if let Some((total, free)) = wdisk(root) {
                    rep.disks.push(health::DiskCheck {
                        mount: root.display().to_string(),
                        total_bytes: total,
                        free_bytes: free,
                    });
                }
                let text = rep.render_text();
                let mut notes: Vec<String> = text.lines().map(String::from).collect();
                notes.push(format!(
                    "summary ports_all_listening={:?} services_all_running={:?}",
                    health::ports_all_listening(&rep.ports),
                    health::services_all_running(&rep.services)
                ));
                notes.push(format!("diag_json={}", rep.to_json()));
                if has("--write") {
                    notes.extend(wwrite(
                        root,
                        &[(
                            "etc/ddr/diagnostics/diagnostics.txt".into(),
                            text.into_bytes(),
                            0o600,
                        )],
                    )?);
                } else if !live_allowed(g) {
                    notes.push("service/port state unknown offline; live probe needs --live + ABOX_RS_ALLOW_LIVE=1".into());
                }
                Ok(notes)
            }
            "gate" => {
                let core_name = arg("--core").unwrap_or_else(|| "xray".into());
                let kinds: Vec<health::CoreKind> = if core_name == "all" {
                    // Only deployed cores gate: an undeployed core
                    // is not a failure, and none deployed is an
                    // error (empty set is never green).
                    let deployed: Vec<health::CoreKind> = [
                        health::CoreKind::Xray,
                        health::CoreKind::SingBox,
                        health::CoreKind::Hysteria,
                        health::CoreKind::Shadowsocks,
                    ]
                    .into_iter()
                    .filter(|k| root.join(k.config_path().trim_start_matches('/')).is_file())
                    .collect();
                    if deployed.is_empty() {
                        return Err(werr("health gate --core all: no core config deployed"));
                    }
                    deployed
                } else {
                    vec![health::CoreKind::parse(&core_name).ok_or_else(|| {
                        werr("health gate --core xray|sing-box|hysteria|hy2|shadowsocks|all")
                    })?]
                };
                let flag = |name: &str| -> Option<bool> {
                    arg(name).map(|v| matches!(v.as_str(), "1" | "true" | "yes"))
                };
                let mut verdicts = Vec::new();
                let mut notes = Vec::new();
                for kind in kinds {
                    let rel = kind.config_path().trim_start_matches('/');
                    // N-47: shadowsocks has no TLS inbound; its TLS
                    // leg is skipped explicitly, never fake-passed
                    // by an empty tls_smoke_all target list.
                    // Hysteria is QUIC/UDP with a YAML config: the
                    // JSON tls_smoke path could never observe it,
                    // so its leg read unknown forever (live v199).
                    // Skip explicitly; config/service/ports legs
                    // are live-probed below.
                    let no_tls = matches!(
                        kind,
                        health::CoreKind::Shadowsocks | health::CoreKind::Hysteria
                    );
                    let input = health::HealthGateInput {
                        config_ok: flag("--config-ok").or_else(|| {
                            if !root.join(rel).is_file() {
                                return Some(false);
                            }
                            if live_allowed(g) {
                                // Real config leg: core's own checker;
                                // cores without one (Hysteria/SS)
                                // need binary + content validity,
                                // never existence alone (shard-80).
                                return match kind.config_check_argv() {
                                    Some(argv) => {
                                        exec.run_status(&argv, b"").map(|(ok, _)| ok).ok()
                                    }
                                    None => Some(
                                        root.join(kind.binary_path().trim_start_matches('/'))
                                            .is_file()
                                            && core_config_content_ok(root, rel),
                                    ),
                                };
                            }
                            Some(core_config_content_ok(root, rel))
                        }),
                        service_running: flag("--service").or_else(|| {
                            if live_allowed(g) {
                                match init {
                                    schema::Init::Systemd => exec.run_status(
                                        &["systemctl", "is-active", kind.unit_name()],
                                        b"",
                                    ),
                                    schema::Init::OpenRc => exec.run_status(
                                        &["rc-service", kind.unit_name(), "status"],
                                        b"",
                                    ),
                                }
                                .map(|(ok, _)| ok)
                                .ok()
                            } else {
                                None
                            }
                        }),
                        // Live ports leg: probe the config's own
                        // inbound sockets (TCP connect / ss UDP,
                        // same observation as the upgrade gate).
                        // Flag-only left ports unknown forever live.
                        ports_listening: flag("--ports").or_else(|| {
                            if live_allowed(g) {
                                let ck = core::CoreKind::parse(kind.unit_name()).ok()?;
                                core_health_input(root, &mut *exec, init, ck).ports_listening
                            } else {
                                None
                            }
                        }),
                        tls_smoke_ok: if no_tls {
                            None
                        } else {
                            flag("--tls").or_else(|| {
                                if live_allowed(g) && !has("--skip-tls") {
                                    let cfg = wcfg(root, rel, rel == sb).ok()?;
                                    let core = if kind == health::CoreKind::SingBox {
                                        "singbox"
                                    } else {
                                        kind.unit_name()
                                    };
                                    Some(
                                        probe::tls_smoke_all(
                                            core,
                                            &cfg,
                                            std::time::Duration::from_secs(5),
                                        )
                                        .is_ok(),
                                    )
                                } else {
                                    None
                                }
                            })
                        },
                        skip_tls_probe: has("--skip-tls") || no_tls,
                    };
                    let verdict = health::health_gate(&input);
                    notes.push(format!(
                        "health gate {}: {}{}",
                        kind.unit_name(),
                        if verdict.is_green() {
                            "green".to_string()
                        } else {
                            format!("{verdict:?}")
                        },
                        match kind {
                            health::CoreKind::Shadowsocks => {
                                " (tls_smoke skipped: shadowsocks has no TLS inbound)"
                            }
                            health::CoreKind::Hysteria => {
                                " (tls_smoke skipped: hysteria QUIC is not TCP-probed; config/service/ports legs live)"
                            }
                            _ => "",
                        }
                    ));
                    verdicts.push(verdict);
                }
                if health::all_cores_green(&verdicts) {
                    Ok(notes)
                } else {
                    Err(werr(format!(
                        "{} (unknown is never green; pass --service/--ports/--tls observations or probe live)",
                        notes.join("; ")
                    )))
                }
            }
            "probe-dns" => {
                let server: std::net::IpAddr = arg("--server")
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| {
                        werr("health probe-dns --server IP [--port 53] [--name example.com]")
                    })?;
                let port: u16 = wport(arg("--port"), 53)?;
                let name = arg("--name").unwrap_or_else(|| "example.com".into());
                let mut samples = Vec::new();
                for _ in 0..3 {
                    samples.push(
                        probe::dns_probe_once(
                            server,
                            port,
                            &name,
                            std::time::Duration::from_millis(1800),
                        )
                        .ok()
                        .map(|d| d.as_secs_f64() * 1000.0),
                    );
                }
                let (ok, median, pass) = probe::dns_rounds_verdict(&samples);
                if pass {
                    Ok(vec![format!(
                        "dns probe {server}:{port} {name}: {ok}/3 median {:.1} ms",
                        median.unwrap_or(0.0)
                    )])
                } else {
                    Err(werr(format!(
                        "dns probe {server}:{port} {name}: {ok}/3 below availability threshold"
                    )))
                }
            }
            "probe-dot" | "probe-doh" => {
                // Bash dns_dot_probe_once / dns_doh_probe_once:
                // real TLS (openssl/curl), chain + hostname
                // verification fail-closed, 3 rounds, >=2/3 gate.
                let server: std::net::IpAddr = arg("--server")
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| {
                        werr("health probe-dot|probe-doh --server IP --host TLS-NAME [--name example.com]")
                    })?;
                let host = arg("--host")
                    .filter(|h| probe::sni_probe_domain_shape(h))
                    .ok_or_else(|| {
                        werr("health probe-dot|probe-doh --server IP --host TLS-NAME [--name example.com]")
                    })?;
                let name = arg("--name").unwrap_or_else(|| "example.com".into());
                let label = if sub == "probe-dot" { "DoT" } else { "DoH" };
                let mut samples = Vec::new();
                for _ in 0..3 {
                    let r = if sub == "probe-dot" {
                        probe::dns_dot_probe_once(
                            server,
                            &host,
                            &name,
                            std::time::Duration::from_secs(12),
                        )
                    } else {
                        probe::dns_doh_probe_once(
                            server,
                            &host,
                            &name,
                            std::time::Duration::from_secs(12),
                        )
                    };
                    samples.push(r.ok().map(|d| d.as_secs_f64() * 1000.0));
                }
                let (ok, median, pass) = probe::dns_rounds_verdict(&samples);
                if pass {
                    Ok(vec![format!(
                        "{label} probe {server} ({host}) {name}: {ok}/3 median {:.1} ms",
                        median.unwrap_or(0.0)
                    )])
                } else {
                    Err(werr(format!(
                        "{label} probe {server} ({host}) {name}: {ok}/3 below availability threshold"
                    )))
                }
            }
            "probe-ssh" => {
                // DS81-3: explicit illegal --host/--port errors
                // (same rule as probe-sni --ip/--timeout); probing
                // 127.0.0.1:22 instead is a false verdict.
                let host: std::net::IpAddr = match arg("--host") {
                    Some(v) => v
                        .parse()
                        .map_err(|_| werr(format!("--host {v:?} is not an IP address")))?,
                    None => std::net::IpAddr::from([127, 0, 0, 1]),
                };
                let explicit_port: Option<u16> = match arg("--port") {
                    Some(v) => Some(
                        v.parse::<u16>()
                            .ok()
                            .filter(|p| *p >= 1)
                            .ok_or_else(|| werr(format!("--port {v:?} must be 1..=65535")))?,
                    ),
                    None => None,
                };
                let ports: Vec<u16> = match explicit_port {
                    Some(p) => vec![p],
                    None if live_allowed(g) => {
                        let ss = exec
                            .run_status(&["ss", "-tlnp"], b"")
                            .map(|(_, o)| o)
                            .unwrap_or_default();
                        let sshd_t = exec
                            .run_status(&["sshd", "-T"], b"")
                            .map(|(_, o)| o)
                            .unwrap_or_default();
                        probe::ssh_ports_discover(&ss, &sshd_t)
                    }
                    None => vec![22],
                };
                let mut lines = Vec::new();
                for port in ports {
                    let banner = probe::ssh_banner_probe(
                        std::net::SocketAddr::new(host, port),
                        std::time::Duration::from_secs(5),
                    )
                    .map_err(|e| werr(format!("ssh probe {host}:{port}: {e}")))?;
                    lines.push(format!("ssh probe {host}:{port}: {banner}"));
                }
                Ok(lines)
            }
            "probe-tls" => {
                let core_name = arg("--core").unwrap_or_else(|| "xray".into());
                let kind = health::CoreKind::parse(&core_name)
                    .ok_or_else(|| werr("health probe-tls --core xray|sing-box"))?;
                // N-47: no TCP TLS inbound to smoke-probe; refuse
                // explicitly instead of passing an empty target
                // list (shadowsocks) or dying in the YAML parser
                // (hysteria QUIC/UDP).
                match kind {
                    health::CoreKind::Shadowsocks => {
                        return Err(werr(
                            "health probe-tls: shadowsocks has no TLS inbound to probe; use health gate --core shadowsocks",
                        ));
                    }
                    health::CoreKind::Hysteria => {
                        return Err(werr(
                            "health probe-tls: hysteria has no TCP TLS inbound to probe (QUIC/UDP); use health gate --core hy2",
                        ));
                    }
                    _ => {}
                }
                let rel = kind.config_path().trim_start_matches('/');
                let cfg = wcfg(root, rel, rel == sb)?;
                let core = if kind == health::CoreKind::SingBox {
                    "singbox"
                } else {
                    kind.unit_name()
                };
                let targets = probe::tls_smoke_all(core, &cfg, std::time::Duration::from_secs(5))
                    .map_err(|e| werr(e.to_string()))?;
                // DS81-4: empty target list is not success here
                // (tls_smoke_all's empty-passes semantics stay for
                // health-gate callers); no TCP TLS inbound in the
                // config means nothing was probed.
                if targets.is_empty() {
                    return Err(werr(format!(
                        "health probe-tls: {core_name} config has no TLS inbound to probe; refusing empty-target pass"
                    )));
                }
                Ok(vec![format!(
                    "tls smoke {core_name}: {} target(s) alive",
                    targets.len()
                )])
            }
            "probe-sni" => {
                // Real two-stage probe of one domain: stage 1
                // curl metrics pinned to a screened public IP,
                // stage 2 openssl TLS1.3/ALPN/SAN + ASN tier.
                let domain = arg("--domain")
                    .filter(|d| probe::sni_probe_domain_shape(d))
                    .ok_or_else(|| {
                        werr("health probe-sni --domain example.com [--ip IP] [--timeout S] [--no-asn]")
                    })?;
                let timeout_s: u64 = match arg("--timeout") {
                    Some(v) => v
                        .parse::<u64>()
                        .ok()
                        .filter(|n| (1..=60).contains(n))
                        .ok_or_else(|| werr("--timeout must be 1..60"))?,
                    None => 6,
                };
                let pinned: Option<std::net::IpAddr> = match arg("--ip") {
                    Some(v) => Some(
                        v.parse()
                            .map_err(|_| werr(format!("--ip {v:?} is not an IP address")))?,
                    ),
                    None => None,
                };
                let (tls13_flag, http2_flag) = probe::sni_curl_features();
                let (target, m) = probe::sni_stage1_probe(
                    &domain,
                    timeout_s,
                    tls13_flag,
                    http2_flag,
                    pinned,
                    &|ip| health::valid_public_ip(&ip.to_string()),
                )
                .ok_or_else(|| {
                    werr(format!(
                        "sni probe {domain}: no usable stage-1 evidence (DNS all-public screen, curl, or metrics failed)"
                    ))
                })?;
                let penalty = health::sni_probe_penalty(&domain, &m.http_version, m.http_code);
                let score = health::sni_raw_score(m.app_s, m.start_s, m.total_s, penalty)
                    .ok_or_else(|| werr(format!("sni probe {domain}: bad score inputs")))?;
                let check = probe::sni_openssl_check(&domain, target, timeout_s);
                let (asn, country, org, asn_match, same_country) = if has("--no-asn") {
                    (
                        "unknown".to_string(),
                        "unknown".to_string(),
                        "unknown".to_string(),
                        false,
                        false,
                    )
                } else {
                    let mut cache = std::collections::HashMap::new();
                    let mut rate_limited = false;
                    let (asn, country, org) = sni_asn_lookup(target, &mut cache, &mut rate_limited);
                    let (vps_asn, vps_country) = match toolbox::read_cached_public_ip(
                        root,
                        toolbox::read_ip_pref(root),
                        now_epoch(),
                    ) {
                        Some(ip) => {
                            let (a, c, _) = sni_asn_lookup(ip, &mut cache, &mut rate_limited);
                            (a, c)
                        }
                        None => ("unknown".to_string(), "unknown".to_string()),
                    };
                    let asn_match = vps_asn != "unknown" && asn == vps_asn;
                    let same_country = vps_country != "unknown" && country == vps_country;
                    (asn, country, org, asn_match, same_country)
                };
                let cand = health::SniCandidate {
                    domain: domain.clone(),
                    raw_score: score,
                    tls13: sni_check_of(check.tls13),
                    alpn: check.alpn.clone(),
                    san: sni_check_of(check.san),
                    asn_match,
                    same_country,
                    cdn_penalty: health::sni_org_cdn_penalty(&domain, &org),
                };
                Ok(vec![format!(
                    "sni probe {domain}: tier={} score={} adjusted={} app={}s ttfb={}s total={}s http={} code={} tls13={} alpn={} san={} asn={} country={} asnmatch={} samecountry={} cdnpenalty={} ip={}",
                    cand.tier().as_char(),
                    score,
                    cand.adjusted_score(),
                    m.app_s,
                    m.start_s,
                    m.total_s,
                    m.http_version,
                    m.http_code,
                    cand.tls13.as_str(),
                    cand.alpn,
                    cand.san.as_str(),
                    asn,
                    country,
                    asn_match as u8,
                    same_country as u8,
                    cand.cdn_penalty,
                    target
                )])
            }
            "sni-run" => {
                let mini = has("--mini");
                let env_usize = |name: &str, default: usize| -> usize {
                    std::env::var(name)
                        .ok()
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(default)
                };
                let num = |flag: &str,
                           env_name: &str,
                           default: usize,
                           lo: usize,
                           hi: usize|
                 -> std::io::Result<usize> {
                    let v = match arg(flag) {
                        Some(s) => s
                            .parse::<usize>()
                            .map_err(|_| werr(format!("{flag} must be {lo}..{hi}")))?,
                        None => env_usize(env_name, default),
                    };
                    if !(lo..=hi).contains(&v) {
                        return Err(werr(format!("{flag} must be {lo}..{hi}")));
                    }
                    Ok(v)
                };
                let (conc_d, timeout_d, topn_d, verify_d) = if mini {
                    (8, 5, 60, 240)
                } else {
                    (36, 6, 100, 120)
                };
                let pfx = if mini {
                    "ABOX_SNI_MINI"
                } else {
                    "ABOX_SNI_FULL"
                };
                let opts = SniRadarOpts {
                    mini,
                    write: has("--write"),
                    candidates_file: arg("--candidates"),
                    limit: match arg("--limit") {
                        Some(s) => Some(
                            s.parse::<usize>()
                                .ok()
                                .filter(|n| *n >= 1)
                                .ok_or_else(|| werr("--limit must be >= 1"))?,
                        ),
                        None => None,
                    },
                    concurrency: num(
                        "--concurrency",
                        &format!("{pfx}_CONCURRENCY"),
                        conc_d,
                        1,
                        256,
                    )?,
                    timeout_s: num("--timeout", &format!("{pfx}_TIMEOUT"), timeout_d, 1, 60)?
                        as u64,
                    verify_limit: num("--verify", &format!("{pfx}_VERIFY"), verify_d, 1, 2048)?,
                    topn: num("--top", &format!("{pfx}_TOPN"), topn_d, 1, 200)?,
                    no_asn: has("--no-asn"),
                    quiet: g.json,
                };
                sni_radar(root, &opts)
            }
            "sni-rank" => {
                let file = arg("--file").ok_or_else(|| werr("health sni-rank --file CSV (domain,raw,tls13,alpn,san,asn,same_country,cdn_penalty)"))?;
                let mut cands = Vec::new();
                for line in
                    crate::safe_open::read_capped_string(&file, crate::safe_open::CAP_CONFIG_BYTES)?
                        .lines()
                {
                    let f: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
                    if line.trim().is_empty() || f[0] == "domain" {
                        continue;
                    }
                    // DS81-5: malformed rows error instead of
                    // favourable defaults (empty alpn became "h2",
                    // bad cdn_penalty became 0, negative raw was
                    // accepted) that inflated a row to tier A.
                    if f.len() != 8 || f[0].is_empty() {
                        return Err(werr(format!("bad sni-rank row (want 8 fields): {line:?}")));
                    }
                    let raw_score: i64 = f[1]
                        .parse()
                        .map_err(|_| werr(format!("bad raw score in {line:?}")))?;
                    if raw_score < 0 {
                        return Err(werr(format!("negative raw score in {line:?}")));
                    }
                    if f[3].is_empty() {
                        return Err(werr(format!("empty alpn in {line:?}")));
                    }
                    let cdn_penalty: i64 = f[7]
                        .parse()
                        .map_err(|_| werr(format!("bad cdn_penalty in {line:?}")))?;
                    if cdn_penalty < 0 {
                        return Err(werr(format!("negative cdn_penalty in {line:?}")));
                    }
                    cands.push(health::SniCandidate {
                        domain: f[0].into(),
                        raw_score,
                        tls13: health::Check::parse(f[2]),
                        alpn: f[3].into(),
                        san: health::Check::parse(f[4]),
                        asn_match: matches!(f[5], "1" | "true"),
                        same_country: matches!(f[6], "1" | "true"),
                        cdn_penalty,
                    });
                }
                let ranked = health::rank_sni_candidates(cands);
                let mut notes: Vec<String> = ranked
                    .iter()
                    .map(|c| {
                        format!(
                            "{} score={} tier={}",
                            c.domain,
                            c.adjusted_score(),
                            c.tier().as_char()
                        )
                    })
                    .collect();
                notes.push(match health::select_sni(&ranked) {
                    Some(c) => format!("selected={}", c.domain),
                    None => "selected=none (no safe-fit A/B/C candidate)".into(),
                });
                Ok(notes)
            }
            "traffic" => {
                let period = arg("--period").unwrap_or_default();
                let (year, month): (i64, u32) = if health::valid_traffic_period(&period) {
                    (
                        period[..4].parse().unwrap_or(0),
                        period[5..].parse().unwrap_or(0),
                    )
                } else {
                    (
                        arg("--year").and_then(|v| v.parse().ok()).unwrap_or(0),
                        arg("--month").and_then(|v| v.parse().ok()).unwrap_or(0),
                    )
                };
                if year == 0 || month == 0 {
                    return Err(werr(
                        "health traffic --period YYYY-MM (--live | --vnstat FILE | --oneline LINE)",
                    ));
                }
                // N-09: --live is a global consumed by
                // extract_globals into g.live; it never appears
                // in args, so has("--live") was a dead branch.
                let t = if g.live {
                    vnstat_live_month(g, arg("--iface").as_deref(), year, month).map_err(werr)?
                } else if let Some(f) = arg("--vnstat") {
                    health::parse_vnstat_month(
                        &crate::safe_open::read_capped_string(
                            &f,
                            crate::safe_open::CAP_CONFIG_BYTES,
                        )?,
                        arg("--iface").as_deref(),
                        year,
                        month,
                    )
                    .map_err(|e| werr(e.to_string()))?
                } else if let Some(l) = arg("--oneline") {
                    health::parse_vnstat_oneline(&l, year, month)
                        .map_err(|e| werr(e.to_string()))?
                } else {
                    return Err(werr(
                        "health traffic needs --live, --vnstat FILE or --oneline LINE",
                    ));
                };
                let limit = match arg("--limit-gb") {
                    Some(v) => Some(
                        health::valid_traffic_limit_gb(&v).ok_or_else(|| werr("bad --limit-gb"))?,
                    ),
                    None => None,
                };
                let mode = health::LimitMode::parse(&arg("--mode").unwrap_or_default())
                    .ok_or_else(|| werr("bad --mode total|rx|tx"))?;
                let verdict = health::assess_quota(&t, mode, limit);
                Ok(vec![format!(
                    "traffic {year}-{month:02} rx={} tx={} total={} verdict={verdict:?} over={} warning={}",
                    t.rx_bytes, t.tx_bytes, t.total_bytes(), verdict.is_over(), verdict.at_warning_level()
                )])
            }
            "speed" => {
                if let Some(raw_c) = arg("--candidates") {
                    // label:samples;label:samples (samples comma
                    // ms, - = failed). Winner rule: most
                    // successes, then lowest median, >=2 successes.
                    let mut cands = Vec::new();
                    for part in raw_c.split(';').filter(|s| !s.trim().is_empty()) {
                        let (label, samples_raw) = part.split_once(':').ok_or_else(|| {
                            werr("health speed --candidates label:12,15,-;label2:..")
                        })?;
                        let samples: Vec<Option<f64>> = samples_raw
                            .split(',')
                            .filter(|s| !s.trim().is_empty())
                            .map(|s| health::parse_timing_ms(s.trim()))
                            .collect();
                        cands.push(health::SpeedCandidate {
                            label: label.trim().into(),
                            stats: health::speed_stats(&samples),
                        });
                    }
                    let mut notes: Vec<String> = cands
                        .iter()
                        .map(|c| {
                            format!(
                                "{} successes={}/{} median_ms={:?} success_rate_x100={:?}",
                                c.label,
                                c.stats.successes,
                                c.stats.attempts,
                                c.stats.median_ms,
                                c.stats.success_rate_x100()
                            )
                        })
                        .collect();
                    notes.push(match health::select_best_speed(&cands, 2) {
                        Some(c) => format!("selected={}", c.label),
                        None => "selected=none (no candidate with >=2 successes)".into(),
                    });
                    return Ok(notes);
                }
                let raw = arg("--samples").unwrap_or_default();
                let samples: Vec<Option<f64>> = raw
                    .split(',')
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| health::parse_timing_ms(s.trim()))
                    .collect();
                if samples.is_empty() && arg("--transfers").is_none() {
                    return Err(werr("health speed --samples 12.3,15,- (ms, - = failed) | --candidates label:samples;.. | --transfers bytes:secs,.."));
                }
                let st = health::speed_stats(&samples);
                let mut notes = vec![format!(
                    "speed attempts={} successes={} success_rate_x100={:?} median_ms={:?} mean_ms={:?} min_ms={:?} max_ms={:?}",
                    st.attempts,
                    st.successes,
                    st.success_rate_x100(),
                    st.median_ms,
                    st.mean_ms,
                    st.min_ms,
                    st.max_ms
                )];
                if let Some(raw_t) = arg("--transfers") {
                    // bytes:secs,bytes:secs -> median throughput.
                    let mut transfers: Vec<(u64, f64)> = Vec::new();
                    for part in raw_t.split(',').filter(|s| !s.trim().is_empty()) {
                        let (b, s) = part
                            .split_once(':')
                            .ok_or_else(|| werr("health speed --transfers bytes:secs,..."))?;
                        transfers.push((
                            b.trim().parse().map_err(|_| werr("bad transfer bytes"))?,
                            s.trim().parse().map_err(|_| werr("bad transfer secs"))?,
                        ));
                    }
                    notes.push(format!(
                        "median_throughput_mbps={:?}",
                        health::median_throughput_mbps(&transfers)
                    ));
                }
                if let (Some(b), Some(s)) = (arg("--bytes"), arg("--seconds")) {
                    let mbps = health::throughput_mbps(
                        b.parse().map_err(|_| werr("bad --bytes"))?,
                        s.parse().map_err(|_| werr("bad --seconds"))?,
                    );
                    notes.push(format!("throughput_mbps={mbps:?}"));
                }
                Ok(notes)
            }
            _ => Err(werr(
                "health diag|gate|probe-sni|sni-run|sni-rank|traffic|speed",
            )),
        },
        // ---------- ops ----------
        "ops" => {
            match sub {
                "clash" => {
                    let server = arg("--server").unwrap_or_default();
                    if server.is_empty() {
                        return Err(werr("ops clash --server HOST"));
                    }
                    let secrets = core::load_secrets(root);
                    let env = envfile::parse_env(
                        &crate::safe_open::read_capped_string(
                            root.join(schema::ENV_REL),
                            crate::safe_open::CAP_CONFIG_BYTES,
                        )
                        .unwrap_or_default(),
                    );
                    // b28-3: a present-but-invalid env port is
                    // a config error, never silently the
                    // default (wrong-endpoint export). Absent
                    // (empty) keeps the default; 0 is invalid.
                    let port_of = |k: &str, d: u16| -> std::io::Result<u16> {
                        let v = env.get(k);
                        if v.is_empty() {
                            return Ok(d);
                        }
                        v.parse::<u16>()
                            .ok()
                            .filter(|p| *p > 0)
                            .ok_or_else(|| {
                                werr(format!(
                                    "ops clash: {k}={v:?} is not a valid port (1-65535); refusing to export a node for the wrong port"
                                ))
                            })
                    };
                    let mut clash_notes: Vec<String> = Vec::new();
                    let sni_of = |keys: &[&str]| {
                        for k in keys {
                            let v = env.get(k);
                            if !v.is_empty() {
                                return v.to_string();
                            }
                        }
                        "www.microsoft.com".into()
                    };
                    // Deployed inbound tags are ground truth; MODE
                    // is the fallback only when no config is
                    // present (DS81-7: present-but-corrupt errors).
                    let xcfg = wcfg_strict_opt(root, xr)?;
                    let mut tags: Vec<String> = xcfg
                        .as_ref()
                        .and_then(|c| c.get("inbounds"))
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|ib| {
                                    ib.get("tag").and_then(|v| v.as_str()).map(String::from)
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    // sing-box inbounds count too (its hy2/ss legs
                    // have no xray config / hysteria yaml).
                    let scfg = wcfg_strict_opt(root, sb)?;
                    if let Some(scfg) = &scfg {
                        if let Some(a) = scfg.get("inbounds").and_then(|v| v.as_array()) {
                            tags.extend(
                                a.iter()
                                    .filter_map(|ib| {
                                        ib.get("tag").and_then(|v| v.as_str()).map(String::from)
                                    })
                                    .collect::<Vec<_>>(),
                            );
                        }
                    }
                    let mode = env.get("MODE").to_ascii_uppercase();
                    let want_vision = tags.iter().any(|t| t == "vless-in" || t == "vision")
                        || (tags.is_empty()
                            && matches!(mode.as_str(), "ALL" | "VISION" | "VLESS_SS" | ""));
                    let want_ss = tags.iter().any(|t| t == "ss-in" || t == "ss")
                        || (tags.is_empty() && matches!(mode.as_str(), "ALL" | "VLESS_SS" | "SS"));
                    let want_hy2 = tags.iter().any(|t| t == "hy2-in" || t == "hy2")
                        || root.join("etc/hysteria/config.yaml").is_file()
                        || (tags.is_empty() && matches!(mode.as_str(), "ALL" | "HY2"));
                    let want_xhttp =
                        tags.iter().any(|t| t == "xhttp") || (tags.is_empty() && mode == "XHTTP");
                    let mut nodes = Vec::new();
                    if want_vision
                        && !secrets.uuid.is_empty()
                        && !secrets.reality_public_key.is_empty()
                    {
                        nodes.push(ops::ClashNode::Vision {
                            name: "VLESS-Vision-Reality".into(),
                            server: server.clone(),
                            port: port_of("VLESS_PORT", 443)?,
                            uuid: secrets.uuid.clone(),
                            sni: sni_of(&["VISION_SNI", "VLESS_SNI"]),
                            public_key: secrets.reality_public_key.clone(),
                            short_id: secrets.reality_short_id.clone(),
                            mlkem: true,
                        });
                    }
                    if want_xhttp
                        && !secrets.uuid.is_empty()
                        && !secrets.reality_public_key.is_empty()
                    {
                        // Path/mode from the live inbound when present.
                        let (mut path, mut xmode) =
                            ("/xhttp".to_string(), "stream-one".to_string());
                        if let Some(ib) = xcfg
                            .as_ref()
                            .and_then(|c| c.get("inbounds"))
                            .and_then(|v| v.as_array())
                            .and_then(|a| {
                                a.iter().find(|ib| {
                                    ib.get("tag").and_then(|v| v.as_str()) == Some("xhttp")
                                })
                            })
                        {
                            if let Some(xs) = ib
                                .get("streamSettings")
                                .and_then(|v| v.get("xhttpSettings"))
                            {
                                if let Some(v) = xs.get("path").and_then(|v| v.as_str()) {
                                    path = v.into();
                                }
                                if let Some(v) = xs.get("mode").and_then(|v| v.as_str()) {
                                    if v != "auto" {
                                        xmode = v.into();
                                    }
                                }
                            }
                        }
                        nodes.push(ops::ClashNode::Xhttp {
                            name: "VLESS-XHTTP-Reality".into(),
                            server: server.clone(),
                            port: port_of("XHTTP_PORT", 2053)?,
                            uuid: secrets.uuid.clone(),
                            sni: sni_of(&["XHTTP_SNI", "VLESS_SNI"]),
                            public_key: secrets.reality_public_key.clone(),
                            short_id: secrets.reality_short_id.clone(),
                            mlkem: true,
                            path,
                            mode: xmode,
                        });
                    }
                    if want_ss && !secrets.password.is_empty() {
                        // Cipher follows the PSK length (Bash
                        // SS_PASS is base64-16 => aes-128-gcm).
                        let cipher = match core::base64_decode(&secrets.password).map(|b| b.len()) {
                            Some(16) => "2022-blake3-aes-128-gcm",
                            _ => "2022-blake3-aes-256-gcm",
                        };
                        nodes.push(ops::ClashNode::Ss {
                            name: "SS-2022".into(),
                            server: server.clone(),
                            port: port_of("SS_PORT", 8443)?,
                            cipher: cipher.into(),
                            password: secrets.password.clone(),
                        });
                    }
                    // Hy2 node when a Hy2 inbound/config is
                    // deployed (ground truth) and its own password
                    // is saved. Domain (ACME) -> sni; self-signed
                    // -> skip-cert-verify + fingerprint (sni None),
                    // plus salamander obfs when configured.
                    if want_hy2 && !secrets.hy2_password.is_empty() {
                        let hy2_domain = env.get("HY2_DOMAIN").to_string();
                        let (sni, fingerprint) = if !hy2_domain.is_empty() {
                            (Some(hy2_domain), None)
                        } else {
                            (
                                None,
                                cert::hy2_cert_pin_colon(&root.join(core::HY2_CERT_REL)),
                            )
                        };
                        // b28-1: no domain + no readable pin =
                        // omit the node (like TUIC below), never
                        // an unauthenticated skip-cert-verify
                        // export; render_clash_yaml would refuse
                        // the whole file, losing the other nodes.
                        if sni.is_none() && fingerprint.is_none() {
                            clash_notes.push(
                                "hy2 node omitted: HY2_DOMAIN empty and no readable certificate fingerprint pin"
                                    .into(),
                            );
                        } else {
                            nodes.push(ops::ClashNode::Hy2 {
                                name: "Hysteria2".into(),
                                server: server.clone(),
                                port: port_of("HY2_BASE_PORT", 443)?,
                                password: secrets.hy2_password.clone(),
                                sni,
                                fingerprint,
                                ports: None,
                                obfs_password: if secrets.hy2_obfs.is_empty() {
                                    None
                                } else {
                                    Some(secrets.hy2_obfs.clone())
                                },
                            });
                        }
                    }
                    // TUIC node (v206): from the live sing-box
                    // tuic inbound + its self-signed cert pin.
                    // No readable pin = no node (never export
                    // skip-cert-verify without the fingerprint).
                    if let Some(ib) = scfg
                        .as_ref()
                        .and_then(|c| c.get("inbounds"))
                        .and_then(|v| v.as_array())
                        .and_then(|a| {
                            a.iter()
                                .find(|ib| ib.get("type").and_then(|v| v.as_str()) == Some("tuic"))
                        })
                    {
                        let user = ib
                            .get("users")
                            .and_then(|v| v.as_array())
                            .and_then(|a| a.first());
                        let uuid = user
                            .and_then(|u| u.get("uuid"))
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_string();
                        let password = user
                            .and_then(|u| u.get("password"))
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_string();
                        let cert_rel = ib
                            .pointer("/tls/certificate_path")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .trim_start_matches('/')
                            .to_string();
                        // F4/v207: `..` in a live-config cert path
                        // must not escape root (fingerprint oracle).
                        let fingerprint = if cert_rel.is_empty()
                            || cert_rel
                                .split('/')
                                .any(|c| c.is_empty() || c == "." || c == "..")
                        {
                            None
                        } else {
                            cert::hy2_cert_pin_colon(&root.join(&cert_rel))
                        };
                        // b28-4: absent listen_port defaults
                        // 443; a present invalid/out-of-range/0
                        // value omits the node, never exports
                        // the wrong endpoint.
                        let tuic_port: Option<u16> = match ib.get("listen_port") {
                            None => Some(443),
                            Some(v) => v
                                .as_u64()
                                .filter(|p| (1..=65535).contains(p))
                                .map(|p| p as u16),
                        };
                        if tuic_port.is_none() {
                            clash_notes.push(
                                "tuic node omitted: listen_port present but not a valid port (1-65535)"
                                    .into(),
                            );
                        }
                        if let (Some(fingerprint), Some(tuic_port)) = (fingerprint, tuic_port) {
                            if !uuid.is_empty() && !password.is_empty() {
                                nodes.push(ops::ClashNode::Tuic {
                                    name: "TUIC".into(),
                                    server: server.clone(),
                                    port: tuic_port,
                                    uuid,
                                    password,
                                    sni: ib
                                        .pointer("/tls/server_name")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("www.microsoft.com")
                                        .to_string(),
                                    congestion_control: ib
                                        .get("congestion_control")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("bbr")
                                        .to_string(),
                                    fingerprint,
                                });
                            }
                        }
                    }
                    if nodes.is_empty() {
                        return Err(werr(
                            "ops clash: no nodes to export (no saved uuid/reality key or SS password); refusing to write an empty clash yaml",
                        ));
                    }
                    let yaml = ops::render_clash_yaml(&nodes, arg("--country").as_deref())
                        .map_err(werr)?;
                    let mut notes = wwrite(
                        root,
                        &[("etc/ddr/A-Box-clash.yaml".into(), yaml.into_bytes(), 0o600)],
                    )?;
                    notes.extend(clash_notes);
                    notes.push(format!(
                        "clash nodes={} (from saved secrets/.env only)",
                        nodes.len()
                    ));
                    Ok(notes)
                }
                "qr" => {
                    let text = match arg("--text") {
                        Some(t) => t,
                        None => {
                            let idx: usize = arg("--link-index")
                                .and_then(|v| v.parse().ok())
                                .unwrap_or(1);
                            crate::safe_open::read_capped_string(
                                root.join("etc/ddr/subscribe/uri-list.txt"),
                                crate::safe_open::CAP_CONFIG_BYTES,
                            )
                            .unwrap_or_default()
                            .lines()
                            .nth(idx.saturating_sub(1))
                            .map(|s| s.to_string())
                            .ok_or_else(|| werr("no subscription link at --link-index"))?
                        }
                    };
                    let m = ops::qr_encode(&text).map_err(werr)?;
                    // N-61: dark-terminal polarity by default,
                    // --qr-light keeps the old light polarity.
                    let art = if has_flag(args, "--qr-light") {
                        m.to_utf8_light()
                    } else {
                        m.to_utf8()
                    };
                    Ok(art.lines().map(String::from).collect())
                }
                "swap" => {
                    let action = args.get(1).map(|s| s.as_str()).unwrap_or("plan");
                    let (mem_kb, swap_kb) = wmeminfo(root);
                    // DS81-1: unreadable fstab aborts; only a
                    // missing fstab reads as empty.
                    let (fstab, fstab_safe) = read_fstab(root)?;
                    let swapfile = match std::fs::symlink_metadata(
                        root.join(ops::SWAPFILE_PATH.trim_start_matches('/')),
                    ) {
                        Err(_) => ops::SwapfileState::Absent,
                        Ok(m) if m.file_type().is_symlink() => ops::SwapfileState::Symlink,
                        Ok(m) if !m.is_file() => ops::SwapfileState::NotRegular,
                        Ok(m) => {
                            use std::os::unix::fs::MetadataExt;
                            ops::SwapfileState::Present {
                                uid: m.uid(),
                                gid: m.gid(),
                                mode: m.mode(),
                            }
                        }
                    };
                    let facts = ops::SwapFacts {
                        fstab_safe,
                        swapfile,
                        root_free_kib: wdisk(root).map(|(_, free)| free / 1024),
                        root_fs_type: arg("--fs").unwrap_or_else(|| "ext4".into()),
                        // meminfo unreadable (mem_kb=0) is unknown,
                        // not inactive: plan_swap refuses on Unknown
                        // instead of creating swap blind.
                        active: if swap_kb > 0 {
                            ops::ActiveState::Active
                        } else if mem_kb == 0 {
                            ops::ActiveState::Unknown
                        } else {
                            ops::ActiveState::Inactive
                        },
                        fstab_has_abox_block: fstab.contains("# A-Box swap BEGIN"),
                        fstab_has_swapfile_entry: fstab
                            .lines()
                            .any(|l| first_field_is(l, ops::SWAPFILE_PATH)),
                    };
                    let plan = ops::plan_swap(&facts);
                    // DS81-2: real proc/swaps + sysfs facts.
                    let zram_facts = collect_zram_facts(root, mem_kb);
                    let zram_active = !zram_facts.active_zram_devs.is_empty();
                    let zram = ops::plan_zram(&zram_facts);
                    // A recorded zram config must parse strictly;
                    // a corrupt one is reported, never ignored.
                    if let Ok(zc) = crate::safe_open::read_capped_string(
                        root.join("etc/ddr/zram.conf"),
                        crate::safe_open::CAP_CONFIG_BYTES,
                    ) {
                        ops::parse_zram_conf(&zc).map_err(werr)?;
                    }
                    let mut notes = vec![
                        format!(
                            "mem_kb={mem_kb} swap_kb={swap_kb} advice={:?}",
                            ops::swap_advice(mem_kb, swap_kb, zram_active)
                        ),
                        format!("swap plan={plan:?}"),
                        format!("zram plan={zram:?} zram_priority={}", ops::ZRAM_PRIORITY),
                    ];
                    if action == "apply" {
                        match &plan {
                            ops::SwapPlan::Create { .. }
                            | ops::SwapPlan::ActivateExisting { persist: true } => {
                                // Order matters: create+activate FIRST,
                                // persist fstab/marker only after the
                                // live steps succeed. Writing fstab
                                // first left a boot entry pointing at
                                // a swapfile that may never exist;
                                // offline must not pre-write it either.
                                if !live_allowed(g) {
                                    notes.push(
                                        "swap apply offline: would fallocate/chmod/mkswap/swapon /swapfile, then write fstab+marker; nothing persisted (needs --live + ABOX_RS_ALLOW_LIVE=1)"
                                            .into(),
                                    );
                                } else {
                                    let create = matches!(plan, ops::SwapPlan::Create { .. });
                                    if create {
                                        let size = format!("{}M", ops::SWAP_SIZE_MIB);
                                        wlive(
                                            g,
                                            exec,
                                            &["fallocate", "-l", &size, ops::SWAPFILE_PATH],
                                            "create swapfile",
                                            &mut notes,
                                        )?;
                                        wlive(
                                            g,
                                            exec,
                                            &["chmod", "600", ops::SWAPFILE_PATH],
                                            "chmod swapfile",
                                            &mut notes,
                                        )?;
                                        wlive(
                                            g,
                                            exec,
                                            &["mkswap", ops::SWAPFILE_PATH],
                                            "mkswap",
                                            &mut notes,
                                        )?;
                                    }
                                    wlive(
                                        g,
                                        exec,
                                        &["swapon", ops::SWAPFILE_PATH],
                                        "swapon",
                                        &mut notes,
                                    )?;
                                    let mut new_fstab = fstab.clone();
                                    if !facts.fstab_has_abox_block {
                                        if !new_fstab.is_empty() && !new_fstab.ends_with('\n') {
                                            new_fstab.push('\n');
                                        }
                                        new_fstab.push_str(ops::SWAP_FSTAB_BLOCK);
                                    }
                                    notes.extend(wwrite(
                                        root,
                                        &[
                                            ("etc/fstab".into(), new_fstab.into_bytes(), 0o644),
                                            (
                                                // Bash ownership marker.
                                                "etc/ddr/.swapfile.managed".into(),
                                                b"A-Box managed swap v1\n".to_vec(),
                                                0o600,
                                            ),
                                        ],
                                    )?);
                                    notes.push(
                                        "swap active; fstab+marker persisted after swapon".into(),
                                    );
                                }
                            }
                            other => notes.push(format!("swap apply: nothing to do ({other:?})")),
                        }
                    } else if action == "remove" {
                        // D3: managed swap had no removal path --
                        // operators hand-deleted the file and left
                        // the fstab block behind (live v199 leg).
                        // Only the marked A-Box swapfile is ever
                        // touched; a foreign /swapfile refuses.
                        let marker = root.join("etc/ddr/.swapfile.managed");
                        if !marker.is_file() {
                            return Err(werr(
                                "swap remove refused: /swapfile is not A-Box managed (no etc/ddr/.swapfile.managed marker); foreign swap is never deleted",
                            ));
                        }
                        match swapfile {
                            ops::SwapfileState::Symlink => {
                                return Err(werr("swap remove refused: /swapfile is a symlink"));
                            }
                            ops::SwapfileState::NotRegular => {
                                return Err(werr(
                                    "swap remove refused: /swapfile is not a regular file",
                                ));
                            }
                            _ => {}
                        }
                        // b29-1: exact marker structure validated
                        // before swapoff/unlink; malformed fstab
                        // refuses with nothing changed.
                        let stripped_fstab = strip_abox_swap_block(&fstab)?;
                        if !live_allowed(g) {
                            notes.push(
                                "swap remove offline: would swapoff /swapfile (if active), delete it, strip the fstab A-Box swap block and the managed marker; nothing changed (needs --live + ABOX_RS_ALLOW_LIVE=1)"
                                    .into(),
                            );
                        } else {
                            // Unreadable proc/swaps must not read
                            // as "inactive" before deleting the file.
                            let swaps = match crate::safe_open::read_capped_string(
                                root.join("proc/swaps"),
                                crate::safe_open::CAP_CONFIG_BYTES,
                            ) {
                                Ok(t) => t,
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                                Err(e) => {
                                    return Err(werr(format!(
                                        "swap remove refused: cannot read proc/swaps ({e})"
                                    )))
                                }
                            };
                            if swaps.lines().any(|l| first_field_is(l, ops::SWAPFILE_PATH)) {
                                wlive(
                                    g,
                                    exec,
                                    &["swapoff", ops::SWAPFILE_PATH],
                                    "swapoff",
                                    &mut notes,
                                )?;
                            } else {
                                notes.push("swapoff skipped: /swapfile not active".into());
                            }
                            // b29-2: strip fstab BEFORE unlinking
                            // the swapfile. If the fstab write
                            // fails, the entry still points at an
                            // existing file (retry re-runs swapoff
                            // check); if the unlink then fails, the
                            // marker remains and a retry sees no
                            // block/entry and finishes the removal.
                            if let Some(new_fstab) = stripped_fstab {
                                notes.extend(wwrite(
                                    root,
                                    &[("etc/fstab".into(), new_fstab.into_bytes(), 0o644)],
                                )?);
                                notes.push("stripped fstab A-Box swap block".into());
                            }
                            let sf = root.join(ops::SWAPFILE_PATH.trim_start_matches('/'));
                            if sf.exists() {
                                std::fs::remove_file(&sf)?;
                                notes.push("removed /swapfile".into());
                            }
                            std::fs::remove_file(&marker)?;
                            notes.push("removed etc/ddr/.swapfile.managed marker".into());
                        }
                    } else if !matches!(action, "plan" | "status") {
                        return Err(werr("ops swap plan|apply|remove"));
                    }
                    Ok(notes)
                }
                "audit" => {
                    // E2: collect real facts; unknowns stay
                    // unknown (Info findings), never empty
                    // collections that silently pass a check.
                    let facts = ops::AuditFacts {
                        sshd: waudit_sshd(root),
                        fail2ban_jails: waudit_fail2ban(root),
                        listening_ports: waudit_listening_ports(root),
                        disk_used_pct: wdisk(root)
                            .and_then(|(t, f)| ((t - f) * 100).checked_div(t))
                            .map(|v| v as u32),
                        reboot_required: root.join("var/run/reboot-required").exists(),
                        cores: waudit_cores(root),
                        certs: wcert_inventory(root),
                    };
                    let findings = ops::audit_evaluate(&facts);
                    let (c, w, i) = ops::audit_summary(&findings);
                    let mut notes: Vec<String> = findings
                        .iter()
                        .map(|f| format!("[{:?}] {} {}", f.severity, f.code, f.detail))
                        .collect();
                    notes.push(format!(
                        "audit critical={c} warn={w} info={i} checklist={} checks (read-only)",
                        ops::audit_checklist().len()
                    ));
                    Ok(notes)
                }
                "cron" => {
                    let action = args.get(1).map(|s| s.as_str()).unwrap_or("plan");
                    // ds82: a typo'd action must error, not
                    // silently fall through to plan success.
                    if !matches!(action, "plan" | "apply") {
                        return Err(werr("ops cron plan|apply"));
                    }
                    let facts = ops::CronFacts {
                        owns_xray: root.join(xr).is_file(),
                        cn_block_enabled: schema::policy_enabled(&schema::load_policy(root)),
                        traffic_monitor_enabled: arg("--traffic")
                            .map(|v| v == "on")
                            .unwrap_or(false),
                        multi_user_enabled: root.join("etc/ddr/users.d").is_dir()
                            || std::fs::read_dir(root.join("etc/ddr"))
                                .map(|mut d| {
                                    d.any(|e| {
                                        e.map(|x| {
                                            x.file_name().to_string_lossy().starts_with("users-")
                                        })
                                        .unwrap_or(false)
                                    })
                                })
                                .unwrap_or(false),
                    };
                    let plan = ops::plan_cron_blocks(&facts);
                    let mut notes: Vec<String> = plan.iter().map(|a| format!("{a:?}")).collect();
                    notes.extend(ops::guard_schedule().iter().map(|t| {
                        format!(
                            "guard {} period={}s dedupe_ttl={}s {}",
                            t.id, t.period_secs, t.dedupe_ttl_secs, t.description
                        )
                    }));
                    if action == "apply" {
                        // cron.d format needs a USER column between
                        // schedule and command; render via ops (the
                        // hand-rolled field check here dropped the
                        // `root` column on `*/5` step lines).
                        let install: Vec<ops::CronBlock> = plan
                            .iter()
                            .filter_map(|a| match a {
                                ops::CronAction::Install(b) => Some(*b),
                                ops::CronAction::Remove(_) => None,
                            })
                            .collect();
                        notes.push(
                            "cron blocks point at the Rust guard runner (/usr/local/bin/abox-rs guard ...), not legacy Bash".into(),
                        );
                        if !root.join("usr/local/bin/abox-rs").is_file() {
                            notes.push(
                                "warning: usr/local/bin/abox-rs not present under root; install the binary there or cron cannot run".into(),
                            );
                        }
                        if live_allowed(g) {
                            // ds82: merge the user crontab FIRST
                            // and never pre-write etc/cron.d/abox
                            // in live mode. The old order wrote
                            // cron.d unconditionally, so a merge/
                            // verify failure left cron.d live, and
                            // a verify/removal failure after
                            // `crontab -` succeeded left BOTH
                            // sources running every task twice.
                            // Now a failed merge changes nothing,
                            // and cron.d is removed only after the
                            // merged crontab verifies; if that
                            // removal fails the original crontab
                            // is restored before erroring.
                            let _lock = cron_lock(root)?;
                            let original = cron_live_merge(&mut *exec, &install)?;
                            let cron_d = root.join("etc/cron.d/abox");
                            if cron_d.is_file() && !cron_d.is_symlink() {
                                if let Err(e) = std::fs::remove_file(&cron_d) {
                                    let restored =
                                        exec.run_stdin(&["crontab", "-"], original.as_bytes());
                                    return Err(werr(format!(
                                        "live: crontab merged but removing etc/cron.d/abox failed ({e}); original crontab {} to avoid double-running tasks",
                                        if restored.is_ok() {
                                            "restored"
                                        } else {
                                            "RESTORE FAILED -- remove etc/cron.d/abox or restore `crontab -l` by hand"
                                        }
                                    )));
                                }
                                notes.push("live: removed etc/cron.d/abox (user crontab is the single source)".into());
                            }
                            notes.push("live: crontab merged+verified (foreign lines kept, legacy Bash lines stripped)".into());
                        } else {
                            // Offline/sandbox: cron.d is the
                            // single schedule source.
                            let text = ops::render_cron_d_text(&install, "/etc/ddr");
                            notes.extend(wwrite(
                                root,
                                &[("etc/cron.d/abox".into(), text.into_bytes(), 0o644)],
                            )?);
                            notes.push(
                                "live skipped (crontab merge): needs --live + ABOX_RS_ALLOW_LIVE=1"
                                    .into(),
                            );
                        }
                    }
                    Ok(notes)
                }
                "notify" => {
                    // Bash .notify.json is the config truth; args
                    // override for a one-off test message. Secrets
                    // are never echoed.
                    let saved: Value = crate::safe_open::read_capped_string(
                        root.join("etc/ddr/.notify.json"),
                        crate::safe_open::CAP_CONFIG_BYTES,
                    )
                    .ok()
                    .and_then(|t| serde_json::from_str(&t).ok())
                    .unwrap_or_else(|| json!({}));
                    let pick = |flag: &str, saved_v: &str| {
                        arg(flag).unwrap_or_else(|| saved_v.to_string())
                    };
                    let cfg = ops::NotifyConfig {
                        telegram_token: pick(
                            "--telegram-token",
                            saved
                                .pointer("/telegram/bot_token")
                                .and_then(|v| v.as_str())
                                .unwrap_or(""),
                        ),
                        telegram_chat_id: pick(
                            "--telegram-chat-id",
                            saved
                                .pointer("/telegram/chat_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or(""),
                        ),
                        ntfy_url: pick(
                            "--ntfy-url",
                            saved.get("ntfy_url").and_then(|v| v.as_str()).unwrap_or(""),
                        ),
                        webhook_url: pick(
                            "--webhook-url",
                            saved
                                .get("webhook_url")
                                .and_then(|v| v.as_str())
                                .unwrap_or(""),
                        ),
                        email: pick(
                            "--email",
                            saved.get("email").and_then(|v| v.as_str()).unwrap_or(""),
                        ),
                    };
                    let (msgs, skipped) = ops::build_notify_messages(
                        &cfg,
                        &arg("--host").unwrap_or_default(),
                        &arg("--title").unwrap_or_else(|| "test".into()),
                        &arg("--body").unwrap_or_else(|| "A-Box notify test".into()),
                    );
                    if !cfg.configured() {
                        return Err(werr(
                            "notify: no channel configured (etc/ddr/.notify.json empty); nothing sent",
                        ));
                    }
                    if msgs.is_empty() {
                        return Err(werr(format!(
                            "notify: configured channels invalid, all skipped {skipped:?}; nothing sent"
                        )));
                    }
                    if !live_allowed(g) {
                        return Err(werr(format!(
                            "notify: {} channel(s) ready {:?} but NOT sent offline (needs --live + ABOX_RS_ALLOW_LIVE=1)",
                            msgs.len(),
                            msgs.iter().map(|m| m.channel()).collect::<Vec<_>>()
                        )));
                    }
                    // Live send: argv is fixed flags only; the
                    // secret URL/token and the payload ride the
                    // escaped --config stdin (ops::notify_curl_plan,
                    // N-01/H-20), so ps shows neither and a payload
                    // newline cannot inject curl directives.
                    let mut notes = Vec::new();
                    let mut failures: Vec<String> = Vec::new();
                    for m in &msgs {
                        if matches!(m, ops::NotifyMessage::Email { .. }) {
                            failures.push("email: no send backend (SMTP not configured)".into());
                            continue;
                        }
                        let (argv, config) = match ops::notify_curl_plan(m, 15) {
                            Ok(v) => v,
                            Err(e) => {
                                failures.push(format!("{}: {e}", m.channel()));
                                continue;
                            }
                        };
                        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
                        match exec.run_stdin(&refs, config.as_bytes()) {
                            Ok(_) => notes.push(format!("notify sent via {}", m.channel())),
                            Err(e) => failures.push(format!("{}: {e}", m.channel())),
                        }
                    }
                    if !skipped.is_empty() {
                        notes.push(format!("notify skipped invalid channels {skipped:?}"));
                    }
                    if failures.is_empty() {
                        Ok(notes)
                    } else {
                        Err(werr(format!(
                            "notify partial failure: {}; sent: {}",
                            failures.join("; "),
                            notes.join("; ")
                        )))
                    }
                }
                _ => Err(werr("ops clash|qr|swap|audit|cron|notify")),
            }
        }
        "wallos" => match sub {
            "status" | "" => {
                // Bash wallos_status: not installed prints the
                // state and returns 0; only unknown/corrupt state
                // is an error.
                let text = match crate::safe_open::read_capped_string(
                    root.join("opt/wallos").join(wallos_acme::WALLOS_STATE_FILE),
                    crate::safe_open::CAP_CONFIG_BYTES,
                ) {
                    Ok(t) => t,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(vec![
                            "wallos not installed (no opt/wallos/.abox-state)".into()
                        ]);
                    }
                    // Non-root status (leg4): the state file is
                    // 0600 root-owned, so an unprivileged status
                    // degrades to a read-only report instead of
                    // failing the whole command (rc 4).
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        return Ok(vec![format!(
                            "wallos installed (state unreadable without root: {e}); \
                             data dir {}; run as root for details",
                            wallos_dir_for_root(root)
                        )]);
                    }
                    Err(e) => return Err(werr(e.to_string())),
                };
                let spec =
                    wallos_acme::wallos_spec_from_state(&wallos_acme::wallos_parse_state(&text))
                        .map_err(|e| werr(e.to_string()))?;
                let mut lines = vec![format!(
                    "wallos image={} port={} tz={} bind={} mode={:?} version={:?} dir={}",
                    spec.image,
                    spec.port,
                    spec.tz,
                    spec.bind,
                    spec.mode,
                    spec.version,
                    wallos_dir_for_root(root)
                )];
                if let Ok(prev) = crate::safe_open::read_capped_string(
                    root.join(WALLOS_PREV_STATE),
                    crate::safe_open::CAP_CONFIG_BYTES,
                ) {
                    if let Ok(ps) =
                        wallos_acme::wallos_spec_from_state(&wallos_acme::wallos_parse_state(&prev))
                    {
                        lines.push(format!(
                            "wallos previous generation: image={} port={} version={:?} (wallos rollback restores it)",
                            ps.image, ps.port, ps.version
                        ));
                    }
                }
                Ok(lines)
            }
            "install" => {
                let mut spec = wallos_acme::WallosSpec {
                    dir: wallos_dir_for_root(root),
                    ..Default::default()
                };
                if let Some(v) = arg("--image") {
                    // A non-pinned image must not inherit the
                    // pinned release's version claim; an explicit
                    // --version below may still set one.
                    if v != wallos_acme::WALLOS_PINNED_IMAGE {
                        spec.version = None;
                    }
                    spec.image = v;
                }
                spec.port = wport(arg("--port"), spec.port)?;
                if let Some(v) = arg("--tz") {
                    spec.tz = v;
                }
                if let Some(v) = arg("--bind") {
                    spec.bind = v;
                }
                spec.bind6 = arg("--bind6");
                if let Some(v) = arg("--mode") {
                    spec.mode = Some(
                        wallos_acme::WallosMode::parse(&v)
                            .ok_or_else(|| werr("bad --mode local|http|https|cftunnel"))?,
                    );
                }
                spec.pubport = match arg("--pubport") {
                    Some(v) => Some(wport(Some(v), 0)?),
                    None => None,
                };
                spec.cfhost = arg("--cfhost");
                if let Some(v) = arg("--version") {
                    spec.version = Some(v);
                }
                spec.validate().map_err(|e| werr(e.to_string()))?;
                // Downgrade guard: installing an older version
                // over a newer recorded one needs an explicit
                // --allow-downgrade (rollback is the other path
                // and is not gated). Unparseable versions do not
                // gate (wallos_version_is_older -> None).
                if !has("--allow-downgrade") {
                    if let Ok(cur_text) = crate::safe_open::read_capped_string(
                        root.join("opt/wallos").join(wallos_acme::WALLOS_STATE_FILE),
                        crate::safe_open::CAP_CONFIG_BYTES,
                    ) {
                        let cur_v = wallos_acme::wallos_parse_state(&cur_text)
                            .get("VERSION")
                            .cloned()
                            .unwrap_or_default();
                        if !cur_v.is_empty() {
                            // F7/v207: effective version comes from
                            // the image tag when it carries one (a
                            // claimed --version cannot fake it), and
                            // an unknown-version image over an
                            // existing install needs the explicit
                            // downgrade flag.
                            let tag_v = spec
                                .image
                                .strip_prefix("bellamy/wallos:")
                                .filter(|t| wallos_acme::wallos_version_is_older(t, t).is_some())
                                .map(|t| t.to_string());
                            let effective = tag_v.as_deref().or(spec.version.as_deref());
                            match effective {
                                Some(new_v)
                                    if wallos_acme::wallos_version_is_older(new_v, &cur_v)
                                        == Some(true) =>
                                {
                                    return Err(werr(format!(
                                        "wallos install: {new_v} is older than installed {cur_v}; pass --allow-downgrade or use wallos rollback"
                                    )));
                                }
                                Some(new_v)
                                    if wallos_acme::wallos_version_is_older(new_v, &cur_v)
                                        .is_none() =>
                                {
                                    return Err(werr(format!(
                                        "wallos install: cannot compare version {new_v} with installed {cur_v}; pass --allow-downgrade to overwrite"
                                    )));
                                }
                                None => {
                                    return Err(werr(format!(
                                        "wallos install: image {} has no known version and {cur_v} is installed; pass --allow-downgrade to overwrite",
                                        spec.image
                                    )));
                                }
                                _ => {}
                            }
                        }
                    }
                }
                // H-15: data dirs created 0755 exact with ancestor
                // symlink refusal; an existing dir (container-owned
                // modes) is left untouched.
                for leaf in ["db", "logos"] {
                    crate::safe_open::ensure_dir_mode(
                        root,
                        &format!("opt/wallos/{leaf}"),
                        &crate::safe_open::EnsureDir {
                            mode: 0o755,
                            chmod_existing: false,
                            chown_root: false,
                        },
                    )?;
                }
                let state_text =
                    wallos_acme::wallos_state_text(&spec).map_err(|e| werr(e.to_string()))?;
                // Prior state/compose bytes, restored if the
                // container start fails after the write. b29-4:
                // only NotFound means absent; any other read
                // error aborts before docker rm, because the
                // failure path would otherwise delete an existing
                // unreadable/symlinked/oversized file as "None".
                let read_prior = |rel: std::path::PathBuf,
                                  cap: u64,
                                  what: &str|
                 -> std::io::Result<Option<Vec<u8>>> {
                    match crate::safe_open::read_capped_nofollow(&rel, cap) {
                        Ok(b) => Ok(Some(b)),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                        Err(e) => Err(werr(format!(
                            "wallos install: prior {what} unreadable ({e}); refusing to overwrite it"
                        ))),
                    }
                };
                let prior_state = read_prior(
                    root.join("opt/wallos").join(wallos_acme::WALLOS_STATE_FILE),
                    crate::safe_open::CAP_CONFIG_BYTES,
                    "state",
                )?;
                let prior_compose = read_prior(
                    root.join("opt/wallos/docker-compose.yml"),
                    crate::safe_open::CAP_LARGE_BYTES,
                    "compose",
                )?;
                // Save the outgoing generation (state/compose +
                // db/logos snapshot) before overwriting, so
                // `wallos rollback` has a real target. ds82:
                // snapshot BEFORE `docker rm` -- the old order
                // removed the running container first, so a
                // snapshot failure (disk/permission/symlink in
                // data) aborted with the service already down
                // and nothing restarted it.
                // b29-3: stage only; commit as .prev after the
                // new container starts, so a failed install does
                // not destroy the pre-existing rollback target.
                let staged_prev = wallos_stage_prev(root, &state_text)?;
                // N-14: remove the same-name container BEFORE
                // docker run (reinstall used to conflict), and
                // before any state write so a docker failure
                // cannot fork state from the running container.
                // Absent container (first install) is not an
                // error; a real docker failure surfaces at run.
                let mut notes = Vec::new();
                if let Err(e) = wlive(
                    g,
                    exec,
                    &["docker", "rm", "-f", wallos_acme::WALLOS_CONTAINER],
                    "docker rm wallos",
                    &mut notes,
                ) {
                    notes.push(format!(
                        "docker rm wallos: {e} (no existing container? continuing to docker run)"
                    ));
                }
                let write_res = (|| -> std::io::Result<Vec<String>> {
                    wwrite(
                        root,
                        &[
                            (
                                "opt/wallos/.abox-state".into(),
                                state_text.into_bytes(),
                                0o600,
                            ),
                            (
                                "opt/wallos/docker-compose.yml".into(),
                                wallos_acme::wallos_compose_yaml(&spec)
                                    .map_err(|e| werr(e.to_string()))?
                                    .into_bytes(),
                                0o600,
                            ),
                        ],
                    )
                })();
                match write_res {
                    Ok(n) => notes.extend(n),
                    Err(e) => {
                        // Container already removed, state write
                        // failed: put the prior container back.
                        // Staged snapshot discarded; .prev intact.
                        let discard = match wallos_discard_staged(staged_prev) {
                            Ok(()) => String::new(),
                            Err(de) => format!("; staged snapshot cleanup also failed ({de})"),
                        };
                        let outcome = wallos_restart_prior(g, exec, root, prior_state.as_deref());
                        return Err(werr(format!(
                            "wallos install: state/compose write failed ({e}); {outcome}{discard}"
                        )));
                    }
                }

                let argv = wallos_run_argv(&spec);
                let argv_ref: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
                if let Err(e) = wlive(g, exec, &argv_ref, "docker run wallos", &mut notes) {
                    // State must not claim a version whose
                    // container never started: restore the
                    // prior generation's state/compose.
                    let mut problems: Vec<String> = Vec::new();
                    for (rel, bytes) in [
                        ("opt/wallos/.abox-state", &prior_state),
                        ("opt/wallos/docker-compose.yml", &prior_compose),
                    ] {
                        let r = match bytes {
                            Some(b) => tx::atomic_write(&root.join(rel), b, 0o600),
                            None => match std::fs::remove_file(root.join(rel)) {
                                Ok(()) => Ok(()),
                                Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => Ok(()),
                                Err(e2) => Err(e2),
                            },
                        };
                        if let Err(re) = r {
                            problems.push(format!("restore {rel} failed ({re})"));
                        }
                    }
                    if let Err(de) = wallos_discard_staged(staged_prev) {
                        problems.push(format!("staged snapshot cleanup failed ({de})"));
                    }
                    let outcome = wallos_restart_prior(g, exec, root, prior_state.as_deref());
                    return Err(werr(format!(
                        "wallos install: docker run failed ({e}); prior state/compose {}; {outcome} -- fix docker and re-run install",
                        if problems.is_empty() {
                            "restored".to_string()
                        } else {
                            format!("PARTIALLY restored: {}", problems.join("; "))
                        }
                    )));
                }
                // New container started: now commit the staged
                // outgoing generation as the rollback target. A
                // commit failure does not fail the install (the
                // container is running); the older .prev remains
                // the rollback target and the note says so.
                if let Some(staged) = staged_prev {
                    match wallos_commit_prev(root, staged) {
                        Ok(()) => notes.push(
                            "previous wallos generation saved (.abox-state.prev + .prev-data); `wallos rollback` restores it"
                                .into(),
                        ),
                        Err(e) => notes.push(format!(
                            "wallos install: previous-generation snapshot commit failed ({e}); rollback target remains the older .prev generation"
                        )),
                    }
                }
                Ok(notes)
            }
            "rollback" => {
                // Swap current <-> previous generation (state,
                // compose, db/logos data), then recreate the
                // container from the restored spec. Reversible:
                // rolling back again returns to this generation.
                let prev_state = match crate::safe_open::read_capped_string_nofollow(
                    root.join(WALLOS_PREV_STATE),
                    crate::safe_open::CAP_CONFIG_BYTES,
                ) {
                    Ok(t) => t,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err(werr("wallos rollback: no previous generation saved (.abox-state.prev absent; install a different version first)"))
                    }
                    Err(e) => {
                        return Err(werr(format!(
                            "wallos rollback: previous state unreadable ({e}); nothing changed"
                        )))
                    }
                };
                let mut prev_spec = wallos_acme::wallos_spec_from_state(
                    &wallos_acme::wallos_parse_state(&prev_state),
                )
                .map_err(|e| werr(format!("wallos rollback: previous state invalid: {e}")))?;
                prev_spec.dir = wallos_dir_for_root(root);
                // b29-5: only NotFound means "no current
                // generation". Any other read error aborts before
                // the data swap; treating it as absent deleted
                // .prev state/compose and, on compensation, the
                // current state itself.
                let read_opt = |rel: std::path::PathBuf,
                                cap: u64,
                                what: &str|
                 -> std::io::Result<Option<Vec<u8>>> {
                    match crate::safe_open::read_capped_nofollow(&rel, cap) {
                        Ok(b) => Ok(Some(b)),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                        Err(e) => Err(werr(format!(
                            "wallos rollback: {what} unreadable ({e}); nothing changed"
                        ))),
                    }
                };
                let cur_state = match crate::safe_open::read_capped_string_nofollow(
                    root.join("opt/wallos").join(wallos_acme::WALLOS_STATE_FILE),
                    crate::safe_open::CAP_CONFIG_BYTES,
                ) {
                    Ok(t) => Some(t),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => {
                        return Err(werr(format!(
                            "wallos rollback: current state unreadable ({e}); nothing changed"
                        )))
                    }
                };
                let cur_compose = read_opt(
                    root.join("opt/wallos/docker-compose.yml"),
                    crate::safe_open::CAP_LARGE_BYTES,
                    "current compose",
                )?;
                let raw_prev_compose = read_opt(
                    root.join(WALLOS_PREV_COMPOSE),
                    crate::safe_open::CAP_LARGE_BYTES,
                    "previous compose",
                )?;
                // Regenerate from the root-corrected spec: a
                // stored compose from a sandbox install may carry
                // the host /opt/wallos volume (leg4 leak).
                // b29-6: if regeneration fails, fall back only to
                // a successfully read, non-empty stored compose;
                // both failing aborts instead of writing an empty
                // docker-compose.yml and reporting success.
                let prev_compose = match wallos_acme::wallos_compose_yaml(&prev_spec) {
                    Ok(t) if !t.trim().is_empty() => t.into_bytes(),
                    Ok(_) => match &raw_prev_compose {
                        Some(b) if !b.is_empty() => b.clone(),
                        _ => {
                            return Err(werr(
                                "wallos rollback: regenerated compose is empty and no stored previous compose exists; nothing changed",
                            ))
                        }
                    },
                    Err(e) => match &raw_prev_compose {
                        Some(b) if !b.is_empty() => b.clone(),
                        _ => {
                            return Err(werr(format!(
                                "wallos rollback: cannot render previous compose ({e}) and no stored previous compose exists; nothing changed"
                            )))
                        }
                    },
                };
                let has_prev_data = root.join(WALLOS_PREV_DATA).is_dir();
                // ds82: the swap sequence is compensated. The
                // old code chained db swap, logos swap, state
                // write, docker rm/run with `?` and no rollback,
                // so any mid-sequence failure left data, state
                // and container on different generations. Now:
                // a logos failure swaps db back; a state-write
                // or docker failure swaps data back, restores
                // both state/compose slots byte-for-byte, and
                // restarts the pre-rollback container.
                let swap_both = |root: &std::path::Path| -> std::io::Result<()> {
                    wallos_swap_data_leaf(root, "db")?;
                    if let Err(e) = wallos_swap_data_leaf(root, "logos") {
                        let _ = wallos_swap_data_leaf(root, "db");
                        return Err(e);
                    }
                    Ok(())
                };
                if has_prev_data {
                    swap_both(root)?;
                }
                let had_cur = cur_state.is_some();
                let mut files: Vec<(String, Vec<u8>, u32)> = vec![
                    (
                        "opt/wallos/.abox-state".into(),
                        prev_state.clone().into_bytes(),
                        0o600,
                    ),
                    (
                        "opt/wallos/docker-compose.yml".into(),
                        prev_compose.clone(),
                        0o600,
                    ),
                ];
                if let Some(cur) = &cur_state {
                    files.push((WALLOS_PREV_STATE.into(), cur.clone().into_bytes(), 0o600));
                    if let Some(cc) = &cur_compose {
                        files.push((WALLOS_PREV_COMPOSE.into(), cc.clone(), 0o600));
                    }
                }
                let attempt = (|| -> std::io::Result<Vec<String>> {
                    let mut notes = wwrite(root, &files)?;
                    if !had_cur {
                        // Nothing was current: the previous slot
                        // is consumed by this restore.
                        let _ = std::fs::remove_file(root.join(WALLOS_PREV_STATE));
                        let _ = std::fs::remove_file(root.join(WALLOS_PREV_COMPOSE));
                    } else if cur_compose.is_none() {
                        // Current generation has no compose: the
                        // .prev slot must not keep the older
                        // generation's compose beside its state.
                        // Compensation restores raw_prev_compose.
                        let _ = std::fs::remove_file(root.join(WALLOS_PREV_COMPOSE));
                    }
                    notes.push(format!(
                        "wallos rolled back to image={} port={} version={:?}; data {}",
                        prev_spec.image,
                        prev_spec.port,
                        prev_spec.version,
                        if has_prev_data {
                            "restored from previous-generation snapshot (current data kept in .prev-data; rollback again reverses)"
                        } else {
                            "untouched (no data snapshot saved)"
                        }
                    ));
                    // Tolerate rm failure (absent container):
                    // the run surfaces a real docker failure,
                    // and compensation below handles it. The
                    // old `?` aborted a completed swap when the
                    // container was simply absent.
                    if let Err(e) = wlive(
                        g,
                        exec,
                        &["docker", "rm", "-f", wallos_acme::WALLOS_CONTAINER],
                        "docker rm wallos",
                        &mut notes,
                    ) {
                        notes.push(format!(
                            "docker rm wallos: {e} (no existing container? continuing to docker run)"
                        ));
                    }
                    let argv = wallos_run_argv(&prev_spec);
                    let argv_ref: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
                    wlive(
                        g,
                        exec,
                        &argv_ref,
                        "docker run wallos (rollback)",
                        &mut notes,
                    )?;
                    Ok(notes)
                })();
                match attempt {
                    Ok(notes) => Ok(notes),
                    Err(e) => {
                        let mut problems: Vec<String> = Vec::new();
                        if has_prev_data {
                            if let Err(se) = swap_both(root) {
                                problems.push(format!("data swap-back failed ({se})"));
                            }
                        }
                        let restore = |rel: &str, bytes: Option<&[u8]>| match bytes {
                            Some(b) => tx::atomic_write(&root.join(rel), b, 0o600),
                            None => match std::fs::remove_file(root.join(rel)) {
                                Ok(()) => Ok(()),
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                                Err(e) => Err(e),
                            },
                        };
                        for (rel, bytes) in [
                            (
                                "opt/wallos/.abox-state",
                                cur_state.as_deref().map(|s| s.as_bytes()),
                            ),
                            ("opt/wallos/docker-compose.yml", cur_compose.as_deref()),
                            (WALLOS_PREV_STATE, Some(prev_state.as_bytes())),
                            (WALLOS_PREV_COMPOSE, raw_prev_compose.as_deref()),
                        ] {
                            if let Err(re) = restore(rel, bytes) {
                                problems.push(format!("restore {rel} failed ({re})"));
                            }
                        }
                        let outcome = wallos_restart_prior(
                            g,
                            exec,
                            root,
                            cur_state.as_deref().map(|s| s.as_bytes()),
                        );
                        Err(werr(format!(
                            "wallos rollback failed ({e}); pre-rollback generation {} ; {outcome}",
                            if problems.is_empty() {
                                "restored (data + state/compose)".to_string()
                            } else {
                                format!(
                                    "PARTIALLY restored: {} -- inspect opt/wallos by hand",
                                    problems.join("; ")
                                )
                            }
                        )))
                    }
                }
            }
            "remove" => {
                let mut notes = Vec::new();
                wlive(
                    g,
                    exec,
                    &["docker", "rm", "-f", wallos_acme::WALLOS_CONTAINER],
                    "docker rm wallos",
                    &mut notes,
                )?;
                wdelete(
                    root,
                    &["opt/wallos/.abox-state", "opt/wallos/docker-compose.yml"],
                )?;
                notes.push("wallos state/compose removed; db/logos data kept".into());
                Ok(notes)
            }
            "backup" => {
                // Real Wallos backup: state + compose + db/logos
                // trees (symlink/special-file refusing copy with
                // the wallos caps), plus a member manifest the
                // backup-verify leg can check. Not the A-Box
                // config backup pointed at opt/wallos (that
                // produced an empty bundle and claimed success).
                let state_text = crate::safe_open::read_capped_string(
                    root.join("opt/wallos").join(wallos_acme::WALLOS_STATE_FILE),
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .map_err(|_| werr("wallos backup: not installed (no opt/wallos/.abox-state)"))?;
                wallos_acme::wallos_spec_from_state(&wallos_acme::wallos_parse_state(&state_text))
                    .map_err(|e| werr(format!("wallos backup: state invalid: {e}")))?;
                let dest = match arg("--dest") {
                    Some(d) => {
                        let d = std::path::PathBuf::from(d);
                        if d.is_absolute() {
                            d
                        } else {
                            root.join(d)
                        }
                    }
                    // N-40: default wallos backups share the
                    // root/A-Box-backups home (0700, outside the
                    // uninstall-removed state tree).
                    None => apply::unique_backup_dest(root, "wallos", now_epoch()),
                };
                if dest.exists() {
                    return Err(werr(format!(
                        "wallos backup: destination exists: {}",
                        dest.display()
                    )));
                }
                // H-15: managed ancestors ensured (backup home
                // 0700, symlink home refused); the bundle dir is
                // 0700 -- it holds the wallos database.
                if let Ok(rel) = dest.strip_prefix(root) {
                    if let Some(rel) = rel.to_str() {
                        if !rel.is_empty() {
                            crate::safe_open::ensure_managed_ancestors(
                                root,
                                &format!("{rel}/backup-manifest.txt"),
                            )?;
                        }
                    }
                }
                match (dest.parent(), dest.file_name()) {
                    (Some(parent), Some(name)) => {
                        crate::safe_open::ensure_dir_mode(
                            parent,
                            &name.to_string_lossy(),
                            &crate::safe_open::EnsureDir::private(),
                        )?;
                    }
                    _ => std::fs::create_dir_all(&dest)?,
                }
                let mut members = 0usize;
                let mut total = 0u64;
                // ds82: the manifest records EVERY member with
                // its size (the old one listed only `db/` and
                // `logos/`, so backup-verify could not detect a
                // missing/truncated file and the bundle the
                // backup leg produced failed its own verify).
                let copy = (|| -> std::io::Result<Vec<wallos_acme::BackupMember>> {
                    let mut manifest: Vec<wallos_acme::BackupMember> = Vec::new();
                    for rel in [".abox-state", "docker-compose.yml"] {
                        let src = root.join("opt/wallos").join(rel);
                        if src.is_file() {
                            let data = crate::safe_open::read_capped(
                                &src,
                                crate::safe_open::CAP_LARGE_BYTES,
                            )?;
                            tx::atomic_write(&dest.join(rel), &data, 0o600)?;
                            manifest.push(wallos_acme::BackupMember::file(rel, data.len() as u64));
                            members += 1;
                            total += data.len() as u64;
                        }
                    }
                    for leaf in ["db", "logos"] {
                        let src = root.join("opt/wallos").join(leaf);
                        if src.is_dir() {
                            wallos_copy_tree(
                                &src,
                                &dest.join(leaf),
                                leaf,
                                &mut members,
                                &mut total,
                                &mut Some(&mut manifest),
                            )?;
                        } else {
                            // Missing leaf (e.g. logos never
                            // created): bundle carries the empty
                            // dir so the manifest shape is whole;
                            // the validator gate below still
                            // refuses a bundle with no database.
                            std::fs::create_dir_all(dest.join(leaf))?;
                            manifest.push(wallos_acme::BackupMember::dir(&format!("{leaf}/")));
                            members += 1;
                        }
                    }
                    Ok(manifest)
                })();
                let manifest = match copy {
                    Ok(m) => m,
                    Err(e) => {
                        let _ = std::fs::remove_dir_all(&dest);
                        return Err(e);
                    }
                };
                if members == 0 {
                    let _ = std::fs::remove_dir_all(&dest);
                    return Err(werr("wallos backup: nothing to back up (empty install)"));
                }
                // Fail-closed: never emit a bundle our own
                // backup-verify would reject (no db/wallos.db,
                // oversize member, ...). Clean up so a retry
                // with the same --dest is not blocked.
                if let Err(errs) =
                    wallos_acme::wallos_validate_backup_manifest(&manifest, Some(&state_text))
                {
                    let _ = std::fs::remove_dir_all(&dest);
                    return Err(werr(format!(
                        "wallos backup: bundle would not verify ({}); nothing kept -- fix the install (wallos repair) and retry",
                        errs.join("; ")
                    )));
                }
                let lines: Vec<String> = manifest
                    .iter()
                    .map(|m| {
                        if m.kind == wallos_acme::BackupMemberKind::Dir {
                            m.path.clone()
                        } else {
                            format!("{} {}", m.path, m.size)
                        }
                    })
                    .collect();
                // ds82: manifest write failure cleans the new
                // bundle like copy failure does; the old `?`
                // left a manifest-less dest that blocked retry
                // via dest.exists().
                if let Err(e) = tx::atomic_write(
                    &dest.join("backup-manifest.txt"),
                    format!("{}\n", lines.join("\n")).as_bytes(),
                    0o600,
                ) {
                    let _ = std::fs::remove_dir_all(&dest);
                    return Err(e);
                }
                let mut notes = vec![format!(
                    "wallos backup created: {} members={members} total_bytes={total}",
                    dest.display()
                )];
                // Rotation (Bash keep-newest-5) only in the
                // default backup dir, only our wallos-<epoch>
                // directory backups, never symlinks, never the
                // just-created one. An explicit --dest is the
                // caller's own retention problem.
                if arg("--dest").is_none() {
                    // Rotation scopes to the new home only; legacy
                    // etc/ddr/backups wallos bundles are read-only
                    // compat and never pruned here.
                    let dir = root.join(apply::BACKUP_HOME_REL);
                    let mut entries = Vec::new();
                    if let Ok(rd) = std::fs::read_dir(&dir) {
                        for e in rd.flatten() {
                            let Ok(md) = std::fs::symlink_metadata(e.path()) else {
                                continue;
                            };
                            let mtime = md
                                .modified()
                                .ok()
                                .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
                                .map(|d| d.as_secs() as i64)
                                .unwrap_or(0);
                            entries.push(wallos_acme::BackupEntry {
                                path: e.path().to_string_lossy().into_owned(),
                                mtime_epoch: mtime,
                                regular_not_link: md.is_dir() && !md.file_type().is_symlink(),
                            });
                        }
                    }
                    let just = dest.to_string_lossy().into_owned();
                    for del in wallos_acme::wallos_backup_rotation_delete(&entries, &just, None) {
                        // Re-check shape at deletion time.
                        let path = std::path::PathBuf::from(&del);
                        let name_ok = path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                            n.strip_prefix("wallos-").is_some_and(|s| {
                                !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
                            })
                        });
                        if name_ok
                            && path.parent() == Some(dir.as_path())
                            && std::fs::symlink_metadata(&path)
                                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                                .unwrap_or(false)
                            && std::fs::remove_dir_all(&path).is_ok()
                        {
                            notes.push(format!(
                                "wallos backup rotation: removed old backup {del} (keep {})",
                                wallos_acme::WALLOS_BACKUP_KEEP
                            ));
                        }
                    }
                }
                Ok(notes)
            }
            "repair" => {
                // Repair = re-render compose from the saved state,
                // recreate missing data dirs, recreate the
                // container live. A missing/invalid state is an
                // error (rollback/install are the honest paths),
                // never a backup-verify usage error.
                let state_text = crate::safe_open::read_capped_string(
                    root.join("opt/wallos").join(wallos_acme::WALLOS_STATE_FILE),
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .map_err(|_| {
                    werr("wallos repair: not installed (no opt/wallos/.abox-state); install first")
                })?;
                let mut spec = wallos_acme::wallos_spec_from_state(
                    &wallos_acme::wallos_parse_state(&state_text),
                )
                .map_err(|e| {
                    werr(format!(
                        "wallos repair: state invalid: {e}; use wallos rollback or reinstall"
                    ))
                })?;
                spec.dir = wallos_dir_for_root(root);
                let mut repaired: Vec<String> = Vec::new();
                for leaf in ["db", "logos"] {
                    // b29-7: ensure unconditionally (as install
                    // does). is_dir() follows symlinks, so a
                    // symlinked leaf to a directory bypassed the
                    // symlink refusal and the container started
                    // on the redirected host directory.
                    let dir = root.join("opt/wallos").join(leaf);
                    let was_missing = matches!(
                        std::fs::symlink_metadata(&dir),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound
                    );
                    crate::safe_open::ensure_dir_mode(
                        root,
                        &format!("opt/wallos/{leaf}"),
                        &crate::safe_open::EnsureDir {
                            mode: 0o755,
                            chmod_existing: false,
                            chown_root: false,
                        },
                    )?;
                    if was_missing {
                        repaired.push(format!("recreated opt/wallos/{leaf}"));
                    }
                }
                let compose =
                    wallos_acme::wallos_compose_yaml(&spec).map_err(|e| werr(e.to_string()))?;
                let cur_compose = crate::safe_open::read_capped_string(
                    root.join("opt/wallos/docker-compose.yml"),
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .unwrap_or_default();
                let mut notes = Vec::new();
                if cur_compose != compose {
                    notes.extend(wwrite(
                        root,
                        &[(
                            "opt/wallos/docker-compose.yml".into(),
                            compose.into_bytes(),
                            0o600,
                        )],
                    )?);
                    repaired.push("re-rendered docker-compose.yml from state".into());
                }
                // ds82: tolerate rm failure like install does.
                // Repair exists to recreate a MISSING container;
                // `docker rm -f` on an absent container errors,
                // and the old `?` aborted repair before the run
                // that would have recreated it. A real docker
                // failure surfaces at docker run.
                if let Err(e) = wlive(
                    g,
                    exec,
                    &["docker", "rm", "-f", wallos_acme::WALLOS_CONTAINER],
                    "docker rm wallos (repair)",
                    &mut notes,
                ) {
                    notes.push(format!(
                        "docker rm wallos (repair): {e} (no existing container? continuing to docker run)"
                    ));
                }
                let argv = wallos_run_argv(&spec);
                let argv_ref: Vec<&str> = argv.iter().map(|a| a.as_str()).collect();
                wlive(g, exec, &argv_ref, "docker run wallos (repair)", &mut notes)?;
                notes.push(format!(
                    "wallos repair done: {}",
                    if repaired.is_empty() {
                        "state/compose/data dirs already coherent; container recreated".into()
                    } else {
                        repaired.join("; ")
                    }
                ));
                Ok(notes)
            }
            "backup-verify" => {
                let file = arg("--manifest").ok_or_else(|| {
                    werr("wallos backup-verify --manifest FILE (lines: path size | path/)")
                })?;
                let mut members = Vec::new();
                for line in
                    crate::safe_open::read_capped_string(&file, crate::safe_open::CAP_CONFIG_BYTES)?
                        .lines()
                {
                    // ds82: strict field grammar. The old parse
                    // turned a missing/non-numeric size into 0
                    // and ignored trailing tokens, so a corrupt
                    // manifest (`db/wallos.db invalid`, junk
                    // fields) verified as a size-0 file. Grammar:
                    // `path/` (dir, alone) | `path size` |
                    // `path size kind` where kind is symlink|
                    // hardlink|special|file|dir (validator
                    // refuses links/specials explicitly).
                    let toks: Vec<&str> = line.split_whitespace().collect();
                    let Some(path) = toks.first().copied() else {
                        continue;
                    };
                    let bad = |why: &str| werr(format!("bad backup manifest line {line:?}: {why}"));
                    match toks.len() {
                        1 => {
                            if !path.ends_with('/') {
                                return Err(bad("file member needs a size"));
                            }
                            members.push(wallos_acme::BackupMember::dir(path));
                        }
                        2 | 3 => {
                            if path.ends_with('/') && toks.len() == 2 {
                                return Err(bad("directory member takes no size"));
                            }
                            let size: u64 = toks[1]
                                .parse()
                                .map_err(|_| bad("size is not a non-negative integer"))?;
                            if toks.len() == 3 {
                                let m =
                                    wallos_acme::BackupMember::with_kind_token(path, size, toks[2])
                                        .ok_or_else(|| {
                                            werr(format!("bad backup manifest kind {:?}", toks[2]))
                                        })?;
                                members.push(m);
                            } else {
                                members.push(wallos_acme::BackupMember::file(path, size));
                            }
                        }
                        _ => return Err(bad("too many fields")),
                    }
                }
                // ds82: when the manifest sits inside its bundle
                // (the layout `wallos backup` produces), cross-
                // check the members on disk: a manifest alone
                // cannot see a member deleted/truncated after
                // the backup. A standalone manifest (tar-listing
                // style, no members beside it) keeps manifest-
                // only validation.
                let manifest_path = std::path::PathBuf::from(&file);
                if let Some(bundle) = manifest_path.parent() {
                    let in_bundle = manifest_path
                        .file_name()
                        .is_some_and(|n| n == "backup-manifest.txt")
                        || members
                            .iter()
                            .any(|m| bundle.join(m.path.trim_end_matches('/')).exists());
                    if in_bundle {
                        let mut disk_errs: Vec<String> = Vec::new();
                        for m in &members {
                            let rel = m.path.trim_end_matches('/');
                            // b30-5: inspect every component
                            // without following symlinks. A
                            // symlinked intermediate (db/sub ->
                            // outside) previously let the final
                            // symlink_metadata certify a member
                            // outside the bundle; absolute/dot
                            // components escaped via join.
                            let comps: Vec<&str> = rel.split('/').collect();
                            if rel.is_empty()
                                || rel.starts_with('/')
                                || comps
                                    .iter()
                                    .any(|c| c.is_empty() || *c == "." || *c == "..")
                            {
                                disk_errs.push(format!("member path escapes bundle: {rel}"));
                                continue;
                            }
                            let mut p = bundle.to_path_buf();
                            let mut walk_err: Option<String> = None;
                            for (i, comp) in comps.iter().enumerate() {
                                p.push(comp);
                                match std::fs::symlink_metadata(&p) {
                                    Err(_) => {
                                        walk_err = Some(format!("member missing on disk: {rel}"));
                                        break;
                                    }
                                    Ok(meta) if meta.file_type().is_symlink() => {
                                        walk_err = Some(format!(
                                            "member path has a symlink component: {rel}"
                                        ));
                                        break;
                                    }
                                    Ok(meta) if i + 1 < comps.len() && !meta.is_dir() => {
                                        walk_err = Some(format!(
                                            "member path component is not a directory: {rel}"
                                        ));
                                        break;
                                    }
                                    Ok(_) => {}
                                }
                            }
                            if let Some(e) = walk_err {
                                disk_errs.push(e);
                                continue;
                            }
                            match std::fs::symlink_metadata(&p) {
                                Err(_) => disk_errs.push(format!("member missing on disk: {rel}")),
                                Ok(meta) if meta.file_type().is_symlink() => {
                                    disk_errs.push(format!("member is a symlink: {rel}"))
                                }
                                Ok(meta) => match m.kind {
                                    wallos_acme::BackupMemberKind::Dir => {
                                        if !meta.is_dir() {
                                            disk_errs
                                                .push(format!("member is not a directory: {rel}"));
                                        }
                                    }
                                    wallos_acme::BackupMemberKind::File => {
                                        if !meta.is_file() {
                                            disk_errs.push(format!("member is not a file: {rel}"));
                                        } else if meta.len() != m.size {
                                            disk_errs.push(format!(
                                                "member size mismatch: {rel} manifest={} disk={}",
                                                m.size,
                                                meta.len()
                                            ));
                                        }
                                    }
                                    _ => {}
                                },
                            }
                        }
                        if !disk_errs.is_empty() {
                            return Err(werr(format!(
                                "backup bundle on disk does not match manifest: {}",
                                disk_errs.join("; ")
                            )));
                        }
                    }
                }
                let state = crate::safe_open::read_capped_string(
                    root.join("opt/wallos").join(wallos_acme::WALLOS_STATE_FILE),
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .ok();
                match wallos_acme::wallos_validate_backup_manifest(&members, state.as_deref()) {
                    Ok(s) => Ok(vec![format!(
                        "backup manifest ok members={} total_bytes={} db_bytes={} version={:?}",
                        s.members, s.total_bytes, s.db_bytes, s.version
                    )]),
                    Err(errs) => Err(werr(format!(
                        "backup manifest invalid: {}",
                        errs.join("; ")
                    ))),
                }
            }
            _ => Err(werr(
                "wallos status|install|rollback|remove|backup|repair|backup-verify",
            )),
        },

        "acme" => {
            // Closed loop: plan -> apply (config+.env+subscription
            // +acme dir+renew timer in one Tx, tls: removed) ->
            // live restart (+80/tcp for HTTP-01) -> verify issued
            // cert covers domain & is valid -> status/renew.
            let env = envfile::parse_env(
                &crate::safe_open::read_capped_string(
                    root.join("etc/ddr/.env"),
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .unwrap_or_default(),
            );
            let pick = |flag: &str, key: &str| {
                arg(flag)
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| env.get(key).to_string())
            };
            let rel = "etc/hysteria/config.yaml";
            let cur_cfg = crate::safe_open::read_capped_string(
                root.join(rel),
                crate::safe_open::CAP_CONFIG_BYTES,
            )
            .unwrap_or_default();
            let facts = wallos_acme::parse_hy2_acme_config(&cur_cfg);
            if sub == "status" {
                let domain = if facts.domain.is_empty() {
                    env.get("HY2_DOMAIN").to_string()
                } else {
                    facts.domain.clone()
                };
                let cert = acme_find_cert(root, &domain);
                let (status, days) = match &cert {
                    Some((_, a, _, _)) => (a.status, a.days_remaining),
                    None => (wallos_acme::CertStatus::Unknown, None),
                };
                let http01 = acme_http01(&facts, &domain);
                return Ok(vec![
                    format!(
                        "acme configured={} domain={} challenge={} dir={} tls_block={}",
                        !facts.domain.is_empty(),
                        domain,
                        if facts.challenge.is_empty() {
                            "-"
                        } else {
                            &facts.challenge
                        },
                        facts.dir,
                        facts.has_tls_block
                    ),
                    format!(
                        "cert status={status:?} days_remaining={} path={} covers_domain={}",
                        days.map(|d| d.to_string()).unwrap_or_else(|| "-".into()),
                        cert.as_ref().map(|(p, _, _, _)| p.as_str()).unwrap_or("-"),
                        cert.as_ref().map(|(_, _, c, _)| *c).unwrap_or(false)
                    ),
                    format!(
                        "renew_action={:?} port80_still_needed={} renew_timer={}",
                        wallos_acme::renew_action(
                            !facts.domain.is_empty(),
                            acme_effective_status(&cert),
                        ),
                        wallos_acme::http01_port_still_needed(
                            http01 && !domain.is_empty(),
                            Some(facts.alt_port_80),
                            acme_effective_status(&cert),
                        ),
                        root.join("etc/systemd/system/abox-acme-renew.timer")
                            .is_file()
                            || root.join(wallos_acme::ACME_PERIODIC_REL).is_file()
                    ),
                ]);
            }
            if sub == "renew" {
                let domain = facts.domain.clone();
                let cert = acme_find_cert(root, &domain);
                let status = acme_effective_status(&cert);
                return match wallos_acme::renew_action(!domain.is_empty(), status) {
                    wallos_acme::RenewAction::NotConfigured => {
                        Err(werr("acme renew: no acme block in hysteria config"))
                    }
                    wallos_acme::RenewAction::None => Ok(vec![format!(
                        "acme renew: cert for {domain} valid beyond renewal window; nothing to do"
                    )]),
                    wallos_acme::RenewAction::RestartAndVerify => {
                        let mut notes = vec![format!(
                            "acme renew: cert status={status:?}; restarting hysteria to trigger issuance/renewal"
                        )];
                        acme_live(
                            g,
                            exec,
                            root,
                            acme_http01(&facts, &domain),
                            false,
                            true,
                            &mut notes,
                        )?;
                        notes.extend(acme_verify(
                            root,
                            &domain,
                            live_allowed(g),
                            arg("--wait-secs")
                                .and_then(|v| v.parse::<u64>().ok())
                                .unwrap_or(if live_allowed(g) { 120 } else { 0 }),
                        )?);
                        Ok(notes)
                    }
                };
            }
            let domain = pick("--domain", "HY2_DOMAIN");
            let token = pick("--token", "HY2_ACME_DNS_CF_API_TOKEN");
            let acme_type = pick("--type", "HY2_ACME_TYPE").trim().to_ascii_lowercase();
            let provider = pick("--provider", "HY2_ACME_DNS_PROVIDER");
            // HTTP-01 must not carry stale provider/token from .env.
            let (provider, token) = if acme_type == "dns" {
                (provider, token)
            } else {
                (String::new(), String::new())
            };
            let order = wallos_acme::acme_order(&domain, &acme_type, &provider, &token)
                .map_err(|e| werr(e.to_string()))?;
            let mut notes = vec![format!(
                "acme domain={} challenge={} email={} alt_port={:?} txt={:?} needs_port_80={}",
                order.domain,
                order.challenge.hy2_type(),
                order.email,
                order.alt_port,
                order.txt_record,
                order.challenge.needs_port_80()
            )];
            if sub == "apply" {
                if cur_cfg.trim().is_empty() {
                    return Err(werr(
                        "acme apply: no hysteria config yet (deploy hy2 first)",
                    ));
                }
                let yaml =
                    wallos_acme::acme_hy2_yaml(&order, &token).map_err(|e| werr(e.to_string()))?;
                // tls: and acme: are mutually exclusive in hysteria.
                let mut text = core::yaml_strip_top_block(&cur_cfg, "acme");
                text = core::yaml_strip_top_block(&text, "tls");
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str(&yaml);
                // .env persistence (Bash HY2_ACME_* keys). Only a
                // genuinely absent .env may start empty: a read
                // failure (non-UTF-8, over cap, permission) must
                // abort before any write, never be treated as an
                // empty file and overwritten with only the four
                // ACME keys (HY2 password/obfs/port would vanish).
                let env_cur = match crate::safe_open::read_capped_string(
                    root.join("etc/ddr/.env"),
                    crate::safe_open::CAP_CONFIG_BYTES,
                ) {
                    Ok(t) => t,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                    Err(e) => {
                        return Err(std::io::Error::new(
                            e.kind(),
                            format!(
                                "acme apply aborted: etc/ddr/.env exists but cannot be read ({e}); \
                                 fix or remove it, then retry (nothing was written)"
                            ),
                        ))
                    }
                };
                let env_text = apply::env_lossless_edit_checked(
                    &env_cur,
                    &[
                        ("HY2_DOMAIN".into(), order.domain.clone()),
                        (
                            "HY2_ACME_TYPE".into(),
                            order.challenge.hy2_type().to_string(),
                        ),
                        (
                            "HY2_ACME_DNS_PROVIDER".into(),
                            if order.challenge.hy2_type() == "dns" {
                                "cloudflare".into()
                            } else {
                                String::new()
                            },
                        ),
                        (
                            "HY2_ACME_DNS_CF_API_TOKEN".into(),
                            if order.challenge.hy2_type() == "dns" {
                                token.clone()
                            } else {
                                String::new()
                            },
                        ),
                    ],
                )?;
                // Subscription main hy2 link -> trusted domain link,
                // every other link preserved.
                let secrets = core::load_secrets(root);
                let hy2_port: u16 = env.get("HY2_BASE_PORT").parse().unwrap_or(443);
                let obfs_q = if secrets.hy2_obfs.is_empty() {
                    String::new()
                } else {
                    format!(
                        "&obfs=salamander&obfs-password={}",
                        core::pct_encode(&secrets.hy2_obfs)
                    )
                };
                let main_link = format!(
                    "hysteria2://{}@{}:{}?sni={}&insecure=0{obfs_q}#A-Box-Hy2",
                    core::pct_encode(&secrets.hy2_password),
                    order.domain,
                    hy2_port,
                    core::pct_encode(&order.domain)
                );
                let sub_text = core::subscription::merge(
                    &core::subscription::read_existing(root),
                    &[("hysteria2", "A-Box-Hy2")],
                    &[main_link],
                );
                let mut files: Vec<(String, Vec<u8>, u32)> = vec![
                    (rel.into(), text.into_bytes(), 0o600),
                    ("etc/ddr/.env".into(), env_text.into_bytes(), 0o600),
                ];
                for (r, d) in core::subscription::files(&sub_text) {
                    files.push((r, d, 0o600));
                }
                // N-65: renewal check follows the host init --
                // OpenRC periodic script only, systemd unit+timer
                // only, never both.
                let init = schema::Init::detect(root);
                files.extend(
                    wallos_acme::acme_renew_files(
                        "/usr/local/bin/abox-rs",
                        init == schema::Init::OpenRc,
                    )
                    .into_iter()
                    .map(|(r, t, m)| (r, t.into_bytes(), m)),
                );
                notes.extend(wwrite(root, &files)?);
                // ACME storage dir 0700 owned by abox-hysteria in
                // production (issued keys inside; root-owned 0700
                // would lock hysteria out of its own storage).
                notes.push(apply::ensure_acme_dir_owned(root, "etc/hysteria/acme")?);
                notes.push(
                    "acme block written (tls: removed, .env+subscription+renew check updated; token never echoed)"
                        .into(),
                );
                if order.challenge.needs_port_80() {
                    notes.push("HTTP-01: cloud security group must also allow 80/tcp".into());
                }
                acme_live(
                    g,
                    exec,
                    root,
                    order.challenge.needs_port_80(),
                    true,
                    true,
                    &mut notes,
                )?;
                notes.extend(acme_verify(
                    root,
                    &order.domain,
                    live_allowed(g),
                    arg("--wait-secs")
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(if live_allowed(g) { 120 } else { 0 }),
                )?);
            } else if sub != "plan" && !sub.is_empty() {
                return Err(werr(
                    "acme plan|apply|status|renew --domain D [--type http|dns --provider cloudflare --token T]",
                ));
            }
            Ok(notes)
        }
        _ => Err(werr("cmd")),
    }
}

/// DNS auto-benchmark with the real probes (Bash dns_auto_prefer /
/// dns_dot_prefer / dns_doh_prefer): plain UDP 1.8s, DoT/DoH TLS
/// 12s total deadline, example.com A query, 3 rounds each.
/// Live DNS backend/version gate (dns::dns_live_gate): only on a
/// live apply -- offline sandbox file-layer applies stay ungated,
/// exactly like the other live legs. Backend evidence is
/// `systemctl is-active systemd-resolved`; systemd major from
/// `systemd --version` first line. Unknown evidence fails closed
/// for DoT/DoH inside the gate.
fn dns_live_gate_check(
    g: &Global,
    exec: &mut dyn apply::Executor,
    spec: &dns::DnsSpec,
) -> std::io::Result<()> {
    if !live_allowed(g) || spec.dns_mode() == dns::DnsMode::Plain {
        return Ok(());
    }
    let backend = match exec.run_status(&["systemctl", "is-active", "systemd-resolved"], b"") {
        Ok((true, _)) => dns::DnsBackend::Resolved,
        _ => {
            // Bash backend evidence: resolv.conf fed by
            // NetworkManager (symlink target or generated-by
            // banner), else generic.
            let resolv = g.root.join("etc/resolv.conf");
            let nm = std::fs::read_link(&resolv)
                .map(|p| p.to_string_lossy().contains("NetworkManager"))
                .unwrap_or(false)
                || crate::safe_open::read_capped_string(
                    &resolv,
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .map(|s| s.contains("Generated by NetworkManager"))
                .unwrap_or(false);
            if nm {
                dns::DnsBackend::NetworkManager
            } else {
                dns::DnsBackend::Generic
            }
        }
    };
    let major = exec
        .run_status(&["systemd", "--version"], b"")
        .ok()
        .and_then(|(ok, out)| {
            if !ok {
                return None;
            }
            out.split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u32>().ok())
        });
    dns::dns_live_gate(spec.dns_mode(), backend, major, &spec.dot_name)
}

fn dns_benchmark_live(root: &std::path::Path, mode: dns::BenchMode) -> dns::BenchResult {
    dns::dns_benchmark(root, mode, &mut |p, addr| match mode {
        dns::BenchMode::Plain => probe::dns_probe_once(
            addr,
            53,
            "example.com",
            std::time::Duration::from_millis(1800),
        ),
        dns::BenchMode::Dot => probe::dns_dot_probe_once(
            addr,
            p.dot_name,
            "example.com",
            std::time::Duration::from_secs(12),
        ),
        dns::BenchMode::Doh => probe::dns_doh_probe_once(
            addr,
            p.dot_name,
            "example.com",
            std::time::Duration::from_secs(12),
        ),
    })
}

/// Report lines for one benchmark run (shared CLI + menu).
fn dns_benchmark_lines(res: &dns::BenchResult) -> Vec<String> {
    let label = res.mode.label();
    let mut lines: Vec<String> = res.rows.iter().map(|r| r.line(label)).collect();
    if let Some(v6) = &res.v6_row {
        lines.push(format!(
            "IPv6 pair {}: {}/3 successful{}; {}",
            v6.addr,
            v6.successes,
            v6.median_ms
                .map(|ms| format!(", median {ms:.1} ms"))
                .unwrap_or_default(),
            if res.mode == dns::BenchMode::Doh {
                "reported only (dnscrypt-proxy owns DoH upstream selection)"
            } else if v6.passed() {
                "IPv6 pair applied with the winner"
            } else {
                "below availability threshold; no separate IPv6 resolver applied"
            }
        ));
    }
    match &res.winner {
        Some(w) => lines.push(format!(
            "best {label} candidate now: {} ({}), {}/3 successful, median {:.1} ms (this host, this test window)",
            w.provider,
            w.addr,
            w.successes,
            w.median_ms.unwrap_or(0.0)
        )),
        None => lines.push(format!(
            "no {label} candidate passed the availability threshold; DNS was not changed"
        )),
    }
    lines
}

fn phase5_cmd(cmd: &str, args: &[String], g: &Global) -> i32 {
    let arg = |flag: &str| args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone());
    let has = |flag: &str| args.iter().any(|a| a == flag);
    // Read-only subcommands do not need the prod gate.
    let read_only = cmd == "tr"
        || (cmd == "lang" && args.first().map(|s| s.as_str()) != Some("set"))
        || (cmd == "cn-block" && args.first().map(|s| s.as_str()) == Some("status"))
        || (cmd == "users" && matches!(args.first().map(|s| s.as_str()), Some("list" | "links")))
        || (cmd == "inbound" && args.first().map(|s| s.as_str()) == Some("list"))
        || (cmd == "ownership" && args.first().map(|s| s.as_str()) == Some("verify"))
        || (cmd == "dns"
            && (matches!(
                args.first().map(|s| s.as_str()),
                Some("status" | "providers") | None
            ) || (args.first().map(|s| s.as_str()) == Some("auto") && !has("--apply"))))
        || (cmd == "uninstall" && has("--dry-run"))
        || (matches!(cmd, "argo" | "xhttp-cdn" | "warp" | "wallos")
            && matches!(args.first().map(|s| s.as_str()), Some("status") | None))
        || (cmd == "health"
            && (matches!(
                args.first().map(|s| s.as_str()),
                Some("diag" | "gate" | "sni-rank" | "probe-sni" | "traffic" | "speed") | None
            ) || (args.first().map(|s| s.as_str()) == Some("sni-run") && !has("--write"))))
        || (cmd == "ops" && matches!(args.first().map(|s| s.as_str()), Some("qr" | "audit")))
        || (cmd == "ops"
            && matches!(args.first().map(|s| s.as_str()), Some("swap" | "cron"))
            && matches!(
                args.get(1).map(|s| s.as_str()),
                Some("plan" | "status") | None
            ))
        || (cmd == "guard"
            && args.first().map(|s| s.as_str()) == Some("autoupdate")
            && args.get(1).map(|s| s.as_str()) == Some("status"))
        || (cmd == "wallos" && args.first().map(|s| s.as_str()) == Some("backup-verify"))
        || (cmd == "acme"
            && matches!(
                args.first().map(|s| s.as_str()),
                Some("plan" | "status") | None
            ));
    if !read_only && !prod_apply_allowed(g) {
        return emit(
            g.json,
            2,
            cmd,
            "writing to the live host root (/) requires ABOX_RS_ALLOW_PROD_APPLY=1 (or use --root DIR for a staging root)",
        );
    }
    let _lock = if read_only {
        None
    } else {
        match tx::acquire_lock(&g.root) {
            Ok(l) => Some(l),
            Err(e) => return emit(g.json, 4, cmd, &format!("lock: {e}")),
        }
    };
    let init = match arg("--init") {
        Some(v) => match schema::Init::parse(&v) {
            Ok(i) => i,
            Err(e) => return emit(g.json, 2, cmd, &e.to_string()),
        },
        None => schema::Init::detect(&g.root),
    };
    let mut exec = make_executor(g);
    let result: std::io::Result<Vec<String>> = (|| {
        match cmd {
            "tr" => {
                let key = arg("--key").unwrap_or_default();
                if key.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--key required",
                    ));
                }
                let lang = if g.lang_explicit {
                    g.lang.clone()
                } else {
                    i18n::load_lang(&g.root)
                };
                let extra: Vec<&str> = args
                    .iter()
                    .skip_while(|a| *a != "--")
                    .skip(1)
                    .map(|s| s.as_str())
                    .collect();
                Ok(vec![i18n::trf(&lang, &key, &extra)])
            }
            "lang" => match args.first().map(|s| s.as_str()) {
                Some("set") => {
                    let lang = args.get(1).cloned().unwrap_or_default();
                    i18n::save_lang(&g.root, &lang)?;
                    Ok(vec![format!("lang={lang}")])
                }
                _ => Ok(vec![format!("lang={}", i18n::load_lang(&g.root))]),
            },
            "ownership" => {
                let family = arg("--family").unwrap_or_else(|| "xray".into());
                match args.first().map(|s| s.as_str()) {
                    Some("record") => schema::record_family(&g.root, &family, init),
                    Some("verify") => {
                        let drift = schema::verify_family(&g.root, &family, init)?;
                        if drift.is_clean() {
                            Ok(vec![format!("{family}: ownership clean")])
                        } else {
                            Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!(
                                    "{family} drift missing={:?} changed={:?} extra={:?} type={:?}",
                                    drift.missing, drift.changed, drift.extra, drift.type_mismatch
                                ),
                            ))
                        }
                    }
                    _ => Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "ownership record|verify",
                    )),
                }
            }
            "uninstall" => {
                let family = arg("--family").unwrap_or_else(|| "full".into());
                let opts = uninstall::UninstallOpts {
                    force: has("--force"),
                    force_family: has("--force-family"),
                    keep_state: has("--keep-state"),
                    preserve: Vec::new(),
                };
                if has("--dry-run") {
                    return uninstall::uninstall_plan(&g.root, &family, init, &opts);
                }
                // Full-uninstall live cleanup inputs must be read
                // before uninstall_full deletes etc/ddr: the
                // created-service-users record and the firewall
                // registry (live OpenRC verification 2026-12-16:
                // both the abox-* user and the INPUT ACCEPT rules
                // survived a full uninstall).
                // b30-3: only NotFound means no recorded users.
                // Any other read error aborts before uninstall
                // deletes etc/ddr and orphans the accounts.
                let created_users_text = if family == "full" && !opts.keep_state {
                    match crate::safe_open::read_capped_string(
                        g.root.join("etc/ddr/.created-service-users"),
                        crate::safe_open::CAP_CONFIG_BYTES,
                    ) {
                        Ok(t) => t,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                        Err(e) => {
                            return Err(wop(format!(
                                "uninstall aborted: etc/ddr/.created-service-users unreadable ({e}); fix or remove it, then retry (nothing removed)"
                            )))
                        }
                    }
                } else {
                    String::new()
                };
                let created_users: Vec<(String, Option<u32>)> =
                    if family == "full" && !opts.keep_state {
                        created_users_text
                            .lines()
                            .filter_map(|l| {
                                let (name, uid) = match l.trim().split_once(':') {
                                    Some((n, u)) => (n, u.parse::<u32>().ok()),
                                    None => (l.trim(), None),
                                };
                                service::SERVICE_USERS
                                    .contains(&name)
                                    .then(|| (name.to_string(), uid))
                            })
                            .collect()
                    } else {
                        Vec::new()
                    };
                let mut fw_notes: Vec<String> = Vec::new();
                if family == "full" && live_allowed(g) {
                    // b30-2: failed live firewall cleanup aborts
                    // before uninstall_full deletes the registry
                    // needed to retry; rules must not outlive
                    // their record while uninstall reports success.
                    match apply::live::remove_all_firewall_live(&g.root, &mut *exec) {
                        Ok(notes) => fw_notes.extend(notes),
                        Err(e) => {
                            return Err(wop(format!(
                                "uninstall aborted: live firewall cleanup failed ({e}); firewall registry preserved under etc/ddr -- fix the firewall backend and retry uninstall"
                            )))
                        }
                    }
                }
                let mut report = match family.as_str() {
                    "full" => uninstall::uninstall_full(&g.root, init, &opts, &mut *exec)?,
                    "all" => {
                        let mut total = uninstall::UninstallReport::default();
                        for srv in [
                            "xray",
                            "sing-box",
                            "hysteria",
                            "shadowsocks",
                            "xray-latest",
                            "cn-block",
                        ] {
                            let rep =
                                uninstall::uninstall_family(&g.root, srv, init, &opts, &mut *exec)?;
                            total.removed.extend(rep.removed);
                            total.kept_drifted.extend(rep.kept_drifted);
                            total.kept_nonempty_dirs.extend(rep.kept_nonempty_dirs);
                            total.notes.extend(rep.notes);
                        }
                        total
                    }
                    srv => uninstall::uninstall_family(&g.root, srv, init, &opts, &mut *exec)?,
                };
                if family == "full" {
                    report.notes.extend(fw_notes);
                    // Delete service identities A-Box created
                    // (recorded name:uid; uid must still match so
                    // a foreign recreated account is never removed).
                    if live_allowed(g) && !opts.keep_state {
                        let passwd = crate::safe_open::read_capped_string(
                            g.root.join("etc/passwd"),
                            crate::safe_open::CAP_CONFIG_BYTES,
                        )
                        .unwrap_or_default();
                        let tool = |names: &[&'static str]| -> Option<&'static str> {
                            names.iter().copied().find(|n| {
                                ["/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/"]
                                    .iter()
                                    .any(|d| std::path::Path::new(&format!("{d}{n}")).exists())
                            })
                        };
                        for (user, uid) in &created_users {
                            // (uid, primary gid) of the current
                            // same-named account, if present.
                            let cur = passwd.lines().find_map(|l| {
                                let f: Vec<&str> = l.split(':').collect();
                                (f.len() >= 4 && f[0] == user)
                                    .then(|| (f[2].parse::<u32>().ok(), f[3].parse::<u32>().ok()))
                            });
                            let present = cur.is_some();
                            let (cur_uid, cur_gid): (Option<u32>, Option<u32>) =
                                cur.unwrap_or_default();
                            if !service_identity_removable(*uid, cur_uid) {
                                // Account already gone is silent;
                                // a present account we cannot prove
                                // is ours is kept and reported --
                                // including a record with no uid
                                // (missing/malformed), which must
                                // never delete by name alone.
                                if let Some(got) = cur_uid {
                                    match uid {
                                        Some(want) => report.notes.push(format!(
                                            "kept service user {user}: uid {got} != recorded {want} (foreign account)"
                                        )),
                                        None => report.notes.push(format!(
                                            "kept service user {user}: no recorded uid to verify against current uid {got} (identity unproven)"
                                        )),
                                    }
                                } else if present {
                                    report.notes.push(format!(
                                        "kept service user {user}: current uid unparseable in etc/passwd (identity unproven)"
                                    ));
                                }
                                continue;
                            }
                            let mut user_removed = false;
                            match tool(&["userdel", "deluser"]) {
                                Some(t) => match exec.run(&[t, user]) {
                                    Ok(()) => {
                                        user_removed = true;
                                        report.notes.push(format!("removed service user {user}"))
                                    }
                                    Err(e) => report
                                        .notes
                                        .push(format!("service user {user} removal failed: {e}")),
                                },
                                None => report.notes.push(format!(
                                    "kept service user {user}: no userdel/deluser tool found"
                                )),
                            }
                            if !user_removed {
                                continue;
                            }
                            if let Some(t) = tool(&["groupdel", "delgroup"]) {
                                // Group may already be gone with the
                                // user. Delete it only when its gid
                                // is still the removed account's
                                // primary gid; a same-named foreign
                                // group is kept and reported.
                                let group_gid = crate::safe_open::read_capped_string(
                                    g.root.join("etc/group"),
                                    crate::safe_open::CAP_CONFIG_BYTES,
                                )
                                .unwrap_or_default()
                                .lines()
                                .find_map(|l| {
                                    let f: Vec<&str> = l.split(':').collect();
                                    (f.len() >= 3 && f[0] == user)
                                        .then(|| f[2].parse::<u32>().ok())
                                        .flatten()
                                });
                                if group_gid.is_some()
                                    && !service_group_removable(cur_gid, group_gid)
                                {
                                    report.notes.push(format!(
                                        "kept service group {user}: gid {:?} != removed account primary gid {:?} (identity unproven)",
                                        group_gid, cur_gid
                                    ));
                                } else if group_gid.is_some() {
                                    match exec.run(&[t, user]) {
                                        Ok(()) => report
                                            .notes
                                            .push(format!("removed service group {user}")),
                                        Err(e) => report.notes.push(format!(
                                            "service group {user} removal failed: {e}"
                                        )),
                                    }
                                }
                            }
                        }
                    }
                    // N-30: strip A-Box guard blocks from the user
                    // crontab too (live only; record mode notes).
                    if live_allowed(g) {
                        match exec.run_status_stderr(&["crontab", "-l"], b"") {
                            Ok((ok, out, err)) => {
                                match ops::crontab_read_result(ok, &out, &err)
                                    .and_then(|cur| ops::merge_crontab(&cur, &[], "/etc/ddr"))
                                {
                                    Ok(merged) => {
                                        if exec
                                            .run_stdin(&["crontab", "-"], merged.as_bytes())
                                            .is_ok()
                                        {
                                            report.notes.push(
                                                "stripped A-Box blocks from user crontab".into(),
                                            );
                                        } else {
                                            report.notes.push(
                                                "crontab strip failed: crontab - rejected".into(),
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        report.notes.push(format!("crontab strip skipped: {e}"))
                                    }
                                }
                            }
                            Err(e) => report.notes.push(format!("crontab strip skipped: {e}")),
                        }
                    } else {
                        report.notes.push(
                            "user crontab A-Box blocks not stripped (needs live gate)".into(),
                        );
                    }
                }
                if !report.kept_drifted.is_empty() && !opts.force {
                    // Honest partial: files kept, caller sees rc4.
                    let lines = uninstall::report_lines(&report);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        lines.join("; "),
                    ));
                }
                Ok(uninstall::report_lines(&report))
            }
            "core-rollback" => {
                let name = arg("--name").unwrap_or_else(|| "xray".into());
                let kind = core::CoreKind::parse(&name)?;
                let mut notes =
                    service::rollback_core(&g.root, &name, arg("--to").as_deref(), init)?;
                // D2: rollback swaps the disk binary only; the
                // running pid keeps the old binary until restart.
                notes.extend(restart_core_after_swap(g, &mut *exec, init, kind)?);
                Ok(notes)
            }
            "cn-block" => {
                let sub = args.first().map(|s| s.as_str()).unwrap_or("status");
                match sub {
                    "status" => {
                        let state = schema::cn_block_state(&g.root);
                        if state == "unknown" {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "cn_block=unknown (policy file present but unreadable/corrupt; fix or remove etc/ddr/.cn-block-policy.json, then re-run cn-block on|off)",
                            ));
                        }
                        let policy = schema::load_policy(&g.root);
                        Ok(vec![format!(
                            "cn_block={} tier={} hktwmo={} ip_merge_apnic={} whitelist={}",
                            state,
                            schema::whitelist_tier(&policy),
                            schema::policy_bool(&policy, "block_hktwmo", false),
                            schema::policy_bool(&policy, "ip_merge_apnic", true),
                            cnblock::effective_whitelist(&policy).len()
                        )])
                    }
                    "on" | "off" => {
                        let mut updates = json!({"cn_block": sub == "on"});
                        if let Some(tier) = arg("--tier") {
                            if !matches!(tier.as_str(), "full" | "essential" | "off") {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    "bad --tier",
                                ));
                            }
                            updates["whitelist_tier"] = json!(tier);
                        }
                        if let Some(v) = arg("--hktwmo") {
                            // A typo must not silently mean "off"
                            // (HK/TW/MO left unblocked, rc 0).
                            match v.as_str() {
                                "on" | "true" => updates["block_hktwmo"] = json!(true),
                                "off" | "false" => updates["block_hktwmo"] = json!(false),
                                _ => {
                                    return Err(std::io::Error::new(
                                        std::io::ErrorKind::InvalidInput,
                                        "bad --hktwmo (want on|off)",
                                    ))
                                }
                            }
                        }
                        if let Some(packs) = arg("--packs") {
                            let list: Vec<&str> =
                                packs.split(',').filter(|s| !s.is_empty()).collect();
                            if let Some(bad) = list.iter().find(|s| {
                                !matches!(
                                    **s,
                                    "kaspersky" | "lenovo" | "hoyoverse" | "geetest" | "cnai"
                                )
                            }) {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    format!("bad --packs entry {bad:?}"),
                                ));
                            }
                            updates["optional_packs"] = json!(list);
                        }
                        // Bash cn_block_enable order: derive first,
                        // policy write only after derive succeeds.
                        // sing-box/ss cannot block without derived
                        // artifacts, so a failed derive there must
                        // leave the policy untouched (never
                        // cn_block=true with un-injected configs).
                        // xray/hy2 reference geosite/ACL by name and
                        // keep the offline "derive skipped" path.
                        let mut notes = vec![format!("cn-block {sub}")];
                        let before_artifacts = cn_artifact_snapshot(&g.root);
                        if sub == "on" {
                            let needs_artifacts =
                                (g.root.join("etc/sing-box/config.json").is_file()
                                    && !g.root.join("etc/ddr/cn-block/abox-cn.json").is_file())
                                    || (g.root.join("etc/shadowsocks/config.json").is_file()
                                        && !g.root.join("etc/ddr/cn-block/ss-cn.acl").is_file());
                            match cnblock::derive_artifacts(&g.root, "usr/local/share/xray") {
                                Ok(n) => notes.extend(n),
                                Err(e) if needs_artifacts => {
                                    return Err(std::io::Error::new(
                                        e.kind(),
                                        format!(
                                            "cn-block on aborted before policy change: {e} \
                                             (install geo data / run geo-update, then retry)"
                                        ),
                                    ));
                                }
                                Err(e) => notes.push(format!("derive skipped: {e}")),
                            }
                        }
                        // Snapshot the policy so a sync failure
                        // restores the exact prior state instead of
                        // leaving policy and configs disagreeing.
                        // Only a genuinely absent policy snapshots
                        // as None: a read failure (over cap,
                        // permission) aborts before the merge --
                        // collapsing it to None would make the
                        // rollback delete an existing policy while
                        // claiming it was restored.
                        let policy_path = g.root.join("etc/ddr/.cn-block-policy.json");
                        let prior = match crate::safe_open::read_capped(
                            &policy_path,
                            crate::safe_open::CAP_CONFIG_BYTES,
                        ) {
                            Ok(bytes) => Some(bytes),
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                            Err(e) => {
                                return Err(std::io::Error::new(
                                    e.kind(),
                                    format!(
                                        "cn-block {sub} aborted before policy change: existing \
                                         etc/ddr/.cn-block-policy.json cannot be read ({e}); \
                                         fix or remove it, then retry"
                                    ),
                                ))
                            }
                        };
                        let before = core_config_snapshot(
                            &g.root,
                            &["xray", "sing-box", "hysteria", "shadowsocks"],
                        );
                        schema::merge_policy(&g.root, &updates, now_epoch())?;
                        match cnblock::sync_configs(&g.root) {
                            Ok(n) => {
                                notes.extend(n);
                                // N-15: the switch must reach
                                // the running cores now (config or
                                // derived-artifact change, b30-4).
                                restart_cn_changed_cores(
                                    g,
                                    &mut *exec,
                                    init,
                                    &before,
                                    &before_artifacts,
                                    &mut notes,
                                )?;
                                Ok(notes)
                            }
                            Err(e) => Err(cn_block_sync_error(
                                sub,
                                &e,
                                rollback_policy(&policy_path, &prior),
                            )),
                        }
                    }
                    "derive" => {
                        // Derived artifacts are referenced by
                        // the sing-box/ss configs; restart the
                        // cores whose config the derive+sync
                        // surface touches if bytes changed.
                        let before = core_config_snapshot(
                            &g.root,
                            &["xray", "sing-box", "hysteria", "shadowsocks"],
                        );
                        let before_artifacts = cn_artifact_snapshot(&g.root);
                        let mut notes = cnblock::derive_artifacts(
                            &g.root,
                            arg("--geo-dir")
                                .as_deref()
                                .unwrap_or("usr/local/share/xray"),
                        )?;
                        restart_cn_changed_cores(
                            g,
                            &mut *exec,
                            init,
                            &before,
                            &before_artifacts,
                            &mut notes,
                        )?;
                        Ok(notes)
                    }
                    "sync" => {
                        let before = core_config_snapshot(
                            &g.root,
                            &["xray", "sing-box", "hysteria", "shadowsocks"],
                        );
                        let mut notes = cnblock::sync_configs(&g.root)?;
                        restart_changed_cores(g, &mut *exec, init, &before, &mut notes)?;
                        Ok(notes)
                    }
                    _ => Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "cn-block on|off|status|derive|sync",
                    )),
                }
            }
            "users" => {
                let sub = args.first().map(|s| s.as_str()).unwrap_or("list");
                let core_name = arg("--core").unwrap_or_else(|| "xray".into());
                let tag = arg("--tag").unwrap_or_else(|| "vless-in".into());
                let name = arg("--name").unwrap_or_default();
                // Every registry mutation refreshes the subscription
                // in the same command: new users' links enter,
                // removed/disabled users' links leave. A failed
                // refresh is an error (stale links must not keep
                // serving revoked users silently).
                let refresh = |notes: &mut Vec<String>| -> std::io::Result<()> {
                    let server = normalize_server_arg(arg("--server"));
                    match toolbox::rebuild_subscription(&g.root, &server) {
                        Ok(n) => {
                            notes.extend(n);
                            Ok(())
                        }
                        Err(e) => Err(std::io::Error::new(
                            e.kind(),
                            format!("subscription refresh failed after users change: {e}"),
                        )),
                    }
                };
                match sub {
                    "list" => {
                        let mut lines = Vec::new();
                        for reg in users::list_registries(&g.root)? {
                            let c = reg.get("core").and_then(|v| v.as_str()).unwrap_or("");
                            let t = reg.get("tag").and_then(|v| v.as_str()).unwrap_or("");
                            if let Some(users_arr) = reg["users"].as_array() {
                                for u in users_arr {
                                    lines.push(format!(
                                        "{c}/{t} {} disabled={} quota_gb={}",
                                        u.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                                        u.get("disabled")
                                            .and_then(|v| v.as_bool())
                                            .unwrap_or(false),
                                        u.get("quota_gb")
                                            .map(|v| v.to_string())
                                            .unwrap_or_else(|| "-".into())
                                    ));
                                }
                            }
                        }
                        if lines.is_empty() {
                            lines.push("no users".into());
                        }
                        Ok(lines)
                    }
                    "add" => {
                        // N-19: derive the protocol from the live
                        // inbound; never guess vless for a hy2/ss/
                        // trojan tag.
                        let protocol = match arg("--protocol") {
                            Some(p) => p,
                            None => users::live_inbound_protocol(&g.root, &core_name, &tag)
                                .ok_or_else(|| {
                                    werr(format!(
                                        "cannot derive protocol for {core_name}/{tag} from the live config; pass --protocol"
                                    ))
                                })?,
                        };
                        // N29: an illegal --quota-gb is an
                        // error, never silently "no quota".
                        let quota = match arg("--quota-gb") {
                            Some(v) => Some(parse_quota_gb(&g.lang, &v)?),
                            None => None,
                        };
                        // Fail before writing the registry when
                        // the tag has no live inbound (orphan
                        // registries mint dead subscription links).
                        users::validate_sync_target(&g.root, &core_name, &tag)?;
                        let row = users::add_user(
                            &g.root,
                            &core_name,
                            &tag,
                            &protocol,
                            &name,
                            arg("--secret").as_deref(),
                            quota,
                        )?;
                        let mut notes = vec![format!(
                            "added {core_name}/{tag} {} uuid={}",
                            name,
                            row.get("uuid").and_then(|v| v.as_str()).unwrap_or("")
                        )];
                        let before = core_config_snapshot(
                            &g.root,
                            &[service::unit_name(&core_name).unwrap_or("xray")],
                        );
                        match users::sync_users(&g.root, &core_name, &tag) {
                            Ok(n) => notes.extend(n),
                            Err(e) => {
                                // Roll the registry row back: a
                                // half-added user must not linger.
                                // The rollback result is checked --
                                // never claim a rollback that failed.
                                // remove_user writes the registry
                                // before its trailing live sync, so
                                // on error verify the row itself:
                                // absent = rolled back (trailing
                                // sync failure reported), present
                                // or unverifiable = not rolled back.
                                let rollback = users::remove_user(&g.root, &core_name, &tag, &name);
                                return Err(match rollback {
                                    Err(re)
                                        if matches!(
                                            registry_row_present(
                                                &g.root, &core_name, &tag, &name
                                            ),
                                            Ok(false)
                                        ) =>
                                    {
                                        std::io::Error::new(
                                            e.kind(),
                                            format!(
                                                "sync to live config failed, user add rolled back \
                                                 (registry row removed; rollback sync also failed: {re}): {e}"
                                            ),
                                        )
                                    }
                                    other => users_add_sync_error(&e, other),
                                });
                            }
                        }
                        // N-15: restart the core so the change
                        // (above all a revocation) reaches the
                        // running process, not just the file.
                        // shadowsocks-rust is registry-only
                        // (single password, config untouched).
                        // Restart failure must not skip the
                        // subscription refresh (revoked links
                        // would keep serving); both attempted,
                        // errors aggregated.
                        restart_then_refresh(
                            &mut notes,
                            |notes| {
                                if core_name != "shadowsocks" {
                                    restart_changed_cores(g, &mut *exec, init, &before, notes)
                                } else {
                                    Ok(())
                                }
                            },
                            |notes| refresh(notes),
                        )?;
                        Ok(notes)
                    }
                    "remove" => {
                        let before = core_config_snapshot(
                            &g.root,
                            &[service::unit_name(&core_name).unwrap_or("xray")],
                        );
                        let removed = users::remove_user(&g.root, &core_name, &tag, &name)?;
                        if !removed {
                            return Err(werr(format!(
                                "users remove: {name} not found in {core_name}/{tag}"
                            )));
                        }
                        let mut notes = vec!["removed=true".into()];
                        match users::sync_users(&g.root, &core_name, &tag) {
                            Ok(n) => notes.extend(n),
                            Err(e) => {
                                // Registry already revoked the user:
                                // still refresh the subscription so
                                // the revoked link stops serving
                                // there, then report both results.
                                let msg = format!(
                                    "user removed from registry but sync to live config failed (revoked user may still be served): {e}"
                                );
                                return Err(match refresh(&mut notes) {
                                    Ok(()) => std::io::Error::new(
                                        e.kind(),
                                        format!("{msg}; subscription was refreshed"),
                                    ),
                                    Err(fe) => std::io::Error::new(
                                        e.kind(),
                                        format!("{msg}; subscription refresh also failed: {fe}"),
                                    ),
                                });
                            }
                        }
                        // N-15: restart the core so the change
                        // (above all a revocation) reaches the
                        // running process, not just the file.
                        // shadowsocks-rust is registry-only
                        // (single password, config untouched).
                        // Restart failure must not skip the
                        // subscription refresh (revoked links
                        // would keep serving); both attempted,
                        // errors aggregated.
                        restart_then_refresh(
                            &mut notes,
                            |notes| {
                                if core_name != "shadowsocks" {
                                    restart_changed_cores(g, &mut *exec, init, &before, notes)
                                } else {
                                    Ok(())
                                }
                            },
                            |notes| refresh(notes),
                        )?;
                        Ok(notes)
                    }
                    "disable" | "enable" => {
                        let before = core_config_snapshot(
                            &g.root,
                            &[service::unit_name(&core_name).unwrap_or("xray")],
                        );
                        let done = users::set_user_disabled(
                            &g.root,
                            &core_name,
                            &tag,
                            &name,
                            sub == "disable",
                        )?;
                        if !done {
                            return Err(werr(format!(
                                "users {sub}: {name} not found in {core_name}/{tag}"
                            )));
                        }
                        let mut notes = vec![format!("{sub}=true")];
                        match users::sync_users(&g.root, &core_name, &tag) {
                            Ok(n) => notes.extend(n),
                            Err(e) => {
                                let msg = format!(
                                    "user {sub} in registry but sync to live config failed: {e}"
                                );
                                return Err(match refresh(&mut notes) {
                                    Ok(()) => std::io::Error::new(
                                        e.kind(),
                                        format!("{msg}; subscription was refreshed"),
                                    ),
                                    Err(fe) => std::io::Error::new(
                                        e.kind(),
                                        format!("{msg}; subscription refresh also failed: {fe}"),
                                    ),
                                });
                            }
                        }
                        // N-15: restart the core so the change
                        // (above all a revocation) reaches the
                        // running process, not just the file.
                        // shadowsocks-rust is registry-only
                        // (single password, config untouched).
                        // Restart failure must not skip the
                        // subscription refresh (revoked links
                        // would keep serving); both attempted,
                        // errors aggregated.
                        restart_then_refresh(
                            &mut notes,
                            |notes| {
                                if core_name != "shadowsocks" {
                                    restart_changed_cores(g, &mut *exec, init, &before, notes)
                                } else {
                                    Ok(())
                                }
                            },
                            |notes| refresh(notes),
                        )?;
                        Ok(notes)
                    }
                    "sync" => {
                        let before = core_config_snapshot(
                            &g.root,
                            &[service::unit_name(&core_name).unwrap_or("xray")],
                        );
                        let mut notes = users::sync_users(&g.root, &core_name, &tag)?;
                        // Sync also refreshes the subscription
                        // (it may be stale relative to the
                        // registry), with the same both-attempted
                        // rule. Without a resolvable server
                        // (--server / LINK_IP) the rebuild cannot
                        // run: say so in notes instead of failing
                        // a sync that otherwise succeeded, and
                        // never claim the subscription is fresh.
                        let server_resolvable = !normalize_server_arg(arg("--server")).is_empty()
                            || {
                                let link = crate::envfile::parse_env(
                                    &crate::safe_open::read_capped_string(
                                        g.root.join("etc/ddr/.env"),
                                        crate::safe_open::CAP_CONFIG_BYTES,
                                    )
                                    .unwrap_or_default(),
                                )
                                .get("LINK_IP")
                                .to_string();
                                !link.is_empty() && link != "N/A"
                            };
                        restart_then_refresh(
                            &mut notes,
                            |notes| {
                                if core_name != "shadowsocks" {
                                    restart_changed_cores(g, &mut *exec, init, &before, notes)
                                } else {
                                    Ok(())
                                }
                            },
                            |notes| {
                                if server_resolvable {
                                    refresh(notes)
                                } else {
                                    notes.push(
                                        "subscription refresh skipped: no --server and no LINK_IP in .env (subscription may be stale)"
                                            .into(),
                                    );
                                    Ok(())
                                }
                            },
                        )?;
                        Ok(notes)
                    }
                    "links" => {
                        let secrets = core::load_secrets(&g.root);
                        // b31-2: explicit invalid/out-of-range
                        // --port is an error, never silently 443.
                        let port: u16 = wport(arg("--port"), 443)?;
                        // Bash derives the link host from .env
                        // LINK_IP when not passed (same fallback as
                        // subscription rebuild); --server overrides.
                        // N-28: an explicitly empty --server
                        // means "not given" (menu used to pass
                        // it), fall back to LINK_IP too.
                        let server = Some(normalize_server_arg(arg("--server")))
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| {
                                crate::envfile::parse_env(
                                    &crate::safe_open::read_capped_string(
                                        g.root.join("etc/ddr/.env"),
                                        crate::safe_open::CAP_CONFIG_BYTES,
                                    )
                                    .unwrap_or_default(),
                                )
                                .get("LINK_IP")
                                .to_string()
                            });
                        let server = if server.trim() == "N/A" {
                            String::new()
                        } else {
                            server
                        };
                        users::user_links_filtered(
                            &g.root,
                            &core_name,
                            &tag,
                            &server,
                            port,
                            &arg("--sni").unwrap_or_else(|| "www.microsoft.com".into()),
                            &secrets.reality_public_key,
                            &secrets.reality_short_id,
                            &arg("--name").unwrap_or_default(),
                        )
                    }
                    _ => Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "users list|add|remove|disable|enable|sync|links",
                    )),
                }
            }
            "geo-update" => {
                // N-15/N-38: new geo data only takes effect after
                // a restart of every core that reads it or its
                // derived artifacts: xray + hysteria (dat pair /
                // cn ACL), sing-box (abox-cn.json rule-set),
                // shadowsocks (ss-cn.acl).
                let geo_before: Vec<Option<Vec<u8>>> = ["geosite.dat", "geoip.dat"]
                    .iter()
                    .map(|f| {
                        crate::safe_open::read_capped(
                            g.root.join("usr/local/share/xray").join(f),
                            crate::safe_open::CAP_LARGE_BYTES,
                        )
                        .ok()
                    })
                    .collect();
                let geo_result = if let Some(dir) = arg("--from-dir") {
                    let geosite = crate::safe_open::read_capped(
                        PathBuf::from(&dir).join("geosite.dat"),
                        crate::safe_open::CAP_LARGE_BYTES,
                    )?;
                    let geoip = crate::safe_open::read_capped(
                        PathBuf::from(&dir).join("geoip.dat"),
                        crate::safe_open::CAP_LARGE_BYTES,
                    )?;
                    toolbox::install_geo_pair(&g.root, &geosite, &geoip)
                } else if live_allowed(g) {
                    toolbox::geo_update(&g.root, &mut *exec)
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "geo download requires --live + ABOX_RS_ALLOW_LIVE=1 (or --from-dir DIR)",
                    ))
                };
                let mut notes = geo_result?;
                let geo_after: Vec<Option<Vec<u8>>> = ["geosite.dat", "geoip.dat"]
                    .iter()
                    .map(|f| {
                        crate::safe_open::read_capped(
                            g.root.join("usr/local/share/xray").join(f),
                            crate::safe_open::CAP_LARGE_BYTES,
                        )
                        .ok()
                    })
                    .collect();
                if geo_before != geo_after {
                    restart_cores_present(
                        g,
                        &mut *exec,
                        init,
                        &["xray", "hysteria", "sing-box", "shadowsocks"],
                        &mut notes,
                    )?;
                } else {
                    notes.push("geo data unchanged; restart not needed".into());
                }
                Ok(notes)
            }
            "subscription" => {
                toolbox::rebuild_subscription(&g.root, &normalize_server_arg(arg("--server")))
            }
            "shortcut" => toolbox::install_shortcut(
                &g.root,
                &arg("--target").unwrap_or_else(|| "/usr/local/bin/abox-rs".into()),
            ),
            "ssh-key-only" => match args.first().map(|s| s.as_str()) {
                Some("off") => toolbox::ssh_key_only_remove(&g.root),
                _ => toolbox::ssh_key_only(&g.root, has("--force")),
            },
            "dns" => {
                let sub = args.first().map(|s| s.as_str()).unwrap_or("status");
                match sub {
                    "status" => Ok(dns::dns_status(&g.root)),
                    "providers" => Ok(dns::PROVIDERS
                        .iter()
                        .map(|p| {
                            format!(
                                "{} IPv4={} IPv6={} dot_name={}",
                                p.name,
                                p.v4.join(","),
                                p.v6.join(","),
                                p.dot_name
                            )
                        })
                        .collect()),
                    "set" => {
                        let dot = has("--dot");
                        let spec = if let Some(name) = arg("--provider") {
                            if has("--doh") {
                                dns::DnsSpec::from_provider_doh(&name)?
                            } else {
                                dns::DnsSpec::from_provider(&name, dot)?
                            }
                        } else if arg("--v4").is_some() || arg("--v6").is_some() {
                            dns::DnsSpec::manual(
                                &arg("--v4").unwrap_or_default(),
                                &arg("--v6").unwrap_or_default(),
                                dot,
                                &arg("--dot-name").unwrap_or_default(),
                            )?
                        } else {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "dns set needs --provider NAME or --v4/--v6",
                            ));
                        };
                        dns_live_gate_check(g, &mut *exec, &spec)?;
                        dns::apply_dns(&g.root, &spec)
                    }
                    "auto" => {
                        // Bash dns_*_prefer: measure for real;
                        // apply only with --apply (the menu asks
                        // first, exactly like Bash).
                        let mode = dns::BenchMode::parse(dns_auto_mode(args)).ok_or_else(|| {
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "dns auto [plain|dot|doh] [--apply]",
                            )
                        })?;
                        let res = dns_benchmark_live(&g.root, mode);
                        let mut lines = dns_benchmark_lines(&res);
                        if has("--apply") {
                            let spec = res.spec.ok_or_else(|| {
                                std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "no candidate passed the availability threshold; DNS was not changed",
                                )
                            })?;
                            dns_live_gate_check(g, &mut *exec, &spec)?;
                            lines.extend(dns::apply_dns(&g.root, &spec)?);
                        } else if res.spec.is_some() {
                            lines.push(
                                "measured only; re-run with --apply to apply the winner".into(),
                            );
                        }
                        Ok(lines)
                    }
                    "off" => dns::dns_off(&g.root),
                    "rollback" => dns::dns_rollback(&g.root),
                    _ => Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "dns status|providers|set|auto|off|rollback",
                    )),
                }
            }
            "trojan" => {
                // Trojan-Reality, aligned with Bash
                // deploy_xray_trojan_landing /
                // deploy_singbox_trojan_landing: fresh X25519
                // keypair + 8-hex short id per deploy, empty
                // password -> random 16 alnum, port default 443,
                // no TLS certificate (--cert/--key refused rather
                // than silently ignored).
                let core_name = arg("--core").unwrap_or_else(|| "xray".into());
                let core = core::CoreKind::parse(&core_name)?;
                if args.first().map(|s| s.as_str()) == Some("remove") {
                    let before = core_config_snapshot(&g.root, &[core.name()]);
                    let mut notes = proto::remove_addon(&g.root, core, "trojan")?;
                    restart_changed_cores(g, &mut *exec, init, &before, &mut notes)?;
                    Ok(notes)
                } else if has("--cert") || has("--key") {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "trojan is Trojan-Reality (no TLS certificate); --cert/--key not accepted",
                    ))
                } else {
                    let urandom = |n: usize| -> std::io::Result<Vec<u8>> {
                        use std::io::Read;
                        let mut b = vec![0u8; n];
                        std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
                        Ok(b)
                    };
                    let server = arg("--server").unwrap_or_default();
                    let password = match arg("--password").filter(|p| !p.is_empty()) {
                        Some(p) => p,
                        None if server.is_empty() => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "--password required when --server is unset (a generated password would only exist in the subscription link)",
                            ));
                        }
                        None => {
                            const ALNUM: &[u8] =
                                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
                            let mut pw = String::new();
                            while pw.len() < 16 {
                                for b in urandom(32)? {
                                    if b < 248 && pw.len() < 16 {
                                        pw.push(ALNUM[(b % 62) as usize] as char);
                                    }
                                }
                            }
                            pw
                        }
                    };
                    let (reality_private_key, reality_public_key) =
                        match (arg("--private-key"), arg("--public-key")) {
                            (Some(priv_key), Some(pub_key)) => (priv_key, pub_key),
                            (None, None) => {
                                let mut secrets = core::Secrets::default();
                                gen_reality_keys(&mut secrets)?;
                                (secrets.reality_private_key, secrets.reality_public_key)
                            }
                            _ => {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    "--private-key and --public-key must be given together",
                                ));
                            }
                        };
                    let short_id = match arg("--short-id") {
                        Some(v) => v,
                        None => urandom(4)?.iter().map(|b| format!("{b:02x}")).collect(),
                    };
                    let spec = proto::TrojanSpec {
                        core,
                        port: match arg("--port") {
                            Some(v) => v.parse().map_err(|_| {
                                std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    "--port must be 1-65535",
                                )
                            })?,
                            None => 443,
                        },
                        password,
                        sni: arg("--sni").unwrap_or_default(),
                        reality_private_key,
                        reality_public_key,
                        short_id,
                        listen: arg("--listen").unwrap_or_else(|| "::".into()),
                        server,
                    };
                    let before = core_config_snapshot(&g.root, &[core.name()]);
                    let mut notes = proto::apply_trojan(&g.root, &spec)?;
                    restart_changed_cores(g, &mut *exec, init, &before, &mut notes)?;
                    Ok(notes)
                }
            }
            "socks5" | "socks" => {
                let core_name = arg("--core").unwrap_or_else(|| "xray".into());
                let core = core::CoreKind::parse(&core_name)?;
                if args.first().map(|s| s.as_str()) == Some("remove") {
                    let before = core_config_snapshot(&g.root, &[core.name()]);
                    let mut notes = proto::remove_addon(&g.root, core, "socks5")?;
                    restart_changed_cores(g, &mut *exec, init, &before, &mut notes)?;
                    Ok(notes)
                } else {
                    let spec = proto::SocksSpec {
                        core,
                        port: arg("--port").and_then(|v| v.parse().ok()).ok_or_else(|| {
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "--port required for socks5",
                            )
                        })?,
                        user: arg("--user").unwrap_or_default(),
                        password: arg("--pass")
                            .or_else(|| arg("--password"))
                            .unwrap_or_default(),
                        proto: arg("--proto").unwrap_or_else(|| "socks".into()),
                        listen: arg("--listen").unwrap_or_else(|| "::".into()),
                        server: arg("--server").unwrap_or_default(),
                    };
                    let before = core_config_snapshot(&g.root, &[core.name()]);
                    let mut notes = proto::apply_socks(&g.root, &spec)?;
                    restart_changed_cores(g, &mut *exec, init, &before, &mut notes)?;
                    Ok(notes)
                }
            }
            "inbound" => {
                match args.first().map(|s| s.as_str()) {
                    Some("list") => {
                        let mut lines = Vec::new();
                        for (core, rel) in [
                            ("xray", "usr/local/etc/xray/config.json"),
                            ("sing-box", "etc/sing-box/config.json"),
                        ] {
                            if let Ok(cfg) = wcfg(&g.root, rel, core == "sing-box") {
                                if let Some(a) =
                                    cfg.get("inbounds").and_then(|v| v.as_array())
                                {
                                    for ib in a {
                                        let tag = ib
                                            .get("tag")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("");
                                        let proto = ib
                                            .get("protocol")
                                            .or_else(|| ib.get("type"))
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("");
                                        let port = ib
                                            .get("port")
                                            .or_else(|| ib.get("listen_port"))
                                            .and_then(|v| v.as_u64())
                                            .unwrap_or(0);
                                        if !tag.is_empty() {
                                            lines.push(format!(
                                                "{core} {tag} {proto} :{port}"
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                        if let Ok(y) = crate::safe_open::read_capped_string(
                            g.root.join("etc/hysteria/config.yaml"),
                            crate::safe_open::CAP_CONFIG_BYTES,
                        ) {
                            for line in y.lines() {
                                if let Some(rest) = line.trim().strip_prefix("listen:") {
                                    let p = rest
                                        .rsplit(':')
                                        .next()
                                        .map(|s| s.trim().trim_matches('"'))
                                        .unwrap_or("0");
                                    lines.push(format!("hysteria hy2-in hysteria2 :{p}"));
                                }
                            }
                        }
                        if lines.is_empty() {
                            lines.push("no inbounds".into());
                        }
                        Ok(lines)
                    }
                    Some("remove") => {
                        let core_name = arg("--core").ok_or_else(|| {
                            werr("inbound remove --core xray|sing-box|hysteria --tag TAG")
                        })?;
                        let core = core::CoreKind::parse(&core_name)?;
                        let tag = arg("--tag").ok_or_else(|| {
                            werr("inbound remove --core xray|sing-box|hysteria --tag TAG")
                        })?;
                        let mut notes =
                            proto::remove_main_inbound(&g.root, core, &tag)?;
                        // Live step: standalone hysteria has no
                        // config left to restart into, so stop +
                        // disable it; xray/sing-box restart so the
                        // deleted inbound actually stops serving
                        // (recorded, not run, without the live gate).
                        if core == core::CoreKind::Hysteria {
                            wsvc(g, &mut *exec, init, "disable-now", "hysteria", &mut notes)?;
                        } else {
                            wsvc(g, &mut *exec, init, "restart", core.name(), &mut notes)?;
                        }
                        Ok(notes)
                    }
                    _ => Err(werr(
                        "inbound list | inbound remove --core xray|sing-box|hysteria --tag vless-in|xhttp|ss-in|hy2-in",
                    )),
                }
            }
            "deploy-stack" => {
                // An explicitly passed port that does not parse as
                // 1-65535 is an error, never a silent default.
                let port_arg = |flag: &str, default: u16| -> std::io::Result<u16> {
                    match arg(flag) {
                        None => Ok(default),
                        Some(v) => v.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| {
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                format!("{flag} {v:?} is not a port 1-65535"),
                            )
                        }),
                    }
                };
                deploy_stack(
                    g,
                    &arg("--core").unwrap_or_else(|| "xray".into()),
                    &arg("--mode").unwrap_or_else(|| "ALL".into()),
                    &menu::DeployAnswers {
                        server: arg("--server").unwrap_or_default(),
                        vless_port: port_arg("--vless-port", 443)?,
                        xhttp_port: port_arg("--xhttp-port", 2053)?,
                        ss_port: port_arg("--ss-port", 8443)?,
                        hy2_port: port_arg("--hy2-port", 443)?,
                        api_port: match arg("--api-port") {
                            Some(_) => Some(port_arg("--api-port", 10085)?),
                            None => None,
                        },
                        sni_explicit: arg("--sni").is_some(),
                        sni: arg("--sni").unwrap_or_else(|| "www.microsoft.com".into()),
                        hy2_domain: arg("--hy2-domain").unwrap_or_default(),
                        acme_type: arg("--acme-type").unwrap_or_default(),
                        acme_provider: arg("--acme-provider").unwrap_or_default(),
                        acme_token: arg("--acme-token").unwrap_or_default(),
                        password: arg("--password").unwrap_or_default(),
                    },
                    if has("--cn-block") {
                        Some(true)
                    } else if has("--no-cn-block") {
                        Some(false)
                    } else {
                        None
                    },
                    init,
                )
            }
            "tuic" | "anytls" | "shadowtls" | "snell" | "vless-enc" | "argo" | "xhttp-cdn"
            | "warp" | "health" | "ops" | "wallos" | "acme" | "guard" => {
                wired_cmd(cmd, args, g, &mut *exec, init)
            }
            _ => Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "cmd")),
        }
    })();
    // health diag: exit code carries the verdict (fail=1,
    // inconclusive=3), not a blanket success -- also when output
    // is suppressed (N-32: cron-quiet must not swallow the rc).
    let diag_rc = |lines: &[String]| -> i32 {
        if cmd == "health" && matches!(args.first().map(|s| s.as_str()), Some("diag") | None) {
            diag_exit_code(lines)
        } else {
            0
        }
    };
    if g.suppress_output {
        return match result {
            Ok(lines) => diag_rc(&lines),
            Err(_) => 4,
        };
    }
    match result {
        Ok(lines) => {
            let rc = diag_rc(&lines);
            // N-61: a QR symbol is only scannable as a block of
            // lines; the generic text emit joins lines with
            // "; ", which destroys the symbol. Text mode prints
            // ops qr lines verbatim, one per line; --json keeps
            // the envelope with data.lines unchanged.
            if !g.json && cmd == "ops" && args.first().map(|s| s.as_str()) == Some("qr") {
                for line in &lines {
                    println!("{line}");
                }
                return rc;
            }
            emit_lines(g.json, rc, cmd, &lines)
        }
        Err(e) => emit(g.json, 4, cmd, &format!("{cmd} failed: {e}")),
    }
}

/// "Not installed" means the state dir genuinely does not exist.
/// A path occupied by a regular file, or a metadata error other
/// than NotFound (permission, I/O, a non-directory ancestor), is a
/// true load error: `Path::is_dir()` returns false for all of
/// those and used to misreport them as not-installed ok:true rc0
/// (ds84).
fn state_not_installed(state_dir: &std::path::Path) -> bool {
    matches!(
        std::fs::metadata(state_dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

fn status(g: &Global) -> i32 {
    // Bash --status always exits 0 and prints a fixed shape. The shadow
    // prints the same headline fields from the sample state root; service
    // states are "unknown" (no service probing in Phase3A).
    match g.load_state() {
        Ok(st) => {
            if g.json {
                return emit_payload(
                    true,
                    0,
                    "status",
                    "status loaded",
                    json!({
                        "version": state::VERSION,
                        "build": state::BUILD,
                        "build_epoch": state::BUILD_EPOCH,
                        "core": st.env.get("CORE"),
                        "mode": st.env.get("MODE"),
                        "env_present": st.env_present,
                        "env_valid": st.env_problems.is_empty(),
                        "cn_block": if st.cn_block_state() == "unknown" { json!("unknown") } else { json!(st.cn_block_enabled()) },
                        "state_dir": st.root_display,
                    }),
                );
            } else {
                println!("A-Box status");
                println!(
                    "Version: {} Build: {} ({}) Init: {}",
                    state::VERSION,
                    state::BUILD,
                    state::BUILD_EPOCH,
                    schema::Init::detect(&g.root).name()
                );
                println!(
                    "Config: CORE={} MODE={}",
                    st.env.get("CORE"),
                    st.env.get("MODE")
                );
                println!("CN block: {}", st.cn_block_state());
                println!("Config file: {}/.env", st.root_display);
            }
            0
        }
        Err(e) => {
            // Missing state dir is "not installed", not an error
            // (Sydney residual: raw os error 2 with rc=0 read as a
            // failure). Other load errors keep the honest detail.
            let state_dir = if g.root_explicit && !g.state_explicit {
                g.root.join("etc/ddr")
            } else {
                g.state_dir.clone()
            };
            let not_installed = state_not_installed(&state_dir);
            if g.json {
                return if not_installed {
                    emit_payload(
                        true,
                        0,
                        "status",
                        "not installed",
                        json!({"build": state::BUILD, "installed": false, "core": "", "mode": ""}),
                    )
                } else {
                    // N-60: a true load error is ok:false + rc4
                    // (text status keeps the Bash exit-0 contract;
                    // not-installed above stays ok:true rc0).
                    emit_payload(
                        true,
                        4,
                        "status",
                        &e,
                        json!({"build": state::BUILD, "error": e}),
                    )
                };
            } else {
                println!("A-Box status");
                println!("Build: {} ({})", state::BUILD, state::BUILD_EPOCH);
                println!("Config: CORE= MODE=");
                if not_installed {
                    println!("State: not installed (no etc/ddr state dir)");
                } else {
                    println!("State: {e}");
                }
            }
            0 // Bash --status text mode is hard-coded exit 0 (N-60: JSON true errors returned 4 above).
        }
    }
}

fn inspect(g: &Global) -> i32 {
    match g.load_state() {
        Ok(st) => {
            let v = st.inspect_json();
            if g.json {
                return emit_payload(true, 0, "inspect", "inspect loaded", v);
            } else {
                println!("A-Box inspect (read-only shadow)");
                println!("Build: {} ({})", state::BUILD, state::BUILD_EPOCH);
                println!("State dir: {} (open: {})", st.root_display, st.open_method);
                println!(
                    "Env: present={} valid={} CORE={} MODE={}",
                    st.env_present,
                    st.env_problems.is_empty(),
                    st.env.get("CORE"),
                    st.env.get("MODE")
                );
                for p in &st.env_problems {
                    println!("  env problem: {p}");
                }
                println!(
                    "CN block: enabled={} tier={} hktwmo={} ip_merge_apnic={}",
                    st.cn_block_enabled(),
                    st.whitelist_tier(),
                    st.policy_bool("block_hktwmo", false),
                    st.policy_bool("ip_merge_apnic", true)
                );
                println!(
                    "Specified IP (SS_WHITELIST_IP): {}",
                    st.env.get("SS_WHITELIST_IP")
                );
                for c in &st.cores {
                    println!(
                        "Core {}: version={} floor={} ({}) pin={} inbounds={}",
                        c["core"].as_str().unwrap_or(""),
                        c["version"].as_str().unwrap_or("-"),
                        c["floor"].as_str().unwrap_or("-"),
                        c["floor_status"].as_str().unwrap_or(""),
                        c["pin"].as_str().unwrap_or("-"),
                        c["inbounds"]
                    );
                }
                for cert in &st.certs {
                    println!(
                        "Cert {}: {} days remaining",
                        cert["file"].as_str().unwrap_or(""),
                        cert["days_remaining"]
                    );
                }
                for p in st
                    .policy_problems
                    .iter()
                    .chain(&st.routing_problems)
                    .chain(&st.registry_problems)
                    .chain(&st.users_problems)
                    .chain(&st.problems)
                {
                    println!("  problem: {p}");
                }
            }
            0
        }
        Err(e) => {
            if g.json {
                emit(true, 1, "inspect", &format!("inspect failed: {e}"))
            } else {
                eprintln!("inspect: {e}");
                1
            }
        }
    }
}

/// deploy-stack shared by the CLI and the main-menu deploy Q&A:
/// builds the manifest and runs the one deploy_converge path
/// (atomic Tx + units + prune + firewall + restart + reality
/// verify). `cn_block: None` preserves the existing policy -- a
/// plain redeploy must never silently switch CN blocking off;
/// only an explicit Some(true/false) writes it. Core binaries
/// arrive via the core command or OTA; this never fakes a
/// download. A non-empty answers.password replaces the saved
/// SS-2022/Hy2 secret and is never echoed in notes.
fn deploy_stack(
    g: &Global,
    core_name: &str,
    mode: &str,
    answers: &menu::DeployAnswers,
    cn_block: Option<bool>,
    init: schema::Init,
) -> std::io::Result<Vec<String>> {
    menu::password_ok(mode, &answers.password)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let mut manifest = json!({
        "deploy": {
            "core": env_core_name(core_name), "mode": mode, "server": answers.server,
            "sni": answers.sni,
            "hy2_domain": answers.hy2_domain,
            "acme_type": answers.acme_type,
            "acme_provider": answers.acme_provider,
            "acme_token": answers.acme_token,
            "ports": {
                "vless": answers.vless_port,
                "xhttp": answers.xhttp_port,
                "ss": answers.ss_port,
                "hy2": answers.hy2_port,
            }
        }
    });
    if let Some(api) = answers.api_port {
        manifest["deploy"]["ports"]["api"] = json!(api);
    }
    if let Some(cb) = cn_block {
        manifest["deploy"]["cn_block"] = json!(cb);
        manifest["policy"] = json!({"cn_block": cb});
    }
    // Preflight before any write: an unsupported core/mode (or bad
    // SNI/port) must fail with the tree untouched.
    core::DeploySpec::from_manifest(&manifest)?;
    deploy_converge(
        g,
        &manifest,
        Some(&answers.password),
        answers.sni_explicit,
        init,
    )
}

/// Restart argv plan for deployed cores, Bash service_manager start
/// order: systemd daemon-reload once, then per core enable ->
/// restart -> is-active; OpenRC rc-update add -> rc-service restart
/// -> status (no daemon-reload).
fn restart_plan(cores: &[&str], init: schema::Init) -> Vec<Vec<String>> {
    let mut plan: Vec<Vec<String>> = Vec::new();
    match init {
        schema::Init::Systemd => {
            plan.push(vec!["systemctl".into(), "daemon-reload".into()]);
            for c in cores {
                for action in ["enable", "restart", "is-active"] {
                    plan.push(vec![
                        "systemctl".into(),
                        action.into(),
                        format!("{c}.service"),
                    ]);
                }
            }
        }
        schema::Init::OpenRc => {
            for c in cores {
                plan.push(vec![
                    "rc-update".into(),
                    "add".into(),
                    (*c).into(),
                    "default".into(),
                ]);
                plan.push(vec!["rc-service".into(), (*c).into(), "restart".into()]);
                plan.push(vec!["rc-service".into(), (*c).into(), "status".into()]);
            }
        }
    }
    plan
}

/// Execute restart_plan under the live dual gate. Offline/sandbox:
/// one explicit skipped note naming every command that would run
/// (never a silent no-op, never claimed restarted). Live: a failed
/// enable/restart, or a core not active afterwards, is an error --
/// configs are already committed, so the message says so instead
/// of claiming a rollback that did not happen. A Skipped outcome
/// (unit/binary/systemctl missing) is fatal here, matching the
/// svc/service legs: the deploy must not claim success while the
/// core was never restarted ("not claimed done", ds84).
fn restart_deployed_services(
    g: &Global,
    cores: &[&str],
    init: schema::Init,
    notes: &mut Vec<String>,
) -> std::io::Result<()> {
    let plan = restart_plan(cores, init);
    if !live_allowed(g) {
        notes.push(i18n::trf(
            &g.lang,
            "v202_live_skipped_restart",
            &[
                &cores.join(","),
                &plan
                    .iter()
                    .map(|a| a.join(" "))
                    .collect::<Vec<_>>()
                    .join("; "),
            ],
        ));
        return Ok(());
    }
    let mut exec = make_executor(g);
    let run = |exec: &mut dyn apply::Executor,
               action: &str,
               unit: Option<&str>|
     -> std::io::Result<apply::live::SvcReport> {
        match init {
            schema::Init::Systemd => apply::live::systemctl(&g.root, exec, action, unit),
            schema::Init::OpenRc => {
                apply::live::openrc(&g.root, exec, action, unit.unwrap_or_default())
            }
        }
    };
    let committed = "deploy configs committed but service restart failed";
    if init == schema::Init::Systemd {
        match run(&mut *exec, "daemon-reload", None) {
            Ok(rep) if matches!(rep.outcome, apply::live::SvcOutcome::Skipped(_)) => {
                return Err(std::io::Error::other(format!(
                    "{committed}: daemon-reload skipped: {:?}",
                    rep.outcome
                )))
            }
            Ok(rep) => notes.push(format!("live: daemon-reload={:?}", rep.outcome)),
            Err(e) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("{committed}: daemon-reload: {e}"),
                ))
            }
        }
    }
    for c in cores {
        for action in ["enable", "restart"] {
            match run(&mut *exec, action, Some(c)) {
                Ok(rep) if matches!(rep.outcome, apply::live::SvcOutcome::Skipped(_)) => {
                    return Err(std::io::Error::other(format!(
                        "{committed}: {c} {action} skipped: {:?}",
                        rep.outcome
                    )))
                }
                Ok(rep) => notes.push(format!("live: {c}:{action}={:?}", rep.outcome)),
                Err(e) => {
                    return Err(std::io::Error::new(
                        e.kind(),
                        format!("{committed}: {c} {action}: {e}"),
                    ))
                }
            }
        }
        // Bash sleeps 2s before the is-active verdict so a core
        // that dies on startup is not read as up.
        std::thread::sleep(std::time::Duration::from_secs(2));
        match run(&mut *exec, "is-active", Some(c)) {
            Ok(rep) => {
                if matches!(rep.outcome, apply::live::SvcOutcome::Skipped(_)) {
                    return Err(std::io::Error::other(format!(
                        "{committed}: {c} is-active skipped: {:?}",
                        rep.outcome
                    )));
                }
                if rep.outcome == apply::live::SvcOutcome::Active(false) {
                    return Err(std::io::Error::other(format!(
                        "{committed}: {c} not active after restart"
                    )));
                }
                notes.push(format!("live: {c}:is-active={:?}", rep.outcome));
            }
            Err(e) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("{committed}: {c} is-active: {e}"),
                ))
            }
        }
    }
    Ok(())
}

// ------------------------------------------------- menu sub-pages
// Every main/toolbox feature opens its Bash sub-page
// (menu_pages) and options really execute: existing Rust
// internals / CLI logic under the sandbox --root, live actions
// behind the live dual gate. A genuinely missing backend says
// so in Chinese after the option runs; no CLI-command hint is
// ever printed as a substitute for a feature.

enum Flow {
    Back,
    Eof,
    Choice(u32),
}

struct MenuCtx<'a> {
    g: &'a Global,
    theme: Theme,
    lang: String,
    stdin: std::io::BufReader<std::io::StdinLock<'a>>,
}

/// E4: hard cap on one menu input line. The longest legitimate
/// answer (token/password/path) is far below this; anything
/// longer is truncated and the rest of the line discarded so a
/// pasted megabyte cannot be echoed back or held in memory.
const MENU_LINE_CAP: usize = 8192;

/// E3: strip terminal control characters (ESC/OSC introducers,
/// C0/C1, DEL) from operator input before it is stored or echoed,
/// so a pasted escape sequence cannot drive the root terminal
/// (OSC52 clipboard, title, hyperlinks). Tab is kept.
pub fn sanitize_menu_input(s: &str) -> String {
    s.chars()
        .filter(|c| *c == '\t' || !c.is_control())
        .collect()
}

/// Sentinel ask_plain returns for invalid UTF-8. The control
/// character makes choice/port/domain validators reject it on the
/// ask_plain paths (main/toolbox/choose). On the ask() path it
/// must be recognised BEFORE sanitize_menu_input strips the
/// control character, which used to leave the ordinary string
/// "invalid-utf8" that free-text fields could store as a real
/// answer (ds84); ask() therefore maps it to None (abort/back,
/// like EOF) after the invalid-UTF-8 message already printed.
const INVALID_UTF8_SENTINEL: &str = "\u{1}invalid-utf8";

fn menu_answer(raw: String) -> Option<String> {
    if raw.trim() == INVALID_UTF8_SENTINEL {
        None
    } else {
        Some(sanitize_menu_input(raw.trim()))
    }
}

/// Truncate an over-long menu line to MENU_LINE_CAP without
/// splitting a multi-byte UTF-8 character: a cut through a
/// character used to make valid input read as invalid UTF-8
/// (ds84). A genuinely invalid sequence earlier in the line is
/// left untouched so it is still reported as invalid.
fn truncate_menu_line(buf: &mut Vec<u8>) {
    buf.truncate(MENU_LINE_CAP);
    if let Err(e) = std::str::from_utf8(buf) {
        if e.error_len().is_none() {
            // Incomplete multi-byte character at the cut point.
            buf.truncate(e.valid_up_to());
        }
    }
}

use menu::Theme;

impl MenuCtx<'_> {
    fn clear(&self) {
        use std::io::{IsTerminal, Write};
        if !std::io::stdout().is_terminal() {
            return;
        }
        match std::env::var("TERM").as_deref() {
            Ok("") | Ok("dumb") | Ok("unknown") | Err(_) => return,
            _ => {}
        }
        print!("\x1b[2J\x1b[H");
        let _ = std::io::stdout().flush();
    }

    fn ask_plain(&mut self, prompt: &str) -> Option<String> {
        use std::io::{BufRead, Read, Write};
        print!("{prompt}");
        let _ = std::io::stdout().flush();
        // E4: bounded read. Take at most MENU_LINE_CAP+1 bytes up
        // to the newline; if the line is longer, drain and drop
        // the remainder in bounded chunks.
        let mut buf: Vec<u8> = Vec::new();
        let n = {
            let mut limited = (&mut self.stdin).take((MENU_LINE_CAP + 1) as u64);
            match limited.read_until(b'\n', &mut buf) {
                Ok(n) => n,
                Err(_) => return None,
            }
        };
        if n == 0 {
            return None; // EOF
        }
        let mut truncated = false;
        if !buf.ends_with(b"\n") && buf.len() > MENU_LINE_CAP {
            truncated = true;
            truncate_menu_line(&mut buf);
            // Drain the rest of the over-long line.
            loop {
                let mut chunk: Vec<u8> = Vec::new();
                let mut limited = (&mut self.stdin).take(8192);
                match limited.read_until(b'\n', &mut chunk) {
                    Ok(0) => break,
                    Ok(_) if chunk.ends_with(b"\n") => break,
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
        }
        while buf.ends_with(b"\n") || buf.ends_with(b"\r") {
            buf.pop();
        }
        match String::from_utf8(buf) {
            Ok(mut l) => {
                if truncated {
                    l.push('\u{2026}');
                }
                Some(l)
            }
            Err(_) => {
                // E4: invalid UTF-8 is named, not silently EOF.
                // The sentinel carries a control character so
                // every downstream validator (choice, port,
                // domain, password, confirm) rejects it instead
                // of treating it as empty/default.
                println!(
                    "{}",
                    self.theme.red(&format!(
                        "{}: (invalid UTF-8)",
                        menu_pages::trx(&self.lang, "invalid_input")
                    ))
                );
                Some(INVALID_UTF8_SENTINEL.to_string())
            }
        }
    }

    fn ask(&mut self, prompt: &str) -> Option<String> {
        let p = self.theme.cyan(prompt);
        // E3: non-secret answers never legitimately contain
        // terminal controls; strip them before storage/echo.
        self.ask_plain(&p).and_then(menu_answer)
    }

    fn ask_secret(&mut self, prompt: &str) -> Option<String> {
        // N-32: Ctrl+C during a no-echo prompt must restore the
        // terminal before dying, or the shell inherits ECHO off.
        struct SavedTermios(std::cell::UnsafeCell<Option<libc::termios>>);
        unsafe impl Sync for SavedTermios {}
        static SAVED: SavedTermios = SavedTermios(std::cell::UnsafeCell::new(None));
        extern "C" fn restore_and_reraise(sig: libc::c_int) {
            unsafe {
                if let Some(t) = *SAVED.0.get() {
                    libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &t);
                }
                libc::signal(sig, libc::SIG_DFL);
                libc::raise(sig);
            }
        }
        // Block SIGINT/SIGTERM while SAVED/handlers/termios are
        // being installed or torn down (b31-6): the handler reads
        // SAVED concurrently with the main thread's writes, a
        // data race that can restore a torn termios. A signal
        // arriving while blocked is delivered after unblock,
        // by then with the default disposition restored.
        unsafe fn block_signals() -> libc::sigset_t {
            let mut set: libc::sigset_t = std::mem::zeroed();
            let mut old: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGINT);
            libc::sigaddset(&mut set, libc::SIGTERM);
            libc::sigprocmask(libc::SIG_BLOCK, &set, &mut old);
            old
        }
        unsafe fn unblock_signals(old: &libc::sigset_t) {
            libc::sigprocmask(libc::SIG_SETMASK, old, std::ptr::null_mut());
        }
        let mut saved: Option<libc::termios> = None;
        unsafe {
            if libc::isatty(libc::STDIN_FILENO) == 1 {
                // b31-5: on a TTY, echo must provably be off
                // before reading. tcgetattr/tcsetattr failure
                // aborts the prompt instead of reading the
                // secret with echo enabled.
                let old_mask = block_signals();
                let mut t: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(libc::STDIN_FILENO, &mut t) != 0 {
                    unblock_signals(&old_mask);
                    eprintln!("cannot read terminal settings; secret prompt aborted (echo state unproven)");
                    return None;
                }
                let orig = t;
                t.c_lflag &= !libc::ECHO;
                if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &t) != 0 {
                    unblock_signals(&old_mask);
                    eprintln!("cannot disable terminal echo; secret prompt aborted");
                    return None;
                }
                saved = Some(orig);
                *SAVED.0.get() = Some(orig);
                libc::signal(libc::SIGINT, restore_and_reraise as *const () as usize);
                libc::signal(libc::SIGTERM, restore_and_reraise as *const () as usize);
                unblock_signals(&old_mask);
            }
        }
        // Raw path: a secret containing control characters must
        // reach password_ok and be rejected, not silently
        // rewritten by sanitize_menu_input.
        let p = self.theme.cyan(prompt);
        let r = self.ask_plain(&p).map(|l| l.trim().to_string());
        if let Some(t) = saved {
            unsafe {
                let old_mask = block_signals();
                if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &t) != 0 {
                    eprintln!("warning: failed to restore terminal echo");
                }
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
                *SAVED.0.get() = None;
                unblock_signals(&old_mask);
            }
            println!();
        }
        r
    }

    fn invalid(&self, input: &str) {
        // b31-7: never echo raw control sequences to the root
        // terminal, whichever caller forgot to sanitize.
        println!(
            "{}",
            menu_pages::invalid_line(&self.lang, self.theme, &sanitize_menu_input(input))
        );
        std::thread::sleep(std::time::Duration::from_secs(1));
    }

    /// Bash pause_return: TTY only, press_return prompt.
    fn pause(&mut self) {
        use std::io::IsTerminal;
        if std::io::stdin().is_terminal() {
            let p = menu_pages::trx(&self.lang, "press_return").to_string();
            let _ = self.ask_plain(&p);
        }
    }

    /// Render a sub-page and read one choice; invalid input is
    /// echoed in RED and the page redraws (Bash submenu loop).
    fn choose(&mut self, page: &menu_pages::Page) -> Flow {
        loop {
            self.clear();
            print!("{}", menu_pages::render(&self.lang, self.theme, page));
            let prompt = menu_pages::select_prompt(&self.lang, page.max());
            let Some(raw) = self.ask_plain(&prompt) else {
                return Flow::Eof;
            };
            let line = menu::normalize_digits(sanitize_menu_input(raw.trim()).trim());
            if line.is_empty() || line == "0" {
                return Flow::Back;
            }
            match line.parse::<u32>() {
                Ok(n) if page.has(n) => return Flow::Choice(n),
                _ => self.invalid(&line),
            }
        }
    }

    fn confirm(&mut self, prompt: &str) -> Option<bool> {
        // Bash confirm_yes_no + is_yes: y/yes any case; EOF refuses.
        self.ask(prompt).map(|v| i18n::is_yes(v.trim()))
    }

    /// Prompt + localized "[y/n] (Enter = No): " suffix (only for
    /// table values that do not already carry "[y/n]").
    fn confirm_yn(&mut self, prompt: &str) -> Option<bool> {
        let full = format!("{prompt}{}", i18n::yn_suffix(&self.lang));
        self.confirm(&full)
    }

    /// Missing backend / closed gate: say so plainly (Chinese
    /// reason), never print a CLI hint as the feature.
    fn not_impl(&mut self, reason: &str) {
        println!(
            "{}",
            self.theme
                .yellow(&i18n::trf(&self.lang, "v202_not_implemented", &[reason]))
        );
        self.pause();
    }

    /// N-28: menu direct writes take the same dual-version lock
    /// as CLI writes; a held lock refuses the write loudly
    /// instead of racing a concurrent deploy/CLI.
    fn menu_write_lock(&mut self) -> Option<tx::Lock> {
        match tx::acquire_lock(self.root()) {
            Ok(l) => Some(l),
            Err(e) => {
                println!(
                    "{}",
                    self.theme.red(&i18n::trf(
                        &self.lang,
                        "v202_lock_busy",
                        &[&(e).to_string()]
                    ))
                );
                self.pause();
                None
            }
        }
    }

    fn gate_refused(&mut self) -> bool {
        if prod_apply_allowed(self.g) {
            return false;
        }
        println!(
            "{}",
            self.theme
                .yellow(i18n::tr(&self.lang, "v202_prod_not_approved"))
        );
        self.pause();
        true
    }

    /// Run an existing CLI-logic leg for real, then pause.
    fn run_phase(&mut self, cmd: &str, args: &[&str], write: bool) {
        if write && self.gate_refused() {
            return;
        }
        let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let _ = phase5_cmd(cmd, &argv, self.g);
        self.pause();
    }

    fn run_domain(&mut self, cmd: &str, args: &[&str]) {
        if self.gate_refused() {
            return;
        }
        let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let _ = domain_cmd(cmd, &argv, self.g);
        self.pause();
    }

    fn report(&mut self, r: std::io::Result<Vec<String>>) {
        match r {
            Ok(notes) => {
                for n in notes {
                    println!("{}", self.theme.green(&n));
                }
            }
            Err(e) => println!(
                "{}",
                self.theme
                    .red(&i18n::trf(&self.lang, "v202_failed", &[&(e).to_string()]))
            ),
        }
        self.pause();
    }

    fn root(&self) -> &std::path::Path {
        &self.g.root
    }

    /// (core, tag, protocol, port) rows from live configs under
    /// the root: xray + sing-box inbounds, Hy2 listen port.
    fn inbounds(&self) -> Vec<(String, String, String, u64)> {
        let mut rows = Vec::new();
        for (core, rel) in [
            ("xray", "usr/local/etc/xray/config.json"),
            ("sing-box", "etc/sing-box/config.json"),
        ] {
            let Ok(text) = crate::safe_open::read_capped_string(
                self.root().join(rel),
                crate::safe_open::CAP_CONFIG_BYTES,
            ) else {
                continue;
            };
            let Ok(cfg) =
                serde_json::from_str::<Value>(&jsonc::strip_comments(&text).unwrap_or_default())
            else {
                continue;
            };
            if let Some(arr) = cfg.get("inbounds").and_then(|v| v.as_array()) {
                for ib in arr {
                    let tag = ib.get("tag").and_then(|v| v.as_str()).unwrap_or("");
                    let proto = ib
                        .get("protocol")
                        .or_else(|| ib.get("type"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let port = ib
                        .get("port")
                        .or_else(|| ib.get("listen_port"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    if !tag.is_empty() {
                        rows.push((core.into(), tag.into(), proto.into(), port));
                    }
                }
            }
        }
        if let Ok(y) = crate::safe_open::read_capped_string(
            self.root().join("etc/hysteria/config.yaml"),
            crate::safe_open::CAP_CONFIG_BYTES,
        ) {
            for line in y.lines() {
                if let Some(rest) = line.trim().strip_prefix("listen:") {
                    if let Some(p) = rest
                        .rsplit(':')
                        .next()
                        .and_then(|s| s.trim().trim_matches('"').parse::<u64>().ok())
                    {
                        rows.push(("hysteria".into(), "hy2-in".into(), "hysteria2".into(), p));
                    }
                }
            }
        }
        rows
    }

    fn env_get(&self, key: &str) -> String {
        let text = crate::safe_open::read_capped_string(
            self.root().join("etc/ddr/.env"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap_or_default();
        envfile::parse_env(&text).get(key).to_string()
    }
}

impl MenuCtx<'_> {
    // ---- main 12 view nodes ----
    fn page_view_nodes(&mut self) -> bool {
        loop {
            match self.choose(&menu_pages::view_nodes()) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    let env_path = self.root().join("etc/ddr/.env");
                    match crate::safe_open::read_capped_string(
                        &env_path,
                        crate::safe_open::CAP_CONFIG_BYTES,
                    ) {
                        Ok(text) => {
                            for line in text.lines() {
                                // Redact by KEY name (never by value
                                // content): UUID, *_PASS, SHORT_ID,
                                // OBFS, tokens and friends must not
                                // leak onto the terminal / logs.
                                let (key, secret) = env_line_secret_key(line);
                                if secret {
                                    println!("{key}=<redacted>");
                                } else {
                                    println!("{line}");
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!(
                            "{}",
                            self.theme.yellow(menu_pages::trx(
                                &self.lang,
                                "view_config_no_persisted_vars"
                            ))
                        ),
                        Err(e) => println!(
                            "{}",
                            self.theme.red(&i18n::trf(
                                &self.lang,
                                "v202_failed",
                                &[&(e).to_string()]
                            ))
                        ),
                    }
                    // Inbounds come from the core configs, not
                    // .env: show them even when .env is missing
                    // or unreadable.
                    for (core, tag, proto, port) in self.inbounds() {
                        println!("{core} {tag} {proto} :{port}");
                    }
                    self.pause();
                }
                Flow::Choice(2) => {
                    let f = self.root().join("etc/ddr/subscribe/uri-list.txt");
                    match crate::safe_open::read_capped_string(
                        &f,
                        crate::safe_open::CAP_CONFIG_BYTES,
                    ) {
                        Ok(t) => print!("{t}"),
                        Err(_) => println!(
                            "{}",
                            self.theme.yellow(i18n::tr(&self.lang, "v202_no_sub_links"))
                        ),
                    }
                    self.pause();
                }
                Flow::Choice(_) => {
                    let mut exec = make_executor(self.g);
                    match toolbox::probe_public_ip(
                        exec.as_mut(),
                        toolbox::read_ip_pref(self.root()),
                    ) {
                        Ok(ip) => {
                            let _ = toolbox::cache_public_ip(self.root(), ip);
                            println!(
                                "{}",
                                self.theme.green(&i18n::trf(
                                    &self.lang,
                                    "v202_public_ip",
                                    &[&(ip).to_string()]
                                ))
                            );
                        }
                        Err(e) => println!(
                            "{}",
                            self.theme.red(&i18n::trf(
                                &self.lang,
                                "v202_public_ip_fail",
                                &[&(e).to_string()]
                            ))
                        ),
                    }
                    self.pause();
                }
            }
        }
    }

    // ---- main 13 manual ----
    fn page_help(&mut self) -> bool {
        self.clear();
        print!(
            "{}",
            menu_pages::render(&self.lang, self.theme, &menu_pages::help_manual())
        );
        println!("{}", menu_pages::manual_text(&self.lang));
        self.pause();
        false
    }

    // ---- main 14 OTA ----
    /// N23 menu leg: live dual gate + lock, then the guarded
    /// upgrade (digest verify -> install -> restart ->
    /// health gate -> rollback on failure).
    fn run_core_upgrade(&mut self, core: &str, ver: &str, sha: &str) {
        if self.gate_refused() {
            return;
        }
        if !live_allowed(self.g) {
            self.not_impl(i18n::tr(&self.lang, "v202_core_upgrade_live"));
            return;
        }
        let _lock = match tx::acquire_lock(self.root()) {
            Ok(l) => l,
            Err(e) => {
                self.report(Err(werr(format!("lock: {e}"))));
                return;
            }
        };
        let mut exec = make_executor(self.g);
        let r = core_upgrade_guarded(
            self.root(),
            &mut *exec,
            true,
            schema::Init::detect(self.root()),
            core,
            ver,
            sha,
            None,
        );
        self.report(r);
    }

    fn page_ota(&mut self) -> bool {
        loop {
            match self.choose(&menu_pages::ota()) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    let Some(pkg) = self.ask(i18n::tr(&self.lang, "v202_ask_ota_pkg")) else {
                        return true;
                    };
                    if pkg == "0" {
                        continue;
                    }
                    if pkg.is_empty() {
                        self.run_domain("ota", &["update"]);
                        continue;
                    }
                    let Some(meta) = self.ask(i18n::tr(&self.lang, "v202_ask_ota_meta")) else {
                        return true;
                    };
                    self.run_domain("ota", &["--pkg", &pkg, "--meta", &meta]);
                }
                Flow::Choice(2) => {
                    let Some(dir) = self.ask(i18n::tr(&self.lang, "v202_ask_geo_dir")) else {
                        return true;
                    };
                    if dir.is_empty() {
                        if live_allowed(self.g) {
                            self.run_phase("geo-update", &[], true);
                        } else {
                            self.not_impl(i18n::tr(&self.lang, "v202_geo_fetch_live"));
                        }
                    } else {
                        self.run_phase("geo-update", &["--from-dir", &dir], true);
                    }
                }
                Flow::Choice(3) => {
                    let Some(core) = self.ask(i18n::tr(&self.lang, "v202_ask_core_name")) else {
                        return true;
                    };
                    let Some(ver) = self.ask(i18n::tr(&self.lang, "v202_ask_target_version"))
                    else {
                        return true;
                    };
                    if core.is_empty() || ver.is_empty() {
                        continue;
                    }
                    // N23: digest is mandatory; restart +
                    // health gate + rollback inside the helper.
                    let Some(sha) = self.ask(i18n::tr(&self.lang, "v202_ask_sha256")) else {
                        return true;
                    };
                    if !valid_sha256_hex(&sha) {
                        println!(
                            "{}",
                            self.theme.red(i18n::tr(&self.lang, "v202_sha256_invalid"))
                        );
                        self.pause();
                        continue;
                    }
                    self.run_core_upgrade(&core, &ver, &sha);
                }
                Flow::Choice(4) => {
                    println!(
                        "{}",
                        self.theme
                            .bold_green(menu_pages::trx(&self.lang, "show_core_pin_docs_title"))
                    );
                    for core in ["xray", "sing-box", "hysteria", "shadowsocks"] {
                        println!(
                            "{}",
                            i18n::trf(
                                &self.lang,
                                "v202_auto_stable",
                                &[core, ops::core_version_floor(core).unwrap_or("-")]
                            )
                        );
                    }
                    println!("{}", i18n::tr(&self.lang, "v202_core_pin_docs_auto"));
                    println!("{}", i18n::tr(&self.lang, "v202_core_pin_docs_explicit"));
                    self.pause();
                }
                Flow::Choice(5) => {
                    let Some(core) = self.ask(i18n::tr(&self.lang, "v202_ask_latest_core")) else {
                        return true;
                    };
                    let Some(ver) = self.ask(i18n::tr(&self.lang, "v202_ask_latest_version"))
                    else {
                        return true;
                    };
                    if core.is_empty() || ver.is_empty() {
                        continue;
                    }
                    let Some(sha) = self.ask(i18n::tr(&self.lang, "v202_ask_sha256")) else {
                        return true;
                    };
                    if !valid_sha256_hex(&sha) {
                        println!(
                            "{}",
                            self.theme.red(i18n::tr(&self.lang, "v202_sha256_invalid"))
                        );
                        self.pause();
                        continue;
                    }
                    match self.confirm_yn(i18n::tr(&self.lang, "v202_confirm_trial")) {
                        Some(true) => self.run_core_upgrade(&core, &ver, &sha),
                        Some(false) => println!(
                            "{}",
                            self.theme.yellow(i18n::tr(&self.lang, "v202_cancelled"))
                        ),
                        None => return true,
                    }
                }
                Flow::Choice(_) => {
                    if self.page_core_rollback() {
                        return true;
                    }
                }
            }
        }
    }

    fn page_core_rollback(&mut self) -> bool {
        loop {
            let mut lines = Vec::new();
            for core in ["xray", "sing-box", "hysteria", "shadowsocks"] {
                lines.push(menu_pages::raw(menu_pages::trxf(
                    &self.lang,
                    "core_rollback_line",
                    &[core, "-", "-"],
                )));
            }
            match self.choose(&menu_pages::core_rollback(lines)) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(5) => {
                    // E1/N-28: direct writes take the write lock.
                    let Some(_lock) = self.menu_write_lock() else {
                        continue;
                    };
                    // Clear pins: remove pin state files if present.
                    let mut removed = 0;
                    let mut failures: Vec<String> = Vec::new();
                    // Bash core_pin_file: core-history/<core>.pin
                    for rel in [
                        "etc/ddr/core-history/xray.pin",
                        "etc/ddr/core-history/sing-box.pin",
                        "etc/ddr/core-history/hysteria.pin",
                        "etc/ddr/core-history/shadowsocks.pin",
                        "etc/ddr/core-pins.json",
                        "etc/ddr/.core-pins",
                    ] {
                        match std::fs::remove_file(self.root().join(rel)) {
                            Ok(()) => removed += 1,
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => failures.push(format!("{rel}: {e}")),
                        }
                    }
                    // b32: mutation is done; do not hold the
                    // write lock across printing/pause.
                    drop(_lock);
                    println!(
                        "{}",
                        self.theme.green(&format!(
                            "{} ({removed})",
                            menu_pages::trx(&self.lang, "core_pin_cleared")
                        ))
                    );
                    // A pin that survives must be named: it still
                    // steers later upgrade/rollback selection.
                    for f in &failures {
                        println!(
                            "{}",
                            self.theme
                                .red(&i18n::trf(&self.lang, "v202_failed", &[f.as_str()]))
                        );
                    }
                    self.pause();
                }
                Flow::Choice(n) => {
                    let core = ["xray", "sing-box", "hysteria", "shadowsocks"][(n - 1) as usize];
                    self.run_phase("core-rollback", &["--name", core], true);
                }
            }
        }
    }

    // ---- main 15 / toolbox 7 optimize ----
    fn autoupdate_on(&self) -> bool {
        let mut exec = apply::RecordExecutor(Vec::new());
        bootstrap_guard::autoupdate_status(
            self.root(),
            &mut exec,
            false,
            bootstrap_guard::detect_distro(self.root()),
        )
        .unwrap_or_else(|| {
            crate::safe_open::read_capped_string(
                self.root().join("etc/apt/apt.conf.d/20auto-upgrades"),
                crate::safe_open::CAP_CONFIG_BYTES,
            )
            .map(|t| {
                t.lines()
                    .any(|l| l.contains("Unattended-Upgrade") && l.contains("\"1\""))
            })
            .unwrap_or(false)
        })
    }

    fn page_optimize(&mut self) -> bool {
        loop {
            match self.choose(&menu_pages::optimize(self.autoupdate_on())) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    if self.gate_refused() {
                        continue;
                    }
                    // N25: snapshot-once + live sysctl --system
                    // (whitelist shape belongs to live.rs; a
                    // refusal fails closed and rolls the file
                    // back inside optimize_apply).
                    let mut exec = make_executor(self.g);
                    let r =
                        optimize_apply(&self.lang, self.root(), &mut *exec, live_allowed(self.g));
                    if r.is_ok() {
                        let _ = phase5_cmd("ops", &["audit".to_string()], self.g);
                    }
                    self.report(r);
                }
                Flow::Choice(2) => {
                    if self.gate_refused() {
                        continue;
                    }
                    let mut exec = make_executor(self.g);
                    let r =
                        optimize_restore(&self.lang, self.root(), &mut *exec, live_allowed(self.g));
                    self.report(r);
                }
                Flow::Choice(_) => {
                    let on = !self.autoupdate_on();
                    self.run_phase(
                        "guard",
                        &["autoupdate", if on { "on" } else { "off" }],
                        true,
                    );
                }
            }
        }
    }

    // ---- main 16 cleanup ----
    fn page_cleanup(&mut self) -> bool {
        loop {
            match self.choose(&menu_pages::cleanup()) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    if self.page_cleanup_single() {
                        return true;
                    }
                }
                Flow::Choice(2) => match self.confirm_yn(menu_pages::trx(&self.lang, "cl_m_all")) {
                    Some(true) => self.run_phase("uninstall", &["--family", "all"], true),
                    Some(false) => {
                        println!(
                            "{}",
                            self.theme
                                .green(menu_pages::trx(&self.lang, "remove_cancelled"))
                        );
                        self.pause();
                    }
                    None => return true,
                },
                Flow::Choice(_) => {
                    match self.confirm_yn(menu_pages::trx(&self.lang, "cl_m_reset")) {
                        Some(true) => {
                            // N22: reset = uninstall only. The
                            // old rollback-legacy leg resurrected
                            // the legacy generation right after
                            // a full cleanup; it stays available
                            // as its own CLI command, never as a
                            // cleanup side effect.
                            self.run_phase("uninstall", &["--family", "all"], true);
                        }
                        Some(false) => {
                            println!(
                                "{}",
                                self.theme
                                    .green(menu_pages::trx(&self.lang, "remove_cancelled"))
                            );
                            self.pause();
                        }
                        None => return true,
                    }
                }
            }
        }
    }

    fn page_cleanup_single(&mut self) -> bool {
        let rows = self.inbounds();
        if rows.is_empty() {
            println!(
                "{}",
                self.theme.yellow(menu_pages::trx(&self.lang, "cl_none"))
            );
            self.pause();
            return false;
        }
        let options: Vec<(u32, menu_pages::Text)> = rows
            .iter()
            .enumerate()
            .map(|(i, (core, tag, proto, port))| {
                (
                    (i + 1) as u32,
                    menu_pages::raw(format!("{proto} {tag} :{port} ({core})")),
                )
            })
            .collect();
        let page = menu_pages::Page::new(menu_pages::key("cl_m_single"), options)
            .back(menu_pages::key("back_to_parent"));
        match self.choose(&page) {
            Flow::Eof => true,
            Flow::Back => false,
            Flow::Choice(n) => {
                let (core, tag, proto, _) = &rows[(n - 1) as usize];
                let label = format!("{proto} {tag} ({core})");
                match self.confirm_yn(&format!(
                    "{} {label}",
                    menu_pages::trx(&self.lang, "cl_confirm_one")
                )) {
                    Some(true) => {
                        // Remove via the owning leg: proto2 remove /
                        // trojan/socks5 remove / family uninstall.
                        match proto.as_str() {
                            "tuic" => self.run_phase("tuic", &["remove"], true),
                            "anytls" => self.run_phase("anytls", &["remove"], true),
                            "shadowtls" => self.run_phase("shadowtls", &["remove"], true),
                            "snell" => self.run_phase("snell", &["remove"], true),
                            "trojan" => self.run_phase("trojan", &["remove", "--core", core], true),
                            "socks" | "mixed" => {
                                self.run_phase("socks5", &["remove", "--core", core], true)
                            }
                            _ if tag == "xhttp-cdn" => {
                                self.run_phase("xhttp-cdn", &["remove"], true)
                            }
                            _ if tag.ends_with("-ws-in") => {
                                self.run_phase("argo", &["remove"], true)
                            }
                            _ if tag == "api" => {
                                self.not_impl(i18n::tr(&self.lang, "v202_api_inbound_keep"))
                            }
                            // Main-stack inbound: delete just this
                            // one (config + routing refs + link +
                            // .env/MODE), other inbounds untouched.
                            _ => self.run_phase(
                                "inbound",
                                &["remove", "--core", core, "--tag", tag],
                                true,
                            ),
                        }
                        false
                    }
                    Some(false) => {
                        println!(
                            "{}",
                            self.theme
                                .green(menu_pages::trx(&self.lang, "remove_cancelled"))
                        );
                        self.pause();
                        false
                    }
                    None => true,
                }
            }
        }
    }

    // ---- main 17 traffic ----
    fn traffic_limit(&self) -> Option<(f64, String)> {
        // Bash truth: .env TRAFFIC_LIMIT_GB / TRAFFIC_LIMIT_MODE.
        let gb: f64 = self.env_get("TRAFFIC_LIMIT_GB").parse().ok()?;
        let mode = self.env_get("TRAFFIC_LIMIT_MODE");
        Some((
            gb,
            if mode.is_empty() {
                "total".to_string()
            } else {
                mode
            },
        ))
    }

    fn save_traffic_limit(&self, gb: &str, mode: &str) -> std::io::Result<()> {
        let _lock = tx::acquire_lock(self.root())?;
        // Only a missing .env may start empty: any other read
        // failure (permission, non-UTF-8, oversize, symlink
        // refusal) must abort, never overwrite the file with
        // just the two traffic fields and wipe the rest.
        let cur = match crate::safe_open::read_capped_string(
            self.root().join("etc/ddr/.env"),
            crate::safe_open::CAP_CONFIG_BYTES,
        ) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e),
        };
        // Preflight the legacy file before committing .env: if
        // it cannot be removed as a plain file/symlink, fail
        // now instead of after the new limit already took
        // effect.
        let legacy = self.root().join("etc/ddr/traffic-limit.json");
        match std::fs::symlink_metadata(&legacy) {
            Ok(m) if m.is_file() || m.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "etc/ddr/traffic-limit.json is not a regular file; remove it manually before saving the traffic limit",
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let out = apply::env_lossless_edit_checked(
            &cur,
            &[
                ("TRAFFIC_LIMIT_GB".to_string(), gb.to_string()),
                ("TRAFFIC_LIMIT_MODE".to_string(), mode.to_string()),
            ],
        )?;
        // b32: move the legacy file aside BEFORE committing
        // .env. The metadata preflight cannot prove removability
        // (immutable file, read-only dir): renaming first turns
        // that failure into a clean abort with .env untouched,
        // and any later failure can restore both files.
        let legacy_aside = self.root().join(format!(
            "etc/ddr/.traffic-limit.json.aside-{}",
            std::process::id()
        ));
        if std::fs::symlink_metadata(&legacy_aside).is_ok() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "stale {} from an interrupted save; inspect it before retrying",
                    legacy_aside.display()
                ),
            ));
        }
        let moved_aside = match std::fs::rename(&legacy, &legacy_aside) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        let env_path = self.root().join("etc/ddr/.env");
        if let Err(e) = tx::atomic_write(&env_path, out.as_bytes(), 0o600) {
            if moved_aside {
                if let Err(re) = std::fs::rename(&legacy_aside, &legacy) {
                    return Err(std::io::Error::new(
                        e.kind(),
                        format!("{e}; restoring legacy traffic-limit.json also failed: {re}"),
                    ));
                }
            }
            return Err(e);
        }
        if moved_aside {
            // N-28: legacy removal failure is an error, not a
            // silent "cleared"; roll .env back so the reported
            // failure matches the on-disk state.
            if let Err(e) = std::fs::remove_file(&legacy_aside) {
                let mut msg = format!(
                    "legacy traffic-limit.json removal failed: {e}; traffic limit not saved"
                );
                if let Err(re) = tx::atomic_write(&env_path, cur.as_bytes(), 0o600) {
                    msg.push_str(&format!("; .env rollback also failed: {re}"));
                }
                if let Err(re) = std::fs::rename(&legacy_aside, &legacy) {
                    msg.push_str(&format!(
                        "; legacy file left at {} ({re})",
                        legacy_aside.display()
                    ));
                }
                return Err(std::io::Error::new(e.kind(), msg));
            }
        }
        Ok(())
    }

    fn page_traffic(&mut self) -> bool {
        loop {
            // Current-month usage from a LIVE vnstat query (Bash
            // queries vnstat live). Offline / query failure shows
            // no data; the old optbatch/vnstat.json cache dump is
            // never read, so stale numbers cannot pose as current.
            let (year, month) = year_month(now_epoch());
            let used = vnstat_live_month(self.g, None, year, month)
                .ok()
                .map(|t| format!("{:.2} GiB", t.total_bytes() as f64 / 1073741824.0));
            let used_s = used.as_deref().unwrap_or("-");
            let mut dash = Vec::new();
            match self.traffic_limit() {
                Some((gb, mode)) => dash.push(menu_pages::raw(menu_pages::trxf(
                    &self.lang,
                    "traffic_management_menu_used_with_limit",
                    &[used_s, &gb.to_string(), &mode],
                ))),
                None => dash.push(menu_pages::raw(menu_pages::trxf(
                    &self.lang,
                    "traffic_management_menu_used_no_limit",
                    &[used_s],
                ))),
            }
            if used.is_none() {
                dash.push(menu_pages::raw(menu_pages::trxf(
                    &self.lang,
                    "traffic_management_menu_no_current_month_data",
                    &["-"],
                )));
            }
            match self.choose(&menu_pages::traffic(dash)) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    let Some(gb) = self.ask(menu_pages::trx(&self.lang, "tf_limit_prompt")) else {
                        return true;
                    };
                    if health::valid_traffic_limit_gb(&gb).is_none() {
                        println!(
                            "{}",
                            self.theme.red(&format!(
                                "[!] {}",
                                menu_pages::trx(&self.lang, "traffic_management_menu_limit_range")
                            ))
                        );
                        self.pause();
                        continue;
                    }
                    let Some(mode) = self.ask(menu_pages::trx(&self.lang, "tf_mode_prompt")) else {
                        return true;
                    };
                    let mode = if mode.is_empty() {
                        "total".to_string()
                    } else {
                        mode
                    };
                    if !matches!(mode.as_str(), "total" | "rx" | "tx") {
                        println!(
                            "{}",
                            self.theme.red(&format!(
                                "[!] {}",
                                menu_pages::trx(&self.lang, "traffic_management_menu_mode_invalid")
                            ))
                        );
                        self.pause();
                        continue;
                    }
                    if self.gate_refused() {
                        continue;
                    }
                    let r = self.save_traffic_limit(&gb, &mode);
                    self.report(r.map(|_| {
                        vec![i18n::trf(
                            &self.lang,
                            "v202_traffic_cap_set",
                            &[&(gb).to_string(), &mode],
                        )]
                    }));
                }
                Flow::Choice(_) => {
                    if self.gate_refused() {
                        continue;
                    }
                    // N-28: report the real outcome.
                    match self.save_traffic_limit("", "total") {
                        Ok(()) => println!(
                            "{}",
                            self.theme
                                .green(i18n::tr(&self.lang, "v202_traffic_cap_cleared"))
                        ),
                        Err(e) => println!(
                            "{}",
                            self.theme.red(&i18n::trf(
                                &self.lang,
                                "v202_traffic_cap_clear_fail",
                                &[&(e).to_string()]
                            ))
                        ),
                    }
                    self.pause();
                }
            }
        }
    }
}

fn year_month(epoch: i64) -> (i64, u32) {
    // Civil-from-days (Howard Hinnant), UTC.
    let days = epoch.div_euclid(86400) + 719468;
    let era = days.div_euclid(146097);
    let doe = days.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32)
}

impl MenuCtx<'_> {
    /// Protocol deploy Q&A (说明行 + 参数问答), then the real leg.
    fn proto_deploy(&mut self, name: &str) -> bool {
        println!(
            "{}",
            self.theme
                .cyan(&i18n::trf(&self.lang, "v202_ask_default_zero", &[name]))
        );
        let core = match name {
            "trojan" | "socks5" => {
                // Bash trojan_toolbox_entry uses trojan_core_prompt;
                // only socks5_toolbox_entry uses socks5_core_prompt
                // (deep-audit leg1: trojan showed SOCKS5 wording).
                let prompt_key = if name == "trojan" {
                    "trojan_core_prompt"
                } else {
                    "socks5_core_prompt"
                };
                let Some(c) = self.ask(&format!(
                    "{} [1]: ",
                    menu_pages::trx(&self.lang, prompt_key)
                        .trim_end()
                        .trim_end_matches(':')
                        .trim_end()
                )) else {
                    return true;
                };
                match c.as_str() {
                    "" | "1" => "xray",
                    "2" => "sing-box",
                    "0" => return false,
                    _ => {
                        self.invalid(&c);
                        return false;
                    }
                }
            }
            _ => "sing-box",
        };
        let Some(server) = self.ask(i18n::tr(&self.lang, "v202_ask_server_link")) else {
            return true;
        };
        if server == "0" {
            return false;
        }
        // trojan/anytls/shadowtls and any other name: 8443.
        let default_port = match name {
            "socks5" => 1080,
            "tuic" => 9443,
            "snell" => 8388,
            _ => 8443,
        };
        let Some(port_s) = self.ask(&i18n::trf(
            &self.lang,
            "v202_ask_port",
            &[&(default_port).to_string()],
        )) else {
            return true;
        };
        if port_s == "0" {
            return false;
        }
        let port = match menu::parse_port(&port_s, default_port) {
            Ok(p) => p.to_string(),
            Err(_) => {
                println!(
                    "{}",
                    self.theme.red(i18n::tr(&self.lang, "v202_port_invalid"))
                );
                self.pause();
                return false;
            }
        };
        let need_sni = matches!(name, "trojan" | "tuic" | "anytls" | "shadowtls");
        let mut sni = String::new();
        if need_sni {
            let Some(v) = self.ask(i18n::tr(&self.lang, "v202_ask_sni")) else {
                return true;
            };
            if v == "0" {
                return false;
            }
            sni = if v.is_empty() {
                "www.microsoft.com".into()
            } else {
                v
            };
            if !menu::valid_hostname(&sni) {
                println!(
                    "{}",
                    self.theme.red(&i18n::trf(
                        &self.lang,
                        "v202_sni_invalid",
                        &[&(sni).to_string()]
                    ))
                );
                self.pause();
                return false;
            }
        }
        match name {
            "trojan" => self.run_phase(
                "trojan",
                &[
                    "--core", core, "--port", &port, "--sni", &sni, "--server", &server,
                ],
                true,
            ),
            "socks5" => {
                let Some(user) = self.ask(i18n::tr(&self.lang, "v202_ask_username")) else {
                    return true;
                };
                let mut args = vec!["--core", core, "--port", &port, "--server", &server];
                let pass;
                if !user.is_empty() {
                    let Some(p) = self.ask_secret(i18n::tr(&self.lang, "v202_ask_password")) else {
                        return true;
                    };
                    pass = p;
                    args.extend(["--user", &user, "--pass", &pass]);
                } else {
                    // N-20: noauth SOCKS5 is loopback-only.
                    args.extend(["--listen", "127.0.0.1"]);
                }
                self.run_phase("socks5", &args, true);
            }
            "ss-native" => {
                if self.gate_refused() {
                    return false;
                }
                let mut ans = menu::DeployAnswers::defaults();
                ans.server = server;
                ans.ss_port = port.parse().unwrap_or(8443);
                let init = schema::Init::detect(self.root());
                match tx::acquire_lock(self.root()) {
                    Ok(_l) => match deploy_stack(self.g, "shadowsocks", "SS", &ans, None, init) {
                        Ok(notes) => println!(
                            "{}",
                            self.theme.green(&i18n::trf(
                                &self.lang,
                                "v202_deploy_done",
                                &[&(notes.join("; ")).to_string()]
                            ))
                        ),
                        Err(e) => {
                            println!(
                                "{}",
                                self.theme.red(&i18n::trf(
                                    &self.lang,
                                    "v202_deploy_failed",
                                    &[&(e).to_string()]
                                ))
                            )
                        }
                    },
                    Err(e) => println!(
                        "{}",
                        self.theme.red(&i18n::trf(
                            &self.lang,
                            "v202_deploy_failed_lock",
                            &[&(e).to_string()]
                        ))
                    ),
                }
                self.pause();
            }
            other => self.run_phase(
                other,
                &["--port", &port, "--sni", &sni, "--server", &server],
                true,
            ),
        }
        false
    }

    // ---- main 18 more protocols ----
    fn page_more_protocols(&mut self) -> bool {
        loop {
            match self.choose(&menu_pages::more_protocols()) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    if self.proto_deploy("trojan") {
                        return true;
                    }
                }
                Flow::Choice(2) => {
                    if self.proto_deploy("tuic") {
                        return true;
                    }
                }
                Flow::Choice(3) => {
                    if self.proto_deploy("anytls") {
                        return true;
                    }
                }
                Flow::Choice(4) => {
                    if self.proto_deploy("socks5") {
                        return true;
                    }
                }
                Flow::Choice(5) => {
                    if self.proto_deploy("shadowtls") {
                        return true;
                    }
                }
                Flow::Choice(6) => {
                    if self.page_argo() {
                        return true;
                    }
                }
                Flow::Choice(7) => {
                    if self.proto_deploy("snell") {
                        return true;
                    }
                }
                Flow::Choice(8) => {
                    if self.page_xhttp() {
                        return true;
                    }
                }
                Flow::Choice(_) => {
                    if self.proto_deploy("ss-native") {
                        return true;
                    }
                }
            }
        }
    }

    fn page_argo(&mut self) -> bool {
        loop {
            match self.choose(&menu_pages::argo()) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => self.run_phase("argo", &["temp"], true),
                Flow::Choice(2) => {
                    let Some(domain) = self.ask(i18n::tr(&self.lang, "v202_ask_fixed_domain"))
                    else {
                        return true;
                    };
                    if domain.is_empty() {
                        continue;
                    }
                    let Some(token) = self.ask_secret(i18n::tr(&self.lang, "v202_ask_cf_token"))
                    else {
                        return true;
                    };
                    if token.is_empty() {
                        println!(
                            "{}",
                            self.theme
                                .yellow(i18n::tr(&self.lang, "v202_fixed_token_required"))
                        );
                        self.pause();
                        continue;
                    }
                    self.run_phase(
                        "argo",
                        &["fixed", "--domain", &domain, "--token", &token],
                        true,
                    );
                }
                Flow::Choice(3) => self.run_phase("argo", &["status"], false),
                Flow::Choice(4) => self.run_phase("argo", &["remove"], true),
                Flow::Choice(5) => {
                    let Some(p) = self.ask(i18n::tr(&self.lang, "v202_ask_cf_protocol")) else {
                        return true;
                    };
                    let p = if p.is_empty() { "http2".into() } else { p };
                    self.run_phase("argo", &["cfproto", "--protocol", &p], true);
                }
                Flow::Choice(_) => self.run_phase("argo", &["upa"], true),
            }
        }
    }

    fn page_xhttp(&mut self) -> bool {
        loop {
            match self.choose(&menu_pages::xhttp()) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    // Bash other_protocols_menu 8 -> 1: deploy_xray
                    // XHTTP (direct VLESS-XHTTP-Reality main mode),
                    // NOT the vless-enc native-encryption legs and
                    // NOT XHTTP-CDN. Same Q&A + deploy-stack path as
                    // main-menu deploys.
                    if self.deploy_qa("deploy:xray:XHTTP", 8) {
                        return true;
                    }
                }
                Flow::Choice(_) => {
                    if self.page_xhttp_cdn() {
                        return true;
                    }
                }
            }
        }
    }

    fn page_xhttp_cdn(&mut self) -> bool {
        loop {
            let status = match crate::safe_open::read_capped_string(
                self.root().join("etc/ddr/xhttp-cdn/state.env"),
                crate::safe_open::CAP_CONFIG_BYTES,
            ) {
                Ok(text) => match argo_cdn::XhttpCdnConfig::parse_state(&text) {
                    Ok(cfg) => menu_pages::raw(menu_pages::xhttp_cdn_status(
                        &self.lang,
                        cfg.enabled,
                        &cfg.domain,
                        cfg.port,
                        &cfg.path,
                    )),
                    Err(e) => menu_pages::raw(menu_pages::xhttp_cdn_status_invalid(&self.lang, &e)),
                },
                Err(_) => menu_pages::key("xhttp_cdn_status_none"),
            };
            match self.choose(&menu_pages::xhttp_cdn(status)) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    let Some(domain) = self.ask(i18n::tr(&self.lang, "v202_ask_cdn_domain")) else {
                        return true;
                    };
                    if domain.is_empty() {
                        continue;
                    }
                    let Some(cert) = self.ask(i18n::tr(&self.lang, "v202_ask_cert_path")) else {
                        return true;
                    };
                    let Some(keyf) = self.ask(i18n::tr(&self.lang, "v202_ask_key_path")) else {
                        return true;
                    };
                    self.run_phase(
                        "xhttp-cdn",
                        &["on", "--domain", &domain, "--cert", &cert, "--key", &keyf],
                        true,
                    );
                }
                Flow::Choice(2) => self.run_phase("xhttp-cdn", &["off"], true),
                Flow::Choice(3) => self.run_phase("xhttp-cdn", &["enable"], true),
                Flow::Choice(_) => {
                    match self.confirm_yn(i18n::tr(&self.lang, "v202_confirm_delete_xhttp_cdn")) {
                        Some(true) => self.run_phase("xhttp-cdn", &["remove"], true),
                        Some(false) => {
                            println!(
                                "{}",
                                self.theme.yellow(i18n::tr(&self.lang, "v202_cancelled"))
                            );
                            self.pause();
                        }
                        None => return true,
                    }
                }
            }
        }
    }

    // ---- main 20 uninstall (先问备份) ----
    fn page_uninstall(&mut self) -> bool {
        match self.choose(&menu_pages::uninstall()) {
            Flow::Eof => true,
            Flow::Back => false,
            Flow::Choice(n) => {
                let reason = if n == 1 { "bk_op_keep" } else { "bk_op_full" };
                println!(
                    "{}",
                    self.theme.yellow(&format!(
                        "[!] {}",
                        menu_pages::trxf(
                            &self.lang,
                            "bk_recommend",
                            &[menu_pages::trx(&self.lang, reason)]
                        )
                    ))
                );
                let mut backup_failed = false;
                match self.confirm(menu_pages::trx(&self.lang, "bk_create_prompt")) {
                    Some(true) => {
                        if self.gate_refused() {
                            // User asked for a backup and none was
                            // made: N-57 second confirmation must
                            // still fire below.
                            backup_failed = true;
                        } else {
                            let dest = apply::unique_backup_dest(self.root(), "menu", now_epoch());
                            match backup_create_nonempty(self.root(), &dest) {
                                Ok(files) => println!(
                                    "{}",
                                    self.theme.green(&i18n::trf(
                                        &self.lang,
                                        "v202_backup_created",
                                        &[
                                            &(dest.display()).to_string(),
                                            &(files.len()).to_string()
                                        ]
                                    ))
                                ),
                                Err(e) => {
                                    backup_failed = true;
                                    println!(
                                        "{}",
                                        self.theme.red(&i18n::trf(
                                            &self.lang,
                                            "v202_backup_failed",
                                            &[&(e).to_string()]
                                        ))
                                    )
                                }
                            }
                        }
                    }
                    Some(false) => println!(
                        "{}",
                        self.theme.yellow(menu_pages::trx(&self.lang, "bk_skipped"))
                    ),
                    None => return true,
                }
                // N-57: a failed pre-uninstall backup defaults to
                // abort; continuing needs an explicit second
                // confirmation that names the missing backup.
                if backup_failed {
                    match self.confirm_yn(i18n::tr(&self.lang, "v202_confirm_uninstall_no_backup"))
                    {
                        Some(true) => {}
                        Some(false) => {
                            println!(
                                "{}",
                                self.theme
                                    .yellow(i18n::tr(&self.lang, "v202_cancelled_backup_failed"))
                            );
                            self.pause();
                            return false;
                        }
                        None => return true,
                    }
                }
                match self.confirm_yn(menu_pages::trx(
                    &self.lang,
                    if n == 1 { "um_item1" } else { "um_item2" },
                )) {
                    Some(true) => {
                        // Item 1 = keep state (.env/secrets survive
                        // for reinstall); item 2 = full wipe. The
                        // --keep-state flag must actually ride.
                        if n == 1 {
                            self.run_phase(
                                "uninstall",
                                &["--family", "full", "--keep-state"],
                                true,
                            );
                        } else {
                            self.run_phase("uninstall", &["--family", "full"], true);
                        }
                        false
                    }
                    Some(false) => {
                        println!(
                            "{}",
                            self.theme.yellow(i18n::tr(&self.lang, "v202_cancelled"))
                        );
                        self.pause();
                        false
                    }
                    None => true,
                }
            }
        }
    }

    // ---- toolbox 4 diagnostics ----
    fn page_diagnostics(&mut self) -> bool {
        loop {
            match self.choose(&menu_pages::diagnostics()) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => self.run_phase("health", &["diag", "--write"], true),
                Flow::Choice(_) => self.run_phase("ops", &["audit"], false),
            }
        }
    }

    // ---- toolbox 5 WARP ----
    fn page_warp(&mut self) -> bool {
        loop {
            let policy = schema::load_policy(self.root());
            let status = menu_pages::raw(format!(
                "cn_block={} routing_rules={}",
                schema::policy_enabled(&policy),
                self.routing_rules().len()
            ));
            match self.choose(&menu_pages::warp(vec![status])) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    let Some(profile) = self.ask(i18n::tr(&self.lang, "v202_ask_wgcf_path")) else {
                        return true;
                    };
                    if profile.is_empty() {
                        let Some(yes) = self.ask(i18n::tr(&self.lang, "v202_confirm_wgcf")) else {
                            return true;
                        };
                        if yes.trim().eq_ignore_ascii_case("y") {
                            self.run_phase("warp", &["deploy", "--yes"], true);
                        }
                        continue;
                    }
                    self.run_phase("warp", &["preset", "global", "--profile", &profile], true);
                }
                Flow::Choice(2) => {
                    if self.page_warp_preset() {
                        return true;
                    }
                }
                Flow::Choice(3) => {
                    let Some(csv) = self.ask(i18n::tr(&self.lang, "v202_ask_match_domains")) else {
                        return true;
                    };
                    let Some(out) = self.ask(i18n::tr(&self.lang, "v202_ask_socks5_out_tag"))
                    else {
                        return true;
                    };
                    let out = if out.is_empty() {
                        "warp-out".into()
                    } else {
                        out
                    };
                    self.run_phase("warp", &["rule", "--match", &csv, "--outbound", &out], true);
                }
                Flow::Choice(4) => {
                    if self.page_split_rules(false) {
                        return true;
                    }
                }
                Flow::Choice(5) => {
                    match self.confirm(menu_pages::trx(&self.lang, "warp_uninstall_confirm")) {
                        Some(true) => self.run_phase("warp", &["remove"], true),
                        Some(false) => println!(
                            "{}",
                            self.theme.yellow(i18n::tr(&self.lang, "v202_cancelled"))
                        ),
                        None => return true,
                    }
                }
                Flow::Choice(6) => {
                    if self.page_cn_block() {
                        return true;
                    }
                }
                Flow::Choice(_) => {
                    if self.page_split_rules(true) {
                        return true;
                    }
                }
            }
        }
    }

    fn page_warp_preset(&mut self) -> bool {
        loop {
            match self.choose(&menu_pages::warp_preset()) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(n) => {
                    let name = ["streaming", "cn-direct", "global"][(n - 1) as usize];
                    self.run_phase("warp", &["preset", name], true);
                }
            }
        }
    }

    fn routing_rules(&self) -> Vec<Value> {
        schema::routing_rules(&schema::load_routing_state(self.root()))
    }

    /// Persist editor rule list AND splice it into the live core
    /// configs + restart (routing_sync). State-only saves left
    /// the cores routing by deleted/reordered rules.
    /// Caller must already hold the write lock, acquired BEFORE
    /// reading the rule snapshot it edits: locking only the final
    /// save let a concurrent CLI/menu edit land between the read
    /// and the save and be silently overwritten (ds86).
    fn save_routing_rules_locked(&self, rules: Vec<Value>) -> std::io::Result<Vec<String>> {
        let mut exec = make_executor(self.g);
        routing_sync(
            self.g,
            &mut *exec,
            schema::Init::detect(self.root()),
            rules,
            &[],
            false,
        )
    }

    fn page_split_rules(&mut self, editor: bool) -> bool {
        loop {
            let rules = self.routing_rules();
            let rendered = &rules;
            let mut notes: Vec<menu_pages::Text> = rules
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    menu_pages::raw(format!(
                        "{}. {} -> {}",
                        i + 1,
                        r.get("match").and_then(|v| v.as_str()).unwrap_or(""),
                        r.get("outbound").and_then(|v| v.as_str()).unwrap_or("")
                    ))
                })
                .collect();
            if notes.is_empty() {
                notes.push(menu_pages::key("split_no_rules"));
            }
            let page = if editor {
                menu_pages::routing_editor(notes)
            } else {
                menu_pages::split_rules(notes)
            };
            match self.choose(&page) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    let Some(csv) = self.ask(i18n::tr(&self.lang, "v202_ask_match_domains")) else {
                        return true;
                    };
                    let Some(out) = self.ask(i18n::tr(&self.lang, "v202_ask_out_tag")) else {
                        return true;
                    };
                    self.run_phase("warp", &["rule", "--match", &csv, "--outbound", &out], true);
                }
                Flow::Choice(2) => {
                    let Some(idx) = self.ask(&format!(
                        "{}: ",
                        menu_pages::trx(&self.lang, "split_rule_del_prompt")
                    )) else {
                        return true;
                    };
                    if self.gate_refused() {
                        continue;
                    }
                    let Some(_lock) = self.menu_write_lock() else {
                        continue;
                    };
                    let mut rules = self.routing_rules();
                    // b32: the index refers to the RENDERED list;
                    // if a concurrent edit changed it while the
                    // prompt was open, deleting by index could
                    // remove a different rule. Abort unchanged.
                    if rules != *rendered {
                        println!(
                            "{}",
                            self.theme
                                .red(menu_pages::trx(&self.lang, "split_rule_fail"))
                        );
                        self.pause();
                        continue;
                    }
                    let i: usize = idx.parse().unwrap_or(0);
                    if i >= 1 && i <= rules.len() {
                        rules.remove(i - 1);
                        let r = self.save_routing_rules_locked(rules);
                        self.report(r.map(|mut notes| {
                            notes.insert(0, menu_pages::trx(&self.lang, "split_rule_done").into());
                            notes
                        }));
                    } else {
                        println!(
                            "{}",
                            self.theme
                                .red(menu_pages::trx(&self.lang, "split_rule_fail"))
                        );
                        self.pause();
                    }
                }
                Flow::Choice(n) if !editor => {
                    let name = ["streaming", "social", "ai"][(n - 3) as usize];
                    let Some(out) = self.ask(i18n::tr(&self.lang, "v202_ask_out_tag_default"))
                    else {
                        return true;
                    };
                    let out = if out.is_empty() {
                        "warp-out".into()
                    } else {
                        out
                    };
                    self.run_phase("warp", &["split", name, "--outbound", &out], true);
                }
                Flow::Choice(n) => {
                    // Editor 3/4 move, 5 preview.
                    if n == 5 {
                        for (i, r) in self.routing_rules().iter().enumerate() {
                            println!("{}. {r}", i + 1);
                        }
                        println!("{}", i18n::tr(&self.lang, "v202_route_conflict_note"));
                        self.pause();
                        continue;
                    }
                    let Some(idx) = self.ask(i18n::tr(&self.lang, "v202_ask_rule_index")) else {
                        return true;
                    };
                    if self.gate_refused() {
                        continue;
                    }
                    let Some(_lock) = self.menu_write_lock() else {
                        continue;
                    };
                    let mut rules = self.routing_rules();
                    if rules != *rendered {
                        println!(
                            "{}",
                            self.theme
                                .red(i18n::tr(&self.lang, "v202_index_out_of_range"))
                        );
                        self.pause();
                        continue;
                    }
                    let i: usize = idx.parse().unwrap_or(0);
                    let j = if n == 3 {
                        i.wrapping_sub(1)
                    } else {
                        i.saturating_add(1)
                    };
                    if i >= 1 && i <= rules.len() && j >= 1 && j <= rules.len() {
                        rules.swap(i - 1, j - 1);
                        let r = self.save_routing_rules_locked(rules);
                        self.report(r.map(|mut notes| {
                            notes.insert(0, i18n::tr(&self.lang, "v202_rule_reordered").into());
                            notes
                        }));
                    } else {
                        println!(
                            "{}",
                            self.theme
                                .red(i18n::tr(&self.lang, "v202_index_out_of_range"))
                        );
                        self.pause();
                    }
                }
            }
        }
    }
}

/// Delete BOTH zram configs the menu writes (generator conf +
/// recorded etc/ddr/zram.conf the swap apply path parses).
/// Ok(true) = at least one removed, Ok(false) = both absent,
/// Err = a real removal failure (both still attempted; absent
/// is never reported as an error and an error never as absent).
/// Canonical key + secret verdict for one .env display line
/// (b32): an optional `export` keyword may be any case and be
/// followed by arbitrary whitespace (`export\tUUID=...`,
/// `export  UUID=...` are valid dotenv and must not bypass
/// redaction), and UUID/SHORT_ID match as substrings so
/// suffixed variants stay hidden too.
fn env_line_secret_key(line: &str) -> (String, bool) {
    let mut k = line.split('=').next().unwrap_or("").trim();
    if k.len() > 6
        && k[..6].eq_ignore_ascii_case("export")
        && k[6..].starts_with(char::is_whitespace)
    {
        k = k[6..].trim_start();
    }
    let key = k.trim().to_ascii_uppercase();
    let secret = envfile::is_secret_key(&key)
        || key.contains("PASS")
        || key.contains("SECRET")
        || key.contains("PRIVATE")
        || key.contains("TOKEN")
        || key.contains("OBFS")
        || key.contains("UUID")
        || key.contains("SHORT_ID");
    (key, secret)
}

/// Snapshot a small managed file for two-file rollback (b33/b34):
/// Ok(None) only when genuinely absent; a directory, symlink or
/// unreadable file aborts BEFORE any write instead of being
/// discovered halfway through the pair.
fn snapshot_small_file(path: &std::path::Path) -> std::io::Result<Option<Vec<u8>>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => {
            crate::safe_open::read_capped_nofollow(path, crate::safe_open::CAP_CONFIG_BYTES)
                .map(Some)
        }
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not a regular file", path.display()),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn restore_small_file(
    path: &std::path::Path,
    snap: &Option<Vec<u8>>,
    mode: u32,
) -> std::io::Result<()> {
    match snap {
        Some(bytes) => tx::atomic_write(path, bytes, mode),
        None => match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        },
    }
}

/// Write BOTH zram configs or neither (b33): snapshot both
/// first (a non-regular/unreadable target aborts before any
/// write), and if the second write fails restore the first
/// file's previous content (or absence) so the generator conf
/// and the recorded etc/ddr/zram.conf never disagree.
fn write_zram_configs(root: &std::path::Path, size_mb: u64) -> std::io::Result<()> {
    let gen = root.join("etc/systemd/zram-generator.conf");
    let rec = root.join("etc/ddr/zram.conf");
    let gen_snap = snapshot_small_file(&gen)?;
    let _rec_snap = snapshot_small_file(&rec)?;
    tx::atomic_write(
        &gen,
        ops::render_zram_generator_conf(size_mb, "zstd").as_bytes(),
        0o644,
    )?;
    if let Err(e) = tx::atomic_write(
        &rec,
        ops::render_zram_conf(size_mb, "zstd").as_bytes(),
        0o600,
    ) {
        return match restore_small_file(&gen, &gen_snap, 0o644) {
            Ok(()) => Err(e),
            Err(re) => Err(std::io::Error::new(
                e.kind(),
                format!("{e}; restoring zram-generator.conf also failed: {re}"),
            )),
        };
    }
    Ok(())
}

fn delete_zram_configs(root: &std::path::Path) -> std::io::Result<bool> {
    let mut removed = false;
    let mut first_err: Option<std::io::Error> = None;
    for rel in ["etc/systemd/zram-generator.conf", "etc/ddr/zram.conf"] {
        match std::fs::remove_file(root.join(rel)) {
            Ok(()) => removed = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(removed),
    }
}

/// Snapshot etc/ddr/.env for a menu edit: Ok(None) only when the
/// file is genuinely absent. Any other read failure (permission,
/// oversize, non-UTF-8) is an error the caller must abort on --
/// treating it as empty and writing back would wipe credentials.
fn read_env_snapshot(root: &std::path::Path) -> std::io::Result<Option<String>> {
    match crate::safe_open::read_capped_string(
        root.join("etc/ddr/.env"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

impl MenuCtx<'_> {
    // ---- toolbox 6 swap ----
    fn page_swap(&mut self) -> bool {
        loop {
            let status = vec![menu_pages::raw(format!(
                "swapfile: {}",
                if self.root().join("swapfile").exists() {
                    "present"
                } else {
                    "absent"
                }
            ))];
            match self.choose(&menu_pages::swap(status)) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    // zram: render config under root; host activation
                    // is live-gated inside ops swap apply.
                    if self.gate_refused() {
                        continue;
                    }
                    let Some(_lock) = self.menu_write_lock() else {
                        continue;
                    };
                    let (mem_kb, _) = wmeminfo(self.root());
                    let size = ops::zram_size_mb(mem_kb);
                    let r = write_zram_configs(self.root(), size);
                    self.report(r.map(|_| {
                        vec![i18n::trf(
                            &self.lang,
                            "v202_zram_written",
                            &[&(size).to_string()],
                        )]
                    }));
                }
                Flow::Choice(2) => self.run_phase("ops", &["swap", "apply"], true),
                Flow::Choice(3) => self.run_phase("ops", &["swap", "plan"], false),
                Flow::Choice(4) => {
                    if self.gate_refused() {
                        continue;
                    }
                    let Some(_lock) = self.menu_write_lock() else {
                        continue;
                    };
                    match delete_zram_configs(self.root()) {
                        Ok(true) => println!(
                            "{}",
                            self.theme.green(i18n::tr(&self.lang, "v202_zram_deleted"))
                        ),
                        Ok(false) => println!(
                            "{}",
                            self.theme.yellow(i18n::tr(&self.lang, "v202_zram_none"))
                        ),
                        Err(e) => println!(
                            "{}",
                            self.theme.red(&format!("zram config delete failed: {e}"))
                        ),
                    }
                    self.pause();
                }
                Flow::Choice(_) => {
                    if self.gate_refused() {
                        continue;
                    }
                    let Some(_lock) = self.menu_write_lock() else {
                        continue;
                    };
                    // N25: swapoff before delete, marker
                    // cleared, fstab errors propagate.
                    let mut exec = make_executor(self.g);
                    let r = swap_delete(&self.lang, self.root(), &mut *exec, live_allowed(self.g));
                    self.report(r);
                }
            }
        }
    }

    // ---- toolbox 8 host network ----
    fn page_host_network(&mut self) -> bool {
        loop {
            match self.choose(&menu_pages::host_network()) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    if self.page_ip_pref() {
                        return true;
                    }
                }
                Flow::Choice(2) => {
                    if self.page_dns() {
                        return true;
                    }
                }
                Flow::Choice(3) => {
                    if self.page_timezone() {
                        return true;
                    }
                }
                Flow::Choice(_) => {
                    if self.page_ux_mode() {
                        return true;
                    }
                }
            }
        }
    }

    fn page_ip_pref(&mut self) -> bool {
        loop {
            let cur = toolbox::read_ip_pref(self.root());
            let note = menu_pages::raw(menu_pages::trxf(
                &self.lang,
                "ip_pref_current",
                &[cur.as_str()],
            ));
            match self.choose(&menu_pages::ip_pref(note)) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(n) => {
                    if self.gate_refused() {
                        continue;
                    }
                    let pref = match n {
                        1 => health::IpPref::Ipv4,
                        2 => health::IpPref::Ipv6,
                        _ => health::IpPref::Dual,
                    };
                    self.report(toolbox::save_ip_pref(self.root(), pref));
                }
            }
        }
    }

    /// DNS/DoT/DoH auto-benchmark (Bash dns_*_prefer): measure
    /// every candidate with real queries, report, then ask
    /// before applying the winner. Returns true on EOF.
    fn page_dns_auto(&mut self, mode: dns::BenchMode) -> bool {
        let label = mode.label();
        println!(
            "{}",
            self.theme.cyan(&i18n::trf(
                &self.lang,
                "v202_dns_bench_note",
                &[
                    label,
                    if mode == dns::BenchMode::Plain {
                        ""
                    } else {
                        i18n::tr(&self.lang, "v202_with_tls_handshake")
                    }
                ]
            ))
        );
        let res = dns_benchmark_live(self.root(), mode);
        for line in dns_benchmark_lines(&res) {
            println!("{}", self.theme.yellow(&line));
        }
        let Some(spec) = res.spec else {
            self.pause();
            return false;
        };
        let prompt = i18n::trf(&self.lang, "v202_confirm_apply_dns", &[label]);
        match self.confirm_yn(&prompt) {
            None => true,
            Some(false) => {
                println!(
                    "{}",
                    self.theme
                        .yellow(i18n::tr(&self.lang, "v202_cancelled_dns_unchanged"))
                );
                self.pause();
                false
            }
            Some(true) => {
                if self.gate_refused() {
                    return false;
                }
                // N-24: menu apply goes through the same live
                // backend gate as `dns set` (DoT/DoH need an
                // active resolved >= 245); no menu bypass.
                let mut exec = make_executor(self.g);
                let r = dns_live_gate_check(self.g, &mut *exec, &spec)
                    .and_then(|()| dns::apply_dns(self.root(), &spec));
                self.report(r);
                false
            }
        }
    }

    fn page_dns(&mut self) -> bool {
        loop {
            let notes: Vec<menu_pages::Text> = dns::dns_status(self.root())
                .into_iter()
                .map(menu_pages::raw)
                .collect();
            match self.choose(&menu_pages::dns(notes)) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    if self.page_dns_auto(dns::BenchMode::Plain) {
                        return true;
                    }
                }
                Flow::Choice(2) => {
                    if self.page_dns_auto(dns::BenchMode::Dot) {
                        return true;
                    }
                }
                Flow::Choice(3) => {
                    if self.page_dns_auto(dns::BenchMode::Doh) {
                        return true;
                    }
                }
                Flow::Choice(4) => {
                    let Some(v4) = self.ask("IPv4 DNS: ") else {
                        return true;
                    };
                    let Some(v6) = self.ask("IPv6 DNS (optional): ") else {
                        return true;
                    };
                    let mut args = vec!["set", "--v4", &v4];
                    if !v6.is_empty() {
                        args.extend(["--v6", &v6]);
                    }
                    self.run_phase("dns", &args, true);
                }
                Flow::Choice(5) => {
                    let Some(p) = self.ask(i18n::tr(&self.lang, "v202_ask_dot_preset")) else {
                        return true;
                    };
                    match p.as_str() {
                        "1" => self.run_phase(
                            "dns",
                            &["set", "--provider", "cloudflare", "--dot"],
                            true,
                        ),
                        "2" => {
                            self.run_phase("dns", &["set", "--provider", "google", "--dot"], true)
                        }
                        "3" => {
                            self.run_phase("dns", &["set", "--provider", "quad9", "--dot"], true)
                        }
                        "4" => {
                            let Some(v4) = self.ask("DoT IPv4: ") else {
                                return true;
                            };
                            let Some(name) = self.ask(i18n::tr(&self.lang, "v202_ask_dot_host"))
                            else {
                                return true;
                            };
                            self.run_phase(
                                "dns",
                                &["set", "--v4", &v4, "--dot", "--dot-name", &name],
                                true,
                            );
                        }
                        _ => self.invalid(&p),
                    }
                }
                Flow::Choice(6) => {
                    self.run_phase("dns", &["set", "--provider", "cloudflare", "--doh"], true)
                }
                Flow::Choice(7) => {
                    self.run_phase("dns", &["set", "--provider", "cloudflare"], true)
                }
                Flow::Choice(8) => self.run_phase("dns", &["set", "--provider", "quad9"], true),
                Flow::Choice(9) => self.run_phase("dns", &["rollback"], true),
                Flow::Choice(_) => {
                    if self.page_ip_pref() {
                        return true;
                    }
                }
            }
        }
    }

    fn page_timezone(&mut self) -> bool {
        loop {
            let status = menu_pages::raw(format!(
                "timezone: {}",
                toolbox::current_timezone(self.root())
            ));
            match self.choose(&menu_pages::timezone(status)) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    if self.pick_timezone("") {
                        return true;
                    }
                }
                Flow::Choice(2) => {
                    let Some(q) = self.ask(i18n::tr(&self.lang, "v202_ask_tz_keyword")) else {
                        return true;
                    };
                    if self.pick_timezone(&q) {
                        return true;
                    }
                }
                Flow::Choice(3) => {
                    let Some(loc) = self.ask(i18n::tr(&self.lang, "v202_ask_locale")) else {
                        return true;
                    };
                    if loc.is_empty() || self.gate_refused() {
                        continue;
                    }
                    // Validated write: a crafted locale must not
                    // inject extra keys into etc/locale.conf.
                    let r = toolbox::write_locale_conf(self.root(), &loc);
                    self.report(r.map(|_| {
                        vec![i18n::trf(
                            &self.lang,
                            "v202_locale_written",
                            &[&(loc).to_string()],
                        )]
                    }));
                }
                Flow::Choice(4) => {
                    if live_allowed(self.g) {
                        // live_allowed already includes the prod
                        // gate (prod_apply_allowed); take the write
                        // lock too so rc-update/timedatectl cannot
                        // race a concurrent deploy/CLI write.
                        let Some(_lock) = self.menu_write_lock() else {
                            continue;
                        };
                        let mut exec = make_executor(self.g);
                        // N-58: ok=false is an error, never a
                        // success report; OpenRC enables ntpd/
                        // chronyd via rc-update + rc-service.
                        let r = match schema::Init::detect(self.root()) {
                            schema::Init::OpenRc => {
                                let svc = ["ntpd", "chronyd"].into_iter().find(|svc| {
                                    self.root().join(format!("etc/init.d/{svc}")).exists()
                                });
                                match svc {
                                    Some(svc) => exec
                                        .run(&["rc-update", "add", svc, "default"])
                                        .and_then(|()| exec.run(&["rc-service", svc, "start"]))
                                        .map(|()| vec![format!("NTP enabled via OpenRC {svc}")]),
                                    None => Err(werr(i18n::tr(&self.lang, "v202_openrc_no_ntp"))),
                                }
                            }
                            schema::Init::Systemd => exec
                                .run_status(&["timedatectl", "set-ntp", "true"], b"")
                                .and_then(|(ok, out)| {
                                    if ok {
                                        Ok(vec!["NTP enabled via timedatectl".to_string()])
                                    } else {
                                        Err(werr(format!(
                                            "timedatectl set-ntp true failed: {}",
                                            out.trim()
                                        )))
                                    }
                                }),
                        };
                        self.report(r);
                    } else {
                        self.not_impl(i18n::tr(&self.lang, "v202_ntp_live"));
                    }
                }
                Flow::Choice(_) => {
                    if self.gate_refused() {
                        continue;
                    }
                    self.report(toolbox::restore_timezone(self.root()));
                }
            }
        }
    }

    fn pick_timezone(&mut self, query: &str) -> bool {
        let all = toolbox::list_timezones(self.root());
        // A bare country code (CN/US/..) pins its default zone
        // first; otherwise substring filter.
        let mut zones: Vec<String> = Vec::new();
        if let Some(tz) = health::timezone_for_country(query.trim()) {
            if all.iter().any(|z| z == tz) {
                zones.push(tz.to_string());
            }
        }
        for z in health::filter_timezones(&all, query) {
            if !zones.contains(&z) {
                zones.push(z);
            }
        }
        let zones: Vec<String> = zones.into_iter().take(50).collect();
        if zones.is_empty() {
            println!(
                "{}",
                self.theme.yellow(i18n::tr(&self.lang, "v202_no_tz_match"))
            );
            self.pause();
            return false;
        }
        for (i, z) in zones.iter().enumerate() {
            println!("{}. {z}", i + 1);
        }
        let Some(sel) = self.ask(i18n::tr(&self.lang, "v202_ask_index_zero")) else {
            return true;
        };
        let i: usize = sel.parse().unwrap_or(0);
        if i >= 1 && i <= zones.len() {
            if self.gate_refused() {
                return false;
            }
            // N-58 hardening: live systemd hosts notify timedated;
            // sandbox/OpenRC keep the file method.
            let use_timedatectl =
                live_allowed(self.g) && schema::Init::detect(self.root()) == schema::Init::Systemd;
            self.report(toolbox::apply_timezone(
                self.root(),
                &zones[i - 1],
                use_timedatectl,
            ));
        }
        false
    }

    fn page_ux_mode(&mut self) -> bool {
        loop {
            let mut notes = vec![menu_pages::raw(i18n::trf(
                &self.lang,
                "v202_current_mode",
                &[if toolbox::read_fast_mode(self.root()) {
                    "fast"
                } else {
                    "strict"
                }],
            ))];
            notes.extend(
                toolbox::download_source_lines()
                    .into_iter()
                    .map(menu_pages::raw),
            );
            match self.choose(&menu_pages::ux_mode(notes)) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    if self.gate_refused() {
                        continue;
                    }
                    self.report(toolbox::save_fast_mode(self.root(), false));
                }
                Flow::Choice(2) => {
                    if self.gate_refused() {
                        continue;
                    }
                    self.report(toolbox::save_fast_mode(self.root(), true));
                }
                Flow::Choice(_) => {
                    for core in ["xray", "sing-box", "hysteria", "shadowsocks"] {
                        println!(
                            "{core}: auto-stable, floor {}",
                            ops::core_version_floor(core).unwrap_or("-")
                        );
                    }
                    self.pause();
                }
            }
        }
    }

    // ---- toolbox 9/10/11 SNI ----
    fn page_sni_run(&mut self, mini: bool) -> bool {
        match self.choose(&menu_pages::sni_run(mini)) {
            Flow::Eof => true,
            Flow::Back => false,
            Flow::Choice(_) => {
                let Some(file) = self.ask(i18n::tr(&self.lang, "v202_ask_sni_csv")) else {
                    return true;
                };
                if file.is_empty() {
                    // Built-in radar: real stage-1 curl + stage-2
                    // openssl probes over the embedded candidate
                    // library, TSV record persisted (write gate).
                    let mut args = vec!["sni-run", "--write"];
                    if mini {
                        args.push("--mini");
                    }
                    self.run_phase("health", &args, true);
                } else {
                    self.run_phase("health", &["sni-rank", "--file", &file], false);
                }
                false
            }
        }
    }

    fn page_sni_records(&mut self) -> bool {
        let dir = self.root().join("etc/ddr");
        let mut notes = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.contains("sni") {
                    notes.push(menu_pages::raw(menu_pages::trxf(
                        &self.lang,
                        "sr_saved",
                        &[&name, &e.path().display().to_string(), ""],
                    )));
                    if let Ok(t) = crate::safe_open::read_capped_string(
                        e.path(),
                        crate::safe_open::CAP_CONFIG_BYTES,
                    ) {
                        for line in t.lines().take(20) {
                            notes.push(menu_pages::raw(line.to_string()));
                        }
                    }
                }
            }
        }
        if notes.is_empty() {
            notes.push(menu_pages::raw(i18n::tr(&self.lang, "v202_no_sni_record")));
        }
        self.clear();
        print!(
            "{}",
            menu_pages::render(&self.lang, self.theme, &menu_pages::sni_records(notes))
        );
        self.pause();
        false
    }

    // ---- toolbox 12 node SNI (+巡检) ----
    fn page_node_sni(&mut self) -> bool {
        loop {
            let rows: Vec<_> = self
                .inbounds()
                .into_iter()
                .filter(|(_, tag, proto, _)| {
                    !matches!(
                        proto.as_str(),
                        "socks" | "mixed" | "shadowsocks" | "hysteria2"
                    ) && !tag.ends_with("-ws-in")
                })
                .collect();
            let mut options: Vec<(u32, menu_pages::Text)> = rows
                .iter()
                .enumerate()
                .map(|(i, (core, tag, proto, port))| {
                    (
                        (i + 1) as u32,
                        menu_pages::raw(format!("{proto} {tag} :{port} ({core})")),
                    )
                })
                .collect();
            let patrol_n = (rows.len() + 1) as u32;
            options.push((patrol_n, menu_pages::key("opt_menu_patrol")));
            let notes = if rows.is_empty() {
                vec![menu_pages::key("nsni_none")]
            } else {
                vec![]
            };
            match self.choose(&menu_pages::node_sni(options, notes)) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(n) if n == patrol_n => {
                    self.run_phase("guard", &["patrol", "--force"], true);
                }
                Flow::Choice(n) => {
                    let (core, tag, _proto, _port) = rows[(n - 1) as usize].clone();
                    let Some(new_sni) = self.ask(menu_pages::trx(&self.lang, "nsni_prompt")) else {
                        return true;
                    };
                    if !menu::valid_hostname(&new_sni) {
                        println!(
                            "{}",
                            self.theme.red(menu_pages::trx(&self.lang, "nsni_invalid"))
                        );
                        self.pause();
                        continue;
                    }
                    if health::is_apple_like_sni(&new_sni) {
                        println!(
                            "{}",
                            self.theme.yellow(&i18n::trf(
                                &self.lang,
                                "apple_sni_warn",
                                &[&new_sni]
                            ))
                        );
                    }
                    if self.gate_refused() {
                        continue;
                    }
                    // Switch SNI in place on the selected inbound
                    // (config + .env + link via apply_sni_switch),
                    // preserving port/UUID/password/cn_block and
                    // every other inbound. The old path redeployed
                    // with default answers, resetting the port to
                    // 443 and wiping unrelated settings.
                    let target = bootstrap_guard::patrol_targets(self.root())
                        .into_iter()
                        .find(|t| t.core == core && t.tag == tag);
                    let r = (|| -> std::io::Result<Vec<String>> {
                        let target = target.ok_or_else(|| {
                            std::io::Error::other(format!(
                                "{core}/{tag} is not a Reality inbound; SNI switch not applicable"
                            ))
                        })?;
                        let _lock = tx::acquire_lock(self.root())?;
                        // .env SNI keys must follow the switch.
                        // N-28: same mapping as bootstrap_guard
                        // (xhttp -> XHTTP_SNI only; vision/vless-in
                        // -> VISION_SNI+VLESS_SNI; other tags none).
                        // ds86: snapshot + prepare + write .env
                        // BEFORE the config switch, aborting on any
                        // read failure that is not genuine absence
                        // (unwrap_or_default + write-back wiped
                        // credentials on permission/oversize/non-UTF8
                        // reads, and truncated .env outright for
                        // tags with no env keys). If the switch then
                        // fails, restore the snapshot so .env, config
                        // and links agree on the old SNI.
                        let env_keys: &[&str] = match tag.as_str() {
                            "xhttp" => &["XHTTP_SNI"],
                            "vision" | "vless-in" => &["VISION_SNI", "VLESS_SNI"],
                            _ => &[],
                        };
                        let env_path = self.root().join("etc/ddr/.env");
                        let env_snapshot = if env_keys.is_empty() {
                            None
                        } else {
                            let snap = read_env_snapshot(self.root())?;
                            let pairs: Vec<(String, String)> = env_keys
                                .iter()
                                .map(|k| (k.to_string(), new_sni.clone()))
                                .collect();
                            let edited = apply::env_lossless_edit_checked(
                                snap.as_deref().unwrap_or(""),
                                &pairs,
                            )?;
                            tx::atomic_write(&env_path, edited.as_bytes(), 0o600)?;
                            Some(snap)
                        };
                        let mut notes =
                            match bootstrap_guard::apply_sni_switch(self.root(), &target, &new_sni)
                            {
                                Ok(n) => n,
                                Err(e) => {
                                    if let Some(snap) = &env_snapshot {
                                        let restore = match snap {
                                            Some(t) => {
                                                tx::atomic_write(&env_path, t.as_bytes(), 0o600)
                                            }
                                            None => std::fs::remove_file(&env_path),
                                        };
                                        if let Err(re) = restore {
                                            return Err(werr(format!(
                                            "SNI switch failed: {e}; .env restore also failed: {re}"
                                        )));
                                        }
                                    }
                                    return Err(e);
                                }
                            };
                        if !env_keys.is_empty() {
                            notes.push(format!(".env {} updated", env_keys.join("/")));
                        }
                        let mut exec = make_executor(self.g);
                        let unit = if core == "xray" { "xray" } else { "sing-box" };
                        wsvc(
                            self.g,
                            &mut *exec,
                            schema::Init::detect(self.root()),
                            "restart",
                            unit,
                            &mut notes,
                        )
                        .map_err(|e| {
                            werr(format!(
                                "SNI switch written to config/.env but restarting {unit} failed (running core still uses old SNI {}): {e}",
                                target.sni
                            ))
                        })?;
                        notes.push(format!(
                            "{}: {tag} SNI {} -> {new_sni}",
                            menu_pages::trx(&self.lang, "nsni_done"),
                            target.sni
                        ));
                        Ok(notes)
                    })();
                    self.report(r);
                    println!(
                        "{}",
                        self.theme.yellow(menu_pages::trx(&self.lang, "nsni_warn"))
                    );
                    self.pause();
                }
            }
        }
    }
}

impl MenuCtx<'_> {
    // ---- toolbox 13 backup/restore ----
    fn page_backup(&mut self) -> bool {
        loop {
            match self.choose(&menu_pages::backup()) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    if self.gate_refused() {
                        continue;
                    }
                    let Some(_lock) = self.menu_write_lock() else {
                        continue;
                    };
                    // N-40: default menu backups land in
                    // root/A-Box-backups (0700), not etc/ddr/backups.
                    let dest = apply::unique_backup_dest(self.root(), "menu", now_epoch());
                    match backup_create_nonempty(self.root(), &dest) {
                        Ok(files) => println!(
                            "{}",
                            self.theme.green(&i18n::trf(
                                &self.lang,
                                "v202_backup_created",
                                &[&(dest.display()).to_string(), &(files.len()).to_string()]
                            ))
                        ),
                        Err(e) => {
                            println!(
                                "{}",
                                self.theme.red(&i18n::trf(
                                    &self.lang,
                                    "v202_backup_failed",
                                    &[&(e).to_string()]
                                ))
                            )
                        }
                    }
                    self.pause();
                }
                Flow::Choice(2) => {
                    let Some(src) = self.ask(i18n::tr(&self.lang, "v202_ask_backup_dir")) else {
                        return true;
                    };
                    if src.is_empty() {
                        continue;
                    }
                    // N-28: one path rule everywhere on this page:
                    // absolute as-is, relative under the root.
                    let src_path = if std::path::Path::new(&src).is_absolute() {
                        src.clone()
                    } else {
                        self.root().join(&src).display().to_string()
                    };
                    self.run_domain("restore", &["--src", &src_path]);
                }
                Flow::Choice(3) => {
                    let Some(dest) = self.ask(menu_pages::trx(&self.lang, "bk_key_dest")) else {
                        return true;
                    };
                    if dest.is_empty() || self.gate_refused() {
                        continue;
                    }
                    // Export the backup HMAC recovery key (Bash
                    // export_backup_recovery_key): dest must not
                    // exist, fingerprint shown for separate record.
                    // N-28: absolute as-is (same rule as convert),
                    // relative under the root; report shows the
                    // real path either way.
                    let Some(_lock) = self.menu_write_lock() else {
                        continue;
                    };
                    let dst = if std::path::Path::new(&dest).is_absolute() {
                        std::path::PathBuf::from(&dest)
                    } else {
                        self.root().join(&dest)
                    };
                    match apply::backup_export_recovery_key(self.root(), &dst) {
                        Ok(fingerprint) => {
                            self.report(Ok(vec![
                                i18n::trf(
                                    &self.lang,
                                    "v202_recovery_key_exported",
                                    &[&(dst.display()).to_string()],
                                ),
                                i18n::trf(
                                    &self.lang,
                                    "v202_key_fingerprint",
                                    &[&(fingerprint).to_string()],
                                ),
                            ]));
                        }
                        Err(e) => {
                            println!(
                                "{}",
                                self.theme.red(&i18n::trf(
                                    &self.lang,
                                    "v202_recovery_key_export_fail",
                                    &[&(e).to_string()]
                                ))
                            );
                            self.pause();
                        }
                    }
                }
                Flow::Choice(4) => {
                    let Some(legacy) = self.ask(menu_pages::trx(&self.lang, "bk_legacy_path"))
                    else {
                        return true;
                    };
                    let Some(out) = self.ask(menu_pages::trx(&self.lang, "bk_legacy_out")) else {
                        return true;
                    };
                    if legacy.is_empty() || self.gate_refused() {
                        continue;
                    }
                    // Operator-typed paths: absolute as-is,
                    // relative under the root. (Root-joining an
                    // absolute path silently wrote the converted
                    // bundle into <root>/tmp/... instead.)
                    let resolve = |v: &str| {
                        let p = std::path::PathBuf::from(v);
                        if p.is_absolute() {
                            p
                        } else {
                            self.root().join(p)
                        }
                    };
                    let legacy_path = resolve(&legacy);
                    let out_path = if out.is_empty() {
                        let name = legacy_path
                            .file_name()
                            .map(|n| format!("{}-v4", n.to_string_lossy()))
                            .unwrap_or_else(|| "converted-v4".into());
                        legacy_path
                            .parent()
                            .map(|p| p.join(&name))
                            .unwrap_or_else(|| std::path::PathBuf::from(name))
                    } else {
                        resolve(&out)
                    };
                    if convert_target_refused(&legacy_path, &out_path) {
                        println!(
                            "{}",
                            self.theme.red(&i18n::trf(
                                &self.lang,
                                "v202_convert_target_exists",
                                &[&(out_path.display()).to_string()]
                            ))
                        );
                        self.pause();
                        continue;
                    }
                    // Legacy conversion = restore into a staging
                    // root then re-backup as manifest v4 + HMAC.
                    // Staging holds restored secrets: unique dir,
                    // always removed afterwards, and the separated
                    // recovery key is moved to the real root or
                    // the converted bundle could never verify.
                    // Staging holds restored secrets: private dir
                    // in the 0700 backup home, never etc/ddr/backups.
                    let staging_rel = format!(
                        "{}/.legacy-staging-{}",
                        apply::BACKUP_HOME_REL,
                        std::process::id()
                    );
                    let staging = self.root().join(&staging_rel);
                    let _ = std::fs::remove_dir_all(&staging);
                    if crate::safe_open::ensure_managed_ancestors(
                        self.root(),
                        &format!("{staging_rel}/etc/ddr/.env"),
                    )
                    .is_err()
                        || crate::safe_open::ensure_private_dir(self.root(), &staging_rel).is_err()
                    {
                        println!(
                            "{}",
                            self.theme
                                .red(i18n::tr(&self.lang, "v202_convert_stage_fail"))
                        );
                        self.pause();
                        continue;
                    }
                    // A v4 source bundle verifies against the trust
                    // key; seed staging with the real root's key
                    // (staging is removed afterwards either way).
                    if !seed_trust_key(self.root(), &staging) {
                        let _ = std::fs::remove_dir_all(&staging);
                        println!(
                            "{}",
                            self.theme
                                .red(i18n::tr(&self.lang, "v202_convert_stage_fail"))
                        );
                        self.pause();
                        continue;
                    }
                    let Some(_lock) = self.menu_write_lock() else {
                        // b33: staging already holds the seeded
                        // trust key; never leave it behind.
                        if let Err(e) = remove_staging_checked(&staging) {
                            println!(
                                "{}",
                                self.theme.red(&format!(
                                    "staging cleanup failed, key material remains at {}: {e}",
                                    staging.display()
                                ))
                            );
                            self.pause();
                        }
                        continue;
                    };
                    // Explicit legacy conversion = v3 opt-in (ds120).
                    let r = apply::backup_restore_with_auth(
                        &staging,
                        &legacy_path,
                        &apply::BackupAuthOpts {
                            allow_legacy_v3: true,
                            ..Default::default()
                        },
                    )
                    .and_then(|_| backup_create_nonempty(&staging, &out_path));
                    let mut key_note = String::new();
                    let mut key_saved = false;
                    if r.is_ok() {
                        if let Some(name) = out_path.file_name() {
                            let src_key = staging
                                .join(apply::RECOVERY_KEYS_REL)
                                .join(format!("{}.key", name.to_string_lossy()));
                            let dst_dir = self.root().join(apply::RECOVERY_KEYS_REL);
                            let dst_key = dst_dir.join(format!("{}.key", name.to_string_lossy()));
                            if src_key.is_file() && copy_key_atomic(&src_key, &dst_key) {
                                key_note = i18n::trf(
                                    &self.lang,
                                    "v202_key_note_saved",
                                    &[&(dst_key.display()).to_string()],
                                );
                                key_saved = true;
                            } else {
                                key_note = i18n::tr(&self.lang, "v202_key_note_failed").into();
                            }
                        }
                    }
                    // b35: if the recovery key could not be
                    // copied out, staging holds its only copy --
                    // preserve it and say where. Otherwise remove
                    // it and surface any cleanup failure (b33):
                    // restored secrets must not silently remain.
                    let mut cleanup_note = String::new();
                    if r.is_ok() && !key_saved {
                        cleanup_note = format!(
                            " staging preserved with the recovery key at {}",
                            staging.display()
                        );
                    } else if let Err(e) = remove_staging_checked(&staging) {
                        cleanup_note = format!(
                            " staging cleanup failed, secrets remain at {}: {e}",
                            staging.display()
                        );
                    }
                    key_note.push_str(&cleanup_note);
                    match r {
                        // N-28: no key = red partial failure.
                        Ok(files) if !key_saved => println!(
                            "{}",
                            self.theme.red(&i18n::trf(
                                &self.lang,
                                "v202_convert_partial",
                                &[
                                    &(out_path.display()).to_string(),
                                    &(files.len()).to_string(),
                                    &(key_note).to_string()
                                ]
                            ))
                        ),
                        Ok(files) if !cleanup_note.is_empty() => println!(
                            "{}",
                            self.theme.red(&i18n::trf(
                                &self.lang,
                                "v202_convert_partial",
                                &[
                                    &(out_path.display()).to_string(),
                                    &(files.len()).to_string(),
                                    &(key_note).to_string()
                                ]
                            ))
                        ),
                        Ok(files) => println!(
                            "{}",
                            self.theme.green(&i18n::trf(
                                &self.lang,
                                "v202_convert_done",
                                &[
                                    &(out_path.display()).to_string(),
                                    &(files.len()).to_string(),
                                    &(key_note).to_string()
                                ]
                            ))
                        ),
                        Err(e) => {
                            println!(
                                "{}",
                                self.theme.red(&i18n::trf(
                                    &self.lang,
                                    "v202_convert_failed",
                                    &[&format!("{e}{cleanup_note}")]
                                ))
                            )
                        }
                    }
                    self.pause();
                }
                Flow::Choice(_) => {
                    if self.gate_refused() {
                        continue;
                    }
                    // ds87: this menu item deletes EVERY separated
                    // recovery key, including keys of backups
                    // still on disk; without the trust key those
                    // backups can then never verify/restore.
                    // Irreversible: explicit confirmation, taken
                    // under the write lock so no new key can be
                    // created between confirming and deleting.
                    let Some(_lock) = self.menu_write_lock() else {
                        continue;
                    };
                    match self.confirm_yn(i18n::tr(&self.lang, "v202_confirm_clean_detached_keys"))
                    {
                        Some(true) => {}
                        Some(false) => {
                            println!(
                                "{}",
                                self.theme.yellow(i18n::tr(&self.lang, "v202_cancelled"))
                            );
                            self.pause();
                            continue;
                        }
                        None => return true,
                    }
                    // Separated recovery keys live in
                    // root/A-Box-backup-keys/*.key (apply.rs
                    // RECOVERY_KEYS_REL) plus legacy single-file
                    // spots. Clean those, count honestly (ds87:
                    // failures surface, never read as "none").
                    let (removed, failures) = clean_detached_keys(self.root());
                    if !failures.is_empty() {
                        println!(
                            "{}",
                            self.theme.red(&i18n::trf(
                                &self.lang,
                                "v202_detached_keys_partial",
                                &[&(removed).to_string(), &(failures.join("; ")).to_string()]
                            ))
                        );
                    } else if removed > 0 {
                        println!(
                            "{}",
                            self.theme.green(&i18n::trf(
                                &self.lang,
                                "v202_detached_keys_cleaned",
                                &[&(removed).to_string()]
                            ))
                        );
                    } else {
                        println!(
                            "{}",
                            self.theme
                                .yellow(i18n::tr(&self.lang, "v202_detached_keys_none"))
                        );
                    }
                    self.pause();
                }
            }
        }
    }

    // ---- toolbox 14 multi-user ----
    fn page_users(&mut self) -> bool {
        loop {
            let regs = match users::list_registries(self.root()) {
                Ok(r) => r,
                Err(e) => {
                    // Corrupt registry must be visible, not an
                    // empty user list (leg2 residual 9).
                    println!("{}", self.theme.yellow(&format!("users.d: {e}")));
                    self.pause();
                    return false;
                }
            };
            let mut options: Vec<(u32, menu_pages::Text)> = regs
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    (
                        (i + 1) as u32,
                        menu_pages::raw(format!(
                            "{} {} :{} {} {}",
                            r.get("protocol").and_then(|v| v.as_str()).unwrap_or(""),
                            r.get("tag").and_then(|v| v.as_str()).unwrap_or(""),
                            r.get("inbound_snapshot")
                                .and_then(|s| s.get("port"))
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0),
                            menu_pages::trx(&self.lang, "mu_users_word"),
                            r.get("users")
                                .and_then(|u| u.as_array())
                                .map(|a| a.len())
                                .unwrap_or(0)
                        )),
                    )
                })
                .collect();
            let base = regs.len() as u32;
            options.push((base + 1, menu_pages::key("mu_export")));
            options.push((base + 2, menu_pages::key("opt_menu_hy2_quota")));
            options.push((base + 3, menu_pages::key("opt_menu_notify")));
            let notes = if regs.is_empty() {
                vec![menu_pages::key("mu_none")]
            } else {
                vec![]
            };
            match self.choose(&menu_pages::users(options, notes)) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(n) if n == base + 1 => {
                    let Some(server) = self.ask(i18n::tr(&self.lang, "v202_ask_server")) else {
                        return true;
                    };
                    self.run_phase("subscription", &["--server", &server], true);
                }
                Flow::Choice(n) if n == base + 2 => {
                    self.run_phase("guard", &["hy2-quota"], true);
                }
                Flow::Choice(n) if n == base + 3 => {
                    if self.page_notify() {
                        return true;
                    }
                }
                Flow::Choice(n) => {
                    let reg = &regs[(n - 1) as usize];
                    let core = reg
                        .get("core")
                        .and_then(|v| v.as_str())
                        .unwrap_or("xray")
                        .to_string();
                    let tag = reg
                        .get("tag")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if self.page_users_inbound(&core, &tag) {
                        return true;
                    }
                }
            }
        }
    }

    fn page_notify(&mut self) -> bool {
        let Some(token) = self.ask_secret(i18n::tr(&self.lang, "v202_ask_tg_token")) else {
            return true;
        };
        let Some(chat) = self.ask(i18n::tr(&self.lang, "v202_ask_tg_chat")) else {
            return true;
        };
        let Some(ntfy) = self.ask(i18n::tr(&self.lang, "v202_ask_ntfy_url")) else {
            return true;
        };
        if token.is_empty() && chat.is_empty() && ntfy.is_empty() {
            self.not_impl(i18n::tr(&self.lang, "v202_no_notify_channel"));
            return false;
        }
        if self.gate_refused() {
            return false;
        }
        // Bash .notify.json shape, merged over existing config:
        // {"telegram":{"bot_token":..,"chat_id":..},"ntfy_url":..}
        // ds87: lock BEFORE reading (a concurrent instance must
        // not be overwritten from a stale snapshot), and a
        // corrupt/unreadable existing config aborts the save
        // instead of being silently replaced by an empty one.
        let Some(_lock) = self.menu_write_lock() else {
            return false;
        };
        let mut cfg: Value = match load_notify_cfg(&self.root().join("etc/ddr/.notify.json")) {
            Ok(v) => v,
            Err(e) => {
                println!(
                    "{}",
                    self.theme.red(&i18n::trf(
                        &self.lang,
                        "v202_notify_cfg_corrupt",
                        &[&(e).to_string()]
                    ))
                );
                self.pause();
                return false;
            }
        };
        if !token.is_empty() || !chat.is_empty() {
            // N-28: merge per field; filling only the token must
            // not erase the saved chat_id (and vice versa).
            let old_tok = cfg["telegram"]["bot_token"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let old_chat = cfg["telegram"]["chat_id"]
                .as_str()
                .unwrap_or("")
                .to_string();
            cfg["telegram"] = json!({
                "bot_token": if token.is_empty() { old_tok } else { token },
                "chat_id": if chat.is_empty() { old_chat } else { chat },
            });
        }
        if !ntfy.is_empty() {
            cfg["ntfy_url"] = json!(ntfy);
        }
        let body = format!(
            "{}\n",
            serde_json::to_string_pretty(&cfg)
                .expect("serializing a serde_json::Value cannot fail")
        );
        let r = tx::atomic_write(
            &self.root().join("etc/ddr/.notify.json"),
            body.as_bytes(),
            0o600,
        );
        self.report(r.map(|_| vec![i18n::tr(&self.lang, "v202_alert_saved").into()]));
        false
    }

    fn page_users_inbound(&mut self, core: &str, tag: &str) -> bool {
        loop {
            // ds87: a corrupt/unreadable registry must be
            // visible, not an empty user list (same rule as
            // page_users); only a genuinely absent registry
            // shows zero users.
            let reg = match users::load_registry(self.root(), core, tag) {
                Ok(r) => r.unwrap_or_else(|| json!({"users": []})),
                Err(e) => {
                    println!("{}", self.theme.yellow(&format!("users.d: {e}")));
                    self.pause();
                    return false;
                }
            };
            let proto = reg
                .get("protocol")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let mut notes = Vec::new();
            if let Some(us) = reg.get("users").and_then(|u| u.as_array()) {
                for (i, u) in us.iter().enumerate() {
                    notes.push(menu_pages::raw(format!(
                        "{}. {} disabled={} quota_gb={}",
                        i + 1,
                        u.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                        u.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false),
                        u.get("quota_gb").and_then(|v| v.as_f64()).unwrap_or(0.0)
                    )));
                }
            }
            let title = format!("{proto} · {core} · {tag}");
            match self.choose(&menu_pages::users_inbound(title, notes)) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    let Some(name) = self.ask(menu_pages::trx(&self.lang, "mu_name_prompt")) else {
                        return true;
                    };
                    self.run_phase(
                        "users",
                        &["add", "--core", core, "--tag", tag, "--name", &name],
                        true,
                    );
                }
                Flow::Choice(2) => {
                    let Some(name) = self.ask(menu_pages::trx(&self.lang, "mu_pick_del")) else {
                        return true;
                    };
                    if name == "main" {
                        println!(
                            "{}",
                            self.theme.red(menu_pages::trx(&self.lang, "mu_main_keep"))
                        );
                        self.pause();
                        continue;
                    }
                    self.run_phase(
                        "users",
                        &["remove", "--core", core, "--tag", tag, "--name", &name],
                        true,
                    );
                }
                Flow::Choice(n @ 3..=6) => {
                    // N29 quota / expiry / window / reset:
                    // validate BEFORE any mutation (illegal
                    // input is rejected, never coerced to
                    // unlimited/forever/all-day), then restart
                    // the core after the change so the running
                    // process enforces the new limits.
                    let Some(name) = self.ask(menu_pages::trx(&self.lang, "mu_pick")) else {
                        return true;
                    };
                    let prompt_key = match n {
                        3 => "mu_gb_prompt",
                        4 => "mu_days_prompt",
                        5 => "mu_win_prompt",
                        _ => "mu_pick",
                    };
                    let value = if n == 6 {
                        String::new()
                    } else {
                        let Some(v) = self.ask(menu_pages::trx(&self.lang, prompt_key)) else {
                            return true;
                        };
                        v
                    };
                    if self.gate_refused() {
                        continue;
                    }
                    let root = self.root().to_path_buf();
                    let g = self.g;
                    let r = (|| -> std::io::Result<Vec<String>> {
                        // Parse first: a rejected value leaves
                        // registry and live config untouched.
                        let quota = if n == 3 {
                            Some(parse_quota_gb(&self.lang, &value)?)
                        } else {
                            None
                        };
                        let expire_at = if n == 4 {
                            Some(parse_valid_days(&self.lang, &value, now_epoch())?)
                        } else {
                            None
                        };
                        let window = if n == 5 {
                            Some(parse_user_window(&self.lang, &value)?)
                        } else {
                            None
                        };
                        let unit = service::unit_name(core).ok_or_else(|| {
                            werr(format!("unknown core {core}; change not applied"))
                        })?;
                        let _lock = tx::acquire_lock(&root)?;
                        let mut reg = users::load_registry(&root, core, tag)?.ok_or_else(|| {
                            std::io::Error::new(std::io::ErrorKind::NotFound, "registry")
                        })?;
                        // b34: pre-change snapshot for rollback if
                        // sync/restart fails after the registry
                        // commit (running core would otherwise
                        // keep enforcing the old, more permissive
                        // limits with no way back).
                        let prev_reg = reg.clone();
                        let mut found = false;
                        let mut hy2_login = String::new();
                        if let Some(us) = reg["users"].as_array_mut() {
                            for u in us.iter_mut() {
                                if u.get("name").and_then(|v| v.as_str()) == Some(name.as_str()) {
                                    found = true;
                                    hy2_login = u
                                        .get("login")
                                        .and_then(|v| v.as_str())
                                        .filter(|l| !l.is_empty())
                                        .unwrap_or(&name)
                                        .to_string();
                                    match n {
                                        3 => {
                                            u["quota_gb"] =
                                                json!(quota
                                                    .ok_or_else(|| werr("quota not parsed"))?)
                                        }
                                        4 => {
                                            u["expire_at"] = json!(expire_at
                                                .ok_or_else(|| werr("expiry not parsed"))?)
                                        }
                                        5 => {
                                            u["window"] = json!(window
                                                .clone()
                                                .ok_or_else(|| werr("window not parsed"))?)
                                        }
                                        _ => {
                                            u["used_up"] = json!(0);
                                            u["used_down"] = json!(0);
                                            // N-57: re-baseline on the
                                            // next stats sighting instead
                                            // of re-billing old counters.
                                            u["baseline_stale"] = json!(true);
                                        }
                                    }
                                    // N-57: resetting traffic or
                                    // raising quota above usage
                                    // clears a quota block in the
                                    // same period (expired/window/
                                    // disabled untouched).
                                    if matches!(n, 3 | 6)
                                        && u.get("blocked").and_then(|v| v.as_str())
                                            == Some("quota")
                                    {
                                        let used = u
                                            .get("used_up")
                                            .and_then(|v| v.as_i64())
                                            .unwrap_or(0)
                                            .saturating_add(
                                                u.get("used_down")
                                                    .and_then(|v| v.as_i64())
                                                    .unwrap_or(0),
                                            );
                                        let quota_gb = u
                                            .get("quota_gb")
                                            .and_then(|v| v.as_f64())
                                            .unwrap_or(0.0);
                                        if quota_gb <= 0.0
                                            || (used as f64) < quota_gb * 1073741824.0
                                        {
                                            u["blocked"] = json!("");
                                        }
                                    }
                                }
                            }
                        }
                        if !found {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::NotFound,
                                format!("user {name}"),
                            ));
                        }
                        users::write_registry(&root, &reg)?;
                        // b34: from here on, any failure rolls
                        // the registry (and live config, via a
                        // re-sync) back to prev_reg, so the
                        // reported failure matches reality and a
                        // lowered quota / shortened expiry never
                        // silently leaves old limits enforced
                        // under a "saved" registry. On restart
                        // failure the running core still enforces
                        // the old limits, which the rolled-back
                        // config again matches.
                        let rollback = |root: &std::path::Path| -> String {
                            let mut extra = String::new();
                            if let Err(re) = users::write_registry(root, &prev_reg) {
                                extra.push_str(&format!("; registry rollback also failed: {re}"));
                            } else if let Err(re) = users::sync_users(root, core, tag) {
                                extra.push_str(&format!(
                                    "; live-config rollback sync also failed: {re}"
                                ));
                            }
                            extra
                        };
                        let mut notes = match users::sync_users(&root, core, tag) {
                            Ok(notes) => notes,
                            Err(e) => {
                                let extra = rollback(&root);
                                return Err(werr(format!(
                                    "sync to live config failed, change rolled back: {e}{extra}"
                                )));
                            }
                        };
                        // Restart the core so quota/expiry/
                        // window/reset take effect now, not at
                        // the next unrelated restart. Offline
                        // wsvc reports the exact would-run
                        // argv instead of claiming a restart.
                        let mut exec = make_executor(g);
                        if let Err(e) = wsvc(
                            g,
                            &mut *exec,
                            schema::Init::detect(&root),
                            "restart",
                            unit,
                            &mut notes,
                        ) {
                            let extra = rollback(&root);
                            return Err(werr(format!(
                                "restarting {unit} failed, change rolled back (running core still enforces old limits): {e}{extra}"
                            )));
                        }
                        // N-57: menu reset also clears the hy2
                        // cumulative ledger for this user. b34:
                        // LAST, after registry+sync+restart all
                        // succeeded -- clearing it first lost the
                        // accounting when a later step failed and
                        // the reset never persisted. If this final
                        // clear fails, baseline_stale (set above)
                        // re-baselines on next sighting instead
                        // of re-billing the old counters.
                        if n == 6 && core == "hy2" {
                            bootstrap_guard::hy2_traffic_reset_user(
                                &root,
                                &[hy2_login.as_str(), name.as_str()],
                            )
                            .map_err(|e| {
                                werr(i18n::trf(
                                    &self.lang,
                                    "v202_hy2_reset_fail",
                                    &[&(e).to_string()],
                                ))
                            })?;
                        }
                        Ok(notes)
                    })();
                    self.report(r);
                }
                Flow::Choice(7) => {
                    let Some(name) = self.ask(menu_pages::trx(&self.lang, "mu_pick")) else {
                        return true;
                    };
                    let Some(server) = self.ask(i18n::tr(&self.lang, "v202_ask_server_link_ip"))
                    else {
                        return true;
                    };
                    // N-28: name filter + prod gate both apply;
                    // empty server omitted, not passed as host.
                    let mut argv: Vec<String> = vec![
                        "links".into(),
                        "--core".into(),
                        core.to_string(),
                        "--tag".into(),
                        tag.to_string(),
                    ];
                    if !name.is_empty() {
                        argv.push("--name".into());
                        argv.push(name);
                    }
                    if !server.is_empty() {
                        argv.push("--server".into());
                        argv.push(server);
                    }
                    let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
                    self.run_phase("users", &refs, true);
                }
                Flow::Choice(8) => {
                    let Some(name) = self.ask(menu_pages::trx(&self.lang, "mu_pick")) else {
                        return true;
                    };
                    let disabled = reg
                        .get("users")
                        .and_then(|u| u.as_array())
                        .and_then(|us| {
                            us.iter().find(|u| {
                                u.get("name").and_then(|v| v.as_str()) == Some(name.as_str())
                            })
                        })
                        .and_then(|u| u.get("disabled"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    self.run_phase(
                        "users",
                        &[
                            if disabled { "enable" } else { "disable" },
                            "--core",
                            core,
                            "--tag",
                            tag,
                            "--name",
                            &name,
                        ],
                        true,
                    );
                }
                Flow::Choice(_) => {
                    self.run_phase("users", &["sync", "--core", core, "--tag", tag], true);
                }
            }
        }
    }

    // ---- toolbox 15 Wallos ----
    fn page_wallos(&mut self) -> bool {
        loop {
            match self.choose(&menu_pages::wallos()) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    let Some(port) = self.ask(i18n::tr(&self.lang, "v202_ask_wallos_port")) else {
                        return true;
                    };
                    let port = if port.is_empty() { "8282".into() } else { port };
                    self.run_phase("wallos", &["install", "--port", &port], true);
                }
                Flow::Choice(2) => self.run_phase("wallos", &["status"], false),
                Flow::Choice(3) => self.run_phase("wallos", &["backup"], true),
                Flow::Choice(4) => {
                    match self.confirm_yn(i18n::tr(&self.lang, "v202_confirm_delete_wallos")) {
                        Some(true) => self.run_phase("wallos", &["remove"], true),
                        Some(false) => println!(
                            "{}",
                            self.theme.yellow(i18n::tr(&self.lang, "v202_cancelled"))
                        ),
                        None => return true,
                    }
                }
                Flow::Choice(5) => {
                    match self.confirm_yn(i18n::tr(&self.lang, "v202_confirm_rollback_wallos")) {
                        Some(true) => self.run_phase("wallos", &["rollback"], true),
                        Some(false) => println!(
                            "{}",
                            self.theme.yellow(i18n::tr(&self.lang, "v202_cancelled"))
                        ),
                        None => return true,
                    }
                }
                Flow::Choice(6) => self.run_phase("wallos", &["repair"], true),
                Flow::Choice(_) => {
                    if self.gate_refused() {
                        continue;
                    }
                    let Some(_lock) = self.menu_write_lock() else {
                        continue;
                    };
                    let mut removed = 0;
                    for rel in ["opt/wallos/.installing", "etc/ddr/wallos-tx.json"] {
                        if std::fs::remove_file(self.root().join(rel)).is_ok() {
                            removed += 1;
                        }
                    }
                    println!(
                        "{}",
                        self.theme.green(&i18n::trf(
                            &self.lang,
                            "v202_wallos_abandoned",
                            &[&(removed).to_string()]
                        ))
                    );
                    self.pause();
                }
            }
        }
    }

    // ---- toolbox 16 specified IP ----
    fn page_specified_ip(&mut self) -> bool {
        loop {
            let rows = self.inbounds();
            if rows.is_empty() {
                let page = menu_pages::specified_ip_pick(vec![]);
                let page = page.notes(vec![
                    menu_pages::key("specip_intro"),
                    menu_pages::key("specip_chain_warn"),
                    menu_pages::key("specip_no_inbound"),
                ]);
                return matches!(self.choose(&page), Flow::Eof);
            }
            let options: Vec<(u32, menu_pages::Text)> = rows
                .iter()
                .enumerate()
                .map(|(i, (core, tag, proto, port))| {
                    (
                        (i + 1) as u32,
                        menu_pages::raw(format!("{proto} {tag}  {port}  ({core})")),
                    )
                })
                .collect();
            match self.choose(&menu_pages::specified_ip_pick(options)) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(n) => {
                    let (core, tag, proto, port) = rows[(n - 1) as usize].clone();
                    if self.page_specified_ip_action(&core, &tag, &proto, port) {
                        return true;
                    }
                }
            }
        }
    }

    fn specip_state(&self) -> Value {
        // Bash truth: the allow list lives in .env SS_WHITELIST_IP
        // (space-separated); firewall rules are the per-port state.
        let whitelist = self.env_get("SS_WHITELIST_IP");
        let allow: Vec<&str> = whitelist.split_whitespace().collect();
        let enabled = !allow.is_empty();
        json!({"_env": {"allow": allow, "enabled": enabled}})
    }

    fn page_specified_ip_action(&mut self, core: &str, tag: &str, proto: &str, port: u64) -> bool {
        loop {
            let state = self.specip_state();
            let key = format!("{core}/{tag}");
            let _ = &key;
            let list = state
                .get("_env")
                .and_then(|v| v.get("allow"))
                .cloned()
                .unwrap_or_else(|| json!([]));
            let selected = menu_pages::raw(format!(
                "{} {list}",
                menu_pages::trxf(
                    &self.lang,
                    "specip_selected",
                    &[&format!("{proto} {tag}"), &port.to_string(), "tcp"]
                )
            ));
            let ssh_ip = std::env::var("SSH_CLIENT")
                .ok()
                .and_then(|v| v.split_whitespace().next().map(String::from))
                .unwrap_or_default();
            let ssh_label = if ssh_ip.is_empty() {
                menu_pages::key("specip_ssh_none")
            } else {
                menu_pages::raw(menu_pages::trxf(&self.lang, "specip_ssh_add", &[&ssh_ip]))
            };
            match self.choose(&menu_pages::specified_ip_action(selected, ssh_label)) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(n) => {
                    if self.gate_refused() {
                        continue;
                    }
                    let mut state = self.specip_state();
                    if !state.is_object() {
                        state = json!({});
                    }
                    // specip_state() always builds an object (and the
                    // guard above re-establishes it); if that ever
                    // stops holding, bail out of the page instead of
                    // panicking in the menu.
                    let Some(state_obj) = state.as_object_mut() else {
                        return true;
                    };
                    let entry = state_obj
                        .entry("_env".to_string())
                        .or_insert_with(|| json!({"allow": [], "enabled": false}));
                    let mut allow: Vec<String> = entry
                        .get("allow")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    let prev_allow = allow.clone();
                    if n == 3 && allow.is_empty() {
                        println!(
                            "{}",
                            self.theme.red(i18n::tr(&self.lang, "v202_specip_empty"))
                        );
                        self.pause();
                        continue;
                    }
                    match n {
                        1 | 5 => {
                            let ip = if n == 5 && !ssh_ip.is_empty() {
                                ssh_ip.clone()
                            } else {
                                let Some(v) =
                                    self.ask(menu_pages::trx(&self.lang, "wl_add_prompt"))
                                else {
                                    return true;
                                };
                                v
                            };
                            // N24: FwSpec is the validator --
                            // "1.2.3.4/99" or "x/y" no longer
                            // slip through a contains('/') check.
                            let ip_ok =
                                u16::try_from(port)
                                    .ok()
                                    .filter(|p| *p != 0)
                                    .is_some_and(|p16| {
                                        apply::live::FwSpec::new(&[p16], std::slice::from_ref(&ip))
                                            .is_ok()
                                    });
                            if !ip_ok {
                                println!(
                                    "{}",
                                    self.theme.red(&i18n::trf(
                                        &self.lang,
                                        "v202_ip_invalid",
                                        &[&(ip).to_string()]
                                    ))
                                );
                                self.pause();
                                continue;
                            }
                            if !allow.contains(&ip) {
                                allow.push(ip);
                            }
                            entry["enabled"] = json!(true);
                        }
                        2 => {
                            let Some(ip) = self.ask(menu_pages::trx(&self.lang, "wl_del_prompt"))
                            else {
                                return true;
                            };
                            allow.retain(|a| a != &ip);
                            // Deleting the last entry disables
                            // the mode (empty list must never
                            // be committed as enabled).
                            entry["enabled"] = json!(!allow.is_empty());
                        }
                        3 => entry["enabled"] = json!(true),
                        _ => {
                            // N-57: clearing the list is
                            // irreversible; confirm first.
                            match self.confirm_yn(i18n::tr(&self.lang, "v202_confirm_specip_off")) {
                                Some(true) => {}
                                Some(false) => {
                                    println!(
                                        "{}",
                                        self.theme.yellow(i18n::tr(&self.lang, "v202_cancelled"))
                                    );
                                    self.pause();
                                    continue;
                                }
                                None => return true,
                            }
                            entry["enabled"] = json!(false);
                            allow.clear();
                        }
                    }
                    entry["allow"] = json!(allow);
                    let enabled = entry["enabled"].as_bool().unwrap_or(false);
                    // N24: FwSpec pre-validation before .env
                    // is touched; firewall failure rolls .env
                    // back (specip_commit), never fake success.
                    let root = self.root().to_path_buf();
                    let g = self.g;
                    let live = live_allowed(g);
                    let mut run_fw = |argv: &[String]| domain_cmd_inner("firewall", argv, g, true);
                    let r = specip_commit(
                        &self.lang,
                        &root,
                        port,
                        &prev_allow,
                        &allow,
                        enabled,
                        live,
                        &mut run_fw,
                    );
                    self.report(r);
                }
            }
        }
    }

    // ---- toolbox 17 shortcut ----
    fn page_shortcut(&mut self) -> bool {
        loop {
            let current = vec![menu_pages::raw(menu_pages::trxf(
                &self.lang,
                "sc_tb_current",
                &[if self.root().join("usr/local/bin/A-Box").exists() {
                    "A-Box"
                } else {
                    "-"
                }],
            ))];
            match self.choose(&menu_pages::shortcut(current)) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    let Some(name) = self.ask(menu_pages::trx(&self.lang, "sc_custom_prompt"))
                    else {
                        return true;
                    };
                    if name.is_empty()
                        || !name
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    {
                        println!(
                            "{}",
                            self.theme.red(&menu_pages::trxf(
                                &self.lang,
                                "sc_invalid_name",
                                &[&name]
                            ))
                        );
                        self.pause();
                        continue;
                    }
                    if self.gate_refused() {
                        continue;
                    }
                    let Some(_lock) = self.menu_write_lock() else {
                        continue;
                    };
                    // ds87: never overwrite abox-rs itself or a
                    // foreign command (delete branch already
                    // required the managed marker; write did not).
                    if let Some(why) = shortcut_target_refusal(self.root(), &name) {
                        println!(
                            "{}",
                            self.theme.red(&i18n::trf(
                                &self.lang,
                                "v202_shortcut_refused",
                                &[&name, &why]
                            ))
                        );
                        self.pause();
                        continue;
                    }
                    let script =
                        "#!/bin/sh\n# Managed by A-Box\nexec /usr/local/bin/abox-rs \"$@\"\n";
                    let r = tx::atomic_write(
                        &self.root().join(format!("usr/local/bin/{name}")),
                        script.as_bytes(),
                        0o755,
                    );
                    self.report(
                        r.map(|_| vec![menu_pages::trxf(&self.lang, "sc_tb_done", &[&name])]),
                    );
                }
                Flow::Choice(2) => {
                    if self.gate_refused() {
                        continue;
                    }
                    let Some(_lock) = self.menu_write_lock() else {
                        continue;
                    };
                    let script =
                        "#!/bin/sh\n# Managed by A-Box\nexec /usr/local/bin/abox-rs \"$@\"\n";
                    // ds87: reset only (re)writes absent or
                    // A-Box-managed targets, never foreign ones;
                    // precheck both so a foreign second target
                    // cannot leave a half-applied reset.
                    let mut r = Ok(());
                    for name in ["ab", "abox"] {
                        if let Some(why) = shortcut_target_refusal(self.root(), name) {
                            r = Err(std::io::Error::new(
                                std::io::ErrorKind::AlreadyExists,
                                i18n::trf(&self.lang, "v202_shortcut_refused", &[name, &why]),
                            ));
                            break;
                        }
                    }
                    // b34: snapshot both targets first; if the
                    // second write fails, restore the first so
                    // the reset is never half-applied.
                    let mut snaps: Vec<Option<Vec<u8>>> = Vec::new();
                    if r.is_ok() {
                        for name in ["ab", "abox"] {
                            match snapshot_small_file(
                                &self.root().join(format!("usr/local/bin/{name}")),
                            ) {
                                Ok(snap) => snaps.push(snap),
                                Err(e) => {
                                    r = Err(e);
                                    break;
                                }
                            }
                        }
                    }
                    if r.is_ok() {
                        for (idx, name) in ["ab", "abox"].iter().enumerate() {
                            r = tx::atomic_write(
                                &self.root().join(format!("usr/local/bin/{name}")),
                                script.as_bytes(),
                                0o755,
                            );
                            if r.is_err() {
                                if idx > 0 {
                                    if let Err(re) = restore_small_file(
                                        &self.root().join("usr/local/bin/ab"),
                                        &snaps[0],
                                        0o755,
                                    ) {
                                        let e = r.unwrap_err();
                                        r = Err(std::io::Error::new(
                                            e.kind(),
                                            format!(
                                                "{e}; restoring usr/local/bin/ab also failed: {re}"
                                            ),
                                        ));
                                    }
                                }
                                break;
                            }
                        }
                    }
                    self.report(
                        r.map(|_| vec![i18n::tr(&self.lang, "v202_shortcut_reset").into()]),
                    );
                }
                Flow::Choice(_) => {
                    let Some(name) = self.ask(menu_pages::trx(&self.lang, "sc_custom_prompt"))
                    else {
                        return true;
                    };
                    if name.is_empty()
                        || !name
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    {
                        continue;
                    }
                    if self.gate_refused() {
                        continue;
                    }
                    let path = self.root().join(format!("usr/local/bin/{name}"));
                    // ds87: lock first, then check the marker and
                    // delete inside the same serialized interval
                    // (was: check outside the lock, delete inside).
                    let Some(_lock) = self.menu_write_lock() else {
                        continue;
                    };
                    let managed = crate::safe_open::read_capped_string_nofollow(
                        &path,
                        crate::safe_open::CAP_CONFIG_BYTES,
                    )
                    .map(|t| has_managed_marker(&t))
                    .unwrap_or(false);
                    if managed {
                        let r = std::fs::remove_file(&path);
                        self.report(r.map(|_| {
                            vec![i18n::trf(&self.lang, "v202_shortcut_deleted", &[&name])]
                        }));
                    } else {
                        println!(
                            "{}",
                            self.theme
                                .yellow(i18n::tr(&self.lang, "v202_shortcut_foreign"))
                        );
                        self.pause();
                    }
                }
            }
        }
    }

    // ---- toolbox 18 SSH ----
    fn page_ssh(&mut self) -> bool {
        loop {
            match self.choose(&menu_pages::ssh()) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => {
                    println!("{}", i18n::tr(&self.lang, "v202_ssh_key_only_note"));
                    println!(
                        "{}",
                        i18n::tr(
                            &self.lang,
                            if self.root().join("root/.ssh/authorized_keys").exists() {
                                "v202_ssh_authorized_keys_present"
                            } else {
                                "v202_ssh_authorized_keys_absent"
                            },
                        )
                    );
                    self.pause();
                }
                Flow::Choice(2) => {
                    self.run_phase("guard", &["ssh-key-only-trial"], true);
                }
                Flow::Choice(_) => {
                    self.run_phase("guard", &["trial-confirm"], true);
                }
            }
        }
    }

    // ---- toolbox 19 cn-block ----
    fn page_cn_block(&mut self) -> bool {
        loop {
            let policy = schema::load_policy(self.root());
            let status = menu_pages::raw(menu_pages::cn_block_status(
                &self.lang,
                schema::policy_enabled(&policy),
                schema::whitelist_tier(&policy),
                schema::policy_bool(&policy, "block_hktwmo", false),
                schema::policy_bool(&policy, "ip_merge_apnic", true),
                cnblock::effective_whitelist(&policy).len(),
                cn_whitelist::WHITELIST_ESSENTIAL.len(),
                cn_whitelist::WHITELIST_SUGGESTED.len(),
            ));
            match self.choose(&menu_pages::cn_block(&self.lang.clone(), status)) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(1) => self.run_phase("cn-block", &["on"], true),
                Flow::Choice(2) => self.run_phase("cn-block", &["off"], true),
                Flow::Choice(3) => {
                    if live_allowed(self.g) {
                        self.run_phase("geo-update", &[], true);
                    }
                    self.run_phase("cn-block", &["derive"], true);
                }
                Flow::Choice(4) => {
                    let cur = schema::whitelist_tier(&policy).to_string();
                    let next = match cur.as_str() {
                        "essential" => "full",
                        "full" => "off",
                        _ => "essential",
                    };
                    let on = if schema::policy_enabled(&policy) {
                        "on"
                    } else {
                        "off"
                    };
                    self.run_phase("cn-block", &[on, "--tier", next], true);
                }
                Flow::Choice(5) => {
                    let cur = schema::policy_bool(&policy, "block_hktwmo", false);
                    let on = if schema::policy_enabled(&policy) {
                        "on"
                    } else {
                        "off"
                    };
                    self.run_phase(
                        "cn-block",
                        &[on, "--hktwmo", if cur { "off" } else { "on" }],
                        true,
                    );
                }
                Flow::Choice(_) => {
                    if self.gate_refused() {
                        continue;
                    }
                    let cur = schema::policy_bool(&policy, "ip_merge_apnic", true);
                    let r = schema::merge_policy(
                        self.root(),
                        &json!({"ip_merge_apnic": !cur}),
                        now_epoch(),
                    );
                    match r {
                        Ok(_) => {
                            println!(
                                "{}",
                                self.theme.green(&i18n::trf(
                                    &self.lang,
                                    "v202_ip_fusion_state",
                                    &[if cur {
                                        i18n::tr(&self.lang, "v202_state_off")
                                    } else {
                                        i18n::tr(&self.lang, "v202_state_on")
                                    }]
                                ))
                            );
                            // N-24: the toggle takes effect now,
                            // not at some future derive.
                            self.run_phase("cn-block", &["derive"], true);
                        }
                        Err(e) => self.report(Err::<Vec<String>, _>(e)),
                    }
                }
            }
        }
    }

    // ---- main 19 language (提示本地化、恒保存) ----
    fn page_language(&mut self) -> bool {
        loop {
            match self.choose(&menu_pages::language()) {
                Flow::Eof => return true,
                Flow::Back => return false,
                Flow::Choice(n) => {
                    let new_lang = ["zh", "zh-tw", "en", "ja", "ru", "fa"][(n - 1) as usize];
                    self.lang = new_lang.to_string();
                    // N-21: persisting writes etc/ddr/.lang under
                    // the root; on the production root that needs
                    // the same approval as every other write.
                    if self.gate_refused() {
                        continue;
                    }
                    let Some(_lock) = self.menu_write_lock() else {
                        continue;
                    };
                    match i18n::save_lang(self.root(), &self.lang) {
                        Ok(()) => println!(
                            "{}",
                            self.theme.green(menu_pages::trx(&self.lang, "lang_saved"))
                        ),
                        Err(e) => println!(
                            "{}",
                            self.theme.red(&i18n::trf(
                                &self.lang,
                                "v202_lang_save_fail",
                                &[&(e).to_string()]
                            ))
                        ),
                    }
                    self.pause();
                }
            }
        }
    }
}

impl MenuCtx<'_> {
    /// Main 1-10 deploy Q&A: 说明行 + 中文问答提示 (localized),
    /// then deploy-stack for real under the prod gate.
    fn deploy_qa(&mut self, action: &str, _choice_n: u32) -> bool {
        let (core, mode) = menu::deploy_preset(action).unwrap_or(("xray", "ALL"));
        if self.gate_refused() {
            self.pause();
            return false;
        }
        let (want_vless, want_ss, want_hy2, want_sni, want_pw) = menu::deploy_prompts(mode);
        let mut ans = menu::DeployAnswers::defaults();
        println!(
            "{}",
            self.theme
                .cyan(&i18n::trf(&self.lang, "v202_deploy_title", &[core, mode]))
        );
        println!("{}", i18n::tr(&self.lang, "v202_deploy_note"));
        let Some(server) = self.ask(i18n::tr(&self.lang, "v202_ask_server_link")) else {
            return true;
        };
        if server == "0" {
            println!(
                "{}",
                self.theme
                    .yellow(i18n::tr(&self.lang, "v202_deploy_cancelled"))
            );
            self.pause();
            return false;
        }
        ans.server = server;
        let mut cancelled = false;
        for (want, name, slot) in [
            (want_vless, "VLESS", &mut ans.vless_port),
            (mode == "XHTTP", "VLESS-XHTTP-Reality", &mut ans.xhttp_port),
            (want_ss, "SS-2022", &mut ans.ss_port),
            (want_hy2, "Hysteria 2", &mut ans.hy2_port),
        ] {
            if !want {
                continue;
            }
            loop {
                let prompt = i18n::trf(
                    &self.lang,
                    "v202_ask_named_port",
                    &[name, &(*slot).to_string()],
                );
                let Some(v) = self.ask(&prompt) else {
                    return true;
                };
                if v == "0" {
                    cancelled = true;
                    break;
                }
                match menu::parse_port(&v, *slot) {
                    Ok(p) => {
                        *slot = p;
                        break;
                    }
                    Err(_e) => println!(
                        "{}",
                        self.theme.red(&i18n::trf(
                            &self.lang,
                            "v202_port_invalid_value",
                            &[&(v).to_string()]
                        ))
                    ),
                }
            }
            if cancelled {
                break;
            }
        }
        if cancelled {
            println!(
                "{}",
                self.theme
                    .yellow(i18n::tr(&self.lang, "v202_deploy_cancelled"))
            );
            self.pause();
            return false;
        }
        if want_sni {
            loop {
                let prompt = i18n::trf(
                    &self.lang,
                    "v202_ask_reality_sni",
                    &[&(ans.sni).to_string()],
                );
                let Some(v) = self.ask(&prompt) else {
                    return true;
                };
                if v == "0" {
                    cancelled = true;
                    break;
                }
                if v.is_empty() {
                    break;
                }
                if menu::valid_hostname(&v) {
                    if health::is_apple_like_sni(&v) {
                        println!(
                            "{}",
                            self.theme
                                .yellow(&i18n::trf(&self.lang, "apple_sni_warn", &[&v]))
                        );
                    }
                    ans.sni_explicit = true;
                    ans.sni = v;
                    break;
                }
                println!(
                    "{}",
                    self.theme.red(&i18n::trf(
                        &self.lang,
                        "v202_sni_invalid_value",
                        &[&(v).to_string()]
                    ))
                );
            }
            if cancelled {
                println!(
                    "{}",
                    self.theme
                        .yellow(i18n::tr(&self.lang, "v202_deploy_cancelled"))
                );
                self.pause();
                return false;
            }
        }
        if mode == "HY2" || mode == "ALL" {
            let Some(v) = self.ask(i18n::tr(&self.lang, "v202_ask_hy2_domain")) else {
                return true;
            };
            if v == "0" {
                println!(
                    "{}",
                    self.theme
                        .yellow(i18n::tr(&self.lang, "v202_deploy_cancelled"))
                );
                self.pause();
                return false;
            }
            if !v.is_empty() && !menu::valid_hostname(&v) {
                println!(
                    "{}",
                    self.theme.red(&i18n::trf(
                        &self.lang,
                        "v202_domain_invalid",
                        &[&(v).to_string()]
                    ))
                );
                self.pause();
                return false;
            }
            ans.hy2_domain = v;
            // ACME option (Bash wizard): a hy2 domain on a native
            // hysteria leg (hysteria core, xray ALL) is ACME
            // HTTP-01 by default, with Cloudflare DNS-01 as the
            // alternative that avoids occupying 80/tcp. sing-box
            // builtin Hy2 defaults to the self-signed pin; ACME
            // there is an explicit opt-in. Token is read secret
            // and never echoed.
            if !ans.hy2_domain.is_empty() {
                let native = core == "hysteria" || (core == "xray" && mode == "ALL");
                let use_acme = if native {
                    true
                } else {
                    match self.confirm_yn(i18n::tr(&self.lang, "v202_confirm_hy2_acme")) {
                        None => return true,
                        Some(b) => b,
                    }
                };
                if use_acme {
                    ans.acme_type = "http".to_string();
                    match self.confirm_yn(i18n::tr(&self.lang, "v202_confirm_dns01")) {
                        None => return true,
                        Some(false) => {}
                        Some(true) => {
                            println!(
                                "{}",
                                menu_pages::trx(&self.lang, "v202_acme_cf_token_scope")
                            );
                            let Some(token) =
                                self.ask_secret(i18n::tr(&self.lang, "v202_ask_cf_api_token"))
                            else {
                                return true;
                            };
                            // b34: 0 is the cancel sentinel at
                            // every other deploy_qa prompt.
                            if token == "0" {
                                println!(
                                    "{}",
                                    self.theme
                                        .yellow(i18n::tr(&self.lang, "v202_deploy_cancelled"))
                                );
                                self.pause();
                                return false;
                            }
                            if token.is_empty()
                                || token.len() > 512
                                || token.chars().any(|c| c.is_control())
                            {
                                println!(
                                    "{}",
                                    self.theme
                                        .red(menu_pages::trx(&self.lang, "v202_acme_token_bad"))
                                );
                                self.pause();
                                return false;
                            }
                            ans.acme_type = "dns".to_string();
                            ans.acme_provider = "cloudflare".to_string();
                            ans.acme_token = token;
                        }
                    }
                }
            }
        }
        if want_pw {
            loop {
                let Some(v) = self.ask_secret(i18n::tr(&self.lang, "v202_ask_ss_hy2_password"))
                else {
                    return true;
                };
                if v == "0" {
                    cancelled = true;
                    break;
                }
                match menu::password_ok(mode, &v) {
                    Ok(()) => {
                        ans.password = v;
                        break;
                    }
                    Err(_e) => println!(
                        "{}",
                        self.theme
                            .red(i18n::tr(&self.lang, "v202_ss_password_invalid"))
                    ),
                }
            }
            if cancelled {
                println!(
                    "{}",
                    self.theme
                        .yellow(i18n::tr(&self.lang, "v202_deploy_cancelled"))
                );
                self.pause();
                return false;
            }
        }
        println!(
            "{}",
            self.theme.lblw(&format!(
                "deploy {core} {mode} server={} vless={} xhttp={} ss={} hy2={} sni={} hy2_domain={} acme={} password={}",
                if ans.server.is_empty() {
                    "placeholder"
                } else {
                    &ans.server
                },
                ans.vless_port,
                ans.xhttp_port,
                ans.ss_port,
                ans.hy2_port,
                ans.sni,
                if ans.hy2_domain.is_empty() {
                    "-"
                } else {
                    &ans.hy2_domain
                },
                if ans.acme_type.is_empty() {
                    "self-signed"
                } else {
                    &ans.acme_type
                },
                if ans.password.is_empty() {
                    "reuse/auto"
                } else {
                    "set"
                }
            ))
        );
        let deploy_prompt = format!(
            "{}{}",
            i18n::tr(&self.lang, "v202_confirm_deploy_now"),
            i18n::yn_suffix(&self.lang)
        );
        let Some(confirm) = self.ask(&deploy_prompt) else {
            return true;
        };
        if !i18n::is_yes(confirm.trim()) {
            println!(
                "{}",
                self.theme
                    .yellow(i18n::tr(&self.lang, "v202_deploy_cancelled"))
            );
            self.pause();
            return false;
        }
        let init = schema::Init::detect(self.root());
        match tx::acquire_lock(self.root()) {
            Ok(_lock) => match deploy_stack(self.g, core, mode, &ans, None, init) {
                Ok(notes) => println!(
                    "{}",
                    self.theme.green(&i18n::trf(
                        &self.lang,
                        "v202_deploy_done",
                        &[&(notes.join("; ")).to_string()]
                    ))
                ),
                Err(e) => println!(
                    "{}",
                    self.theme.red(&i18n::trf(
                        &self.lang,
                        "v202_deploy_failed",
                        &[&(e).to_string()]
                    ))
                ),
            },
            Err(e) => println!(
                "{}",
                self.theme.red(&i18n::trf(
                    &self.lang,
                    "v202_deploy_failed_lock",
                    &[&(e).to_string()]
                ))
            ),
        }
        self.pause();
        false
    }

    /// Toolbox 1/2/3 staged test scripts (existing leg).
    fn toolbox_test_script(&mut self, action: &str) -> bool {
        // Staging downloads through the Executor; without the live
        // dual gate that is a RecordExecutor and every fetch fails
        // as a bare ENOENT (deep-audit leg1). Say so plainly.
        if !live_allowed(self.g) {
            println!(
                "{}",
                self.theme
                    .yellow(i18n::tr(&self.lang, "v202_bench_script_live"))
            );
            self.pause();
            return false;
        }
        let mut exec = make_executor(self.g);
        let staged = match action {
            "acheck" => toolbox::stage_acheck(self.root(), exec.as_mut()),
            "benchmark" => toolbox::stage_test_script(
                self.root(),
                exec.as_mut(),
                toolbox::TestScriptKind::Benchmark,
            ),
            _ => toolbox::stage_test_script(
                self.root(),
                exec.as_mut(),
                toolbox::TestScriptKind::IpQuality,
            ),
        };
        match staged {
            Ok(tool) => {
                println!(
                    "{} source={} sha256={}",
                    tool.label, tool.source, tool.sha256
                );
                for n in &tool.notes {
                    println!("{n}");
                }
                let run_prompt = format!(
                    "{}{}",
                    i18n::tr(&self.lang, "v202_confirm_run_now"),
                    i18n::yn_suffix(&self.lang)
                );
                match self.ask(&run_prompt) {
                    Some(c) if i18n::is_yes(c.trim()) => {
                        match toolbox::execute_staged(&tool, std::time::Duration::from_secs(1800)) {
                            Ok(rc) => println!(
                                "{}",
                                if rc == 0 {
                                    self.theme.green(&format!("exit {rc}"))
                                } else {
                                    self.theme.red(&format!("exit {rc}"))
                                }
                            ),
                            Err(e) => println!("{}", self.theme.red(&format!("run failed: {e}"))),
                        }
                    }
                    Some(_) => println!(
                        "{}",
                        self.theme
                            .yellow(i18n::tr(&self.lang, "v202_staged_not_run"))
                    ),
                    None => {
                        tool.cleanup();
                        return true;
                    }
                }
                tool.cleanup();
            }
            Err(e) => {
                println!("{}", self.theme.red(&format!("stage failed: {e}")));
                // The builtin fallback makes network requests
                // too: it needs the same explicit confirmation
                // as the staged path, never auto-runs on a
                // staging failure (ds88).
                if action == "benchmark" || action == "ip-quality" {
                    let run_prompt = format!(
                        "{}{}",
                        i18n::tr(&self.lang, "v202_confirm_run_now"),
                        i18n::yn_suffix(&self.lang)
                    );
                    match self.ask(&run_prompt) {
                        Some(c) if i18n::is_yes(c.trim()) => {}
                        Some(_) => {
                            println!(
                                "{}",
                                self.theme
                                    .yellow(i18n::tr(&self.lang, "v202_staged_not_run"))
                            );
                            self.pause();
                            return false;
                        }
                        None => return true,
                    }
                }
                if action == "benchmark" {
                    match toolbox::run_builtin_benchmark(
                        self.root(),
                        exec.as_mut(),
                        Some(toolbox::BENCH_NET_URL),
                    ) {
                        Ok(r) => {
                            for line in r.render_lines() {
                                println!("{line}");
                            }
                            println!("bench_json={}", r.to_json());
                        }
                        Err(e2) => println!(
                            "{}",
                            self.theme.red(&format!("builtin benchmark failed: {e2}"))
                        ),
                    }
                } else if action == "ip-quality" {
                    match toolbox::fetch_ip_info(exec.as_mut(), None) {
                        Ok(info) => {
                            for line in health::ip_quality_lines(&info) {
                                println!("{line}");
                            }
                            if let Some(tz) = health::timezone_for_country(&info.country_code) {
                                println!("suggested timezone for {}: {tz}", info.country_code);
                            }
                        }
                        Err(e2) => println!("{}", self.theme.red(&format!("ip info failed: {e2}"))),
                    }
                }
            }
        }
        self.pause();
        false
    }

    fn toolbox_loop(&mut self) -> bool {
        loop {
            self.clear();
            print!("{}", menu::render_toolbox_body(&self.lang, self.theme));
            let prompt = menu::toolbox_prompt(&self.lang).to_string();
            let Some(raw) = self.ask_plain(&prompt) else {
                return true;
            };
            let line = menu::normalize_digits(sanitize_menu_input(raw.trim()).trim());
            if line.is_empty() {
                return false;
            }
            let Some(tb) = menu::parse_choice(menu::TOOLBOX_ITEMS, &line) else {
                self.invalid(&line);
                continue;
            };
            let eof = match tb.action {
                "back" => return false,
                "acheck" | "benchmark" | "ip-quality" => self.toolbox_test_script(tb.action),
                "diagnostics" => self.page_diagnostics(),
                "warp" => self.page_warp(),
                "swap" => self.page_swap(),
                "optimize" => self.page_optimize(),
                "host-network" => self.page_host_network(),
                "sni-local" => self.page_sni_run(false),
                "sni-mini" => self.page_sni_run(true),
                "sni-records" => self.page_sni_records(),
                "node-sni" => self.page_node_sni(),
                "backup" => self.page_backup(),
                "users" => self.page_users(),
                "wallos" => self.page_wallos(),
                "specified-ip" => self.page_specified_ip(),
                "shortcut" => self.page_shortcut(),
                "ssh-key-only" => self.page_ssh(),
                "cn-block" => self.page_cn_block(),
                _ => false,
            };
            if eof {
                return true;
            }
        }
    }
}

fn menu(g: &Global) -> i32 {
    // Explicit --lang wins; otherwise the persisted etc/ddr/.lang
    // (Bash) decides -- the default "zh" must not shadow it.
    let lang_owned = if g.lang_explicit {
        g.lang.clone()
    } else {
        i18n::load_lang(&g.root)
    };
    let lang0 = if LANGS.contains(&lang_owned.as_str()) {
        lang_owned.as_str()
    } else {
        "zh"
    };
    if g.json {
        let items_json = |items: &[menu::MenuItem]| {
            items
                .iter()
                .map(|i| {
                    json!({
                        "n": i.n, "label": i.label, "action": i.action,
                        "labels": {
                            "zh": i.labels[0], "zh-tw": i.labels[1],
                            "en": i.labels[2], "ja": i.labels[3],
                            "ru": i.labels[4], "fa": i.labels[5],
                        },
                    })
                })
                .collect::<Vec<_>>()
        };
        return emit_payload(
            true,
            0,
            "menu",
            "menu inventory",
            json!({
                "lang": lang0, "langs": LANGS, "i18n_keys_per_lang": I18N_KEYS_PER_LANG,
                "items": items_json(menu::MAIN_ITEMS),
                "main_rows": menu::main_rows(),
                "toolbox_items": items_json(menu::TOOLBOX_ITEMS),
                "toolbox_rows": menu::toolbox_rows(),
                "toolbox": "Bash semantic two-column: main (1,6)..(5,10)/(11,16)..(15,20)/0; toolbox (1,5)..(4,8)/(9,13)..(12,16)/(17,18)/(19,0)",
                "dispatch": "interactive stdin loop; every main/toolbox feature opens its Bash sub-page (menu_pages) and options execute Rust internals under --root / live dual gate",
            }),
        );
    }
    let theme = menu::Theme::detect();
    let stdin = std::io::stdin();
    let mut ctx = MenuCtx {
        g,
        theme,
        lang: lang0.to_string(),
        stdin: std::io::BufReader::new(stdin.lock()),
    };
    loop {
        ctx.clear();
        let panel = menu_info::render(&ctx.lang, theme, &menu_info::collect(&g.root, &ctx.lang));
        print!(
            "{}",
            menu::render_main_screen(
                &ctx.lang,
                theme,
                menu_info::orphan_line(&g.root, &ctx.lang).as_deref(),
                &panel,
            )
        );
        let prompt = i18n::tr(&ctx.lang, "main_command").to_string();
        let Some(raw) = ctx.ask_plain(&prompt) else {
            return 0;
        };
        let line = menu::normalize_digits(sanitize_menu_input(raw.trim()).trim());
        // r/R one-click Reality == deploy xray VISION Q&A (the
        // menu row was removed 2026-12-11; the key still works).
        let choice = if line == "r" || line == "R" {
            menu::find(menu::MAIN_ITEMS, 1).expect("item 1")
        } else {
            match menu::parse_choice(menu::MAIN_ITEMS, &line) {
                Some(c) => c,
                None => {
                    ctx.invalid(&line);
                    continue;
                }
            }
        };
        let eof = match choice.action {
            "exit" => {
                ctx.clear();
                return 0;
            }
            a if a.starts_with("deploy:") => ctx.deploy_qa(a, choice.n),
            "toolbox" => ctx.toolbox_loop(),
            "subscription" => ctx.page_view_nodes(),
            "help" => ctx.page_help(),
            "ota" => ctx.page_ota(),
            "optimize" => ctx.page_optimize(),
            "reset" => ctx.page_cleanup(),
            "traffic" => ctx.page_traffic(),
            "more-protocols" => ctx.page_more_protocols(),
            "language" => ctx.page_language(),
            "uninstall" => ctx.page_uninstall(),
            _ => false,
        };
        if eof {
            return 0;
        }
    }
}

/// Bash install.sh top-level entry points (14-selftest-main.sh
/// main()) kept as aliases so cron lines, docs and operator muscle
/// memory keep working when this binary replaces the script
/// (deep-audit leg1, 2026-12-13). Each alias maps onto the existing
/// Rust internal; no new behaviour is invented here.
fn legacy_alias(cmd: &str, args: &[String], g: &Global) -> i32 {
    // N-32: extra args are a usage error, never silently dropped
    // (a typo'd cron line must not run the wrong thing green).
    let max_args = match cmd {
        "--export-backup-key" | "--vless-enc" => 1,
        "--convert-legacy-backup" => 2,
        _ => 0,
    };
    if args.len() > max_args {
        return emit(
            g.json,
            2,
            cmd,
            &format!("usage: {cmd} takes at most {max_args} argument(s)"),
        );
    }
    let argv = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    match cmd {
        "--user-guard-tick" => phase5_cmd("guard", &argv(&["tick"]), g),
        "--cn-block-refresh" => {
            // Bash cn_block_refresh: no-op when disabled, else
            // derive artifacts then sync live configs.
            let quiet = suppressed(g);
            let inner = if g.json { &quiet } else { g };
            let status = phase5_cmd("cn-block", &argv(&["status"]), inner);
            if status != 0 {
                return if g.json {
                    emit(true, status, "cn-block-refresh", "cn-block status failed")
                } else {
                    status
                };
            }
            let enabled = schema::policy_enabled(&schema::load_policy(&g.root));
            if !enabled {
                return emit(
                    g.json,
                    0,
                    "cn-block-refresh",
                    "cn-block disabled; nothing to refresh",
                );
            }
            let rc = phase5_cmd("cn-block", &argv(&["derive"]), inner);
            if rc != 0 {
                return if g.json {
                    emit(true, rc, "cn-block-refresh", "cn-block derive failed")
                } else {
                    rc
                };
            }
            let rc = phase5_cmd("cn-block", &argv(&["sync"]), inner);
            if g.json {
                emit(
                    true,
                    rc,
                    "cn-block-refresh",
                    if rc == 0 {
                        "cn-block refreshed"
                    } else {
                        "cn-block sync failed"
                    },
                )
            } else {
                rc
            }
        }
        "upa" => phase5_cmd("argo", &argv(&["upa"]), g),
        "cf-register" => phase5_cmd("argo", &argv(&["register"]), g),
        "argo-refresh-temp-domains" => {
            // Bash B6 quiet per-minute probe; the guard probe leg
            // owns argo temp-domain drift repair.
            if !g.root.join("etc/ddr/.argo-state").exists() {
                // Cron-quiet without --json; the single-envelope
                // contract still applies with it (N-10).
                return if g.json {
                    emit(true, 0, cmd, "argo not configured; nothing to refresh")
                } else {
                    0
                };
            }
            phase5_cmd("guard", &argv(&["probe"]), g)
        }
        "--sni-test" => {
            let profile = std::env::var("ABOX_SNI_TEST_PROFILE").unwrap_or_else(|_| "mini".into());
            if profile == "mini" {
                phase5_cmd("health", &argv(&["sni-run", "--mini"]), g)
            } else {
                phase5_cmd("health", &argv(&["sni-run"]), g)
            }
        }
        "--export-backup-key" => {
            if !prod_apply_allowed(g) {
                return emit(
                    g.json,
                    2,
                    cmd,
                    "writing to the live host root (/) requires ABOX_RS_ALLOW_PROD_APPLY=1 (or use --root DIR for a staging root)",
                );
            }
            let Some(dest) = args.first() else {
                return emit(g.json, 2, cmd, "usage: --export-backup-key PATH");
            };
            match apply::backup_export_recovery_key(&g.root, &PathBuf::from(dest)) {
                Ok(fp) => emit(
                    g.json,
                    0,
                    cmd,
                    &format!("recovery key exported to {dest} fingerprint={fp}"),
                ),
                Err(e) => emit(g.json, 4, cmd, &format!("export failed: {e}")),
            }
        }
        "--convert-legacy-backup" => {
            if !prod_apply_allowed(g) {
                return emit(
                    g.json,
                    2,
                    cmd,
                    "writing to the live host root (/) requires ABOX_RS_ALLOW_PROD_APPLY=1 (or use --root DIR for a staging root)",
                );
            }
            let Some(src) = args.first() else {
                return emit(
                    g.json,
                    2,
                    cmd,
                    "usage: --convert-legacy-backup OLD [OUTDIR]",
                );
            };
            convert_legacy_backup(g, src, args.get(1).map(|s| s.as_str()))
        }
        "--xray-config-autorecover" => xray_config_autorecover(g),
        "--self-test" => self_test(g),
        "--stop" | "--start" => {
            let action = if cmd == "--stop" { "stop" } else { "start" };
            let units = match managed_units(&g.root) {
                Ok(u) => u,
                Err(e) => {
                    return emit(
                        g.json,
                        4,
                        cmd,
                        &format!("cannot enumerate managed units: {e}"),
                    )
                }
            };
            if units.is_empty() {
                return emit(g.json, 0, cmd, "no A-Box managed units installed");
            }
            let quiet = suppressed(g);
            let inner = if g.json { &quiet } else { g };
            let mut rc = 0;
            let mut results = Vec::new();
            for (unit, unit_init) in &units {
                let r = domain_cmd(
                    "svc",
                    &argv(&[
                        "--action",
                        action,
                        "--unit",
                        unit,
                        "--init",
                        unit_init.name(),
                    ]),
                    inner,
                );
                results.push(json!({"unit": unit, "init": unit_init.name(), "exit_code": r}));
                if r != 0 {
                    rc = r;
                }
            }
            if g.json {
                emit_data(
                    true,
                    rc,
                    cmd,
                    &format!("{action} {} managed unit(s)", units.len()),
                    Some(json!({"units": results})),
                )
            } else {
                rc
            }
        }
        "--vless-enc" => match args.first().map(|s| s.as_str()) {
            Some("enable") => phase5_cmd("vless-enc", &argv(&[]), g),
            Some("disable") => phase5_cmd("vless-enc", &argv(&["remove"]), g),
            Some("status") => {
                // Parse, never substring-match: a plain inbound
                // merely tagged vision-enc (decryption none) is
                // not native encryption, and an enc inbound with
                // a custom tag is (best-v196 leg1).
                let parsed = crate::safe_open::read_capped_string(
                    g.root.join("usr/local/etc/xray/config.json"),
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .ok()
                .and_then(|t| crate::jsonc::parse_jsonc(&t).ok());
                let detail = match &parsed {
                    None => "vless native encryption: unknown (xray config missing or unparseable)",
                    Some(cfg) => {
                        let on =
                            cfg.get("inbounds")
                                .and_then(|v| v.as_array())
                                .is_some_and(|arr| {
                                    arr.iter().any(|ib| {
                                        ib.get("protocol").and_then(|v| v.as_str()) == Some("vless")
                                            && ib
                                                .pointer("/settings/decryption")
                                                .and_then(|v| v.as_str())
                                                .is_some_and(|d| !d.is_empty() && d != "none")
                                    })
                                });
                        if on {
                            "vless native encryption: enabled (vless inbound with decryption set)"
                        } else {
                            "vless native encryption: disabled"
                        }
                    }
                };
                emit(g.json, 0, cmd, detail)
            }
            _ => {
                if g.json {
                    emit(true, 2, cmd, "usage: --vless-enc enable|disable|status")
                } else {
                    // Bash: show_cli_help >&2; exit 2.
                    eprintln!("usage: --vless-enc enable|disable|status");
                    2
                }
            }
        },
        _ => unreachable!("legacy_alias called for {cmd}"),
    }
}

/// Exact managed-marker line (Bash service_file_is_abox_managed
/// and menu_info::owns_service): a substring mention inside a
/// foreign file's comment/string must not claim ownership --
/// --stop would stop that unit, shortcut delete would remove
/// that script (best-v196 leg1).
fn has_managed_marker(text: &str) -> bool {
    text.lines()
        .any(|l| l.trim_end_matches('\r') == "# Managed by A-Box")
}

/// ds87: a shortcut write must never clobber the runtime binary
/// itself (abox-rs would become a script exec'ing itself) nor a
/// foreign pre-existing command. Absent target or an existing
/// A-Box-managed shortcut may be (re)written; anything else
/// (foreign file, symlink, non-regular, unreadable) is refused
/// with a reason. Caller must hold the menu write lock so the
/// check and the write are one serialized interval.
fn shortcut_target_refusal(root: &std::path::Path, name: &str) -> Option<String> {
    if name == "abox-rs" {
        return Some("abox-rs is the A-Box runtime binary".into());
    }
    let path = root.join(format!("usr/local/bin/{name}"));
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => Some(format!("{}: {e}", path.display())),
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => Some(format!(
            "{} exists and is not a regular file",
            path.display()
        )),
        Ok(_) => match crate::safe_open::read_capped_string_nofollow(
            &path,
            crate::safe_open::CAP_CONFIG_BYTES,
        ) {
            Ok(t) if has_managed_marker(&t) => None,
            Ok(_) => Some(format!(
                "{} exists and is not managed by A-Box",
                path.display()
            )),
            Err(e) => Some(format!("{}: {e}", path.display())),
        },
    }
}

/// ds87: delete separated recovery keys, counting honestly.
/// Only NotFound means "nothing there"; every other read_dir /
/// entry / remove failure is collected and reported, never
/// folded into a "none to clean" success. Returns
/// (removed, failures).
fn clean_detached_keys(root: &std::path::Path) -> (usize, Vec<String>) {
    let mut removed = 0usize;
    let mut failures: Vec<String> = Vec::new();
    let key_dir = root.join(apply::RECOVERY_KEYS_REL);
    match std::fs::read_dir(&key_dir) {
        Ok(rd) => {
            for e in rd {
                match e {
                    Ok(e) => {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if name.ends_with(".key") {
                            match std::fs::remove_file(e.path()) {
                                Ok(()) => removed += 1,
                                Err(err) => failures.push(format!("{}: {err}", e.path().display())),
                            }
                        }
                    }
                    Err(err) => failures.push(format!("{}: {err}", key_dir.display())),
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => failures.push(format!("{}: {e}", key_dir.display())),
    }
    for rel in [
        "etc/ddr/recovery-key.json",
        "etc/ddr/.recovery-key",
        "root/A-Box-recovery-key.json",
    ] {
        match std::fs::remove_file(root.join(rel)) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => failures.push(format!("{rel}: {e}")),
        }
    }
    (removed, failures)
}

/// ds87: load .notify.json for merge-overwrite. Only a missing
/// file starts from {}; unreadable / oversize / corrupt /
/// non-object config is an error so the caller aborts instead
/// of silently overwriting the saved config with an empty one.
fn load_notify_cfg(path: &std::path::Path) -> std::io::Result<Value> {
    match crate::safe_open::read_capped_string(path, crate::safe_open::CAP_CONFIG_BYTES) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
        Err(e) => Err(e),
        Ok(t) => {
            let v: Value = serde_json::from_str(&t)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            if v.is_object() {
                Ok(v)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    ".notify.json top level is not an object",
                ))
            }
        }
    }
}

/// A-Box managed units under root (exact marker, same gate as
/// Bash service_file_is_abox_managed), with the init family
/// each unit belongs to. N-16: OpenRC hosts keep units in
/// etc/init.d; scanning only etc/systemd/system made
/// --stop/--start report "no managed units" rc0 while every
/// OpenRC service kept running. Both trees are scanned; a
/// unit present in both is acted on once, via the root's
/// detected init.
/// b35: fallible -- only a missing directory means "no units
/// there". A read_dir/entry error must fail --stop/--start
/// instead of reporting rc0 "no managed units" while services
/// keep running (or stay stopped).
fn managed_units(root: &std::path::Path) -> std::io::Result<Vec<(String, schema::Init)>> {
    let scan = |dir: &str, suffix: Option<&str>| -> std::io::Result<Vec<String>> {
        let mut names = Vec::new();
        let rd = match std::fs::read_dir(root.join(dir)) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(names),
            Err(e) => return Err(e),
        };
        {
            for e in rd {
                let e = e?;
                let name = e.file_name().to_string_lossy().into_owned();
                let unit = match suffix {
                    Some(sfx) => match name.strip_suffix(sfx) {
                        Some(u) => u.to_string(),
                        None => continue,
                    },
                    None => name,
                };
                if unit.is_empty() || unit.contains('/') {
                    continue;
                }
                let managed = crate::safe_open::read_capped_string_nofollow(
                    e.path(),
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .map(|t| has_managed_marker(&t))
                .unwrap_or(false);
                if managed {
                    names.push(unit);
                }
            }
        }
        Ok(names)
    };
    let systemd = scan("etc/systemd/system", Some(".service"))?;
    let openrc = scan("etc/init.d", None)?;
    let detected = schema::Init::detect(root);
    let mut units: Vec<(String, schema::Init)> = Vec::new();
    for unit in &systemd {
        let init = if openrc.contains(unit) {
            detected
        } else {
            schema::Init::Systemd
        };
        units.push((unit.clone(), init));
    }
    for unit in &openrc {
        if !systemd.contains(unit) {
            units.push((unit.clone(), schema::Init::OpenRc));
        }
    }
    units.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(units)
}

/// Bash --convert-legacy-backup: restore the legacy bundle into a
/// staging root and re-backup as manifest v4 + HMAC (same leg as
/// toolbox 13 option 4).
/// Copy a key file at exactly 0600 via atomic_write (H-07:
/// fs::copy leaves the mode to umask, and a half-copied key is
/// worse than none).
fn copy_key_atomic(src: &std::path::Path, dst: &std::path::Path) -> bool {
    let Ok(bytes) = crate::safe_open::read_capped_nofollow(src, crate::safe_open::CAP_CONFIG_BYTES)
    else {
        return false;
    };
    if let Some(parent) = dst.parent() {
        // Create missing parent components one by one at 0700,
        // refusing any symlink component: create_dir_all would
        // follow a planted symlink and create directories
        // outside the root before atomic_write refuses (ds88).
        let mut cur = std::path::PathBuf::new();
        for comp in parent.components() {
            cur.push(comp.as_os_str());
            match std::fs::symlink_metadata(&cur) {
                Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
                Ok(_) => return false,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    use std::os::unix::fs::DirBuilderExt;
                    let mut b = std::fs::DirBuilder::new();
                    b.mode(0o700);
                    if b.create(&cur).is_err() {
                        // Lost a race: only proceed if what
                        // appeared is a real directory.
                        match std::fs::symlink_metadata(&cur) {
                            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
                            _ => return false,
                        }
                    }
                }
                Err(_) => return false,
            }
        }
    }
    tx::atomic_write(dst, &bytes, 0o600).is_ok()
}

/// Legacy-conversion target gate shared by the CLI and menu
/// paths: any existing target (empty dir, file, dangling
/// symlink) refuses, and so does a target that is, contains,
/// or is contained in the source under lexical normalization
/// or canonical alias resolution (ds88).
fn convert_target_refused(legacy: &std::path::Path, out: &std::path::Path) -> bool {
    if std::fs::symlink_metadata(out).is_ok() {
        return true;
    }
    fn normalize(p: &std::path::Path) -> std::path::PathBuf {
        let mut out = std::path::PathBuf::new();
        for comp in p.components() {
            match comp {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    out.pop();
                }
                c => out.push(c.as_os_str()),
            }
        }
        out
    }
    let (legacy_n, out_n) = (normalize(legacy), normalize(out));
    if out_n == legacy_n || out_n.starts_with(&legacy_n) || legacy_n.starts_with(&out_n) {
        return true;
    }
    // Symlink alias: canonical source vs canonical target
    // parent + final name (target itself must not exist,
    // checked above).
    if let Ok(legacy_c) = std::fs::canonicalize(legacy) {
        if let (Some(parent), Some(name)) = (out.parent(), out.file_name()) {
            if let Ok(parent_c) = std::fs::canonicalize(parent) {
                let out_c = parent_c.join(name);
                if out_c == legacy_c || out_c.starts_with(&legacy_c) || legacy_c.starts_with(&out_c)
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Seed conversion staging with the existing trust key. A
/// present-but-uncopyable key aborts the conversion: minting
/// a fresh key in staging would produce a bundle under a
/// different trust chain while reporting success (ds88).
/// Returns false only on that abort condition.
/// Remove conversion staging, surfacing failure (b33): the
/// tree holds restored credentials/key material, so a failed
/// removal must never read as success. NotFound = already gone.
fn remove_staging_checked(staging: &std::path::Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(staging) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn seed_trust_key(root: &std::path::Path, staging: &std::path::Path) -> bool {
    let trust_src = root.join(apply::BACKUP_KEY_REL);
    match std::fs::symlink_metadata(&trust_src) {
        Ok(_) => {}
        // b35: only NotFound means "no existing key". Any other
        // error (EACCES/EIO/ENOTDIR...) on a present key must
        // abort, never mint a fresh trust chain as success.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    }
    copy_key_atomic(&trust_src, &staging.join(apply::BACKUP_KEY_REL))
}

fn convert_legacy_backup(g: &Global, src: &str, out: Option<&str>) -> i32 {
    let resolve = |v: &str| {
        let p = PathBuf::from(v);
        if p.is_absolute() {
            p
        } else {
            g.root.join(p)
        }
    };
    let legacy_path = resolve(src);
    let out_path = match out {
        Some(o) => resolve(o),
        None => {
            let name = legacy_path
                .file_name()
                .map(|n| format!("{}-v4", n.to_string_lossy()))
                .unwrap_or_else(|| "converted-v4".into());
            legacy_path
                .parent()
                .map(|p| p.join(&name))
                .unwrap_or_else(|| PathBuf::from(name))
        }
    };
    if convert_target_refused(&legacy_path, &out_path) {
        return emit(
            g.json,
            4,
            "--convert-legacy-backup",
            &format!(
                "conversion target exists or equals source: {}",
                out_path.display()
            ),
        );
    }
    // Staging holds restored secrets: private dir in the 0700
    // backup home, never etc/ddr/backups.
    let staging_rel = format!(
        "{}/.legacy-staging-{}",
        apply::BACKUP_HOME_REL,
        std::process::id()
    );
    let staging = g.root.join(&staging_rel);
    let _ = std::fs::remove_dir_all(&staging);
    if let Err(e) =
        crate::safe_open::ensure_managed_ancestors(&g.root, &format!("{staging_rel}/etc/ddr/.env"))
            .and_then(|()| crate::safe_open::ensure_private_dir(&g.root, &staging_rel))
    {
        return emit(
            g.json,
            4,
            "--convert-legacy-backup",
            &format!("cannot create private staging dir: {e}"),
        );
    }
    if !seed_trust_key(&g.root, &staging) {
        let _ = std::fs::remove_dir_all(&staging);
        return emit(
            g.json,
            4,
            "--convert-legacy-backup",
            "existing trust key could not be copied into staging; conversion aborted",
        );
    }
    // Explicit legacy conversion = v3 opt-in (ds120).
    let r = apply::backup_restore_with_auth(
        &staging,
        &legacy_path,
        &apply::BackupAuthOpts {
            allow_legacy_v3: true,
            ..Default::default()
        },
    )
    .and_then(|_| backup_create_nonempty(&staging, &out_path));
    let mut key_note = String::new();
    let mut key_saved = false;
    if r.is_ok() {
        if let Some(name) = out_path.file_name() {
            let src_key = staging
                .join(apply::RECOVERY_KEYS_REL)
                .join(format!("{}.key", name.to_string_lossy()));
            let dst_dir = g.root.join(apply::RECOVERY_KEYS_REL);
            let dst_key = dst_dir.join(format!("{}.key", name.to_string_lossy()));
            if src_key.is_file() && copy_key_atomic(&src_key, &dst_key) {
                key_note = format!("; recovery key saved to {}", dst_key.display());
                key_saved = true;
            } else {
                key_note =
                    "; ERROR: recovery key not saved, converted bundle may not verify".into();
            }
        }
    }
    // b35/b33: preserve staging when it holds the only copy
    // of the recovery key; otherwise checked removal, with
    // cleanup failure downgrading success to rc5 partial.
    let mut cleanup_failed = false;
    if r.is_ok() && !key_saved {
        key_note.push_str(&format!(
            "; staging preserved with the recovery key at {}",
            staging.display()
        ));
    } else if let Err(e) = remove_staging_checked(&staging) {
        cleanup_failed = true;
        key_note.push_str(&format!(
            "; staging cleanup failed, secrets remain at {}: {e}",
            staging.display()
        ));
    }
    match r {
        // N-28: bundle without its separated key is a partial
        // failure (rc5), never a green rc0.
        Ok(files) if !key_saved => emit(
            g.json,
            5,
            "--convert-legacy-backup",
            &format!(
                "legacy backup converted to manifest v4 + HMAC: {} ({} files){key_note}",
                out_path.display(),
                files.len()
            ),
        ),
        Ok(files) if cleanup_failed => emit(
            g.json,
            5,
            "--convert-legacy-backup",
            &format!(
                "legacy backup converted to manifest v4 + HMAC: {} ({} files){key_note}",
                out_path.display(),
                files.len()
            ),
        ),
        Ok(files) => emit(
            g.json,
            0,
            "--convert-legacy-backup",
            &format!(
                "legacy backup converted to manifest v4 + HMAC: {} ({} files){key_note}",
                out_path.display(),
                files.len()
            ),
        ),
        Err(e) => emit(
            g.json,
            4,
            "--convert-legacy-backup",
            &format!("conversion failed: {e}{key_note}"),
        ),
    }
}

/// Bash --xray-config-autorecover exit contract (full leg in
/// autorecover.rs): 0 restored+up, 1 fault latched stopped,
/// 2 not applicable/inconclusive.
fn xray_config_autorecover(g: &Global) -> i32 {
    let mut exec = make_executor(g);
    let o = autorecover::run(&g.root, &mut *exec, live_allowed(g));
    emit_lines(g.json, o.rc, "--xray-config-autorecover", &o.lines)
}

/// Bash --self-test equivalent: offline internal checks only (menu
/// inventory, i18n completeness, config generation into a scratch
/// root). No network, no host mutation.
fn self_test(g: &Global) -> i32 {
    let mut failures = 0usize;
    let mut checks: Vec<Value> = Vec::new();
    let mut check = |name: &str, ok: bool| {
        if !g.json {
            println!("[self-test] {} {}", if ok { "PASS" } else { "FAIL" }, name);
        }
        checks.push(json!({"name": name, "ok": ok}));
        if !ok {
            failures += 1;
        }
    };
    check(
        "main menu 21 items (1-20 + 0)",
        menu::MAIN_ITEMS.len() == 21,
    );
    check(
        "toolbox menu 20 items (1-19 + 0)",
        menu::TOOLBOX_ITEMS.len() == 20,
    );
    check("i18n keys per lang > 2000", I18N_KEYS_PER_LANG > 2000);
    for lang in LANGS {
        check(
            &format!("i18n[{lang}] main_command resolves"),
            !i18n::tr(lang, "main_command").is_empty(),
        );
    }
    // Config generation for every deploy preset into a scratch
    // root. H-07: unpredictable name, O_EXCL create at 0700 --
    // a predictable pid+epoch dir in /tmp could be pre-planted
    // as a symlink farm by another local user.
    let scratch = {
        use std::os::unix::fs::DirBuilderExt;
        let mut made = None;
        for _ in 0..16 {
            let mut rnd = [0u8; 8];
            let ok = std::fs::File::open("/dev/urandom")
                .and_then(|mut f| {
                    use std::io::Read;
                    f.read_exact(&mut rnd)
                })
                .is_ok();
            if !ok {
                break;
            }
            let cand = std::env::temp_dir().join(format!(
                "abox-selftest-{}",
                rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ));
            match std::fs::DirBuilder::new().mode(0o700).create(&cand) {
                Ok(()) => {
                    made = Some(cand);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => break,
            }
        }
        match made {
            Some(p) => p,
            None => {
                return emit(
                    g.json,
                    4,
                    "--self-test",
                    "cannot create private self-test scratch dir",
                )
            }
        }
    };
    let mut sg = Global {
        root: scratch.clone(),
        root_explicit: true,
        state_dir: scratch.join("etc/ddr"),
        state_explicit: true,
        json: false,
        lang: g.lang.clone(),
        lang_explicit: false,
        force_fallback: false,
        allow_nonroot: true,
        live: false,
        suppress_output: true,
    };
    for (core, mode) in [
        ("xray", "VISION"),
        ("xray", "ALL"),
        ("sing-box", "ALL"),
        ("hysteria", "HY2"),
        ("shadowsocks", "SS"),
    ] {
        let args: Vec<String> = [
            "--core",
            core,
            "--mode",
            mode,
            "--server",
            "203.0.113.7",
            "--sni",
            "www.microsoft.com",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let rc = phase5_cmd("deploy-stack", &args, &sg);
        check(&format!("deploy-stack {core}/{mode} generates"), rc == 0);
        let _ = &mut sg;
    }
    let _ = std::fs::remove_dir_all(&scratch);
    let rc = if failures == 0 { 0 } else { 1 };
    if g.json {
        emit_data(
            true,
            rc,
            "--self-test",
            if failures == 0 {
                "SELF_TEST_OK"
            } else {
                "SELF_TEST_FAILED"
            },
            Some(json!({"checks": checks, "failures": failures})),
        )
    } else {
        println!(
            "[self-test] {} ({} failure(s))",
            if failures == 0 {
                "SELF_TEST_OK"
            } else {
                "SELF_TEST_FAILED"
            },
            failures
        );
        rc
    }
}

fn run() -> i32 {
    // args_os + explicit UTF-8 gate: env::args() panics on a
    // non-UTF8 argv (a hostile or accidental byte sequence must
    // be a clean rc=2, never a panic backtrace).
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let json_requested = has_json_flag(
        &raw_args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>(),
    );
    let mut args: Vec<String> = Vec::new();
    for a in raw_args {
        match a.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                if json_requested {
                    return emit(true, 2, "argv", "argument is not valid UTF-8");
                }
                eprintln!("argument is not valid UTF-8");
                return 2;
            }
        }
    }
    let (mut g, rest) = extract_globals(&args);
    if sandbox_live_unapproved(&g) {
        eprintln!(
            "note: --live with a sandbox --root records host actions only; \
             set ABOX_RS_ALLOW_SANDBOX_LIVE=1 to really run them against this host"
        );
    }
    let Some(cmd) = rest.first().map(|s| s.as_str()) else {
        // Bash: '' and --lang enter main_loop (deep-audit leg1).
        return menu(&g);
    };
    match cmd {
        "--help" | "-h" | "help" => {
            if g.json {
                emit_data(
                    true,
                    0,
                    "help",
                    "A-Box usage",
                    Some(json!({"help": help_text()})),
                )
            } else {
                help();
                0
            }
        }
        "--version" | "-V" => {
            if g.json {
                emit_data(
                    true,
                    0,
                    "version",
                    &format!("A-Box {} ({})", state::BUILD, state::BUILD_EPOCH),
                    Some(json!({
                        "version": state::VERSION,
                        "build": state::BUILD,
                        "build_epoch": state::BUILD_EPOCH,
                    })),
                )
            } else {
                println!("A-Box {} ({})", state::BUILD, state::BUILD_EPOCH);
                0
            }
        }
        "deploy" | "policy" | "upgrade" => fusion(cmd, &rest[1..], &mut g),
        "--status" | "status" => status(&g),
        "inspect" | "audit" => inspect(&g),
        "menu" => menu(&g),
        "backup" | "restore" | "service" | "firewall" | "ota" | "core" | "svc"
        | "rollback-legacy" | "recover" => domain_cmd(cmd, &rest[1..], &g),
        "ownership" | "uninstall" | "core-rollback" | "cn-block" | "users" | "deploy-stack"
        | "tr" | "lang" | "geo-update" | "subscription" | "shortcut" | "ssh-key-only" | "dns"
        | "trojan" | "socks5" | "socks" | "tuic" | "anytls" | "shadowtls" | "snell"
        | "vless-enc" | "argo" | "xhttp-cdn" | "warp" | "health" | "ops" | "wallos" | "acme"
        | "guard" | "inbound" => phase5_cmd(cmd, &rest[1..], &g),
        "--user-guard-tick"
        | "--cn-block-refresh"
        | "upa"
        | "cf-register"
        | "argo-refresh-temp-domains"
        | "--sni-test"
        | "--export-backup-key"
        | "--convert-legacy-backup"
        | "--xray-config-autorecover"
        | "--self-test"
        | "--stop"
        | "--start"
        | "--vless-enc" => legacy_alias(cmd, &rest[1..], &g),
        _ => {
            if g.json {
                emit_data(
                    true,
                    2,
                    cmd,
                    &format!("unknown command: {cmd}"),
                    Some(json!({"help": help_text()})),
                )
            } else {
                // Bash: unknown first arg -> help to stderr, exit 2.
                eprintln!("unknown command: {cmd}");
                help();
                2
            }
        }
    }
}

fn main() -> ExitCode {
    // Bash dies silently on SIGPIPE (e.g. `inspect | head`);
    // Rust's default ignores it and println! panics on EPIPE.
    // Restore the default disposition so a closed pipe is a
    // quiet exit, never a panic backtrace.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    // Clamp: `as u8` would wrap 256 -> 0 (false success).
    ExitCode::from(run().clamp(0, 255) as u8)
}

#[cfg(test)]
mod restart_plan_tests {
    use super::*;

    #[test]
    fn restart_plan_bash_service_manager_order() {
        // systemd: daemon-reload once, then enable/restart/is-active
        // per core (ALL = xray + hysteria legs both restarted).
        let plan = restart_plan(&["xray", "hysteria"], schema::Init::Systemd);
        let flat: Vec<String> = plan.iter().map(|a| a.join(" ")).collect();
        assert_eq!(
            flat,
            vec![
                "systemctl daemon-reload",
                "systemctl enable xray.service",
                "systemctl restart xray.service",
                "systemctl is-active xray.service",
                "systemctl enable hysteria.service",
                "systemctl restart hysteria.service",
                "systemctl is-active hysteria.service",
            ]
        );
        // OpenRC: rc-update add + rc-service restart/status, no reload.
        let plan = restart_plan(&["xray"], schema::Init::OpenRc);
        let flat: Vec<String> = plan.iter().map(|a| a.join(" ")).collect();
        assert_eq!(
            flat,
            vec![
                "rc-update add xray default",
                "rc-service xray restart",
                "rc-service xray status",
            ]
        );
    }
}

#[cfg(test)]
mod ds83_tests {
    use super::*;
    use std::cell::Cell;

    fn err(msg: &str) -> std::io::Error {
        std::io::Error::other(msg.to_string())
    }

    // Item 2: only an exact recorded==current uid may delete;
    // a missing recorded uid never deletes by name alone.
    #[test]
    fn ds83_service_identity_matrix() {
        assert!(service_identity_removable(Some(999), Some(999)));
        assert!(!service_identity_removable(Some(999), Some(1000)));
        assert!(!service_identity_removable(None, Some(999)));
        assert!(!service_identity_removable(Some(999), None));
        assert!(!service_identity_removable(None, None));
        // Group: gid must equal the removed account primary gid.
        assert!(service_group_removable(Some(998), Some(998)));
        assert!(!service_group_removable(Some(998), Some(999)));
        assert!(!service_group_removable(None, Some(998)));
        assert!(!service_group_removable(Some(998), None));
    }

    // Item 3: restart failure still runs refresh; both errors
    // aggregate; refresh-only failure propagates.
    #[test]
    fn ds83_restart_failure_still_refreshes() {
        let refreshed = Cell::new(false);
        let mut notes = Vec::new();
        let e = restart_then_refresh(
            &mut notes,
            |_| Err(err("restart boom")),
            |_| {
                refreshed.set(true);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(refreshed.get(), "refresh must run after restart failure");
        assert!(e.to_string().contains("restart boom"), "{e}");
        assert!(e.to_string().contains("subscription was refreshed"), "{e}");

        let e = restart_then_refresh(
            &mut notes,
            |_| Err(err("restart boom")),
            |_| Err(err("refresh boom")),
        )
        .unwrap_err();
        assert!(e.to_string().contains("restart boom"), "{e}");
        assert!(e.to_string().contains("refresh boom"), "{e}");

        let e =
            restart_then_refresh(&mut notes, |_| Ok(()), |_| Err(err("refresh boom"))).unwrap_err();
        assert!(e.to_string().contains("refresh boom"), "{e}");
        restart_then_refresh(&mut notes, |_| Ok(()), |_| Ok(())).unwrap();
    }

    // Item 4: rollback failure is reported, never claimed as
    // rolled back; absence restore tolerates already-absent.
    #[test]
    fn ds83_policy_rollback_failure_is_honest() {
        let dir = std::env::temp_dir().join(format!("abox-ds83-rb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("policy.json")).unwrap();
        // Prior bytes onto a directory path: atomic_write fails.
        let res = rollback_policy(&dir.join("policy.json"), &Some(b"{}".to_vec()));
        assert!(res.is_err(), "write onto directory must fail");
        let e = cn_block_sync_error("off", &err("sync boom"), res);
        assert!(e.to_string().contains("rollback FAILED"), "{e}");
        assert!(!e.to_string().contains("policy rolled back:"), "{e}");
        // Prior absence, path is a non-empty directory: remove fails.
        std::fs::write(dir.join("policy.json").join("x"), b"x").unwrap();
        let res = rollback_policy(&dir.join("policy.json"), &None);
        assert!(res.is_err(), "remove of non-empty dir must fail");
        // Prior absence, already absent: success.
        rollback_policy(&dir.join("absent.json"), &None).unwrap();
        // Prior bytes restore exactly.
        let f = dir.join("ok.json");
        std::fs::write(&f, b"new").unwrap();
        rollback_policy(&f, &Some(b"old".to_vec())).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"old");
        let e = cn_block_sync_error("off", &err("sync boom"), Ok(()));
        assert!(e.to_string().contains("policy rolled back"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Item 5: registry rollback failure / not-found is reported,
    // never claimed as rolled back.
    #[test]
    fn ds83_users_add_rollback_failure_is_honest() {
        let e = users_add_sync_error(&err("sync boom"), Ok(true));
        assert!(e.to_string().contains("user add rolled back"), "{e}");
        let e = users_add_sync_error(&err("sync boom"), Ok(false));
        assert!(e.to_string().contains("rollback incomplete"), "{e}");
        assert!(!e.to_string().contains("user add rolled back"), "{e}");
        let e = users_add_sync_error(&err("sync boom"), Err(err("remove boom")));
        assert!(e.to_string().contains("rollback ALSO failed"), "{e}");
        assert!(e.to_string().contains("remove boom"), "{e}");
        assert!(!e.to_string().contains("user add rolled back"), "{e}");
    }
}

#[cfg(test)]
mod wcfg_tests {
    use super::*;

    #[test]
    fn wcfg_non_object_config_errors_not_panics() {
        let root = std::env::temp_dir().join(format!(
            "abox-wcfg-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&root).unwrap();
        for bad in ["[]", "\"x\"", "42", "null", "true"] {
            std::fs::write(root.join("config.json"), bad).unwrap();
            for singbox in [false, true] {
                let err = wcfg(&root, "config.json", singbox).unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{bad}");
                assert!(
                    err.to_string().contains("not a JSON object"),
                    "{bad}: {err}"
                );
            }
        }
        std::fs::write(root.join("config.json"), "{\"inbounds\":[]}").unwrap();
        assert!(wcfg(&root, "config.json", false).unwrap().is_object());
        // Missing file still yields the default object config.
        assert!(wcfg(&root, "absent.json", true).unwrap().is_object());
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod neon_v198_fix2_tests {
    use super::*;

    #[test]
    fn n21_prod_root_spellings_normalize_to_slash() {
        for spelling in ["//", "/tmp/../", "/./"] {
            assert_eq!(
                normalize_root_path(std::path::Path::new(spelling)),
                PathBuf::from("/"),
                "{spelling}"
            );
        }
        let (g, _rest) = extract_globals(&[
            "--root".to_string(),
            "//".to_string(),
            "lang".to_string(),
            "set".to_string(),
            "en".to_string(),
        ]);
        assert_eq!(g.root, PathBuf::from("/"));
    }

    #[test]
    fn n21_globals_after_unknown_flag_are_data() {
        let (_g, rest) = extract_globals(&[
            "users".to_string(),
            "list".to_string(),
            "--bogus".to_string(),
            "--root".to_string(),
            "/nonexistent-xyz".to_string(),
        ]);
        assert!(rest.iter().any(|a| a == "--root"), "{rest:?}");
        // Established trailing form still works.
        let (g, _rest) = extract_globals(&[
            "health".to_string(),
            "traffic".to_string(),
            "--period".to_string(),
            "2026-12".to_string(),
            "--live".to_string(),
        ]);
        assert!(g.live);
    }

    #[test]
    fn three_level_command_trailing_live_honoured() {
        for argv in [
            vec!["ops", "cron", "apply", "--live"],
            vec!["ops", "swap", "apply", "--live"],
            vec!["ops", "swap", "remove", "--live"],
            vec!["guard", "autoupdate", "on", "--live"],
        ] {
            let args: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
            let (g, rest) = extract_globals(&args);
            assert!(g.live, "{argv:?} rest={rest:?}");
            assert!(!rest.iter().any(|a| a == "--live"), "{rest:?}");
        }
        // A fourth positional is data again.
        let args: Vec<String> = ["ops", "cron", "apply", "extra", "--live"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let (g, _rest) = extract_globals(&args);
        assert!(!g.live);
    }

    #[test]
    fn n21_has_flag_value_aware() {
        let args: Vec<String> = ["--family", "--dry-run"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(!has_flag(&args, "--dry-run"));
        let args: Vec<String> = ["--family", "xray", "--dry-run"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(has_flag(&args, "--dry-run"));
    }

    fn root(tag: &str) -> PathBuf {
        let r = std::env::temp_dir().join(format!(
            "abox-v198fix2-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&r);
        std::fs::create_dir_all(r.join("etc/sing-box")).unwrap();
        r
    }

    // N-11: sing-box UDP-only inbound (hy2 exclusive port) must
    // be probed via `ss -uln`, never TCP connect (false red ->
    // rollback of a good upgrade).
    #[test]
    fn n11_singbox_udp_inbound_health_via_ss() {
        let r = root("n11");
        std::fs::write(
            r.join("etc/sing-box/config.json"),
            r#"{"inbounds":[{"type":"hysteria2","tag":"hy2-in","listen":"::","listen_port":18443}],"outbounds":[]}"#,
        )
        .unwrap();
        let mut exec = apply::RecordExecutor::new()
            .respond("ss -uln", "State Recv-Q Send-Q Local Address:Port Peer Address:Port\nUNCONN 0 0 0.0.0.0:18443 0.0.0.0:*");
        let input = core_health_input(
            &r,
            &mut exec,
            schema::Init::Systemd,
            core::CoreKind::SingBox,
        );
        assert_eq!(input.ports_listening, Some(true), "{input:?}");
        assert!(
            apply::Executor::log(&exec).iter().any(|l| l == "ss -uln"),
            "{:?}",
            apply::Executor::log(&exec)
        );
        // UDP port absent from ss output = genuinely down.
        let mut exec = apply::RecordExecutor::new()
            .respond("ss -uln", "State Recv-Q Send-Q Local Address:Port Peer Address:Port\nUNCONN 0 0 0.0.0.0:9999 0.0.0.0:*");
        let input = core_health_input(
            &r,
            &mut exec,
            schema::Init::Systemd,
            core::CoreKind::SingBox,
        );
        assert_eq!(input.ports_listening, Some(false), "{input:?}");
        // N-34: a Peer token carrying the target port must not
        // fake a listener (Local is 9999, Peer is 203.0.113.7:18443).
        let mut exec = apply::RecordExecutor::new().respond(
            "ss -uln",
            "State Recv-Q Send-Q Local Address:Port Peer Address:Port\nUNCONN 0 0 0.0.0.0:9999 203.0.113.7:18443",
        );
        let input = core_health_input(
            &r,
            &mut exec,
            schema::Init::Systemd,
            core::CoreKind::SingBox,
        );
        assert_eq!(input.ports_listening, Some(false), "{input:?}");
        let _ = std::fs::remove_dir_all(&r);
    }

    // ds86: zram delete removes BOTH configs; absent is not an
    // error; a real failure (directory in the way) is an error,
    // never "none".
    #[test]
    fn ds86_delete_zram_configs_both_and_errors() {
        let r = root("ds86zram");
        std::fs::create_dir_all(r.join("etc/systemd")).unwrap();
        std::fs::create_dir_all(r.join("etc/ddr")).unwrap();
        assert!(!delete_zram_configs(&r).unwrap());
        std::fs::write(r.join("etc/systemd/zram-generator.conf"), "[zram0]\n").unwrap();
        std::fs::write(r.join("etc/ddr/zram.conf"), "SIZE_MB=512\nALGO=zstd\n").unwrap();
        assert!(delete_zram_configs(&r).unwrap());
        assert!(!r.join("etc/systemd/zram-generator.conf").exists());
        assert!(!r.join("etc/ddr/zram.conf").exists());
        std::fs::create_dir_all(r.join("etc/ddr/zram.conf")).unwrap();
        assert!(delete_zram_configs(&r).is_err());
        let _ = std::fs::remove_dir_all(&r);
    }

    // ds86: .env snapshot distinguishes absent from unreadable
    // (non-UTF-8 must abort, never read as empty-and-overwrite).
    #[test]
    fn ds86_read_env_snapshot_distinguishes_absent() {
        let r = root("ds86env");
        std::fs::create_dir_all(r.join("etc/ddr")).unwrap();
        assert_eq!(read_env_snapshot(&r).unwrap(), None);
        std::fs::write(r.join("etc/ddr/.env"), "A=1\n").unwrap();
        assert_eq!(read_env_snapshot(&r).unwrap().as_deref(), Some("A=1\n"));
        std::fs::write(r.join("etc/ddr/.env"), b"HY2_PASSWORD=\xff\xfe\n").unwrap();
        assert!(read_env_snapshot(&r).is_err());
        let _ = std::fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod ds84_tests {
    use super::*;

    #[test]
    fn ds84_state_not_installed_only_on_not_found() {
        let base = std::env::temp_dir().join(format!("ds84-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("etc")).unwrap();
        // Missing state dir: genuinely not installed.
        assert!(state_not_installed(&base.join("etc/ddr")));
        // Regular file occupying the state-dir path: load error,
        // not "not installed" (was ok:true rc0 before ds84).
        std::fs::write(base.join("etc/ddr"), b"x").unwrap();
        assert!(!state_not_installed(&base.join("etc/ddr")));
        // Non-directory ancestor: also a load error.
        assert!(!state_not_installed(&base.join("etc/ddr/sub")));
        // Existing directory: installed (load may still fail).
        std::fs::remove_file(base.join("etc/ddr")).unwrap();
        std::fs::create_dir(base.join("etc/ddr")).unwrap();
        assert!(!state_not_installed(&base.join("etc/ddr")));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn ds84_menu_answer_rejects_invalid_utf8_sentinel() {
        // The sentinel must not degrade into the storable string
        // "invalid-utf8" once sanitize strips its control char.
        assert_eq!(menu_answer(INVALID_UTF8_SENTINEL.to_string()), None);
        assert_eq!(
            menu_answer("  example.com\u{1b}[31m ".to_string()),
            Some("example.com[31m".to_string())
        );
        assert_eq!(
            menu_answer("invalid-utf8".to_string()),
            Some("invalid-utf8".into())
        );
    }

    #[test]
    fn ds84_truncate_menu_line_keeps_utf8_boundary() {
        // 3-byte character straddling the cap: valid input must
        // stay valid UTF-8 after truncation.
        let mut buf = vec![b'a'; MENU_LINE_CAP - 1];
        buf.extend_from_slice("€".as_bytes());
        buf.extend_from_slice(b"tail");
        truncate_menu_line(&mut buf);
        assert_eq!(buf.len(), MENU_LINE_CAP - 1);
        assert!(std::str::from_utf8(&buf).is_ok());
        // Genuinely invalid bytes before the cut stay invalid.
        let mut bad = vec![0xffu8; MENU_LINE_CAP + 10];
        truncate_menu_line(&mut bad);
        assert_eq!(bad.len(), MENU_LINE_CAP);
        assert!(std::str::from_utf8(&bad).is_err());
    }
}

#[cfg(test)]
mod n22_29_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static SEQ: AtomicU32 = AtomicU32::new(0);

    fn root(name: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let r = std::env::temp_dir().join(format!("abox-n22-29-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        std::fs::create_dir_all(r.join("etc/ddr")).unwrap();
        r
    }
    fn elf(tag: &str) -> Vec<u8> {
        // Complete ELF64 header (ds107 history validation
        // rejects magic-only fixtures): ET_DYN, host e_machine,
        // one program header inside the file; tag rides in the
        // ident padding + tail so old/new bytes differ.
        let mut b = vec![0u8; 64 + 56];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // ELFCLASS64
        b[5] = 1; // little-endian
        b[6] = 1; // EI_VERSION
        let machine: u16 = match std::env::consts::ARCH {
            "aarch64" => 183,
            "arm" => 40,
            "riscv64" => 243,
            _ => 62, // x86_64
        };
        b[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        b[18..20].copy_from_slice(&machine.to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        b[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        b[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[68..72].copy_from_slice(&5u32.to_le_bytes());
        b[96..104].copy_from_slice(&120u64.to_le_bytes()); // p_filesz
        b[104..112].copy_from_slice(&120u64.to_le_bytes());
        b.extend_from_slice(tag.as_bytes());
        b
    }
    fn write(r: &std::path::Path, rel: &str, data: &[u8]) {
        let p = r.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }

    // N22: cleanup reset must not resurrect legacy.
    #[test]
    fn n22_cleanup_has_no_rollback_legacy() {
        let src = crate::safe_open::read_capped_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap();
        let start = src.index_of("fn page_cleanup(");
        let seg = &src[start..src.index_of("fn page_cleanup_single(")];
        assert!(!seg.contains("run_domain(\"rollback-legacy\""), "{seg}");
        // The standalone CLI command itself stays.
        assert!(src.contains("\"rollback-legacy\" => rollback_legacy_guarded"));
    }

    trait IndexOf {
        fn index_of(&self, needle: &str) -> usize;
    }
    impl IndexOf for String {
        fn index_of(&self, needle: &str) -> usize {
            self.find(needle)
                .unwrap_or_else(|| panic!("{needle} not found"))
        }
    }

    fn hy2_fixture(name: &str) -> (PathBuf, PathBuf, String) {
        let r = root(name);
        write(&r, "usr/local/bin/hysteria", &elf("old-hy2"));
        write(&r, "etc/hysteria/config.yaml", b"listen: :18443\n");
        let new_bin = elf("new-hy2");
        let archive = r.join("hysteria-linux-amd64");
        std::fs::write(&archive, &new_bin).unwrap();
        let sha = tx::sha256_hex(&new_bin);
        (r, archive, sha)
    }

    #[test]
    fn n23_core_upgrade_digest_restart_health_green() {
        let (r, archive, sha) = hy2_fixture("n23green");
        let mut exec = apply::RecordExecutor::new()
            .respond("ss -uln", "State Recv-Q Send-Q Local Address:Port Peer Address:Port\nUNCONN 0 0 0.0.0.0:18443 0.0.0.0:*");
        let notes = core_upgrade_guarded(
            &r,
            &mut exec,
            true,
            schema::Init::Systemd,
            "hysteria",
            "2.9.2",
            &sha,
            Some(&archive),
        )
        .unwrap();
        assert!(notes.join(" ").contains("health gate green"), "{notes:?}");
        assert_eq!(
            crate::safe_open::read_capped(
                r.join("usr/local/bin/hysteria"),
                crate::safe_open::CAP_LARGE_BYTES
            )
            .unwrap(),
            elf("new-hy2")
        );
        let log = apply::Executor::log(&exec);
        assert!(
            log.iter().any(|l| l == "systemctl restart hysteria"),
            "{log:?}"
        );
        assert!(
            log.iter().any(|l| l == "systemctl is-active hysteria"),
            "{log:?}"
        );
    }

    #[test]
    fn n23_core_upgrade_health_red_rolls_back() {
        let (r, archive, sha) = hy2_fixture("n23red");
        // Port never listening -> health gate red -> rollback.
        let mut exec = apply::RecordExecutor::new()
            .respond("ss -uln", "State Recv-Q Send-Q Local Address:Port Peer Address:Port\nUNCONN 0 0 0.0.0.0:9999 0.0.0.0:*");
        let err = core_upgrade_guarded(
            &r,
            &mut exec,
            true,
            schema::Init::Systemd,
            "hysteria",
            "2.9.2",
            &sha,
            Some(&archive),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("health gate") && err.contains("rolled back"),
            "{err}"
        );
        assert_eq!(
            crate::safe_open::read_capped(
                r.join("usr/local/bin/hysteria"),
                crate::safe_open::CAP_LARGE_BYTES
            )
            .unwrap(),
            elf("old-hy2")
        );
        let log = apply::Executor::log(&exec);
        assert_eq!(
            log.iter()
                .filter(|l| *l == "systemctl restart hysteria")
                .count(),
            2,
            "upgrade restart + rollback restart: {log:?}"
        );
    }

    #[test]
    fn n23_core_upgrade_digest_and_live_gates() {
        let (r, archive, sha) = hy2_fixture("n23gates");
        // Wrong digest: refused before write/restart.
        let mut exec = apply::RecordExecutor::new();
        let err = core_upgrade_guarded(
            &r,
            &mut exec,
            true,
            schema::Init::Systemd,
            "hysteria",
            "2.9.2",
            &"0".repeat(64),
            Some(&archive),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("sha256 mismatch"), "{err}");
        // Missing/malformed digest: refused outright.
        for bad in ["", "xyz", "abcd"] {
            let mut exec = apply::RecordExecutor::new();
            assert!(core_upgrade_guarded(
                &r,
                &mut exec,
                true,
                schema::Init::Systemd,
                "hysteria",
                "2.9.2",
                bad,
                Some(&archive),
            )
            .is_err());
        }
        // Offline: no fake upgrade.
        let mut exec = apply::RecordExecutor::new();
        assert!(core_upgrade_guarded(
            &r,
            &mut exec,
            false,
            schema::Init::Systemd,
            "hysteria",
            "2.9.2",
            &sha,
            Some(&archive),
        )
        .is_err());
        assert_eq!(
            crate::safe_open::read_capped(
                r.join("usr/local/bin/hysteria"),
                crate::safe_open::CAP_LARGE_BYTES
            )
            .unwrap(),
            elf("old-hy2")
        );
    }

    // ds125: live restart leg actually reaches the executor, in
    // order, only for deployed cores; offline it records nothing.
    #[test]
    fn ds125_live_restart_executor_order() {
        let r = root("ds125restart");
        write(&r, "usr/local/etc/xray/config.json", b"{}");
        write(&r, "etc/sing-box/config.json", b"{}");
        let mut exec = apply::RecordExecutor::new();
        let mut notes = Vec::new();
        restart_cores_present_live(
            &r,
            true,
            &mut exec,
            schema::Init::Systemd,
            &["xray", "sing-box", "hysteria"],
            &mut notes,
        )
        .unwrap();
        assert_eq!(
            apply::Executor::log(&exec),
            vec![
                "systemctl restart xray".to_string(),
                "systemctl restart sing-box".to_string()
            ],
            "live restarts must hit the executor in order, absent core skipped"
        );
        assert!(
            notes.iter().any(|n| n.contains("hysteria config absent")),
            "{notes:?}"
        );
        // Offline: plan only, executor untouched.
        let mut exec = apply::RecordExecutor::new();
        let mut notes = Vec::new();
        restart_cores_present_live(
            &r,
            false,
            &mut exec,
            schema::Init::Systemd,
            &["xray"],
            &mut notes,
        )
        .unwrap();
        assert!(apply::Executor::log(&exec).is_empty());
        assert!(
            notes
                .iter()
                .any(|n| n.contains("would run: systemctl restart xray")),
            "{notes:?}"
        );
        let _ = std::fs::remove_dir_all(&r);
    }

    fn ds125_argo_fixture(name: &str) -> PathBuf {
        let r = root(name);
        write(
            &r,
            "etc/sing-box/config.json",
            br#"{"inbounds":[{"type":"vmess","tag":"vmess-ws-in","listen_port":10001},{"type":"vless","tag":"vless-ws-in","listen_port":10002}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[]}}"#,
        );
        write(&r, "etc/ddr/.argo-state", b"mode=fixed\n");
        write(&r, "etc/ddr/.argo-token", b"TOKEN=x\n");
        for u in ["argo-vmess", "argo-vless", "argo"] {
            write(
                &r,
                &format!("etc/systemd/system/{u}.service"),
                b"# Managed by A-Box\n[Service]\nUser=abox-argo\n",
            );
        }
        r
    }

    // ds125: genuine disable failure aborts before any deletion,
    // proven on a RecordExecutor -- no host systemctl involved.
    #[test]
    fn ds125_argo_remove_disable_failure_aborts() {
        let r = ds125_argo_fixture("ds125argofail");
        let mut exec =
            apply::RecordExecutor::new().fail_on("systemctl disable --now argo-vmess", "boom");
        let err = argo_remove(&r, &mut exec, schema::Init::Systemd, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("disabling argo-vmess failed"), "{err}");
        assert_eq!(
            apply::Executor::log(&exec),
            vec!["systemctl disable --now argo-vmess".to_string()],
            "no further service action after the failure"
        );
        assert!(r.join("etc/ddr/.argo-state").exists(), "state deleted");
        assert!(r.join("etc/ddr/.argo-token").exists(), "token deleted");
        let cfg = std::fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap();
        assert!(
            cfg.contains("vmess-ws-in") && cfg.contains("vless-ws-in"),
            "inbounds deleted on failure: {cfg}"
        );
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn ds125_argo_remove_live_order() {
        let r = ds125_argo_fixture("ds125argook");
        let mut exec = apply::RecordExecutor::new();
        argo_remove(&r, &mut exec, schema::Init::Systemd, true).unwrap();
        assert_eq!(
            apply::Executor::log(&exec),
            vec![
                "systemctl disable --now argo-vmess".to_string(),
                "systemctl disable --now argo-vless".to_string(),
                "systemctl disable --now argo".to_string(),
                "systemctl restart sing-box".to_string()
            ],
            "disable all tunnels before restarting sing-box"
        );
        assert!(!r.join("etc/ddr/.argo-state").exists());
        assert!(!r.join("etc/ddr/.argo-token").exists());
        let cfg = std::fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap();
        assert!(
            !cfg.contains("vmess-ws-in") && !cfg.contains("vless-ws-in"),
            "{cfg}"
        );
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn n24_specip_prevalidate_and_env_rollback() {
        let r = root("n24");
        write(&r, "etc/ddr/.env", b"SS_WHITELIST_IP=10.0.0.1\nOTHER=1\n");
        let env = || {
            crate::safe_open::read_capped_string(
                r.join("etc/ddr/.env"),
                crate::safe_open::CAP_CONFIG_BYTES,
            )
            .unwrap()
        };
        // Bad CIDR: FwSpec pre-validation, .env untouched, fw never run.
        let mut calls = 0;
        let err = specip_commit(
            "zh",
            &r,
            443,
            &["10.0.0.1".into()],
            &["1.2.3.4/99".into()],
            true,
            true,
            &mut |_| {
                calls += 1;
                0
            },
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("不合法"), "{err}");
        assert_eq!(calls, 0);
        assert!(env().contains("10.0.0.1"));
        // Firewall failure: .env rolled back, not fake success.
        let err = specip_commit(
            "zh",
            &r,
            443,
            &["10.0.0.1".into()],
            &["203.0.113.7/32".into()],
            true,
            true,
            &mut |_| 4,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("回滚"), "{err}");
        assert!(env().contains("SS_WHITELIST_IP=10.0.0.1"), "{}", env());
        assert!(!env().contains("203.0.113.7"));
        // Success: env + firewall argv agree.
        let mut seen: Vec<String> = Vec::new();
        let notes = specip_commit(
            "zh",
            &r,
            443,
            &["10.0.0.1".into()],
            &["203.0.113.7/32".into()],
            true,
            true,
            &mut |argv| {
                seen = argv.to_vec();
                0
            },
        )
        .unwrap();
        assert!(notes.join(" ").contains("下发"), "{notes:?}");
        assert_eq!(seen, vec!["--ports", "443", "--allow", "203.0.113.7/32"]);
        assert!(env().contains("203.0.113.7/32"));
        // Disable: --remove leg for the old list, env cleared.
        let mut seen: Vec<String> = Vec::new();
        specip_commit(
            "zh",
            &r,
            443,
            &["203.0.113.7/32".into()],
            &[],
            false,
            true,
            &mut |argv| {
                seen = argv.to_vec();
                0
            },
        )
        .unwrap();
        assert!(seen.iter().any(|a| a == "--remove"), "{seen:?}");
        assert!(!env().contains("203.0.113.7"));
        // Enabled with empty list refused.
        assert!(specip_commit("zh", &r, 443, &[], &[], true, true, &mut |_| 0).is_err());
    }

    /// Records argv without the live.rs whitelist, so the test
    /// proves main.rs calls `sysctl --system` exactly; the
    /// whitelist shape itself is live.rs integration work.
    struct Rec {
        log: Vec<String>,
        fail: bool,
    }
    impl apply::Executor for Rec {
        fn run_stdin(&mut self, argv: &[&str], _stdin: &[u8]) -> std::io::Result<String> {
            self.log.push(argv.join(" "));
            if self.fail {
                Err(std::io::Error::other("rec fail"))
            } else {
                Ok(String::new())
            }
        }
        fn log(&self) -> Vec<String> {
            self.log.clone()
        }
    }

    #[test]
    fn n25_optimize_snapshot_once_and_sysctl() {
        let r = root("n25opt");
        write(&r, TUNE_REL, b"orig=1\n");
        let mut exec = Rec {
            log: vec![],
            fail: false,
        };
        // Offline apply twice: snapshot keeps the ORIGINAL.
        optimize_apply("zh", &r, &mut exec, false).unwrap();
        optimize_apply("zh", &r, &mut exec, false).unwrap();
        assert_eq!(
            crate::safe_open::read_capped_string(
                r.join(TUNE_SNAP_REL),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            "orig=1\n"
        );
        assert_eq!(
            crate::safe_open::read_capped_string(
                r.join(TUNE_REL),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            TUNE_BODY
        );
        assert!(exec.log.is_empty(), "offline must not run sysctl");
        // Restore brings the original back.
        optimize_restore("zh", &r, &mut exec, false).unwrap();
        assert_eq!(
            crate::safe_open::read_capped_string(
                r.join(TUNE_REL),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            "orig=1\n"
        );
        // Live apply runs exactly sysctl --system.
        let mut exec = Rec {
            log: vec![],
            fail: false,
        };
        let notes = optimize_apply("zh", &r, &mut exec, true).unwrap();
        assert_eq!(exec.log, vec!["sysctl --system"]);
        assert!(
            notes.join(" ").contains("已执行 sysctl --system"),
            "{notes:?}"
        );
        // Live sysctl failure: file rolled back, error surfaced.
        let mut exec = Rec {
            log: vec![],
            fail: true,
        };
        // current file is TUNE_BODY; restore first (offline)
        optimize_restore(
            "zh",
            &r,
            &mut Rec {
                log: vec![],
                fail: false,
            },
            false,
        )
        .unwrap();
        let err = optimize_apply("zh", &r, &mut exec, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("sysctl --system 失败"), "{err}");
        assert_eq!(
            crate::safe_open::read_capped_string(
                r.join(TUNE_REL),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            "orig=1\n"
        );
        assert_eq!(
            crate::safe_open::read_capped_string(
                r.join(TUNE_SNAP_REL),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            "orig=1\n",
            "snapshot still not overwritten"
        );
        // Restore with live sysctl failure is an error too.
        optimize_apply(
            "zh",
            &r,
            &mut Rec {
                log: vec![],
                fail: false,
            },
            false,
        )
        .unwrap();
        let err = optimize_restore(
            "zh",
            &r,
            &mut Rec {
                log: vec![],
                fail: true,
            },
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("sysctl --system 失败"), "{err}");
        // No snapshot -> honest error.
        let r2 = root("n25opt2");
        assert!(optimize_restore(
            "zh",
            &r2,
            &mut Rec {
                log: vec![],
                fail: false
            },
            false
        )
        .is_err());
    }

    #[test]
    fn n25_swap_delete_swapoff_first_and_marker_cleared() {
        let setup = |name: &str| {
            let r = root(name);
            write(&r, "swapfile", b"swap");
            write(&r, "etc/ddr/.swapfile.managed", b"A-Box managed swap v1\n");
            write(
                &r,
                "etc/fstab",
                b"/dev/sda1 / ext4 defaults 0 1\n# A-Box swap BEGIN\n/swapfile none swap sw 0 0\n# A-Box swap END\n",
            );
            r
        };
        // Live: swapoff first, then file/fstab/marker gone.
        let r = setup("n25swap");
        let mut exec = apply::RecordExecutor::new();
        let notes = swap_delete("zh", &r, &mut exec, true).unwrap();
        assert!(notes.join(" ").contains("swapoff"), "{notes:?}");
        assert_eq!(apply::Executor::log(&exec), vec!["swapoff /swapfile"]);
        assert!(!r.join("swapfile").exists());
        assert!(
            !r.join("etc/ddr/.swapfile.managed").exists(),
            "marker cleared"
        );
        let fstab = crate::safe_open::read_capped_string(
            r.join("etc/fstab"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap();
        assert!(
            fstab.contains("/dev/sda1") && !fstab.contains("swapfile"),
            "{fstab}"
        );
        // swapoff failure: nothing deleted.
        let r = setup("n25swapfail");
        let mut exec = apply::RecordExecutor::new().fail_on("swapoff", "busy");
        assert!(swap_delete("zh", &r, &mut exec, true).is_err());
        assert!(r.join("swapfile").exists());
        assert!(r.join("etc/ddr/.swapfile.managed").exists());
        assert!(crate::safe_open::read_capped_string(
            r.join("etc/fstab"),
            crate::safe_open::CAP_CONFIG_BYTES
        )
        .unwrap()
        .contains("/swapfile"));
        // Offline: files+marker cleared, host swap honestly not stopped.
        let r = setup("n25swapoff");
        let mut exec = apply::RecordExecutor::new();
        let notes = swap_delete("zh", &r, &mut exec, false).unwrap();
        assert!(notes.join(" ").contains("离线"), "{notes:?}");
        assert!(apply::Executor::log(&exec).is_empty());
        assert!(!r.join("swapfile").exists());
        assert!(!r.join("etc/ddr/.swapfile.managed").exists());
    }

    #[test]
    fn n29_users_validation_rejects_illegal() {
        assert_eq!(parse_quota_gb("zh", "0").unwrap(), 0.0);
        assert_eq!(parse_quota_gb("zh", "1.5").unwrap(), 1.5);
        for bad in ["", "abc", "-1", "inf", "NaN", "1,5"] {
            assert!(parse_quota_gb("zh", bad).is_err(), "quota {bad:?}");
        }
        assert_eq!(parse_valid_days("zh", "0", 1000).unwrap(), 0);
        assert_eq!(
            parse_valid_days("zh", "30", 1000).unwrap(),
            1000 + 30 * 86400
        );
        for bad in ["", "abc", "-1", "36501", "1.5", "999999999999999999"] {
            assert!(parse_valid_days("zh", bad, 1000).is_err(), "days {bad:?}");
        }
        assert_eq!(parse_user_window("zh", "").unwrap(), "");
        assert_eq!(
            parse_user_window("zh", "09:00-18:00").unwrap(),
            "09:00-18:00"
        );
        assert_eq!(
            parse_user_window("zh", "22:00-06:00").unwrap(),
            "22:00-06:00"
        );
        for bad in [
            "abc",
            "9:00-18:00",
            "24:00-18:00",
            "09:60-18:00",
            "09:00-09:00",
            "09:00",
            "09:00-18:00-20:00",
        ] {
            assert!(parse_user_window("zh", bad).is_err(), "window {bad:?}");
        }
        // Restart argv the users page runs after a change.
        assert_eq!(
            core_restart_argv(schema::Init::Systemd, "xray"),
            vec!["systemctl", "restart", "xray"]
        );
        assert_eq!(
            core_restart_argv(schema::Init::OpenRc, "hysteria"),
            vec!["rc-service", "hysteria", "restart"]
        );
        assert_eq!(service::unit_name("hy2"), Some("hysteria"));
    }
}

#[cfg(test)]
mod ds77_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn root(name: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let r = std::env::temp_dir().join(format!("abox-ds77-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        std::fs::create_dir_all(r.join("etc/ddr")).unwrap();
        r
    }
    fn write(r: &std::path::Path, rel: &str, data: &[u8]) {
        let p = r.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }
    struct FailExec {
        log: Vec<String>,
        fail_substr: String,
    }
    impl apply::Executor for FailExec {
        fn run_stdin(&mut self, argv: &[&str], _stdin: &[u8]) -> std::io::Result<String> {
            let joined = argv.join(" ");
            self.log.push(joined.clone());
            if joined.contains(&self.fail_substr) {
                Err(std::io::Error::other("forced fail"))
            } else {
                Ok(String::new())
            }
        }
        fn log(&self) -> Vec<String> {
            self.log.clone()
        }
    }

    #[test]
    fn ds77_wcfg_empty_or_unreadable_is_error_not_default() {
        let r = root("wcfg");
        write(&r, "config.json", b"  \n");
        assert!(wcfg(&r, "config.json", false).is_err(), "empty file");
        std::fs::create_dir_all(r.join("dir.json")).unwrap();
        assert!(wcfg(&r, "dir.json", true).is_err(), "directory read error");
        assert!(wcfg(&r, "absent.json", false).unwrap().is_object());
        // Health: empty xray config present on disk is not config_ok.
        write(&r, "usr/local/etc/xray/config.json", b"");
        let mut exec = apply::RecordExecutor::new();
        let input = core_health_input(&r, &mut exec, schema::Init::Systemd, core::CoreKind::Xray);
        assert_eq!(input.config_ok, Some(false), "{input:?}");
    }

    #[test]
    fn ds77_hysteria_garbage_config_not_config_ok() {
        let r = root("hy2cfg");
        write(&r, "etc/hysteria/config.yaml", b"::: not yaml at all {{{");
        let mut exec = apply::RecordExecutor::new();
        let input = core_health_input(
            &r,
            &mut exec,
            schema::Init::Systemd,
            core::CoreKind::Hysteria,
        );
        assert_eq!(input.config_ok, Some(false), "{input:?}");
        write(&r, "etc/hysteria/config.yaml", b"listen: :18443\n");
        let mut exec = apply::RecordExecutor::new();
        let input = core_health_input(
            &r,
            &mut exec,
            schema::Init::Systemd,
            core::CoreKind::Hysteria,
        );
        assert_eq!(input.config_ok, Some(true), "{input:?}");
    }

    #[test]
    fn ds77_port_range_not_truncated_no_overflow() {
        let r = root("range");
        write(
            &r,
            "usr/local/etc/xray/config.json",
            br#"{"inbounds":[{"protocol":"vless","port":"1000-4000"}]}"#,
        );
        let ports = core_config_ports(&r, core::CoreKind::Xray);
        assert_eq!(ports.len(), 3001, "full range");
        assert!(ports.iter().any(|(p, _, _)| *p == 4000));
        write(
            &r,
            "usr/local/etc/xray/config.json",
            br#"{"inbounds":[{"protocol":"vless","port":"18446744073709551615-18446744073709551615"},{"protocol":"vless","port":"0-2"}]}"#,
        );
        let ports = core_config_ports(&r, core::CoreKind::Xray);
        assert_eq!(ports.len(), 2, "{ports:?}");
    }

    #[test]
    fn ds77_operational_failures_are_not_invalid_input() {
        let r = root("operr");
        write(&r, TUNE_REL, b"orig=1\n");
        let mut exec = FailExec {
            log: vec![],
            fail_substr: "sysctl".into(),
        };
        let err = optimize_apply("zh", &r, &mut exec, true).unwrap_err();
        assert_ne!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
        // Input errors stay InvalidInput (rc2).
        assert_eq!(
            parse_user_window("zh", "bad").unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn ds77_openrc_enable_disable_compensate_partial() {
        let mut notes = Vec::new();
        let mut exec = FailExec {
            log: vec![],
            fail_substr: "rc-service xray start".into(),
        };
        assert!(wsvc_live(
            true,
            &mut exec,
            schema::Init::OpenRc,
            "enable-now",
            "xray",
            &mut notes
        )
        .is_err());
        assert_eq!(
            exec.log,
            vec![
                "rc-update add xray default",
                "rc-service xray start",
                "rc-update del xray default"
            ],
            "failed start must undo the enable"
        );
        let mut exec = FailExec {
            log: vec![],
            fail_substr: "rc-service xray stop".into(),
        };
        assert!(wsvc_live(
            true,
            &mut exec,
            schema::Init::OpenRc,
            "disable-now",
            "xray",
            &mut notes
        )
        .is_err());
        assert_eq!(
            exec.log,
            vec!["rc-service xray stop", "rc-update del xray default"],
            "failed stop must still disable autostart"
        );
    }

    #[test]
    fn ds77_specip_lock_held_across_firewall() {
        let r = root("specip");
        write(&r, "etc/ddr/.env", b"OTHER=1\n");
        let mut lock_was_held = false;
        let notes = specip_commit(
            "zh",
            &r,
            443,
            &[],
            &["203.0.113.7/32".into()],
            true,
            true,
            &mut |_| {
                lock_was_held = tx::acquire_lock(&r).is_err();
                0
            },
        )
        .unwrap();
        assert!(!notes.is_empty());
        assert!(lock_was_held, "root lock must span env write + firewall");
    }

    #[test]
    fn ds77_optimize_unreadable_prev_not_overwritten() {
        let r = root("opt");
        // Non-UTF8 existing tune file: read_capped_string errors.
        write(&r, TUNE_REL, &[0xff, 0xfe, 0x00, 0x01]);
        let mut exec = FailExec {
            log: vec![],
            fail_substr: "never".into(),
        };
        assert!(optimize_apply("zh", &r, &mut exec, false).is_err());
        assert_eq!(
            std::fs::read(r.join(TUNE_REL)).unwrap(),
            vec![0xff, 0xfe, 0x00, 0x01],
            "original must survive"
        );
        assert!(!r.join(TUNE_SNAP_REL).exists(), "no empty snapshot");
    }

    #[test]
    fn ds77_swap_delete_fstab_exact_match_only() {
        let r = root("swap");
        write(&r, "swapfile", b"x");
        write(
            &r,
            "etc/fstab",
            b"/dev/sda1 / ext4 defaults 0 1\n# A-Box swap BEGIN\n/swapfile none swap sw 0 0\n# A-Box swap END\n/swapfile2 none swap sw 0 0\n/swapfile.backup none swap sw 0 0\n  /swapfile none swap sw 0 0\n# note about A-Box swap tuning\n",
        );
        let mut exec = FailExec {
            log: vec![],
            fail_substr: "never".into(),
        };
        swap_delete("zh", &r, &mut exec, false).unwrap();
        let fstab = std::fs::read_to_string(r.join("etc/fstab")).unwrap();
        assert!(fstab.contains("/swapfile2"), "{fstab}");
        assert!(fstab.contains("/swapfile.backup"), "{fstab}");
        assert!(fstab.contains("# note about A-Box swap tuning"), "{fstab}");
        assert!(!fstab.contains("BEGIN"), "{fstab}");
        assert!(
            !fstab
                .lines()
                .any(|l| l.split_whitespace().next() == Some("/swapfile")),
            "{fstab}"
        );
    }

    #[test]
    fn ds77_window_rejects_plus_and_semantic_equal() {
        for bad in ["+1:00-01:00", "00:+1-00:01", "+1:00-02:00"] {
            assert!(parse_user_window("zh", bad).is_err(), "{bad}");
        }
        assert!(parse_user_window("zh", "01:00-02:00").is_ok());
    }
}

#[cfg(test)]
mod ds75_tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let r = std::env::temp_dir().join(format!(
            "abox-ds75-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&r);
        std::fs::create_dir_all(&r).unwrap();
        r
    }
    fn argv(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn ds75_normalize_missing_tail_parent_dirs() {
        // Nonexistent segment + trailing .. must still resolve
        // lexically to / (prod gate), not return the raw spelling.
        for spelling in [
            "/tmp/abox-ds75-missing-xyz/../../..",
            "/tmp/abox-ds75-missing-xyz/../..",
            "/abox-ds75-missing-xyz/..",
        ] {
            assert_eq!(
                normalize_root_path(std::path::Path::new(spelling)),
                PathBuf::from("/"),
                "{spelling}"
            );
        }
        assert_eq!(
            normalize_root_path(std::path::Path::new(
                "/tmp/abox-ds75-missing-xyz/../sibling"
            )),
            PathBuf::from("/tmp/sibling")
        );
    }

    #[test]
    fn ds75_three_word_commands_trailing_globals() {
        for cmd in [
            vec!["dns", "auto", "plain"],
            vec!["warp", "preset", "streaming"],
            vec!["warp", "split", "example"],
            vec!["lang", "set", "en"],
        ] {
            let mut a = argv(&cmd);
            a.extend(argv(&["--root", "/tmp/abox-ds75-root", "--live"]));
            let (g, rest) = extract_globals(&a);
            assert_eq!(
                g.root,
                PathBuf::from("/tmp/abox-ds75-root"),
                "{cmd:?} {rest:?}"
            );
            assert!(g.live, "{cmd:?} {rest:?}");
        }
    }

    #[test]
    fn ds75_top_level_flags_keep_trailing_globals() {
        for cmd in [
            vec!["--self-test"],
            vec!["--export-backup-key", "/tmp/k"],
            vec!["--convert-legacy-backup", "/tmp/old"],
            vec!["--convert-legacy-backup", "/tmp/old", "/tmp/out"],
        ] {
            let mut a = argv(&cmd);
            a.extend(argv(&["--root", "/tmp/abox-ds75-root"]));
            let (g, rest) = extract_globals(&a);
            assert_eq!(
                g.root,
                PathBuf::from("/tmp/abox-ds75-root"),
                "{cmd:?} {rest:?}"
            );
        }
    }

    #[test]
    fn ds75_duplicate_manifest_rejected() {
        let r = tmp("dup");
        let m = r.join("m.json");
        std::fs::write(&m, r#"{"version":1,"policy":{"cn_block":true}}"#).unwrap();
        let (mut g, _rest) = extract_globals(&argv(&[
            "--root",
            r.to_str().unwrap(),
            "--state-dir",
            r.join("state").to_str().unwrap(),
        ]));
        let rc = fusion(
            "policy",
            &argv(&[
                "--manifest",
                m.to_str().unwrap(),
                "--manifest",
                m.to_str().unwrap(),
                "--plan",
            ]),
            &mut g,
        );
        assert_eq!(rc, 2);
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn ds75_plan_state_error_not_empty_plan() {
        let r = tmp("state");
        let m = r.join("m.json");
        std::fs::write(&m, r#"{"version":1,"policy":{"cn_block":true}}"#).unwrap();
        // State dir path is a regular file: ENOTDIR, not missing.
        let notdir = r.join("state-file");
        std::fs::write(&notdir, "x").unwrap();
        let (mut g, _rest) = extract_globals(&argv(&[
            "--root",
            r.to_str().unwrap(),
            "--state-dir",
            notdir.to_str().unwrap(),
        ]));
        let rc = fusion(
            "policy",
            &argv(&["--manifest", m.to_str().unwrap(), "--plan"]),
            &mut g,
        );
        assert_eq!(rc, 2, "non-NotFound state error must fail the plan");
        // Genuinely missing state dir still plans against empty.
        let (mut g, _rest) = extract_globals(&argv(&[
            "--root",
            r.to_str().unwrap(),
            "--state-dir",
            r.join("absent").to_str().unwrap(),
        ]));
        let rc = fusion(
            "policy",
            &argv(&["--manifest", m.to_str().unwrap(), "--plan"]),
            &mut g,
        );
        assert_eq!(rc, 0);
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn ds75_deploy_env_read_error_aborts() {
        let r = tmp("env");
        // .env as a directory: read fails EISDIR, must not be
        // treated as empty (HY2 values silently reset).
        std::fs::create_dir_all(r.join("etc/ddr/.env")).unwrap();
        let (g, _rest) = extract_globals(&argv(&["--root", r.to_str().unwrap()]));
        let m: Value = serde_json::from_str(
            r#"{"version":1,"deploy":{"core":"xray","mode":"ALL","cn_block":true,"ports":{"vless":443,"ss":8443}}}"#,
        )
        .unwrap();
        let err = deploy_atomic(&g, &m).unwrap_err();
        assert!(
            err.to_string().contains(".env"),
            "error should name .env: {err}"
        );
        let _ = std::fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod ds79_tests {
    use super::*;
    use std::path::Path;

    fn root(tag: &str) -> PathBuf {
        let r = std::env::temp_dir().join(format!(
            "abox-ds79-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&r);
        std::fs::create_dir_all(&r).unwrap();
        r
    }
    fn global(r: &Path) -> Global {
        Global {
            root: r.to_path_buf(),
            root_explicit: true,
            state_dir: r.join("etc/ddr"),
            state_explicit: true,
            json: false,
            lang: "en".into(),
            lang_explicit: false,
            force_fallback: false,
            allow_nonroot: true,
            live: false,
            suppress_output: true,
        }
    }
    fn write(r: &Path, rel: &str, body: &str) {
        let p = r.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
    fn run(r: &Path, cmd: &str, args: &[&str], init: schema::Init) -> std::io::Result<Vec<String>> {
        let g = global(r);
        let mut exec = apply::RecordExecutor::new();
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        wired_cmd(cmd, &args, &g, &mut exec, init)
    }
    const UUID: &str = "123e4567-e89b-42d3-a456-426614174000";

    #[test]
    fn ds79_vless_enc_single_pair_arg_rejected() {
        // A saved pair exists: a lone --decryption must not be
        // silently ignored in favour of the saved pair.
        let r = root("enc");
        write(
            &r,
            "etc/ddr/.vless-enc-pair",
            "decryption=mlkem768x25519plus.native.600s.saveddec\nencryption=mlkem768x25519plus.native.0rtt.savedenc\n",
        );
        for lone in ["--decryption", "--encryption"] {
            let err = run(
                &r,
                "vless-enc",
                &["deploy", lone, "mlkem768x25519plus.native.600s.operator"],
                schema::Init::Systemd,
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("must be given together"), "{lone}: {err}");
        }
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn ds79_argo_temp_prevalidates_before_live_capture() {
        // One supplied domain is invalid, the other is missing
        // (live-capture path): validation must fire before the
        // live gate / install / writes, not after side effects.
        let r = root("tempval");
        let err = run(
            &r,
            "argo",
            &[
                "temp",
                "--uuid",
                UUID,
                "--vmess-domain",
                "not-a-trycloudflare.example.com",
            ],
            schema::Init::Systemd,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("trycloudflare"), "{err}");
        assert!(!r.join("etc/systemd/system/argo-vmess.service").exists());
        assert!(!r.join("etc/sing-box/config.json").exists());
        // Equal ws ports likewise, before any live step.
        let err = run(
            &r,
            "argo",
            &[
                "temp",
                "--uuid",
                UUID,
                "--vmess-port",
                "28080",
                "--vless-port",
                "28080",
                "--vmess-domain",
                "abc.trycloudflare.com",
            ],
            schema::Init::Systemd,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("must differ"), "{err}");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn ds79_argo_cfproto_unreadable_state_errors() {
        // .argo-state exists but cannot be read as a file
        // (a directory): not "no tunnel configured".
        let r = root("cfproto");
        std::fs::create_dir_all(r.join("etc/ddr/.argo-state")).unwrap();
        let err = run(
            &r,
            "argo",
            &["cfproto", "--protocol", "quic"],
            schema::Init::Systemd,
        )
        .unwrap_err()
        .to_string();
        assert!(!err.is_empty());
        assert!(
            !r.join("etc/ddr/.abox-cf-protocol").exists(),
            "protocol file must not be written on state read error"
        );
        // Genuinely absent state still saves for next deploy.
        let r2 = root("cfproto2");
        let notes = run(
            &r2,
            "argo",
            &["cfproto", "--protocol", "quic"],
            schema::Init::Systemd,
        )
        .unwrap();
        assert!(
            notes.join(" ").contains("no tunnel configured"),
            "{notes:?}"
        );
        let _ = std::fs::remove_dir_all(&r);
        let _ = std::fs::remove_dir_all(&r2);
    }

    fn seed_temp_state(r: &Path) {
        write(
            r,
            "etc/ddr/.argo-state",
            &format!(
                "mode=temp\nuuid={UUID}\nvmess_port=28080\nvless_port=28081\nvmess_domain=abc.trycloudflare.com\nvless_domain=def.trycloudflare.com\n"
            ),
        );
    }

    #[test]
    fn ds79_argo_status_run_user_parsed_not_substring() {
        // systemd: User=root with abox-argo only in a comment /
        // path must report root, never abox-argo.
        let r = root("runuser");
        seed_temp_state(&r);
        for u in ["argo-vmess", "argo-vless"] {
            write(
                &r,
                &format!("etc/systemd/system/{u}.service"),
                "# Managed by A-Box\n[Service]\n# abox-argo mentioned\nUser=root\nExecStart=/opt/abox-argo/cloudflared tunnel\n",
            );
        }
        let notes = run(&r, "argo", &["status"], schema::Init::Systemd).unwrap();
        let joined = notes.join("\n");
        assert!(!joined.contains("run_user=abox-argo"), "{joined}");
        assert!(joined.contains("run_user=root"), "{joined}");
        // Genuine User=abox-argo still reports abox-argo.
        for u in ["argo-vmess", "argo-vless"] {
            write(
                &r,
                &format!("etc/systemd/system/{u}.service"),
                "# Managed by A-Box\n[Service]\nUser=abox-argo\nGroup=abox-argo\nExecStart=/usr/local/bin/cloudflared tunnel\n",
            );
        }
        let notes = run(&r, "argo", &["status"], schema::Init::Systemd).unwrap();
        assert!(notes.join("\n").contains("run_user=abox-argo"), "{notes:?}");
        // OpenRC: command_user=root with abox-argo in a comment.
        for u in ["argo-vmess", "argo-vless"] {
            write(
                &r,
                &format!("etc/init.d/{u}"),
                "#!/sbin/openrc-run\n# Managed by A-Box\n# abox-argo mentioned\ncommand_user=\"root:root\"\ncommand=\"/usr/local/bin/cloudflared\"\n",
            );
        }
        let notes = run(&r, "argo", &["status"], schema::Init::OpenRc).unwrap();
        let joined = notes.join("\n");
        assert!(!joined.contains("run_user=abox-argo"), "{joined}");
        assert!(joined.contains("run_user=root"), "{joined}");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn ds79_argo_status_fixed_ignores_temp_logs() {
        let r = root("fixedlog");
        write(
            &r,
            "etc/ddr/.argo-state",
            &format!(
                "mode=fixed\nuuid={UUID}\nvmess_port=28080\nvless_port=28081\ndomain=tunnel.example.com\n"
            ),
        );
        write(
            &r,
            "etc/systemd/system/argo.service",
            "# Managed by A-Box\n[Service]\nUser=abox-argo\nExecStart=/usr/local/bin/cloudflared tunnel run\n",
        );
        // Fresh-looking stale temp logs must not read as the
        // fixed tunnel's readiness.
        for rel in ["etc/ddr/argo-vmess.log", "etc/ddr/argo-vless.log"] {
            write(
                &r,
                rel,
                "2999-01-01T00:00:00Z INF Registered tunnel connection connIndex=0\n",
            );
        }
        let notes = run(&r, "argo", &["status"], schema::Init::Systemd).unwrap();
        let joined = notes.join("\n");
        assert!(!joined.contains("vmess tunnel readiness"), "{joined}");
        assert!(!joined.contains("vless tunnel readiness"), "{joined}");
        assert!(
            joined.contains("fixed tunnel readiness=Unknown"),
            "{joined}"
        );
        // The fixed unit's own log is the readiness source.
        write(
            &r,
            "etc/ddr/argo.log",
            "2999-01-01T00:00:00Z INF Registered tunnel connection connIndex=0\n",
        );
        let notes = run(&r, "argo", &["status"], schema::Init::Systemd).unwrap();
        assert!(
            notes.join("\n").contains("fixed tunnel readiness=Ready"),
            "{notes:?}"
        );
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn ds79_proto2_remove_needs_no_password() {
        // Remove with no saved password and no --password must
        // succeed (regression guard for the reorder; the
        // pre-fix code generated a password it never used).
        let r = root("remove");
        let notes = run(&r, "tuic", &["remove"], schema::Init::Systemd).unwrap();
        assert!(notes.join(" ").contains("tuic removed"), "{notes:?}");
        let _ = std::fs::remove_dir_all(&r);
    }

    // Minimal Loyalsoldier-shaped geo pair for derived_files:
    // geosite CN suffix example.cn, geoip CN 203.0.113.0/24.
    fn geo_field(num: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![(num << 3) | 2];
        let mut len = payload.len();
        loop {
            let b = (len & 0x7f) as u8;
            len >>= 7;
            if len == 0 {
                v.push(b);
                break;
            }
            v.push(b | 0x80);
        }
        v.extend_from_slice(payload);
        v
    }
    fn seed_geo_pair(r: &Path) {
        let mut dom = vec![0x08, 2u8]; // type=Domain
        dom.extend(geo_field(2, b"example.cn"));
        let mut site_entry = geo_field(1, b"CN");
        site_entry.extend(geo_field(2, &dom));
        let geosite = geo_field(1, &site_entry);
        let mut cidr = geo_field(1, &[203, 0, 113, 0]);
        cidr.extend([0x10, 24]);
        let mut ip_entry = geo_field(1, b"CN");
        ip_entry.extend(geo_field(2, &cidr));
        let geoip = geo_field(1, &ip_entry);
        for (rel, data) in [
            ("usr/local/share/xray/geosite.dat", geosite),
            ("usr/local/share/xray/geoip.dat", geoip),
        ] {
            let p = r.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, data).unwrap();
        }
    }

    #[test]
    fn v206_winbounds_tuic_fresh_config_gets_cn_block() {
        // No sing-box config + cn-block policy on + add TUIC:
        // the generated config must carry private reject ->
        // whitelist direct -> abox-cn reject, in that order,
        // with the derived rule-set present on disk. Before the
        // winbounds sync this wrote wcfg's bare default and the
        // TUIC inbound bypassed the mainland block entirely.
        let r = root("tuic-cn");
        write(
            &r,
            "etc/ddr/.cn-block-policy.json",
            "{\"version\":1,\"cn_block\":true}",
        );
        seed_geo_pair(&r);
        assert!(!r.join("etc/sing-box/config.json").exists());
        let notes = run(
            &r,
            "tuic",
            &[
                "deploy",
                "--port",
                "9443",
                "--uuid",
                UUID,
                "--password",
                "test-password-123",
                "--server",
                "203.0.113.7",
            ],
            schema::Init::Systemd,
        )
        .unwrap();
        assert!(
            notes
                .join(" ")
                .contains("etc/sing-box/config.json: cn-block on"),
            "{notes:?}"
        );
        let cfg: Value = serde_json::from_str(
            &std::fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap(),
        )
        .unwrap();
        assert!(
            cfg["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|ib| ib["type"] == json!("tuic") && ib["tag"] == json!(proto2::TUIC_TAG)),
            "{cfg}"
        );
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let pos = |pred: &dyn Fn(&Value) -> bool| {
            rules
                .iter()
                .position(pred)
                .unwrap_or_else(|| panic!("rule missing in {rules:?}"))
        };
        let priv_at = pos(&|rule| {
            rule["action"] == json!("reject")
                && rule["ip_cidr"]
                    .as_array()
                    .is_some_and(|a| a.contains(&json!("127.0.0.0/8")))
                && rule["ip_cidr"]
                    .as_array()
                    .is_some_and(|a| a.contains(&json!("192.168.0.0/16")))
        });
        let wl_at = pos(&|rule| {
            rule["outbound"] == json!("direct")
                && rule["domain"]
                    .as_array()
                    .is_some_and(|a| a.contains(&json!("fonts.googleapis.com")))
        });
        let cn_at = pos(&|rule| {
            rule["action"] == json!("reject")
                && rule["rule_set"]
                    .as_array()
                    .is_some_and(|a| a.contains(&json!("abox-cn")))
        });
        assert!(priv_at < wl_at && wl_at < cn_at, "{rules:?}");
        assert!(
            cfg["route"]["rule_set"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rs| {
                    rs["tag"] == json!("abox-cn")
                        && rs["path"] == json!("/etc/ddr/cn-block/abox-cn.json")
                }),
            "{cfg}"
        );
        let derived = std::fs::read_to_string(r.join("etc/ddr/cn-block/abox-cn.json")).unwrap();
        assert!(derived.contains("example.cn"), "{derived}");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn v206_winbounds_tuic_cn_on_without_geo_fails_closed() {
        // Policy on, no config, no geo pair, no derived
        // rule-set: refuse before commit instead of writing an
        // unblocked (or dangling-rule-set) sing-box config.
        let r = root("tuic-cn-nogeo");
        write(
            &r,
            "etc/ddr/.cn-block-policy.json",
            "{\"version\":1,\"cn_block\":true}",
        );
        let err = run(
            &r,
            "tuic",
            &[
                "deploy",
                "--port",
                "9443",
                "--uuid",
                UUID,
                "--password",
                "test-password-123",
                "--server",
                "203.0.113.7",
            ],
            schema::Init::Systemd,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("derived artifacts are unavailable"), "{err}");
        assert!(
            !r.join("etc/sing-box/config.json").exists(),
            "config written despite cn-block derivation failure"
        );
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn v206_winbounds_vless_enc_standalone_gets_cn_block() {
        // Standalone VLESS-ENC (no Xray config yet) under an
        // enabled policy: same winbounds sync, Xray flavour --
        // private block -> full: whitelist direct -> geosite:cn
        // / geoip:cn block, in that order.
        let r = root("enc-cn");
        write(
            &r,
            "etc/ddr/.cn-block-policy.json",
            "{\"version\":1,\"cn_block\":true}",
        );
        assert!(!r.join("usr/local/etc/xray/config.json").exists());
        let notes = run(
            &r,
            "vless-enc",
            &[
                "deploy",
                "--decryption",
                "mlkem768x25519plus.native.600s.testdec",
                "--encryption",
                "mlkem768x25519plus.native.0rtt.testenc",
                "--uuid",
                UUID,
                "--server",
                "203.0.113.7",
            ],
            schema::Init::Systemd,
        )
        .unwrap();
        assert!(
            notes
                .join(" ")
                .contains("usr/local/etc/xray/config.json: cn-block on"),
            "{notes:?}"
        );
        let cfg: Value = serde_json::from_str(
            &std::fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap(),
        )
        .unwrap();
        assert!(
            cfg["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|ib| ib["tag"] == json!("vision-enc")),
            "{cfg}"
        );
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let pos = |pred: &dyn Fn(&Value) -> bool| {
            rules
                .iter()
                .position(pred)
                .unwrap_or_else(|| panic!("rule missing in {rules:?}"))
        };
        let priv_at = pos(&|rule| {
            rule["outboundTag"] == json!("block")
                && rule["ip"]
                    .as_array()
                    .is_some_and(|a| a.contains(&json!("10.0.0.0/8")))
        });
        let wl_at = pos(&|rule| {
            rule["outboundTag"] == json!("direct")
                && rule["domain"]
                    .as_array()
                    .is_some_and(|a| a.contains(&json!("full:fonts.googleapis.com")))
        });
        let site_at = pos(&|rule| {
            rule["outboundTag"] == json!("block")
                && rule["domain"]
                    .as_array()
                    .is_some_and(|a| a.contains(&json!("geosite:cn")))
        });
        let ip_at = pos(&|rule| {
            rule["outboundTag"] == json!("block")
                && rule["ip"]
                    .as_array()
                    .is_some_and(|a| a.contains(&json!("geoip:cn")))
        });
        assert!(
            priv_at < wl_at && wl_at < site_at && site_at < ip_at,
            "{rules:?}"
        );
        assert_eq!(cfg["routing"]["domainStrategy"], json!("IPOnDemand"));
        let _ = std::fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod ds78_tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn scratch(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "abox-ds78-{name}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    const STATE1: &str = "IMAGE=bellamy/wallos:1.0.0\nPORT=8282\nMODE=local\nVERSION=1.0.0\n";
    const STATE2: &str = "IMAGE=bellamy/wallos:2.0.0\nPORT=8283\nMODE=local\nVERSION=2.0.0\n";

    #[test]
    fn ds78_copy_tree_refuses_symlink_and_copies_modes() {
        let root = scratch("copy");
        let src = root.join("src");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("sub/f.txt"), "data").unwrap();
        std::os::unix::fs::symlink("/etc/hostname", src.join("link")).unwrap();
        let (mut m, mut t) = (0usize, 0u64);
        assert!(
            wallos_copy_tree(&src, &root.join("dst"), "src", &mut m, &mut t, &mut None).is_err()
        );
        std::fs::remove_file(src.join("link")).unwrap();
        let (mut m, mut t) = (0usize, 0u64);
        wallos_copy_tree(&src, &root.join("dst2"), "src", &mut m, &mut t, &mut None).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("dst2/sub/f.txt")).unwrap(),
            "data"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn b31_server_na_and_dns_auto_and_diag_rc() {
        assert_eq!(normalize_server_arg(None), "");
        assert_eq!(normalize_server_arg(Some("N/A".into())), "");
        assert_eq!(normalize_server_arg(Some("  N/A ".into())), "");
        assert_eq!(
            normalize_server_arg(Some(" 203.0.113.7 ".into())),
            "203.0.113.7"
        );
        let a: Vec<String> = ["auto", "--apply"].iter().map(|s| s.to_string()).collect();
        assert_eq!(dns_auto_mode(&a), "plain");
        let a: Vec<String> = ["auto", "--apply", "dot"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(dns_auto_mode(&a), "dot");
        let a: Vec<String> = ["auto", "doh", "--apply"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(dns_auto_mode(&a), "doh");
        // diag verdict: absent/malformed/out-of-range is 3, never 0.
        assert_eq!(diag_exit_code(&[]), 3);
        assert_eq!(diag_exit_code(&["diag_json=not-json".into()]), 3);
        assert_eq!(diag_exit_code(&[r#"diag_json={"exit_code":7}"#.into()]), 3);
        assert_eq!(diag_exit_code(&[r#"diag_json={"exit_code":0}"#.into()]), 0);
        assert_eq!(diag_exit_code(&[r#"diag_json={"exit_code":1}"#.into()]), 1);
        assert_eq!(diag_exit_code(&[r#"diag_json={"exit_code":3}"#.into()]), 3);
        // explicit bad --port errors instead of defaulting to 443
        assert!(wport(Some("0".into()), 443).is_err());
        assert!(wport(Some("70000".into()), 443).is_err());
        assert!(wport(Some("abc".into()), 443).is_err());
        assert_eq!(wport(None, 443).unwrap(), 443);
        assert_eq!(wport(Some("8443".into()), 443).unwrap(), 8443);
    }

    #[test]
    fn b30_acme_effective_status_requires_cover_and_issued() {
        let valid = wallos_acme::assess_cert(Some(0), Some(i64::MAX / 2), 1_700_000_000);
        assert_eq!(valid.status, wallos_acme::CertStatus::Valid);
        let mk = |covers: bool, issued: bool| {
            Some(("etc/hysteria/acme/x.crt".to_string(), valid, covers, issued))
        };
        assert_eq!(
            acme_effective_status(&mk(true, true)),
            wallos_acme::CertStatus::Valid
        );
        // Valid cert for another domain / self-signed: renew must
        // not report nothing-to-do.
        assert_eq!(
            acme_effective_status(&mk(false, true)),
            wallos_acme::CertStatus::Unknown
        );
        assert_eq!(
            acme_effective_status(&mk(true, false)),
            wallos_acme::CertStatus::Unknown
        );
        assert_eq!(
            acme_effective_status(&None),
            wallos_acme::CertStatus::Unknown
        );
        assert_eq!(
            wallos_acme::renew_action(true, acme_effective_status(&mk(false, true))),
            wallos_acme::RenewAction::RestartAndVerify
        );
    }

    #[test]
    fn b30_cn_artifact_change_selects_consuming_core() {
        let root = scratch("b30-cn");
        std::fs::create_dir_all(root.join("etc/ddr/cn-block")).unwrap();
        std::fs::write(root.join("etc/ddr/cn-block/abox-cn.json"), "v1").unwrap();
        std::fs::write(root.join("etc/ddr/cn-block/ss-cn.acl"), "acl1").unwrap();
        let before = cn_artifact_snapshot(&root);
        assert!(cn_artifact_changed_units(&before, &cn_artifact_snapshot(&root)).is_empty());
        std::fs::write(root.join("etc/ddr/cn-block/abox-cn.json"), "v2").unwrap();
        let changed = cn_artifact_changed_units(&before, &cn_artifact_snapshot(&root));
        assert_eq!(
            changed,
            vec![(
                "sing-box".to_string(),
                "etc/ddr/cn-block/abox-cn.json".to_string()
            )]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn b29_swap_fstab_block_structure_exact() {
        let good = "/dev/sda1 / ext4 defaults 0 1\n# A-Box swap BEGIN\n/swapfile none swap sw 0 0\n# A-Box swap END\nUUID=x /data ext4 defaults 0 2\n";
        assert_eq!(
            strip_abox_swap_block(good).unwrap().unwrap(),
            "/dev/sda1 / ext4 defaults 0 1\nUUID=x /data ext4 defaults 0 2\n"
        );
        // No block, no entry: nothing to strip.
        assert_eq!(
            strip_abox_swap_block("/dev/sda1 / ext4 defaults 0 1\n").unwrap(),
            None
        );
        for bad in [
            // END before BEGIN (old loop discarded to EOF)
            "# A-Box swap END\n/dev/sda1 / ext4 defaults 0 1\n# A-Box swap BEGIN\n/swapfile none swap sw 0 0\n",
            // duplicate blocks
            "# A-Box swap BEGIN\n/swapfile none swap sw 0 0\n# A-Box swap END\n# A-Box swap BEGIN\n/swapfile none swap sw 0 0\n# A-Box swap END\n",
            // unclosed
            "# A-Box swap BEGIN\n/swapfile none swap sw 0 0\n/dev/sda1 / ext4 defaults 0 1\n",
            // substring-only END
            "# A-Box swap BEGIN\n/swapfile none swap sw 0 0\n# A-Box swap END extra\n/dev/sda1 / ext4 defaults 0 1\n",
            // substring-only BEGIN
            "# A-Box swap BEGIN extra\n/swapfile none swap sw 0 0\n# A-Box swap END\n",
            // foreign line inside block
            "# A-Box swap BEGIN\n/swapfile none swap sw 0 0\n/dev/sdb1 /data ext4 defaults 0 2\n# A-Box swap END\n",
            // entry outside block
            "/swapfile none swap sw 0 0\n",
            // extra entry outside a valid block
            "# A-Box swap BEGIN\n/swapfile none swap sw 0 0\n# A-Box swap END\n/swapfile none swap sw 0 0\n",
        ] {
            assert!(strip_abox_swap_block(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn b29_staged_snapshot_discard_keeps_prev_commit_replaces() {
        let root = scratch("b29-stage");
        let w = root.join("opt/wallos");
        std::fs::create_dir_all(w.join("db")).unwrap();
        std::fs::create_dir_all(w.join("logos")).unwrap();
        std::fs::write(w.join(".abox-state"), STATE1).unwrap();
        std::fs::write(w.join("docker-compose.yml"), "compose1").unwrap();
        std::fs::write(w.join("db/wallos.db"), "cur-data").unwrap();
        std::fs::create_dir_all(root.join(WALLOS_PREV_DATA).join("db")).unwrap();
        std::fs::write(root.join(WALLOS_PREV_DATA).join("db/wallos.db"), "old-prev").unwrap();
        std::fs::write(root.join(WALLOS_PREV_STATE), "old-prev-state").unwrap();
        // Failed install path: discard keeps old .prev whole.
        let staged = wallos_stage_prev(&root, STATE2).unwrap();
        assert!(staged.is_some());
        wallos_discard_staged(staged).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join(WALLOS_PREV_DATA).join("db/wallos.db")).unwrap(),
            "old-prev"
        );
        assert_eq!(
            std::fs::read_to_string(root.join(WALLOS_PREV_STATE)).unwrap(),
            "old-prev-state"
        );
        // Successful install path: commit replaces .prev with the
        // outgoing generation.
        let staged = wallos_stage_prev(&root, STATE2).unwrap().unwrap();
        wallos_commit_prev(&root, staged).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join(WALLOS_PREV_DATA).join("db/wallos.db")).unwrap(),
            "cur-data"
        );
        assert_eq!(
            std::fs::read_to_string(root.join(WALLOS_PREV_STATE)).unwrap(),
            STATE1
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ds78_snapshot_read_errors_fail_closed() {
        // State path is a directory: unreadable state must not be
        // treated as "no current generation".
        let root = scratch("snap-state");
        std::fs::create_dir_all(root.join("opt/wallos/.abox-state")).unwrap();
        assert!(wallos_snapshot_prev(&root, STATE2).is_err());
        let _ = std::fs::remove_dir_all(&root);
        // Compose path is a directory: must not delete prev compose.
        let root = scratch("snap-compose");
        std::fs::create_dir_all(root.join("opt/wallos/docker-compose.yml")).unwrap();
        std::fs::write(root.join("opt/wallos/.abox-state"), STATE1).unwrap();
        std::fs::write(root.join(WALLOS_PREV_COMPOSE), "prev-compose").unwrap();
        assert!(wallos_snapshot_prev(&root, STATE2).is_err());
        assert_eq!(
            std::fs::read_to_string(root.join(WALLOS_PREV_COMPOSE)).unwrap(),
            "prev-compose"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ds78_snapshot_failure_keeps_old_prev_generation() {
        let root = scratch("snap-keep");
        let w = root.join("opt/wallos");
        std::fs::create_dir_all(w.join("db")).unwrap();
        std::fs::create_dir_all(w.join("logos")).unwrap();
        std::fs::write(w.join(".abox-state"), STATE1).unwrap();
        std::fs::write(w.join("docker-compose.yml"), "compose1").unwrap();
        std::fs::write(w.join("db/wallos.db"), "new-data").unwrap();
        // Old previous generation.
        std::fs::create_dir_all(root.join(WALLOS_PREV_DATA).join("db")).unwrap();
        std::fs::write(
            root.join(WALLOS_PREV_DATA).join("db/wallos.db"),
            "old-prev-data",
        )
        .unwrap();
        // Prev-state path is a directory: the state write fails
        // after the data snapshot would have replaced prev-data.
        std::fs::create_dir_all(root.join(WALLOS_PREV_STATE)).unwrap();
        assert!(wallos_snapshot_prev(&root, STATE2).is_err());
        assert_eq!(
            std::fs::read_to_string(root.join(WALLOS_PREV_DATA).join("db/wallos.db")).unwrap(),
            "old-prev-data",
            "old rollback generation destroyed by failed snapshot"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ds78_swap_recovers_interrupted_exchange() {
        // Crash after cur->swap: cur missing, prev present,
        // swap holds old cur. Recovery must not delete swap.
        let root = scratch("swap-a");
        let w = root.join("opt/wallos");
        std::fs::create_dir_all(root.join(WALLOS_PREV_DATA).join("db")).unwrap();
        std::fs::write(root.join(WALLOS_PREV_DATA).join("db/f"), "prev").unwrap();
        std::fs::create_dir_all(w.join(".rollback-swap-db")).unwrap();
        std::fs::write(w.join(".rollback-swap-db/f"), "cur").unwrap();
        wallos_swap_data_leaf(&root, "db").unwrap();
        assert_eq!(std::fs::read_to_string(w.join("db/f")).unwrap(), "prev");
        assert_eq!(
            std::fs::read_to_string(root.join(WALLOS_PREV_DATA).join("db/f")).unwrap(),
            "cur"
        );
        assert!(!w.join(".rollback-swap-db").exists());
        let _ = std::fs::remove_dir_all(&root);
        // Crash after prev->cur: cur holds prev gen, prev
        // missing, swap holds old cur. Completing must not
        // swap back.
        let root = scratch("swap-b");
        let w = root.join("opt/wallos");
        std::fs::create_dir_all(w.join("db")).unwrap();
        std::fs::write(w.join("db/f"), "prev").unwrap();
        std::fs::create_dir_all(w.join(".rollback-swap-db")).unwrap();
        std::fs::write(w.join(".rollback-swap-db/f"), "cur").unwrap();
        wallos_swap_data_leaf(&root, "db").unwrap();
        assert_eq!(std::fs::read_to_string(w.join("db/f")).unwrap(), "prev");
        assert_eq!(
            std::fs::read_to_string(root.join(WALLOS_PREV_DATA).join("db/f")).unwrap(),
            "cur"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ds78_fail2ban_default_and_includes() {
        let root = scratch("f2b");
        std::fs::create_dir_all(root.join("etc/fail2ban")).unwrap();
        std::fs::write(
            root.join("etc/fail2ban/jail.conf"),
            "[INCLUDES]\nbefore = paths-debian.conf\n\n[DEFAULT]\nenabled = false\n\n[sshd]\nport = ssh\n\n[apache-auth]\nenabled = true\n",
        )
        .unwrap();
        assert_eq!(
            waudit_fail2ban(&root).unwrap(),
            vec!["apache-auth".to_string()]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ds78_sshd_include_match_escape_and_lexing() {
        let root = scratch("sshd");
        let ssh = root.join("etc/ssh");
        std::fs::create_dir_all(ssh.join("sshd_config.d")).unwrap();
        std::fs::write(
            ssh.join("sshd_config.d/10-a.conf"),
            "Match User bob\n    PasswordAuthentication yes\n",
        )
        .unwrap();
        std::fs::write(root.join("outside.conf"), "PermitRootLogin yes\n").unwrap();
        std::fs::write(
            ssh.join("sshd_config"),
            "Include sshd_config.d/10-a.conf\nPermitRootLogin no # comment\nPasswordAuthentication no\nBanner \"/etc/issue #1\"\nAllowUsers Alice Bob\nInclude ../../outside.conf\n",
        )
        .unwrap();
        let m = waudit_sshd(&root).unwrap();
        // Match inside the include stops global parsing entirely:
        // nothing after the Include in the parent is global.
        assert!(
            !m.contains_key("permitrootlogin"),
            "parent continued after included Match: {m:?}"
        );
        assert!(!m.contains_key("passwordauthentication"), "{m:?}");
        let _ = std::fs::remove_dir_all(&root);

        // Without Match: comment/quote/case handling and the
        // .. include must not escape the root.
        let root = scratch("sshd2");
        let ssh = root.join("etc/ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::write(root.join("outside.conf"), "PermitRootLogin yes\n").unwrap();
        std::fs::write(
            ssh.join("sshd_config"),
            "PermitRootLogin No # comment\nPasswordAuthentication=NO\nBanner \"/etc/issue #1\"\nAllowUsers Alice Bob\nInclude ../../outside.conf\nInclude \"/etc/ssh/extra.conf\"\n",
        )
        .unwrap();
        std::fs::write(ssh.join("extra.conf"), "MaxAuthTries 3\n").unwrap();
        let m = waudit_sshd(&root).unwrap();
        assert_eq!(
            m.get("permitrootlogin").map(|s| s.as_str()),
            Some("no"),
            "{m:?}"
        );
        assert_eq!(
            m.get("passwordauthentication").map(|s| s.as_str()),
            Some("no"),
            "{m:?}"
        );
        assert_eq!(
            m.get("banner").map(|s| s.as_str()),
            Some("/etc/issue #1"),
            "{m:?}"
        );
        assert_eq!(
            m.get("allowusers").map(|s| s.as_str()),
            Some("Alice Bob"),
            "{m:?}"
        );
        assert_eq!(
            m.get("maxauthtries").map(|s| s.as_str()),
            Some("3"),
            "{m:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    fn self_signed(dir: &Path, cn: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let key = dir.join("key.pem");
        let crt = dir.join("cert.crt");
        cert::generate_self_signed_cert_atomically(&key, &crt, cn, "").unwrap();
        crt
    }

    #[test]
    fn ds78_acme_entry_symlink_and_self_signed_not_verified() {
        // Entry dir is a symlink to an outside tree holding a
        // covering cert: must not be found.
        let root = scratch("acme-link");
        let outside = scratch("acme-outside");
        self_signed(&outside, "hy2.example.com");
        std::fs::create_dir_all(root.join("etc/hysteria")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("etc/hysteria/acme")).unwrap();
        assert!(
            acme_find_cert(&root, "hy2.example.com").is_none(),
            "symlinked acme entry was followed"
        );
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
        // Self-signed covering cert in the real ACME dir is not
        // an issued ACME cert.
        let root = scratch("acme-self");
        let dir = root.join("etc/hysteria/acme/certificates/ca/hy2.example.com");
        self_signed(&dir, "hy2.example.com");
        let notes = acme_verify(&root, "hy2.example.com", false, 0).unwrap();
        assert!(
            !notes.join(" ").contains("acme verified"),
            "self-signed cert verified as ACME-issued: {notes:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ds78_xhttp_cdn_cert_pem_bound_to_cert_path() {
        // cert_pem is a CA-signed leaf for the domain; cert_path
        // is a different cert whose key matches key_path. The
        // validator must not accept the mismatched pair.
        let root = scratch("cdn-bind");
        let run = |args: &[&str]| {
            std::process::Command::new("openssl")
                .args(args)
                .current_dir(&root)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        std::fs::write(
            root.join("san.cnf"),
            "subjectAltName=DNS:cdn.example.com\nextendedKeyUsage=serverAuth\n",
        )
        .unwrap();
        let ok = run(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.crt",
            "-days",
            "365",
            "-subj",
            "/CN=Test CA",
        ]) && run(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "leaf.key",
            "-out",
            "leaf.csr",
            "-subj",
            "/CN=cdn.example.com",
        ]) && run(&[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "leaf.crt",
            "-days",
            "365",
            "-extfile",
            "san.cnf",
        ]);
        if !ok {
            let _ = std::fs::remove_dir_all(&root);
            return; // openssl unavailable: nothing proven either way
        }
        let leaf_pem = std::fs::read_to_string(root.join("leaf.crt")).unwrap();
        // Matching pair validates.
        assert!(
            xhttp_cdn_validate_cert(
                "cdn.example.com",
                &leaf_pem,
                &root.join("leaf.crt"),
                &root.join("leaf.key"),
            )
            .is_ok(),
            "matching leaf pair must validate"
        );
        // Different cert at cert_path (own key matches): refuse.
        let other = root.join("other");
        let other_crt = self_signed(&other, "cdn.example.com");
        assert!(
            xhttp_cdn_validate_cert(
                "cdn.example.com",
                &leaf_pem,
                &other_crt,
                &other.join("key.pem"),
            )
            .is_err(),
            "cert_pem not bound to cert_path"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod ds82_tests {
    use super::*;
    use std::collections::VecDeque;

    /// Scripted crontab executor: queued `crontab -l` replies,
    /// captured `crontab -` installs. Never touches the host
    /// crontab.
    struct FakeCron {
        reads: VecDeque<String>,
        installs: Vec<String>,
        fail_install: bool,
    }
    impl apply::Executor for FakeCron {
        fn run_stdin(&mut self, argv: &[&str], stdin: &[u8]) -> std::io::Result<String> {
            assert_eq!(argv, ["crontab", "-"]);
            if self.fail_install {
                return Err(std::io::Error::other("crontab install failed"));
            }
            self.installs
                .push(String::from_utf8_lossy(stdin).into_owned());
            Ok(String::new())
        }
        fn run_status_stderr(
            &mut self,
            argv: &[&str],
            _stdin: &[u8],
        ) -> std::io::Result<(bool, String, String)> {
            assert_eq!(argv, ["crontab", "-l"]);
            Ok((
                true,
                self.reads.pop_front().expect("scripted crontab -l reply"),
                String::new(),
            ))
        }
        fn log(&self) -> Vec<String> {
            Vec::new()
        }
    }

    const ORIG: &str = "0 1 * * * /usr/bin/foreign-job\n";

    #[test]
    fn ds82_cron_live_merge_success_returns_original() {
        let install = [ops::CronBlock::Probe];
        let merged = ops::merge_crontab(ORIG, &install, "/etc/ddr").unwrap();
        assert!(merged.contains("foreign-job"), "{merged}");
        let mut exec = FakeCron {
            reads: [ORIG.into(), ORIG.into(), merged.clone()].into(),
            installs: Vec::new(),
            fail_install: false,
        };
        let original = cron_live_merge(&mut exec, &install).unwrap();
        assert_eq!(original, ORIG);
        assert_eq!(exec.installs, vec![merged]);
    }

    #[test]
    fn ds82_cron_live_merge_cas_abort_installs_nothing() {
        let install = [ops::CronBlock::Probe];
        let mut exec = FakeCron {
            reads: [ORIG.into(), "9 9 * * * /usr/bin/external-edit\n".into()].into(),
            installs: Vec::new(),
            fail_install: false,
        };
        let err = cron_live_merge(&mut exec, &install).unwrap_err();
        assert!(err.to_string().contains("changed concurrently"), "{err}");
        assert!(exec.installs.is_empty(), "CAS abort must not install");
    }

    #[test]
    fn ds82_cron_live_merge_verify_mismatch_restores_original() {
        let install = [ops::CronBlock::Probe];
        let merged = ops::merge_crontab(ORIG, &install, "/etc/ddr").unwrap();
        let mut exec = FakeCron {
            // Verify readback differs from the candidate.
            reads: [ORIG.into(), ORIG.into(), "tampered\n".into()].into(),
            installs: Vec::new(),
            fail_install: false,
        };
        let err = cron_live_merge(&mut exec, &install).unwrap_err();
        assert!(
            err.to_string().contains("original crontab restored"),
            "{err}"
        );
        assert_eq!(exec.installs, vec![merged, ORIG.to_string()]);
    }

    #[test]
    fn ds82_cron_live_merge_install_failure_propagates() {
        let install = [ops::CronBlock::Probe];
        let mut exec = FakeCron {
            reads: [ORIG.into(), ORIG.into()].into(),
            installs: Vec::new(),
            fail_install: true,
        };
        assert!(cron_live_merge(&mut exec, &install).is_err());
        assert!(exec.installs.is_empty());
    }
}

#[cfg(test)]
mod ds88_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn scratch(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("abox-ds88-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn legacy_v3(dir: &Path) {
        let env = b"CORE=xray\n";
        std::fs::create_dir_all(dir.join("etc/ddr")).unwrap();
        std::fs::write(dir.join("etc/ddr/.env"), env).unwrap();
        let manifest = format!(
            "{{\"version\":3,\"files\":[{{\"path\":\"etc/ddr/.env\",\"sha256\":\"{}\",\"size\":{}}}]}}",
            tx::sha256_hex(env),
            env.len()
        );
        std::fs::write(dir.join("manifest.json"), manifest).unwrap();
    }

    fn global(root: &Path) -> Global {
        extract_globals(&["--root".to_string(), root.to_string_lossy().into_owned()]).0
    }

    #[test]
    fn ds88_trust_key_copy_failure_aborts_conversion() {
        let root = scratch("trust");
        let legacy = root.join("legacy");
        legacy_v3(&legacy);
        // Existing trust key that cannot be copied (over the read
        // cap): conversion must abort, not mint a fresh key in
        // staging and report success under a different trust chain.
        let key = root.join(apply::BACKUP_KEY_REL);
        std::fs::create_dir_all(key.parent().unwrap()).unwrap();
        std::fs::write(&key, vec![b'0'; (16 << 20) + 1]).unwrap();
        let out = root.join("converted");
        let rc = convert_legacy_backup(
            &global(&root),
            &legacy.to_string_lossy(),
            Some(&out.to_string_lossy()),
        );
        assert_ne!(rc, 0, "conversion succeeded despite trust-key copy failure");
        assert!(!out.exists(), "converted bundle was created anyway");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ds88_existing_empty_target_refused() {
        let root = scratch("target");
        let legacy = root.join("legacy");
        legacy_v3(&legacy);
        let out = root.join("converted");
        std::fs::create_dir_all(&out).unwrap();
        let rc = convert_legacy_backup(
            &global(&root),
            &legacy.to_string_lossy(),
            Some(&out.to_string_lossy()),
        );
        assert_ne!(rc, 0, "existing target dir was accepted");
        assert!(!out.join("manifest.json").exists());
        // A .. alias of the source is the source, not a fresh target.
        let alias = root.join("legacy/../legacy");
        let rc = convert_legacy_backup(
            &global(&root),
            &legacy.to_string_lossy(),
            Some(&alias.to_string_lossy()),
        );
        assert_ne!(rc, 0, ".. alias of source was accepted");
        let link = root.join("link-to-legacy");
        std::os::unix::fs::symlink(&legacy, &link).unwrap();
        let rc = convert_legacy_backup(
            &global(&root),
            &legacy.to_string_lossy(),
            Some(&link.to_string_lossy()),
        );
        assert_ne!(rc, 0, "symlink alias of source was accepted");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ds88_copy_key_atomic_symlink_parent_and_mode() {
        let root = scratch("copykey");
        let src = root.join("src.key");
        std::fs::write(&src, b"abcd\n").unwrap();
        // Symlinked parent component: nothing may be created
        // outside the root, and the copy must fail.
        let outside = scratch("copykey-outside");
        std::os::unix::fs::symlink(&outside, root.join("root")).unwrap();
        let dst = root.join("root/A-Box-backup-keys/x.key");
        assert!(!copy_key_atomic(&src, &dst));
        assert!(
            !outside.join("A-Box-backup-keys").exists(),
            "directory created outside root through symlink"
        );
        // Fresh recovery-keys dir is private (0700), key 0600.
        let root2 = scratch("copykey2");
        let dst2 = root2.join("root/A-Box-backup-keys/x.key");
        assert!(copy_key_atomic(&src, &dst2));
        let dmode = std::fs::metadata(dst2.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dmode, 0o700, "recovery-keys dir mode {dmode:o}");
        let fmode = std::fs::metadata(&dst2).unwrap().permissions().mode() & 0o777;
        assert_eq!(fmode, 0o600);
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&root2);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn ds88_cf_token_prompt_localized() {
        for lang in LANGS {
            let s = i18n::tr(lang, "v202_ask_cf_api_token");
            assert_ne!(s, "v202_ask_cf_api_token", "{lang} missing prompt key");
            assert!(s.contains("Cloudflare"), "{lang}: {s}");
        }
        let src = include_str!("main.rs");
        assert!(
            !src.contains("ask_secret(\"Cloudflare API Token: \")"),
            "hardcoded CF API token prompt remains"
        );
        for key in ["v202_acme_cf_token_scope", "v202_acme_token_bad"] {
            for lang in LANGS {
                assert_ne!(i18n::tr(lang, key), key, "{lang} missing {key}");
            }
        }
    }

    #[test]
    fn ds88_toolbox_fallback_confirms_before_network() {
        let src = include_str!("main.rs");
        let start = src.find("fn toolbox_test_script").unwrap();
        let end = src[start..].find("fn toolbox_loop").unwrap() + start;
        let seg = &src[start..end];
        let confirms: Vec<usize> = seg
            .match_indices("v202_confirm_run_now")
            .map(|(i, _)| i)
            .collect();
        assert!(
            confirms.len() >= 2,
            "fallback path lacks its own run confirmation"
        );
        let bench = seg.find("run_builtin_benchmark").unwrap();
        let ip = seg.find("fetch_ip_info").unwrap();
        assert!(
            confirms[1] < bench && confirms[1] < ip,
            "fallback confirmation must precede network calls"
        );
    }

    #[test]
    fn ds88_deploy_qa_feedback_pauses_before_return() {
        let src = include_str!("main.rs");
        let start = src.find("fn deploy_qa").unwrap();
        let end = src[start..].find("fn toolbox_test_script").unwrap() + start;
        let lines: Vec<&str> = src[start..end].lines().collect();
        for (i, l) in lines.iter().enumerate() {
            if l.trim() == "return false;" {
                let window = lines[i.saturating_sub(4)..i].join("\n");
                assert!(
                    window.contains("self.pause();") || window.contains("gate_refused"),
                    "deploy_qa return false without pause near: {window}"
                );
            }
        }
    }
}

#[cfg(test)]
mod ds87_tests {
    use super::*;

    fn root(tag: &str) -> std::path::PathBuf {
        let r = std::env::temp_dir().join(format!("abox-ds87-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        std::fs::create_dir_all(&r).unwrap();
        r
    }

    #[test]
    fn ds87_shortcut_refuses_reserved_and_foreign() {
        let r = root("sc");
        std::fs::create_dir_all(r.join("usr/local/bin")).unwrap();
        // Reserved runtime name refused even when absent.
        assert!(shortcut_target_refusal(&r, "abox-rs").is_some());
        // Absent ordinary name allowed.
        assert!(shortcut_target_refusal(&r, "mycmd").is_none());
        // Foreign existing file refused.
        std::fs::write(r.join("usr/local/bin/ab"), "#!/bin/sh\necho foreign\n").unwrap();
        assert!(shortcut_target_refusal(&r, "ab").is_some());
        // Managed shortcut may be overwritten (reset path).
        std::fs::write(
            r.join("usr/local/bin/abox"),
            "#!/bin/sh\n# Managed by A-Box\nexec /usr/local/bin/abox-rs \"$@\"\n",
        )
        .unwrap();
        assert!(shortcut_target_refusal(&r, "abox").is_none());
        // Symlink target refused.
        #[cfg(unix)]
        std::os::unix::fs::symlink("/bin/true", r.join("usr/local/bin/linkcmd")).unwrap();
        assert!(shortcut_target_refusal(&r, "linkcmd").is_some());
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn ds87_clean_detached_keys_reports_failures() {
        let r = root("keys");
        // Absent dir + absent legacy files: clean zero, no failure.
        let (removed, failures) = clean_detached_keys(&r);
        assert_eq!(removed, 0);
        assert!(failures.is_empty(), "{failures:?}");
        // key_dir as a regular file: read_dir error must surface,
        // not masquerade as "none".
        std::fs::create_dir_all(r.join("root")).unwrap();
        std::fs::write(r.join(apply::RECOVERY_KEYS_REL), "not a dir").unwrap();
        let (removed, failures) = clean_detached_keys(&r);
        assert_eq!(removed, 0);
        assert!(!failures.is_empty(), "read_dir failure swallowed");
        // Real keys removed and counted; non-.key kept.
        std::fs::remove_file(r.join(apply::RECOVERY_KEYS_REL)).unwrap();
        std::fs::create_dir_all(r.join(apply::RECOVERY_KEYS_REL)).unwrap();
        std::fs::write(r.join(apply::RECOVERY_KEYS_REL).join("a.key"), "k").unwrap();
        std::fs::write(r.join(apply::RECOVERY_KEYS_REL).join("keep.txt"), "k").unwrap();
        std::fs::create_dir_all(r.join("etc/ddr")).unwrap();
        std::fs::write(r.join("etc/ddr/.recovery-key"), "k").unwrap();
        let (removed, failures) = clean_detached_keys(&r);
        assert_eq!(removed, 2);
        assert!(failures.is_empty(), "{failures:?}");
        assert!(r.join(apply::RECOVERY_KEYS_REL).join("keep.txt").exists());
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn ds87_notify_cfg_corrupt_refused_not_emptied() {
        let r = root("notify");
        let p = r.join(".notify.json");
        // Missing file: empty object (first save).
        assert_eq!(load_notify_cfg(&p).unwrap(), json!({}));
        // Corrupt JSON: error, never empty-overwrite fodder.
        std::fs::write(&p, "{broken").unwrap();
        assert!(load_notify_cfg(&p).is_err());
        // Non-object top level: error.
        std::fs::write(&p, "[1,2]").unwrap();
        assert!(load_notify_cfg(&p).is_err());
        // Valid object preserved verbatim.
        std::fs::write(&p, "{\"ntfy_url\":\"https://x\"}").unwrap();
        assert_eq!(load_notify_cfg(&p).unwrap()["ntfy_url"], "https://x");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn ds87_new_i18n_keys_resolve_all_langs() {
        for key in [
            "v202_confirm_clean_detached_keys",
            "v202_detached_keys_partial",
            "v202_notify_cfg_corrupt",
            "v202_shortcut_refused",
            "v202_ssh_authorized_keys_present",
            "v202_ssh_authorized_keys_absent",
        ] {
            for lang in ["zh", "zh-tw", "en", "ja", "ru", "fa"] {
                assert_ne!(i18n::tr(lang, key), key, "{key} missing for {lang}");
            }
        }
    }
}

#[cfg(test)]
mod b22_b25_tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "abox-b22b25-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("etc/ddr")).unwrap();
        dir
    }
    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }
    fn write(r: &std::path::Path, rel: &str, data: &[u8]) {
        let p = r.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }

    #[test]
    fn b22_value_flags_do_not_swallow_sensitive_globals() {
        // b22-1: the value token must not count as a positional
        // that disables --live/--root extraction.
        let (g, rest) = extract_globals(&argv(&[
            "ota",
            "update",
            "--connect-timeout",
            "15",
            "--live",
        ]));
        assert!(g.live, "rest={rest:?}");
        assert!(rest.contains(&"--connect-timeout".to_string()));
        assert!(rest.contains(&"15".to_string()));
        let dir = tmp("b22root");
        let (g, _rest) = extract_globals(&argv(&[
            "svc",
            "start",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--max-filesize",
            "1024",
            "--root",
            dir.to_str().unwrap(),
        ]));
        assert_eq!(g.root, normalize_root_path(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn ss_deploy_manifest(secrets_file: &std::path::Path) -> Value {
        json!({
            "version": 1,
            "secrets_file": secrets_file.to_str().unwrap(),
            "deploy": {"core": "xray", "mode": "SS", "server": "203.0.113.7",
                       "ports": {"ss": 8443}}
        })
    }

    #[test]
    fn b23_secrets_file_supplied_secret_lands_in_env() {
        // b23-1: fresh root, secrets_file supplies the only
        // secret, nothing is generated (filled empty) -- the
        // secret must still persist to .env.
        let r = tmp("b23secrets");
        let sf = r.join("secrets.json");
        let psk = core::base64_encode(&[7u8; 32]);
        std::fs::write(&sf, json!({"password": psk}).to_string()).unwrap();
        let (g, _rest) = extract_globals(&argv(&["--root", r.to_str().unwrap()]));
        deploy_atomic(&g, &ss_deploy_manifest(&sf)).unwrap();
        let env = std::fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
        assert!(env.contains(&psk), "SS_PASS not persisted: {env}");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b23_secrets_file_unreadable_aborts_deploy() {
        // b23-2: explicit secrets_file that cannot be read is
        // an error, never silent credential regeneration.
        let r = tmp("b23sfbad");
        let (g, _rest) = extract_globals(&argv(&["--root", r.to_str().unwrap()]));
        let err = deploy_atomic(&g, &ss_deploy_manifest(&r.join("absent.json")))
            .unwrap_err()
            .to_string();
        assert!(err.contains("secrets_file"), "{err}");
        assert!(!r.join("etc/ddr/.env").exists(), ".env written on abort");
        // Empty / non-string secrets_file is invalid too.
        for bad in [json!(""), json!(42)] {
            let mut m = ss_deploy_manifest(&r.join("absent.json"));
            m["secrets_file"] = bad;
            assert!(deploy_atomic(&g, &m).is_err());
        }
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b23_empty_backup_preserves_existing_dest() {
        // b23-3: no source files + pre-existing good bundle at
        // dest -> refusal, dest byte-identical.
        let r = tmp("b23backup");
        let dest = r.join("bundle");
        write(&dest, "manifest.json", b"{\"version\":4,\"files\":[]}\n");
        write(&dest, "etc/ddr/.env", b"CORE='xray'\n");
        let err = backup_create_nonempty(&r, &dest).unwrap_err().to_string();
        assert!(err.contains("no backup source"), "{err}");
        assert_eq!(
            std::fs::read_to_string(dest.join("etc/ddr/.env")).unwrap(),
            "CORE='xray'\n",
            "previous bundle destroyed by empty backup attempt"
        );
        assert!(dest.join("manifest.json").exists());
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b23_apply_units_failure_is_partial_not_rollback() {
        // b23-4: post-commit apply_units failure aggregates to
        // PARTIAL(rc5); committed config/.env stay.
        let r = tmp("b23partial");
        // Unit path is a directory: apply_units cannot write it.
        std::fs::create_dir_all(r.join("etc/systemd/system/xray.service")).unwrap();
        let sf = r.join("secrets.json");
        let psk = core::base64_encode(&[9u8; 32]);
        std::fs::write(&sf, json!({"password": psk}).to_string()).unwrap();
        let (g, _rest) = extract_globals(&argv(&["--root", r.to_str().unwrap()]));
        let err = deploy_atomic(&g, &ss_deploy_manifest(&sf))
            .unwrap_err()
            .to_string();
        assert!(err.contains("PARTIAL(rc5)"), "{err}");
        assert!(err.contains("apply_units"), "{err}");
        let env = std::fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
        assert!(env.contains(&psk), "committed .env lost: {env}");
        let _ = std::fs::remove_dir_all(&r);
    }

    fn argo_fixture(tag: &str) -> PathBuf {
        let r = tmp(tag);
        write(
            &r,
            "etc/sing-box/config.json",
            br#"{"inbounds":[{"type":"vmess","tag":"vmess-ws-in","listen_port":10001}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[]}}"#,
        );
        write(&r, "etc/ddr/.argo-state", b"mode=fixed\n");
        write(&r, "etc/ddr/.argo-token", b"TOKEN=x\n");
        r
    }

    #[test]
    fn b24_argo_remove_foreign_unit_refused() {
        let r = argo_fixture("b24foreign");
        write(
            &r,
            "etc/systemd/system/argo.service",
            b"[Service]\nExecStart=/usr/bin/cloudflared\n",
        );
        let mut exec = apply::RecordExecutor::new();
        let err = argo_remove(&r, &mut exec, schema::Init::Systemd, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("foreign"), "{err}");
        assert!(r.join("etc/ddr/.argo-token").exists(), "token deleted");
        assert!(
            !apply::Executor::log(&exec)
                .iter()
                .any(|l| l.contains("disable")),
            "foreign unit disabled"
        );
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b24_argo_remove_missing_unit_live_probe() {
        // Missing unit file but service active (RecordExecutor
        // default probe success): disable must still run.
        let r = argo_fixture("b24missing-active");
        let mut exec = apply::RecordExecutor::new();
        argo_remove(&r, &mut exec, schema::Init::Systemd, true).unwrap();
        let log = apply::Executor::log(&exec);
        assert!(
            log.iter().any(|l| l == "systemctl is-active argo"),
            "{log:?}"
        );
        assert!(
            log.iter().any(|l| l == "systemctl disable --now argo"),
            "{log:?}"
        );
        assert!(!r.join("etc/ddr/.argo-token").exists());
        let _ = std::fs::remove_dir_all(&r);
        // Missing and inactive+disabled: skip disable, succeed.
        let r = argo_fixture("b24missing-inactive");
        let mut exec = apply::RecordExecutor::new()
            .fail_on("systemctl is-active", "inactive")
            .fail_on("systemctl is-enabled", "disabled");
        argo_remove(&r, &mut exec, schema::Init::Systemd, true).unwrap();
        let log = apply::Executor::log(&exec);
        assert!(
            !log.iter().any(|l| l.contains("disable")),
            "inactive missing unit disabled: {log:?}"
        );
        assert!(!r.join("etc/ddr/.argo-token").exists());
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b24_argo_remove_prod_offline_refused_and_disable_rc() {
        // b24-4: prod root + offline refuses before touching
        // anything (returns immediately; safe to call).
        let mut exec = apply::RecordExecutor::new();
        let err = argo_remove(
            std::path::Path::new("/"),
            &mut exec,
            schema::Init::Systemd,
            false,
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        // b24-5: disable failure is operational, not InvalidInput.
        let r = argo_fixture("b24disablerrc");
        write(
            &r,
            "etc/systemd/system/argo.service",
            b"# Managed by A-Box\n[Service]\nUser=abox-argo\n",
        );
        let mut exec = apply::RecordExecutor::new().fail_on("systemctl disable --now argo", "boom");
        let err = argo_remove(&r, &mut exec, schema::Init::Systemd, true).unwrap_err();
        assert_ne!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
        assert!(r.join("etc/ddr/.argo-token").exists());
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b24_ss_string_server_port_health_ports() {
        let r = tmp("b24ssport");
        write(
            &r,
            "etc/shadowsocks/config.json",
            br#"{"server_port":"8388","mode":"tcp_only"}"#,
        );
        assert!(core_config_content_ok(&r, "etc/shadowsocks/config.json"));
        let ports = core_config_ports(&r, core::CoreKind::Shadowsocks);
        assert_eq!(ports, vec![(8388, PortProto::Tcp, None)], "{ports:?}");
        assert_eq!(parse_server_port(&json!(0)), None);
        assert_eq!(parse_server_port(&json!(" 65536 ")), None);
        assert_eq!(parse_server_port(&json!("443")), Some(443));
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b25_specip_disable_uses_current_env_not_stale_prev() {
        // b25-1: caller snapshot empty, .env now lists an IP
        // (concurrent enable) -> disable must still remove.
        let r = tmp("b25specip");
        write(&r, "etc/ddr/.env", b"SS_WHITELIST_IP=10.0.0.9\nOTHER=1\n");
        let mut seen: Vec<Vec<String>> = Vec::new();
        let notes = specip_commit(
            "en",
            &r,
            8443,
            &[],
            &[],
            false,
            true,
            &mut |argv: &[String]| {
                seen.push(argv.to_vec());
                0
            },
        )
        .unwrap();
        assert_eq!(seen.len(), 1, "firewall remove skipped: {notes:?}");
        assert!(seen[0].contains(&"--remove".to_string()), "{seen:?}");
        assert!(seen[0].iter().any(|a| a.contains("10.0.0.9")), "{seen:?}");
        let env = std::fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
        assert!(!env.contains("10.0.0.9"), "{env}");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b25_wallos_snapshot_residual_old_data_cleared() {
        // b25-2 happy path with residual .prev-data.old-<pid>:
        // cleared before mutation, new prev generation lands.
        let r = tmp("b25wallos");
        let w = r.join("opt/wallos");
        write(
            &r,
            "opt/wallos/.abox-state",
            b"IMAGE=bellamy/wallos:1.0.0\nPORT=8282\nMODE=local\nVERSION=1.0.0\n",
        );
        write(&r, "opt/wallos/db/wallos.db", b"cur-data");
        write(&r, "opt/wallos/logos/.keep", b"");
        write(
            &r,
            &format!("{WALLOS_PREV_DATA}/db/wallos.db"),
            b"old-prev-data",
        );
        let old_data = w.join(format!(".prev-data.old-{}", std::process::id()));
        std::fs::create_dir_all(old_data.join("db")).unwrap();
        std::fs::write(old_data.join("db/wallos.db"), "residual").unwrap();
        let saved = wallos_snapshot_prev(
            &r,
            "IMAGE=bellamy/wallos:2.0.0\nPORT=8283\nMODE=local\nVERSION=2.0.0\n",
        )
        .unwrap();
        assert!(saved);
        assert_eq!(
            std::fs::read_to_string(r.join(WALLOS_PREV_DATA).join("db/wallos.db")).unwrap(),
            "cur-data"
        );
        assert!(!old_data.exists(), "residual old_data left");
        let _ = std::fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod b26_b28_tests {
    use super::*;
    use std::path::Path;

    fn tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "abox-b26b28-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("etc/ddr")).unwrap();
        dir
    }
    fn write(r: &Path, rel: &str, data: &str) {
        let p = r.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }
    fn global(r: &Path) -> Global {
        Global {
            root: r.to_path_buf(),
            root_explicit: true,
            state_dir: r.join("etc/ddr"),
            state_explicit: true,
            json: false,
            lang: "en".into(),
            lang_explicit: false,
            force_fallback: false,
            allow_nonroot: true,
            live: false,
            suppress_output: true,
        }
    }
    fn run(r: &Path, cmd: &str, args: &[&str]) -> std::io::Result<Vec<String>> {
        let g = global(r);
        let mut exec = apply::RecordExecutor::new();
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        wired_cmd(cmd, &args, &g, &mut exec, schema::Init::Systemd)
    }

    #[test]
    fn b26_sshd_include_full_glob() {
        let r = tmp("sshdglob");
        let outside = tmp("sshdglob-out");
        write(&outside, "evil.conf", "PermitRootLogin yes\nBanner /evil\n");
        write(&r, "etc/ssh/conf.d/10-a.conf", "MaxAuthTries 3\n");
        write(&r, "etc/ssh/conf.d/99-z.conf", "LoginGraceTime 30\n");
        write(&r, "etc/ssh/conf.d/notnum.conf", "MaxSessions 99\n");
        write(&r, "etc/ssh/extra1.conf", "ClientAliveInterval 60\n");
        write(&r, "etc/ssh/sub/deep.conf", "TCPKeepAlive no\n");
        write(&r, "etc/ssh/aXbYc.conf", "X11Forwarding no\n");
        write(&r, "etc/ssh/.hidden.conf", "Banner /hidden\n");
        std::os::unix::fs::symlink(
            outside.join("evil.conf"),
            r.join("etc/ssh/conf.d/50-link.conf"),
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, r.join("etc/ssh/linkdir")).unwrap();
        write(
            &r,
            "etc/ssh/sshd_config",
            "Include conf.d/[0-9][0-9]-*.conf\nInclude extra?.conf\nInclude */deep.conf\nInclude a*b*c.conf\nInclude *.conf\nInclude linkdir/evil.conf\nPermitRootLogin prohibit-password\n",
        );
        let m = waudit_sshd(&r).unwrap();
        assert_eq!(
            m.get("maxauthtries").map(|s| s.as_str()),
            Some("3"),
            "{m:?}"
        );
        assert_eq!(
            m.get("logingracetime").map(|s| s.as_str()),
            Some("30"),
            "{m:?}"
        );
        assert!(
            !m.contains_key("maxsessions"),
            "class matched non-digit: {m:?}"
        );
        assert_eq!(
            m.get("clientaliveinterval").map(|s| s.as_str()),
            Some("60"),
            "{m:?}"
        );
        assert_eq!(
            m.get("tcpkeepalive").map(|s| s.as_str()),
            Some("no"),
            "{m:?}"
        );
        assert_eq!(
            m.get("x11forwarding").map(|s| s.as_str()),
            Some("no"),
            "{m:?}"
        );
        assert!(!m.contains_key("banner"), "dotfile/symlink leaked: {m:?}");
        assert_eq!(
            m.get("permitrootlogin").map(|s| s.as_str()),
            Some("prohibit-password"),
            "{m:?}"
        );
        let _ = std::fs::remove_dir_all(&r);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn b26_acme_chain_and_key_required() {
        if std::process::Command::new("openssl")
            .arg("version")
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true)
        {
            return;
        }
        let r = tmp("acmechain");
        let run_ssl = |args: &[&str]| {
            std::process::Command::new("openssl")
                .args(args)
                .current_dir(&r)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        write(
            &r,
            "ca.cnf",
            "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n",
        );
        write(
            &r,
            "leaf.cnf",
            "subjectAltName=DNS:hy2.example.com\nextendedKeyUsage=serverAuth\n",
        );
        assert!(run_ssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "root.key",
            "-out",
            "root.crt",
            "-days",
            "2",
            "-subj",
            "/CN=Test Root CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE"
        ]));
        assert!(run_ssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "inter.key",
            "-out",
            "inter.csr",
            "-subj",
            "/CN=Test Inter CA"
        ]));
        assert!(run_ssl(&[
            "x509",
            "-req",
            "-in",
            "inter.csr",
            "-CA",
            "root.crt",
            "-CAkey",
            "root.key",
            "-CAcreateserial",
            "-out",
            "inter.crt",
            "-days",
            "2",
            "-extfile",
            "ca.cnf"
        ]));
        let dir = "etc/hysteria/acme/certificates/ca/hy2.example.com";
        std::fs::create_dir_all(r.join(dir)).unwrap();
        assert!(run_ssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            &format!("{dir}/hy2.example.com.key"),
            "-out",
            "leaf.csr",
            "-subj",
            "/CN=hy2.example.com"
        ]));
        assert!(run_ssl(&[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "inter.crt",
            "-CAkey",
            "inter.key",
            "-CAcreateserial",
            "-out",
            "leaf.crt",
            "-days",
            "2",
            "-extfile",
            "leaf.cnf"
        ]));
        let full = format!(
            "{}{}",
            std::fs::read_to_string(r.join("leaf.crt")).unwrap(),
            std::fs::read_to_string(r.join("inter.crt")).unwrap()
        );
        write(&r, &format!("{dir}/hy2.example.com.crt"), &full);
        // Private CA not in trust store: not verified.
        let notes = acme_verify(&r, "hy2.example.com", false, 0).unwrap();
        assert!(
            !notes.join(" ").contains("acme verified"),
            "private-CA leaf verified: {notes:?}"
        );
        // Root installed in the system trust store: verified.
        let root_crt = std::fs::read_to_string(r.join("root.crt")).unwrap();
        write(&r, "etc/ssl/certs/ca-certificates.crt", &root_crt);
        let notes = acme_verify(&r, "hy2.example.com", false, 0).unwrap();
        assert!(
            notes.join(" ").contains("acme verified"),
            "trusted chain not verified: {notes:?}"
        );
        // Mismatched sibling key: not verified.
        let inter_key = std::fs::read_to_string(r.join("inter.key")).unwrap();
        write(&r, &format!("{dir}/hy2.example.com.key"), &inter_key);
        let notes = acme_verify(&r, "hy2.example.com", false, 0).unwrap();
        assert!(
            !notes.join(" ").contains("acme verified"),
            "mismatched key verified: {notes:?}"
        );
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b26_restart_failure_restores_files() {
        let r = tmp("restart-restore");
        write(&r, "etc/ddr/a.txt", "old-a\n");
        let snap = snapshot_files(&r, &["etc/ddr/a.txt", "etc/ddr/b.txt"]).unwrap();
        wwrite(
            &r,
            &[
                ("etc/ddr/a.txt".into(), b"new-a\n".to_vec(), 0o600),
                ("etc/ddr/b.txt".into(), b"new-b\n".to_vec(), 0o600),
            ],
        )
        .unwrap();
        let mut exec = apply::RecordExecutor::new().fail_on("systemctl restart sing-box", "boom");
        let mut notes = Vec::new();
        let err = restart_or_restore(
            &r,
            true,
            &mut exec,
            schema::Init::Systemd,
            &["xray", "sing-box"],
            &snap,
            &mut notes,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("PARTIAL(rc5)"), "{err}");
        assert_eq!(
            std::fs::read_to_string(r.join("etc/ddr/a.txt")).unwrap(),
            "old-a\n"
        );
        assert!(!r.join("etc/ddr/b.txt").exists(), "new file not removed");
        let log = apply::Executor::log(&exec).join(";");
        assert_eq!(
            log.matches("systemctl restart xray").count(),
            2,
            "xray not restarted back: {log}"
        );
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b27_argo_temp_rollback_restores_and_disables() {
        let r = tmp("argo-rollback");
        write(&r, "etc/sing-box/config.json", "{\"old\":true}\n");
        write(&r, "etc/ddr/subscribe/uri-list.txt", "old-link\n");
        let snap = snapshot_files(
            &r,
            &[
                "etc/sing-box/config.json",
                core::subscription::TXT_REL,
                core::subscription::B64_REL,
                "etc/systemd/system/argo-vmess.service",
                "etc/systemd/system/argo-vless.service",
            ],
        )
        .unwrap();
        // Simulate the boot writes.
        wwrite(
            &r,
            &[
                (
                    "etc/sing-box/config.json".into(),
                    b"{\"boot\":true}\n".to_vec(),
                    0o600,
                ),
                (
                    "etc/systemd/system/argo-vmess.service".into(),
                    b"# Managed by A-Box\n".to_vec(),
                    0o600,
                ),
                (
                    "etc/systemd/system/argo-vless.service".into(),
                    b"# Managed by A-Box\n".to_vec(),
                    0o600,
                ),
            ],
        )
        .unwrap();
        let mut exec = apply::RecordExecutor::new();
        let mut notes = Vec::new();
        argo_temp_rollback(
            &r,
            &mut exec,
            schema::Init::Systemd,
            true,
            &snap,
            false,
            true,
            &mut notes,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap(),
            "{\"old\":true}\n"
        );
        assert!(!r.join("etc/systemd/system/argo-vmess.service").exists());
        assert!(!r.join("etc/systemd/system/argo-vless.service").exists());
        let log = apply::Executor::log(&exec).join(";");
        assert!(log.contains("systemctl disable --now argo-vmess"), "{log}");
        assert!(log.contains("systemctl disable --now argo-vless"), "{log}");
        assert!(log.contains("systemctl restart sing-box"), "{log}");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b27_xhttp_off_corrupt_state_aborts_before_removal() {
        let r = tmp("xhttp-off");
        write(
            &r,
            "usr/local/etc/xray/config.json",
            "{\"inbounds\":[{\"tag\":\"xhttp-cdn\",\"protocol\":\"vless\",\"port\":2053}],\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\"}]}\n",
        );
        write(&r, "etc/ddr/xhttp-cdn/state.env", "garbage\n");
        let err = run(&r, "xhttp-cdn", &["off"]).unwrap_err().to_string();
        assert!(err.contains("corrupt"), "{err}");
        let cfg = std::fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(cfg.contains("xhttp-cdn"), "inbound removed on abort: {cfg}");
        // Valid state: off removes inbound and persists ENABLED=0.
        let cfg_state = argo_cdn::XhttpCdnConfig::new(
            "cdn.example.com",
            "123e4567-e89b-42d3-a456-426614174000",
        );
        write(
            &r,
            "etc/ddr/xhttp-cdn/state.env",
            &cfg_state.render_state().unwrap(),
        );
        run(&r, "xhttp-cdn", &["off"]).unwrap();
        let cfg = std::fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(!cfg.contains("xhttp-cdn"), "inbound kept: {cfg}");
        let state = std::fs::read_to_string(r.join("etc/ddr/xhttp-cdn/state.env")).unwrap();
        assert!(state.contains("ENABLED=0"), "{state}");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b27_warp_single_core_applies_to_present_core() {
        // Falsification guard: absent xray config reads as the
        // wcfg default object, so a sing-box-only deployment
        // applies warp rules instead of aborting.
        let r = tmp("warp-single");
        write(
            &r,
            "etc/sing-box/config.json",
            "{\"inbounds\":[],\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}],\"route\":{\"final\":\"direct\",\"rules\":[]}}\n",
        );
        let notes = run(
            &r,
            "warp",
            &["rule", "--match", "example.com", "--outbound", "direct"],
        )
        .unwrap();
        assert!(notes.join(" ").contains("sing-box only"), "{notes:?}");
        assert!(
            !r.join("usr/local/etc/xray/config.json").exists(),
            "ghost xray config created"
        );
        let sb = std::fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap();
        assert!(sb.contains("example.com"), "{sb}");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b28_probe_dns_explicit_bad_port_errors() {
        let r = tmp("probe-dns-port");
        for bad in ["70000", "0", "abc"] {
            let err = run(
                &r,
                "health",
                &["probe-dns", "--server", "127.0.0.1", "--port", bad],
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("bad port"), "{bad}: {err}");
        }
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b28_clash_invalid_env_port_and_unpinned_hy2() {
        let r = tmp("clash-ports");
        let psk = core::base64_encode(&[9u8; 32]);
        write(
            &r,
            "etc/ddr/.env",
            &format!("MODE=ALL\nSS_PASS={psk}\nSS_PORT=70000\nHY2_PASS=hy2pass\n"),
        );
        let err = run(&r, "ops", &["clash", "--server", "203.0.113.7"])
            .unwrap_err()
            .to_string();
        assert!(err.contains("SS_PORT"), "{err}");
        // Valid SS port; Hy2 has no domain and no cert pin:
        // node omitted with a note, SS node still exported.
        write(
            &r,
            "etc/ddr/.env",
            &format!("MODE=ALL\nSS_PASS={psk}\nSS_PORT=8443\nHY2_PASS=hy2pass\n"),
        );
        let notes = run(&r, "ops", &["clash", "--server", "203.0.113.7"]).unwrap();
        assert!(notes.join(" ").contains("hy2 node omitted"), "{notes:?}");
        let yaml = std::fs::read_to_string(r.join("etc/ddr/A-Box-clash.yaml")).unwrap();
        assert!(yaml.contains("type: ss"), "{yaml}");
        assert!(!yaml.contains("type: hysteria2"), "{yaml}");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b28_clash_tuic_invalid_listen_port_omitted() {
        let r = tmp("clash-tuic-port");
        let psk = core::base64_encode(&[9u8; 32]);
        write(
            &r,
            "etc/ddr/.env",
            &format!("MODE=SS\nSS_PASS={psk}\nSS_PORT=8443\n"),
        );
        // Readable TUIC pin so only the port decides.
        let crt = r.join("etc/sing-box/tuic.crt");
        let key = r.join("etc/sing-box/tuic.key");
        std::fs::create_dir_all(crt.parent().unwrap()).unwrap();
        cert::generate_self_signed_cert_atomically(&key, &crt, "www.microsoft.com", "").unwrap();
        for (port, want_tuic) in [("70000", false), ("0", false), ("8443", true)] {
            write(
                &r,
                "etc/sing-box/config.json",
                &format!(
                    "{{\"inbounds\":[{{\"type\":\"shadowsocks\",\"tag\":\"ss-in\"}},{{\"type\":\"tuic\",\"tag\":\"tuic-in\",\"listen_port\":{port},\"users\":[{{\"uuid\":\"123e4567-e89b-42d3-a456-426614174000\",\"password\":\"pw\"}}],\"tls\":{{\"certificate_path\":\"/etc/sing-box/tuic.crt\",\"server_name\":\"www.microsoft.com\"}}}}],\"outbounds\":[]}}\n"
                ),
            );
            let notes = run(&r, "ops", &["clash", "--server", "203.0.113.7"]).unwrap();
            let yaml = std::fs::read_to_string(r.join("etc/ddr/A-Box-clash.yaml")).unwrap();
            assert_eq!(
                yaml.contains("type: tuic"),
                want_tuic,
                "port={port}: {yaml}"
            );
            if !want_tuic {
                assert!(
                    notes.join(" ").contains("tuic node omitted"),
                    "port={port}: {notes:?}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod ds_b32_b35_tests {
    use super::*;

    fn root(tag: &str) -> PathBuf {
        let r = std::env::temp_dir().join(format!("ds-b32b35-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        std::fs::create_dir_all(&r).unwrap();
        r
    }

    // b32-1: export variants must not bypass .env redaction.
    #[test]
    fn b32_env_secret_key_export_variants() {
        for line in [
            "UUID=abc",
            "export UUID=abc",
            "export  UUID=abc",
            "export\tUUID=abc",
            "EXPORT UUID=abc",
            "Export\tSHORT_ID=abc",
            "  export   HY2_PASS=abc",
            "UUID_OLD=abc",
        ] {
            assert!(env_line_secret_key(line).1, "must redact: {line:?}");
        }
        for line in ["CORE=xray", "export MODE=ALL", "EXPORTED=1"] {
            assert!(!env_line_secret_key(line).1, "must show: {line:?}");
        }
        assert_eq!(env_line_secret_key("export\tUUID=abc").0, "UUID");
    }

    // b33-1: zram pair is all-or-nothing; a non-regular second
    // target aborts before the first file is touched.
    #[test]
    fn b33_write_zram_configs_pair_atomic() {
        let r = root("zram");
        std::fs::create_dir_all(r.join("etc/systemd")).unwrap();
        std::fs::create_dir_all(r.join("etc/ddr/zram.conf")).unwrap();
        assert!(write_zram_configs(&r, 512).is_err());
        assert!(
            !r.join("etc/systemd/zram-generator.conf").exists(),
            "first file must stay absent"
        );
        // Existing first file keeps its old content on abort.
        std::fs::write(r.join("etc/systemd/zram-generator.conf"), "old\n").unwrap();
        assert!(write_zram_configs(&r, 512).is_err());
        assert_eq!(
            std::fs::read_to_string(r.join("etc/systemd/zram-generator.conf")).unwrap(),
            "old\n"
        );
        // Clean pair writes both.
        std::fs::remove_dir_all(r.join("etc/ddr/zram.conf")).unwrap();
        write_zram_configs(&r, 512).unwrap();
        assert!(r.join("etc/systemd/zram-generator.conf").is_file());
        assert!(r.join("etc/ddr/zram.conf").is_file());
        let _ = std::fs::remove_dir_all(&r);
    }

    // b35-1: only NotFound means "no trust key".
    #[test]
    fn b35_seed_trust_key_only_notfound_is_absent() {
        let r = root("seed");
        let staging = r.join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        assert!(seed_trust_key(&r, &staging), "absent key: fresh chain");
        // etc as a regular file: metadata fails ENOTDIR, not
        // NotFound -- must abort, never mint a fresh chain.
        std::fs::write(r.join("etc"), "x").unwrap();
        assert!(!seed_trust_key(&r, &staging));
        std::fs::remove_file(r.join("etc")).unwrap();
        std::fs::create_dir_all(r.join("etc/ddr")).unwrap();
        std::fs::write(r.join(apply::BACKUP_KEY_REL), "key-bytes").unwrap();
        assert!(seed_trust_key(&r, &staging));
        assert_eq!(
            std::fs::read_to_string(staging.join(apply::BACKUP_KEY_REL)).unwrap(),
            "key-bytes"
        );
        let _ = std::fs::remove_dir_all(&r);
    }

    // b35-3: managed_units distinguishes absent from unreadable.
    #[test]
    fn b35_managed_units_absent_vs_error() {
        let r = root("units");
        assert!(managed_units(&r).unwrap().is_empty());
        std::fs::create_dir_all(r.join("etc/systemd")).unwrap();
        std::fs::write(r.join("etc/systemd/system"), "not a dir").unwrap();
        assert!(managed_units(&r).is_err(), "ENOTDIR must propagate");
        std::fs::remove_file(r.join("etc/systemd/system")).unwrap();
        std::fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
        std::fs::write(
            r.join("etc/systemd/system/xray.service"),
            "# Managed by A-Box\n[Unit]\n",
        )
        .unwrap();
        std::fs::write(r.join("etc/systemd/system/foreign.service"), "[Unit]\n").unwrap();
        let units = managed_units(&r).unwrap();
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].0, "xray");
        let _ = std::fs::remove_dir_all(&r);
    }

    // b33-3: staging cleanup failure surfaces; absent is fine.
    #[test]
    fn b33_remove_staging_checked() {
        let r = root("staging");
        assert!(remove_staging_checked(&r.join("nope")).is_ok());
        let f = r.join("afile");
        std::fs::write(&f, "x").unwrap();
        assert!(
            remove_staging_checked(&f).is_err(),
            "file is not a dir tree"
        );
        let d = r.join("tree");
        std::fs::create_dir_all(d.join("sub")).unwrap();
        assert!(remove_staging_checked(&d).is_ok());
        assert!(!d.exists());
        let _ = std::fs::remove_dir_all(&r);
    }
}
