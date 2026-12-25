# Manifest deploy modes

`deploy.core` / `deploy.mode` pairs accepted by manifest deploy
(`src/manifest.rs`, aligned with the `.env` topology table in
`src/envfile.rs` for the cores deploy supports):

| core | modes |
| --- | --- |
| xray | VISION, XHTTP, SS, ALL, VLESS_SS |
| singbox | VISION, SS, VLESS_SS, HY2, ALL |
| hysteria | HY2 |
| shadowsocks | SS |

## SOCKS is legacy, not a manifest mode (N-62)

`MODE=SOCKS` in an old `.env` is a legacy sole-inbound shape. It
stays readable so existing state loads and reports, but it is
read-only legacy: deploy has no SOCKS sole-inbound and manifest
deploy rejects `deploy.mode: "SOCKS"` with an explanation naming
the legacy shape.

This does not affect the SOCKS5 add-on inbound (menu entry /
`socks5` command, `SOCKS_PORT`/`SOCKS_USER`/`SOCKS_PASS`/
`SOCKS_PROTO` in `.env`), which merges a SOCKS5/Mixed inbound
into a running xray or sing-box core and remains fully supported.

## Deploy keys and secrets

Known `deploy.*` keys are the `DEPLOY_KNOWN` list in
`src/manifest.rs`; anything else is reported as unknown
(tolerated, not applied). In particular `deploy.server`,
`deploy.acme_type` and `deploy.acme_provider` are consumed by
apply (`LINK_IP` / `HY2_ACME_*`), while `deploy.ss_whitelist`
is **not** a knob — nothing consumes it (the live setting is
`.env` `SS_WHITELIST_IP`), so it is reported unknown.

Secret-like keys are rejected at any depth, including
`hy2_obfs`, `short_id` and `acme_token`; secrets belong in the
file named by top-level `secrets_file`, never in the manifest.
