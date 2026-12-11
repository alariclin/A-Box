# ABOX-MODULE-BEGIN 05-firewall firewall backends, ports, remote script install
#   Source: install.sh lines 20004-24968 @ baseline 800a419bab03e7448533eb99072b3f07c8abba18
#   NOTE: this header is stripped by build.sh; it is NOT part of install.sh.
# ABOX-MODULE-END
# M3-B2 (P0-11): classify a snapshot file by its header. A grep ERROR
# (rc 2: unreadable file, I/O error) is not "no header": treating it
# as no-header deletes a live old snapshot or removes persistence.
# Returns 0 = has a "*table" header, 1 = no header, 2 = unreadable.
_snapshot_has_header() {
    local _f="$1" _rc _d
    # r2-24: a missing file has no header (rc 1), not an I/O error:
    # grep returns 2 for a nonexistent file too, which the R19b-M1
    # guard would mistake for a live persisted snapshot.
    # GPT review (r224): -e alone conflates genuine absence with
    # unstatable paths — a dangling symlink / loop, or an untraversable
    # or non-directory parent, is unknown (rc 2), not "no header".
    if [[ ! -e "$_f" ]]; then
        [[ -L "$_f" ]] && return 2
        if [[ "$_f" == */* ]]; then _d="${_f%/*}"; [[ -n "$_d" ]] || _d='/'; else _d='.'; fi
        [[ -d "$_d" && -x "$_d" ]] || return 2
        return 1
    fi
    grep -q '^\*' "$_f" 2>/dev/null; _rc=$?
    (( _rc <= 1 )) || return 2
    return "$_rc"
}

# R2-26 (revised FW-05/FW-06, 20261203): a raw *-save dump is complete
# when every table section is COMMIT-terminated AND the dump holds every
# table the previous snapshot had. An empty dump (no table at all) is
# complete too: it means "no rules" (an IPv4-only host's ip6tables-save
# legitimately returns rc 0 with zero tables) -- the old gate rejected
# it and the valid v4 snapshot was never published. A dump truncated at
# a table boundary still has >=1 COMMIT, so the table-set comparison
# against the old snapshot ($2, the file being replaced) is what
# catches it. With no old snapshot, only well-formedness is checked.
_iptables_save_complete() {
    local _f="$1" _old="${2:-}" _tables='' _old_tables='' _t
    _tables=$(awk '
        /^#/ || /^[[:space:]]*$/ { next }
        /^\*/ { if (pending) exit 1; pending=1; tbl=$0; sub(/^\*/, "", tbl); sub(/[[:space:]]+$/, "", tbl); tables = tables " " tbl; next }
        /^COMMIT[[:space:]]*$/ { pending=0; committed=1; next }
        { nonempty=1 }
        END {
            if (pending) exit 1
            if (nonempty && !committed) exit 1
            print tables
        }' "$_f") || return 1
    if [[ -n "$_old" && -f "$_old" ]]; then
        _old_tables=$(awk '/^\*/ { sub(/^\*/, ""); sub(/[[:space:]]+$/, ""); print }' "$_old" | sort -u)
    fi
    # An empty dump (zero tables) is "no rules" -- but only when the old
    # snapshot is also empty. A populated old snapshot plus an empty new
    # dump means the new dump lost tables (truncation before the first
    # table), not "no rules": accepting it would publish the empty
    # extraction and delete the last good snapshot.
    # GPT-REV-05 (20261203): the zero-table shortcut used to run before
    # this comparison, so a truncated IPv4 dump was accepted even when
    # the old snapshot was populated. (The legitimate empty-IPv6 case
    # has an empty/absent old snapshot, so it still returns 0.)
    if [[ -z "${_tables//[[:space:]]/}" ]]; then
        [[ -z "${_old_tables//[[:space:]]/}" ]] && return 0 || return 1
    fi
    for _t in $_old_tables; do
        [[ " $_tables " == *" $_t "* ]] || return 1
    done
    return 0
}

save_firewall_rules() {
    local tmp4 tmp6 backend target target4="$ABOX_DIR/iptables.v4" target6="$ABOX_DIR/iptables.v6"
    local backup4='' backup6='' restore_failed=0 _hrc=0 _h4=0 _h6=0
    backend=$(firewall_backend) || return 1
    case "$backend" in
        nftables-unsupported)
            msg "${RED}$(tr_msg sfr_nft_unsupported)${NC}"
            return 1
            ;;
        ufw|firewalld)
            remove_abox_firewall_persistence || return 1
            return 0
            ;;
        iptables)
            ;;
        *)
            # R2-29: the probe's contract is only ufw / firewalld /
            # nftables-unsupported / iptables. An empty or unknown
            # successful output is not a native backend: falling
            # through would run the native save and publish snapshots
            # from an unclassified probe. Reject it, leaving the old
            # persistence untouched.
            msg "${RED}A-Box firewall save: unsupported firewall backend: ${backend:-<empty>}${NC}" >&2
            return 1
            ;;
    esac
    command -v iptables-save >/dev/null 2>&1 || return 1
    install -d -m 711 "$ABOX_DIR" || return 1

    # Refuse unsafe existing persistence files, then snapshot them before the
    # two-file replacement so a later failure cannot leave a mixed v4/v6 state.
    for target in "$target4" "$target6"; do
        if [[ -L "$target" ]]; then return 1; fi
        if [[ -e "$target" ]]; then
            [[ -f "$target" ]] || return 1
            [[ "$(stat -c %h "$target" 2>/dev/null || echo 0)" == 1 ]] || return 1
        fi
    done
    if [[ -f "$target4" ]]; then
        backup4=$(mktemp "$ABOX_DIR/.iptables.v4.rollback.XXXXXX") || return 1
        rm -f -- "$backup4"
        cp -a -- "$target4" "$backup4" || { rm -f -- "$backup4"; return 1; }
    fi
    if [[ -f "$target6" ]]; then
        backup6=$(mktemp "$ABOX_DIR/.iptables.v6.rollback.XXXXXX") || { rm -f -- "$backup4"; return 1; }
        rm -f -- "$backup6"
        cp -a -- "$target6" "$backup6" || { rm -f -- "$backup4" "$backup6"; return 1; }
    fi

    tmp4=$(mktemp "$ABOX_DIR/.iptables.v4.XXXXXX") || { rm -f -- "$backup4" "$backup6"; return 1; }
    tmp6=$(mktemp "$ABOX_DIR/.iptables.v6.XXXXXX") || { rm -f -- "$tmp4" "$backup4" "$backup6"; return 1; }
    iptables-save > "${tmp4}.all" 2>/dev/null || { rm -f "$tmp4" "$tmp6" "${tmp4}.all" "$backup4" "$backup6"; return 1; }
    # R2-26: a zero exit code does not prove the dump is complete: a
    # truncated save (header only, no COMMIT) extracts to an empty
    # snapshot, which the publish phase below would mistake for "no
    # rules" and use to delete the previously good snapshot. Reject an
    # incomplete raw dump here, before any publish, keeping the old pair.
    # FW-06: pass the old snapshot so a table-boundary truncation (a
    # prefix that still has >=1 COMMIT) is caught by the table-set
    # comparison instead of passing.
    _iptables_save_complete "${tmp4}.all" "$target4" || { rm -f "$tmp4" "$tmp6" "${tmp4}.all" "$backup4" "$backup6"; return 1; }
    extract_abox_iptables_rules "${tmp4}.all" all 1 > "$tmp4" || { rm -f "$tmp4" "$tmp6" "${tmp4}.all" "$backup4" "$backup6"; return 1; }
    rm -f "${tmp4}.all"
    if command -v ip6tables-save >/dev/null 2>&1; then
        if ip6tables-save > "${tmp6}.all" 2>/dev/null; then
            # R2-26: same completeness check as the v4 dump above.
            # FW-05: an empty v6 dump (zero tables) is valid -- it means
            # "no v6 rules", not a truncation. FW-06: pass the old v6
            # snapshot for the table-set comparison.
            _iptables_save_complete "${tmp6}.all" "$target6" || { rm -f "$tmp4" "$tmp6" "${tmp6}.all" "$backup4" "$backup6"; return 1; }
            extract_abox_iptables_rules "${tmp6}.all" all 1 > "$tmp6" || { rm -f "$tmp4" "$tmp6" "${tmp6}.all" "$backup4" "$backup6"; return 1; }
            rm -f "${tmp6}.all"
        elif ! host_has_usable_ipv6; then
            # A present userspace binary does not prove that the kernel IPv6
            # firewall backend is enabled. Ignore only a failed v6 query when
            # no global IPv6 address/default route is available.
            # R19b-M1: "no usable address" is not "no IPv6 firewall
            # state": rules can persist in the kernel while the address
            # is temporarily unavailable, and the save itself can fail
            # transiently (e.g. xtables lock contention). If an
            # existing IPv6 snapshot holds rules, a failed save must
            # fail the whole save and keep the old file, not silently
            # downgrade it to an empty snapshot and delete it below.
            _snapshot_has_header "$target6"; _hrc=$?
            if (( _hrc == 0 || _hrc == 2 )); then
                rm -f "$tmp4" "$tmp6" "${tmp6}.all" "$backup4" "$backup6"
                return 1
            fi
            rm -f "${tmp6}.all"
            : > "$tmp6"
        else
            rm -f "$tmp4" "$tmp6" "${tmp6}.all" "$backup4" "$backup6"
            return 1
        fi
    else
        if host_has_usable_ipv6; then
            rm -f -- "$tmp4" "$tmp6" "$backup4" "$backup6"
            return 1
        fi
        # R19b-M1: same guard as the failed-save branch above: a
        # missing ip6tables-save binary does not prove the persisted
        # IPv6 snapshot is worthless.
        _snapshot_has_header "$target6"; _hrc=$?
        if (( _hrc == 0 || _hrc == 2 )); then
            rm -f -- "$tmp4" "$tmp6" "$backup4" "$backup6"
            return 1
        fi
        : > "$tmp6"
    fi
    chmod 600 "$tmp4" "$tmp6" || { rm -f "$tmp4" "$tmp6" "$backup4" "$backup6"; return 1; }
    # M-30(2): mktemp inherits the caller's egid, so under
    # `sudo -g <non-root>` the published files would be 0:<non-root>
    # and firewall_state_file_safe (0:0) would refuse them later.
    chown root:root "$tmp4" "$tmp6" || { rm -f "$tmp4" "$tmp6" "$backup4" "$backup6"; return 1; }
    _snapshot_has_header "$tmp4"; _h4=$?
    _snapshot_has_header "$tmp6"; _h6=$?
    # GPT review (r224-C): a tmp snapshot that vanishes mid-save is an
    # error, not "no rules" — mktemp just created it, so force rc 2 and
    # let the existing refuse paths below preserve the old pair.
    [[ -e "$tmp4" ]] || _h4=2
    [[ -e "$tmp6" ]] || _h6=2
    if (( _h4 == 2 || _h6 == 2 )); then
        rm -f "$tmp4" "$tmp6" "$backup4" "$backup6"
        return 1
    fi
    if (( _h4 == 1 && _h6 == 1 )); then
        rm -f "$tmp4" "$tmp6" "$backup4" "$backup6"
        remove_abox_firewall_persistence || return 1
        return 0
    fi

    _snapshot_has_header "$tmp4"; _h4=$?
    [[ -e "$tmp4" ]] || _h4=2
    if (( _h4 == 2 )); then
        rm -f -- "$tmp4" "$tmp6" "$backup4" "$backup6"
        return 1
    fi
    if (( _h4 == 0 )); then
        if ! mv -f -- "$tmp4" "$target4"; then
            rm -f -- "$tmp4" "$tmp6" "$backup4" "$backup6"
            return 1
        fi
    else
        rm -f -- "$target4" || { rm -f -- "$tmp4" "$tmp6" "$backup4" "$backup6"; return 1; }
        rm -f -- "$tmp4"
    fi
    _snapshot_has_header "$tmp6"; _h6=$?
    [[ -e "$tmp6" ]] || _h6=2
    if (( _h6 == 2 )); then
        if [[ -n "$backup4" ]]; then cp -a -- "$backup4" "$target4" || restore_failed=1; else rm -f -- "$target4" || restore_failed=1; fi
        rm -f -- "$tmp6"
        if (( restore_failed == 0 )); then rm -f -- "$backup4" "$backup6"; else printf '%s\n' "A-Box firewall restore FAILED; pre-change backup(s) preserved: ${backup4:-none} ${backup6:-none} (restore iptables.v4/v6 from them manually)" >&2; fi
        (( restore_failed == 0 )) || return 1
        return 1
    fi
    if (( _h6 == 0 )); then
        if ! mv -f -- "$tmp6" "$target6"; then
            if [[ -n "$backup4" ]]; then cp -a -- "$backup4" "$target4" || restore_failed=1; else rm -f -- "$target4" || restore_failed=1; fi
            rm -f -- "$tmp6"
            if (( restore_failed == 0 )); then rm -f -- "$backup4" "$backup6"; else printf '%s\n' "A-Box firewall restore FAILED; pre-change backup(s) preserved: ${backup4:-none} ${backup6:-none} (restore iptables.v4/v6 from them manually)" >&2; fi
            (( restore_failed == 0 )) || return 1
            return 1
        fi
    else
        if ! rm -f -- "$target6"; then
            if [[ -n "$backup4" ]]; then cp -a -- "$backup4" "$target4" || restore_failed=1; else rm -f -- "$target4" || restore_failed=1; fi
            rm -f -- "$tmp6"
            if (( restore_failed == 0 )); then rm -f -- "$backup4" "$backup6"; else echo "A-Box firewall save FAILED; pre-change backup(s) preserved: ${backup4:-none} ${backup6:-none} (restore iptables.v4/v6 from them manually)" >&2; fi
            return 1
        fi
        rm -f -- "$tmp6"
    fi
    if ! install_abox_firewall_persistence_service; then
        if [[ -n "$backup4" ]]; then cp -a -- "$backup4" "$target4" || restore_failed=1; else rm -f -- "$target4" || restore_failed=1; fi
        if [[ -n "$backup6" ]]; then cp -a -- "$backup6" "$target6" || restore_failed=1; else rm -f -- "$target6" || restore_failed=1; fi
        if (( restore_failed == 0 )); then rm -f -- "$backup4" "$backup6"; else printf '%s\n' "A-Box firewall restore FAILED; pre-change backup(s) preserved: ${backup4:-none} ${backup6:-none} (restore iptables.v4/v6 from them manually)" >&2; fi
        (( restore_failed == 0 )) || return 1
        return 1
    fi
    rm -f -- "$backup4" "$backup6"
    return 0
}

ufw_is_active() {
    command -v ufw >/dev/null 2>&1 || return 1
    local out _rc _first
    out=$(LC_ALL=C ufw status 2>/dev/null); _rc=$?
    # M3-B2 (P1-6a/b): a failed query is UNKNOWN (rc 2), never "active"
    # from its stdout and never "inactive" from an indeterminate text:
    # rc 1 must mean "definitely inactive", so firewall_backend falls
    # through to another backend only on a proven inactive UFW.
    (( _rc == 0 )) || return 2
    _first=$(printf '%s\n' "$out" | head -n 1)
    if [[ "$_first" =~ ^Status:[[:space:]]*active ]]; then return 0; fi
    if [[ "$_first" =~ ^Status:[[:space:]]*inactive ]]; then return 1; fi
    return 2
}

nftables_native_rules_present() {
    command -v nft >/dev/null 2>&1 || return 1
    local ruleset rc
    # q04-N2 (20261201): ask for numeric priorities first so the
    # classifier sees integers, not aliases (filter/dstnat/...);
    # fall back to the plain form on old nft binaries that do not
    # know --numeric-priority (-y, nft(8)). The classifier also
    # accepts aliases (see norm_priority), so either form classifies.
    ruleset=$(nft -nn --numeric-priority list ruleset 2>/dev/null || nft -nn list ruleset 2>/dev/null); rc=$?
    (( rc == 0 )) || return 2
    # SYD-B E1a: a fail2ban-only ruleset is not native-nftables
    # evidence. Drop fail2ban-namespace tables (name f2b, f2b-...,
    # f2b_... whose chains are all f2b-named) before classifying,
    # so the backend falls through to iptables instead of routing
    # the backup into the nftables-unsupported dead end.
    # G (2026-11-27, W2-FAIL-1 re-verify): same for hysteria's own
    # port-hop tables. The deploy starts hop-mode hysteria first
    # (it creates table ip/ip6 hysteria_<hex> with prerouting/output
    # redirect chains), and setup_active_defense then asks
    # firewall_backend: without this exclusion the classifier saw
    # our own hysteria tables as native nftables and refused with
    # nftables-unsupported, rolling the deploy back -- a self-made
    # deadlock. Drop a table only when ALL THREE hold: (a) the name
    # matches the hysteria-generated pattern ^hysteria_[0-9a-fA-F]+$
    # (same pattern as the F-leg hop checker in src/06), and
    # (b) every chain in it is one of hysteria's own
    # (prerouting/output -- the exact shape in the 2026-11-27
    # InstaBox real ruleset, ip/ip6 and inet alike), and (c) no chain
    # in it carries a base-chain header with a FOREIGN hook -- one
    # outside hysteria's own {prerouting, output}. Hysteria's own
    # chains DO carry base headers (type nat hook prerouting/output),
    # so "has a base chain" alone proves nothing.
    # M3-B2 (P0-10a): a chain merely NAMED output that is really an
    # input-hook base chain is genuine native evidence, not a hysteria
    # redirect; the old name-only check dropped exactly such a table.
    # A table that
    # merely squats the name but carries any other chain (e.g. an
    # input base chain with real rules) is kept, so a genuine
    # native ruleset can never be masked by this exclusion; the
    # stage-2 classifier below still sees it. f2b logic untouched.
    ruleset=$(printf '%s\n' "$ruleset" | awk '
        function flush() {
            if (buf != "" && !((f2b_table && f2b_only) || (hy_table && hy_only && !hy_has_foreign_hook && !hy_has_foreign_type))) printf "%s", buf
            buf=""; f2b_table=0; f2b_only=1; hy_table=0; hy_only=1; hy_has_foreign_hook=0; hy_has_foreign_type=0
        }
        /^[ \t\r]*table[ \t\r]+/ {
            flush()
            nm=$3; gsub(/[{}]/, "", nm)
            f2b_table = (nm == "f2b" || nm ~ /^f2b[-_]/)
            f2b_only = 1
            hy_table = (nm ~ /^hysteria_[0-9a-fA-F]+$/)
            hy_only = 1; hy_has_foreign_hook = 0; hy_has_foreign_type = 0
            buf = buf $0 "\n"
            in_table = 1
            next
        }
        in_table && /^[ \t\r]*chain[ \t\r]+/ {
            cn=$2; gsub(/\{/, "", cn)
            if (!(cn == "f2b" || cn ~ /^f2b[-_]/)) f2b_only = 0
            if (!(cn == "prerouting" || cn == "output")) hy_only = 0
            if ($0 ~ /type[ \t\r]+[A-Za-z]+[ \t\r]+hook[ \t\r]+[A-Za-z]+/ && $0 !~ /hook[ \t\r]+(prerouting|output)([ \t\r;}]|$)/) hy_has_foreign_hook = 1
            # FW-03 (20261203): hysteria only builds nat redirect
            # chains. A chain that carries a base-chain header with a
            # type other than nat (e.g. `type filter hook output` with
            # a drop policy) is a real filter chain, not a hysteria
            # redirect: it must keep the table. The header may sit on
            # the chain line (single-line declaration, handled here)
            # or on a following line (handled by the generic rule
            # below); both set hy_has_foreign_type.
            if ($0 ~ /type[ \t\r]+[A-Za-z]+[ \t\r]+hook[ \t\r]+[A-Za-z]+/ && $0 !~ /type[ \t\r]+nat[ \t\r]+hook[ \t\r]+[A-Za-z]+/) hy_has_foreign_type = 1
            buf = buf $0 "\n"
            next
        }
        in_table && /^}/ {
            buf = buf $0 "\n"
            flush()
            in_table = 0
            next
        }
        { if ($0 ~ /type[ \t\r]+[A-Za-z]+[ \t\r]+hook[ \t\r]+[A-Za-z]+/ && $0 !~ /hook[ \t\r]+(prerouting|output)([ \t\r;}]|$)/) hy_has_foreign_hook = 1; if ($0 ~ /type[ \t\r]+[A-Za-z]+[ \t\r]+hook[ \t\r]+[A-Za-z]+/ && $0 !~ /type[ \t\r]+nat[ \t\r]+hook[ \t\r]+[A-Za-z]+/) hy_has_foreign_type = 1; if (in_table) buf = buf $0 "\n"; else print }
        END { flush() }
    ') || return 2
    printf '%s\n' "$ruleset" | awk '
        # U24/U25 (2026-10-24): a chain name alone never proves native
        # nftables. Only a BASE chain (its declaration block carries a
        # "type ... hook ..." header) counts, and only when it cannot
        # come from iptables-nft: a custom-named base chain anywhere, or
        # a lowercase standard-named base chain outside the standard
        # compat tables (ip/ip6 filter/nat/mangle/raw/security).
        # iptables-nft base chains are UPPERCASE (INPUT/FORWARD/OUTPUT/
        # PREROUTING/POSTROUTING); a lowercase user chain (no type/hook)
        # inside a compat table is not native evidence either.
        function is_std(c, lc) {
            lc = tolower(c)
            return (lc == "input" || lc == "forward" || lc == "output" || lc == "prerouting" || lc == "postrouting")
        }
        function is_lower_std(c) {
            return (c == "input" || c == "forward" || c == "output" || c == "prerouting" || c == "postrouting")
        }
        function is_compat_table(f, n) {
            return ((f == "ip" || f == "ip6") && (n == "filter" || n == "nat" || n == "mangle" || n == "raw" || n == "security"))
        }
        function parse_hook_type(line,    a, n, i) {
            pend_hook = ""; pend_type = ""; pend_priority = ""
            n = split(line, a, /[ \t\r;]+/)
            for (i = 1; i <= n; i++) {
                if (a[i] == "type" && i + 1 <= n) pend_type = tolower(a[i+1])
                if (a[i] == "hook" && i + 1 <= n) pend_hook = tolower(a[i+1])
                if (a[i] == "priority" && i + 1 <= n) {
                    pend_priority = a[i+1]
                    # q04-N2 (20261201): nft prints a priority near a
                    # standard value as a relative expression, e.g.
                    # "mangle - 5" (-155). Blank it: it is not the
                    # alias value and must not match the standard.
                    if (i + 2 <= n && (a[i+2] == "-" || a[i+2] == "+")) pend_priority = ""
                }
            }
        }
        function expected_type(tbl, chn) {
            # R-N10: iptables-nft never uses type == table name for
            # mangle/raw/security. Per the Debian Handbook
            # iptables-restore-translate output and the nftables
            # guide, iptables-nft mangle chains are type filter
            # (PREROUTING/INPUT/FORWARD/POSTROUTING) except OUTPUT,
            # which is type route; raw and security chains are type
            # filter; only the nat table uses type nat. Mapping by
            # (table, chain) instead of deriving the type from the
            # table name.
            if (tbl == "nat") return "nat"
            if (tbl == "mangle" && tolower(chn) == "output") return "route"
            return "filter"
        }
        # r03-N2 (20261201): the iptables-nft standard priority for a
        # (table, hook) pair (wiki.nftables.org, Configuring chains):
        # raw -300, mangle -150, nat dst -100 / src 100, filter 0,
        # security 150 (live; see MERGE CORRECTION below).
        # r03-N2 (20261201): standard iptables-nft base-chain priority
        # per (table, hook). MERGE CORRECTION (2026-12-02, S1 live
        # iptables-nft 1.8.10 + iptables-restore-translate): the arb59
        # verdict mapping was inverted for nat INPUT/OUTPUT and wrong
        # for security. Live `nft list ruleset` after adding ACCEPT
        # rules via iptables-nft shows nat INPUT at srcnat (100) and
        # nat OUTPUT at dstnat (-100) -- the kernel iptable_nat hook
        # registration (LOCAL_IN at NF_IP_PRI_NAT_SRC, LOCAL_OUT at
        # NF_IP_PRI_NAT_DST), confirmed by the translator too -- and
        # security chains at priority 150 (the translator value 0 and
        # the wiki-derived value 50 are both wrong for what
        # iptables-nft emits). Using the verdict values would
        # misclassify a real pure iptables-nft ruleset as native
        # nftables and re-break R-N10 (fx-rf-rn10.sh FAILs on the
        # uncorrected merge).
        function std_priority(tbl, hk) {
            if (tbl == "raw") return -300
            if (tbl == "mangle") return -150
            if (tbl == "filter") return 0
            if (tbl == "security") return 150
            if (tbl == "nat") {
                if (hk == "prerouting" || hk == "output") return -100
                if (hk == "postrouting" || hk == "input") return 100
            }
            return ""
        }
        function norm_priority(p) {
            # q04-N2 (20261201): normalize a printed priority to its
            # numeric value. A plain integer passes through; a
            # standard nftables alias maps to its nftables value
            # (nft(8) standard priority table; wiki.nftables.org
            # "Configuring chains"): raw -300, mangle -150, dstnat
            # -100, filter 0, security 50, srcnat 100. NOTE: these
            # are the nftables alias values, NOT the iptables-nft
            # ones -- security is 50 as an alias, but iptables-nft
            # emits security at 150 (MERGE CORRECTION above), so an
            # alias "security" correctly does NOT match
            # std_priority("security") == 150. Returns "?" when the
            # printed priority cannot be normalized ("", an unknown
            # name, a relative expression blanked by
            # parse_hook_type). "?" (not "") is the sentinel because
            # awk may compare 0 == "" as true, which would
            # misclassify the filter alias (0) as unknown.
            if (p ~ /^-?[0-9]+$/) return p + 0
            if (tolower(p) == "raw") return -300
            if (tolower(p) == "mangle") return -150
            if (tolower(p) == "dstnat") return -100
            if (tolower(p) == "filter") return 0
            if (tolower(p) == "security") return 50
            if (tolower(p) == "srcnat") return 100
            return "?"
        }
        function std_chains(tbl, chn) {
            # q04-N1 (20261201): the base chains iptables-nft
            # creates per table. raw has PREROUTING/OUTPUT only;
            # filter INPUT/FORWARD/OUTPUT; nat PREROUTING/INPUT/
            # OUTPUT/POSTROUTING (no FORWARD); mangle all five;
            # security INPUT/FORWARD/OUTPUT.
            chn = tolower(chn)
            if (tbl == "raw") return (chn == "prerouting" || chn == "output")
            if (tbl == "filter") return (chn == "input" || chn == "forward" || chn == "output")
            if (tbl == "nat") return (chn == "prerouting" || chn == "input" || chn == "output" || chn == "postrouting")
            if (tbl == "mangle") return (chn == "prerouting" || chn == "input" || chn == "forward" || chn == "output" || chn == "postrouting")
            if (tbl == "security") return (chn == "input" || chn == "forward" || chn == "output")
            return 0
        }
        function eval_chain(    _std, _pri) {
            if (!is_std(pend_cname)) { native = 1; return }
            if (is_lower_std(pend_cname)) { native = 1; return }
            # FW-02 (20261203): iptables-nft base chains are ALL
            # UPPERCASE (INPUT/FORWARD/OUTPUT/...). A mixed-case
            # standard name such as `Input` with a matching hook/type/
            # priority is a native nftables chain, not an iptables-nft
            # one -- the compat-table path below must not downgrade it.
            if (pend_cname != toupper(pend_cname)) { native = 1; return }
            # G3-03 (arb-B): an UPPERCASE standard name inside a compat
            # table is iptables-nft evidence ONLY when its hook matches
            # the name (INPUT->input, FORWARD->forward, OUTPUT->output,
            # PREROUTING->prerouting, POSTROUTING->postrouting) and its
            # type matches the (table, chain) mapping in
            # expected_type(). A mismatched hook/type, or a header
            # that cannot be parsed, is native nftables evidence:
            # never downgrade it to "iptables-compatible".
            if (is_compat_table(pend_family, pend_name)) {
                if (pend_hook == "" || pend_hook != tolower(pend_cname)) { native = 1; return }
                if (pend_type == "" || pend_type != expected_type(pend_name, pend_cname)) { native = 1; return }
                # q04-N1 (20261201): a chain outside the set owned by
                # the table (e.g. raw INPUT -- iptables-nft raw has
                # only PREROUTING/OUTPUT) can never come from
                # iptables-nft, whatever its priority says.
                if (!std_chains(tolower(pend_name), pend_cname)) { native = 1; return }
                # r03-N2 (20261201): a same-name/hook/type chain is
                # iptables-nft evidence ONLY when its priority is the
                # standard one for the pair. A missing, unknown, or
                # different priority (or a pair with no standard,
                # e.g. nat FORWARD) is native nftables evidence.
                # q04-N2 (20261201): the printed priority may be a
                # standard alias (filter/dstnat/...); norm_priority
                # maps it to its numeric value before comparing, so
                # the corrected std_priority mapping is untouched.
                _std = std_priority(tolower(pend_name), pend_hook)
                _pri = norm_priority(pend_priority)
                if (_pri == "?" || _std == "" || _pri != _std) { native = 1; return }
            }
        }
        /^[ \t\r]*table[ \t\r]+/ {
            family=$2
            name=$3
            gsub(/[{}]/, "", name)
            if (family == "inet" || family == "bridge" || family == "netdev" || family == "arp")
                native=1
            else if ((family == "ip" || family == "ip6") &&
                     name !~ /^(filter|nat|mangle|raw|security)$/)
                native=1
            pend = 0
            next
        }
        /^[ \t\r]*chain[ \t\r]+/ {
            cname=$2
            gsub(/\{/, "", cname)
            pend = 1
            pend_cname = cname
            pend_family = family
            pend_name = name
            pend_hook = ""; pend_type = ""
            # Single-line declaration: base-chain header on the same line.
            if ($0 ~ /type[ \t\r]+[A-Za-z]+[ \t\r]+hook[ \t\r]+[A-Za-z]+/) {
                parse_hook_type($0)
                eval_chain()
                pend = 0
            }
            next
        }
        # G6: a comment line may sit between the chain line and its
        # base-chain header; skip it without judging its content.
        pend && /^[ \t\r]*comment/ { next }
        pend && /^[ \t\r]*type[ \t\r]+/ {
            if ($0 ~ /type[ \t\r]+[A-Za-z]+[ \t\r]+hook[ \t\r]+[A-Za-z]+/) {
                parse_hook_type($0)
                eval_chain()
            }
            pend = 0
            next
        }
        { pend = 0 }
        END { exit !native }
    '
}

firewall_backend() {
    local rc fw_state
    ufw_is_active; rc=$?
    if (( rc == 0 )); then printf 'ufw\n'; return 0; fi
    if (( rc == 2 )); then return 1; fi
    if command -v firewall-cmd >/dev/null 2>&1; then
        # firewall-cmd prints "not running" to stderr (rc 252) when
        # stopped; capture both streams or a stopped firewalld is
        # misread as an unknown backend (S2 real-machine find).
        fw_state=$(firewall-cmd --state 2>&1 || true)
        if [[ "$fw_state" == running ]]; then printf 'firewalld\n'; return 0; fi
        if [[ "$fw_state" != 'not running' ]]; then return 1; fi
    fi
    nftables_native_rules_present; rc=$?
    if (( rc == 0 )); then printf 'nftables-unsupported\n'; return 0; fi
    if (( rc == 2 )); then return 1; fi
    printf 'iptables\n'
}

native_firewall_record_valid() {
    local line="$1" backend spec proto scope zone extra normalized
    # M3-B2 (P1-13): a trailing '|' is a 5th empty field, not a 4-field
    # record: IFS read silently drops it, so the old check on $extra
    # could not see it. Reject any line ending in a pipe outright.
    [[ "$line" != *'|' ]] || return 1
    IFS='|' read -r backend spec proto scope zone extra <<< "$line"
    [[ -z "$extra" ]] || return 1
    normalized=$(normalize_port_spec "$spec") || return 1
    [[ "$normalized" == "$spec" ]] || return 1
    [[ "$proto" == tcp || "$proto" == udp ]] || return 1
    case "$backend:$scope" in
        ufw:rule) [[ -z "$zone" ]] || return 1 ;;
        firewalld:runtime|firewalld:permanent)
            if [[ -n "$zone" ]]; then
                [[ "$zone" =~ ^[A-Za-z0-9_.:@+-]+$ ]] || return 1
            fi
            ;;
        *) return 1 ;;
    esac
    return 0
}

firewall_state_file_safe() {
    local file="${1:-$ABOX_FW_STATE}" uid gid mode
    [[ -f "$file" && ! -L "$file" ]] || return 1
    uid=$(stat -c %u "$file" 2>/dev/null) || return 1
    gid=$(stat -c %g "$file" 2>/dev/null) || return 1
    mode=$(stat -c %a "$file" 2>/dev/null) || return 1
    [[ "$uid" == 0 && "$gid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 8#077) == 0 ))
}

validate_native_firewall_state_file() {
    local file="${1:-$ABOX_FW_STATE}" line
    firewall_state_file_safe "$file" || return 1
    declare -A seen=()
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -n "$line" ]] || continue
        native_firewall_record_valid "$line" || return 1
        [[ -z "${seen[$line]:-}" ]] || return 1
        seen[$line]=1
    done < "$file"
}

# M3-B2 (P1-14): $ABOX_FW_STATE is written by three functions
# (record_native_firewall_rule, forget_native_firewall_rule,
# remove_native_firewall_rules) via read-modify-write + rename. Two
# concurrent writers both read the old state and the later rename
# silently drops the earlier update. Serialize all three with an
# exclusive flock on a dedicated lock file; the lock is held for the
# whole read-modify-write, including the final rename. Callers take
# it right before first touching the state file and release it via a
# RETURN trap, so every exit path unlocks. The lock file itself is
# created root-only (umask 077 + noclobber) and never unlinked (a
# waiter may already have it open). Blocking wait (30s): a writer
# must queue, not fail, or a parallel operation would spuriously
# error while the other one is mid-rename. Lock state lives in the
# global ABOX_FW_STATE_LOCK_FD (no nesting: the three writers never
# call each other while holding it; remove_abox_* delegates to
# forget and takes no lock of its own).
_abox_fw_state_lock() {
    local lock_file lock_mode _tries=0
    command -v flock >/dev/null 2>&1 || return 1
    [[ -n "${ABOX_DIR:-}" ]] || return 1
    lock_file="$ABOX_DIR/.firewall-native.lock"
    while :; do
        if [[ -e "$lock_file" || -L "$lock_file" ]]; then
            [[ -f "$lock_file" && ! -L "$lock_file" ]] || return 1
            [[ "$(stat -c %u:%g "$lock_file" 2>/dev/null || true)" == 0:0 ]] || return 1
            lock_mode=$(stat -c %a "$lock_file" 2>/dev/null) || return 1
            if [[ "$lock_mode" =~ ^[0-7]{3,4}$ ]]; then
                (( (8#$lock_mode & 8#077) == 0 )) || return 1
            else
                return 1
            fi
            break
        fi
        if (umask 077; set -o noclobber; : > "$lock_file") 2>/dev/null; then
            # G3-06 (arb-B): pin the just-created file to root:root
            # 0600 before locking it. Creation inherits the caller's
            # effective gid (e.g. sudo -g <non-root-group>), so
            # without this the first call leaves a 0:<non-root> lock
            # that every later call rejects as untrusted. Only forced
            # as root; a non-root caller keeps the existing behaviour.
            # On failure: return 1 without deleting the file and
            # without locking.
            if [[ "$EUID" == 0 ]]; then
                chown 0:0 "$lock_file" 2>/dev/null || return 1
                chmod 600 "$lock_file" 2>/dev/null || return 1
                [[ "$(stat -c %u:%g "$lock_file" 2>/dev/null || true)" == 0:0 ]] || return 1
                lock_mode=$(stat -c %a "$lock_file" 2>/dev/null) || return 1
                if [[ "$lock_mode" =~ ^[0-7]{3,4}$ ]]; then
                    (( (8#$lock_mode & 8#077) == 0 )) || return 1
                else
                    return 1
                fi
            fi
            break
        fi
        _tries=$((_tries + 1))
        (( _tries < 3 )) || return 1
    done
    exec {ABOX_FW_STATE_LOCK_FD}>>"$lock_file" || return 1
    flock -w 30 "$ABOX_FW_STATE_LOCK_FD" || { eval "exec ${ABOX_FW_STATE_LOCK_FD}>&-"; unset ABOX_FW_STATE_LOCK_FD; return 1; }
    return 0
}
_abox_fw_state_unlock() {
    [[ -n "${ABOX_FW_STATE_LOCK_FD:-}" ]] || return 0
    [[ "${ABOX_FW_STATE_LOCK_FD:-}" =~ ^[0-9]+$ ]] || return 0
    eval "exec ${ABOX_FW_STATE_LOCK_FD}>&-"
    unset ABOX_FW_STATE_LOCK_FD
    return 0
}

record_native_firewall_rule() {
    local backend="$1" spec proto="$3" scope="${4:-}" record tmp zone='' zone_override="${5:-}"
    spec=$(normalize_port_spec "$2") || return 1
    [[ "$proto" == tcp || "$proto" == udp ]] || return 1
    case "$backend:$scope" in
        ufw:rule) ;;
        firewalld:runtime|firewalld:permanent)
            if [[ -n "$zone_override" ]]; then
                zone="$zone_override"
            else
                zone=$(firewalld_zone_for_abox) || return 1
            fi
            ;;
        *) return 1 ;;
    esac
    if [[ -n "$zone" ]]; then
        record="${backend}|${spec}|${proto}|${scope}|${zone}"
    else
        record="${backend}|${spec}|${proto}|${scope}"
    fi
    native_firewall_record_valid "$record" || return 1
    install -d -o root -g root -m 711 "$ABOX_DIR" || return 1
    # M3-B2 (P1-14): hold the state lock for the whole read-modify-write
    # below; the RETURN trap releases it on every exit path.
    _abox_fw_state_lock || return 1
    # C-2 (L10-fix pattern): save/restore the caller's RETURN trap, so
    # the unlock does not linger and refire on ancestor returns.
    local _fw_caller_trap=''
    _fw_caller_trap=$(trap -p RETURN 2>/dev/null || true)
    trap '_abox_fw_state_unlock; if [[ -n "${_fw_caller_trap:-}" ]]; then eval "$_fw_caller_trap"; else trap - RETURN; fi; true' RETURN
    if [[ -e "$ABOX_FW_STATE" || -L "$ABOX_FW_STATE" ]]; then
        validate_native_firewall_state_file "$ABOX_FW_STATE" || return 1
    fi
    tmp=$(mktemp "$ABOX_DIR/.firewall-native.XXXXXX") || return 1
    if [[ -f "$ABOX_FW_STATE" ]]; then
        cat "$ABOX_FW_STATE" > "$tmp" || { rm -f -- "$tmp"; return 1; }
    fi
    # D1: ensure tmp ends with a newline before appending, so a previous
    # no-trailing-newline state file cannot concatenate with the new record.
    if [[ -s "$tmp" ]] && [[ -n "$(tail -c 1 "$tmp" | tr -d '\n')" ]]; then
        printf '\n' >> "$tmp" || { rm -f -- "$tmp"; return 1; }
    fi
    grep -qxF "$record" "$tmp" 2>/dev/null || printf '%s\n' "$record" >> "$tmp" || { rm -f -- "$tmp"; return 1; }
    # R10C6-02: normalize ownership/mode BEFORE re-validating. Under
    # sudo -g <non-root-group> mktemp inherits the non-root egid, so
    # validating first rejects a file chown would have fixed. The
    # re-check still gates the mv below, so a corrupted append can
    # never become the formal state file.
    chown root:root "$tmp" || { rm -f -- "$tmp"; return 1; }
    chmod 600 "$tmp" || { rm -f -- "$tmp"; return 1; }
    validate_native_firewall_state_file "$tmp" || { rm -f -- "$tmp"; return 1; }
    mv -f -- "$tmp" "$ABOX_FW_STATE" || { rm -f -- "$tmp"; return 1; }
}

# R20a-L1: one shared UFW query + record parser for the three consumers
# below (rule numbers, owned-families completeness, missing-family
# foreign check). Emits one TSV record per rule line matching
# <spec>/<proto>: "number<TAB>is6<TAB>owned" (owned=1 when the trailing
# comment is exactly the A-Box ownership comment for this spec/proto).
# Returns 2 when the UFW state cannot be determined (bad spec/proto,
# missing ufw binary, failed query, or a first line other than
# `Status: active`): callers must never treat that as "absent".
_ufw_matching_rules() {
    local spec proto target expected_comment output line number body rest is6 owned _comment
    spec=$(normalize_port_spec "$1") || return 2
    [[ "$2" == tcp || "$2" == udp ]] || return 2
    proto="$2"
    target="${spec}/${proto}"
    expected_comment="# A-Box-${spec}-${proto}"
    command -v ufw >/dev/null 2>&1 || return 2
    output=$(LC_ALL=C ufw status numbered 2>/dev/null) || return 2
    # R3C6-06 / R20a-M1 (moved here from the three consumers): an
    # inactive UFW lists no rules, so an empty parse cannot prove
    # absence; and the liveness check must be on the same snapshot
    # that is parsed, not on a prior separate `ufw status` query.
    [[ "$(head -n 1 <<< "$output")" == 'Status: active' ]] || return 2
    while IFS= read -r line; do
        [[ "$line" =~ ^[[:space:]]*\[[[:space:]]*([0-9]+)\][[:space:]]+(.*)$ ]] || continue
        number="${BASH_REMATCH[1]}"
        body="${BASH_REMATCH[2]}"
        [[ "$body" == "$target"* ]] || continue
        rest="${body#"$target"}"
        is6=0
        [[ "$rest" == " (v6)"* ]] && is6=1
        rest="${rest# (v6)}"
        rest="${rest#"${rest%%[![:space:]]*}"}"
        case "$rest" in
            'ALLOW IN '*) rest="${rest#ALLOW IN }" ;;
            'LIMIT IN '*) rest="${rest#LIMIT IN }" ;;
            *) continue ;;
        esac
        rest="${rest#"${rest%%[![:space:]]*}"}"
        [[ "$rest" =~ ^Anywhere([[:space:]]+\(v6\))?([[:space:]]+#.*)?$ ]] || continue
        owned=0
        # M3-B2 (P0-2): ownership requires the comment to be EXACTLY the
        # A-Box comment. A foreign rule whose comment merely ends with
        # (or contains) it -- e.g. "# operations note # A-Box-443-tcp"
        # -- must not be adopted as owned and deleted.
        if [[ "$rest" == *'#'* ]]; then
            _comment="#${rest#*#}"
            [[ "$_comment" == "$expected_comment" ]] && owned=1
        fi
        printf '%s\t%s\t%s\n' "$number" "$is6" "$owned"
    done <<< "$output"
}

ufw_global_rule_numbers() {
    local owned_only="${3:-0}" records rc number is6 owned
    records=$(_ufw_matching_rules "$1" "$2"); rc=$?
    [[ "$rc" == 0 ]] || return "$rc"
    while IFS=$'\t' read -r number is6 owned || [[ -n "$number" ]]; do
        [[ -n "$number" ]] || continue
        [[ "$owned_only" == 1 && "$owned" != 1 ]] && continue
        printf '%s\n' "$number"
    done <<< "$records"
}

ufw_rule_state() {
    local numbers rc
    numbers=$(ufw_global_rule_numbers "$1" "$2" 0); rc=$?
    [[ "$rc" == 0 ]] || return "$rc"
    [[ -n "$numbers" ]]
}

ufw_rule_exists() { ufw_rule_state "$1" "$2"; }

# M-13(1): whether UFW itself manages IPv6 rules. This is UFW's own
# IPV6= switch in /etc/default/ufw, NOT the host's IPv6 preference
# or address state (has_ipv6): a host with .ip-pref=ipv4 or no
# global v6 address can still have UFW IPv6 rules enabled, and
# gating the v6 family check on has_ipv6 let a half-owned rule pass
# verification, then die on the second install/restore. UFW defaults
# to IPV6=yes, so a missing file, a missing key, or a commented-out
# key all count as enabled.
ufw_ipv6_enabled() {
    [[ -f /etc/default/ufw ]] || return 0
    # 03d-M01: /etc/default/ufw is a shell-sourced file, so the last
    # effective assignment wins and the value may be quoted
    # (IPV6="yes" / IPV6='yes'). A missing key (or a commented-out
    # one) counts as enabled: UFW defaults to IPV6=yes. Only an
    # explicit last value of "yes" (case-insensitive) counts as
    # enabled; anything else (no, empty, garbage) is disabled.
    local _line='' _val='' _sq='' _dq=''
    _line=$(grep -E '^[[:space:]]*(export[[:space:]]+)?IPV6[[:space:]]*=' /etc/default/ufw 2>/dev/null | tail -n 1)
    [[ -n "$_line" ]] || return 0
    _val="${_line#*=}"
    _val="${_val#${_val%%[![:space:]]*}}"
    # Quote chars via printf, not literals: a literal-quote glob
    # pattern is easy to misquote (a star inside the quotes turns
    # literal and never matches). Compare the first character
    # against the generated quote chars instead.
    _sq=$(printf '\x27'); _dq=$(printf '\x22')
    if [[ "${_val:0:1}" == "$_dq" ]]; then
        _val="${_val:1}"; _val="${_val%%\"*}"
    elif [[ "${_val:0:1}" == "$_sq" ]]; then
        _val="${_val:1}"; _val="${_val%%\'*}"
    else
        _val="${_val%%[[:space:]#]*}"
    fi
    [[ "${_val,,}" == yes ]]
}

# R5C6-03: true when the A-Box-owned rule exists for every
# applicable family (v4 always; v6 only when UFW has IPv6
# enabled). A single surviving family must not count as fully
# owned, or restore would skip replenishing the deleted
# counterpart. Parse mirrors ufw_global_rule_numbers
# (owned_only=1) but tracks families instead of numbers.
# R5C6-03: true when the A-Box-owned rule exists for every
# applicable family (v4 always; v6 only when UFW has IPv6
# enabled). A single surviving family must not count as fully
# owned, or restore would skip replenishing the deleted
# counterpart. Records come from _ufw_matching_rules (R20a-L1).
_ufw_owned_families_complete() {
    local records rc number is6 owned has4=0 has6=0
    records=$(_ufw_matching_rules "$1" "$2"); rc=$?
    [[ "$rc" == 0 ]] || return 1
    while IFS=$'\t' read -r number is6 owned || [[ -n "$number" ]]; do
        [[ -n "$number" ]] || continue
        [[ "$owned" == 1 ]] || continue
        if (( is6 )); then has6=1; else has4=1; fi
    done <<< "$records"
    (( has4 == 1 )) || return 1
    if ufw_ipv6_enabled; then (( has6 == 1 )) || return 1; fi
    return 0
}

# R5-13/R5-14: 0 = an applicable family that lacks an A-Box-owned rule
# already has a foreign same-spec rule there, 1 = the missing families
# are empty (safe to add), 2 = the UFW state could not be determined
# (never mutate blindly). Parse mirrors _ufw_owned_families_complete
# but tracks any rule per family.
# R5-13/R5-14: 0 = an applicable family that lacks an A-Box-owned rule
# already has a foreign same-spec rule there, 1 = the missing families
# are empty (safe to add), 2 = the UFW state could not be determined
# (never mutate blindly). Records come from _ufw_matching_rules (R20a-L1).
_ufw_missing_family_has_foreign() {
    local records rc number is6 owned
    local has4_owned=0 has6_owned=0 has4_any=0 has6_any=0
    records=$(_ufw_matching_rules "$1" "$2"); rc=$?
    [[ "$rc" == 0 ]] || return "$rc"
    while IFS=$'\t' read -r number is6 owned || [[ -n "$number" ]]; do
        [[ -n "$number" ]] || continue
        if (( is6 )); then has6_any=1; else has4_any=1; fi
        [[ "$owned" == 1 ]] || continue
        if (( is6 )); then has6_owned=1; else has4_owned=1; fi
    done <<< "$records"
    if (( has4_owned == 0 && has4_any == 1 )); then return 0; fi
    if ufw_ipv6_enabled; then
        if (( has6_owned == 0 && has6_any == 1 )); then return 0; fi
    fi
    return 1
}

ufw_owned_rule_exists() {
    local numbers rc
    numbers=$(ufw_global_rule_numbers "$1" "$2" 1); rc=$?
    [[ "$rc" == 0 ]] || return "$rc"
    [[ -n "$numbers" ]]
}

ufw_delete_owned_rules() {
    local spec proto="$2" numbers
    spec=$(normalize_port_spec "$1") || return 1
    [[ "$proto" == tcp || "$proto" == udp ]] || return 1
    # R11C6-01: an inactive UFW lists no rules, so an empty result
    # cannot prove the persistent rules are gone; treat it as unknown
    # state and fail, keeping the ownership record.
    if LC_ALL=C ufw status 2>/dev/null | head -n 1 | grep -q 'inactive'; then
        return 1
    fi
    numbers=$(ufw_global_rule_numbers "$spec" "$proto" 1) || return 1
    [[ -n "$numbers" ]] || return 0
    # R2C6-02: never delete by spec -- UFW matches by spec regardless
    # of comment, so a foreign same-spec rule would be deleted too.
    # Delete owned rules by number only: re-query before each delete
    # and always take the largest current owned number (deleting it
    # cannot shift lower numbers).
    local _guard=0 _fresh _max _verify
    while ufw_owned_rule_exists "$spec" "$proto"; do
        ((_guard++ < 50)) || return 1
        _fresh=$(ufw_global_rule_numbers "$spec" "$proto" 1) || return 1
        _max=$(printf '%s\n' "$_fresh" | LC_ALL=C sort -rn | sed -n '1p')
        [[ "$_max" =~ ^[0-9]+$ ]] || return 1
        # S25: re-verify _max is still owned immediately before deleting:
        # a concurrent insertion between query and delete can shift
        # numbers onto a foreign rule. On mismatch, re-query instead
        # of deleting blindly (the loop condition re-checks ownership).
        _verify=$(ufw_global_rule_numbers "$spec" "$proto" 1) || return 1
        printf '%s\n' "$_verify" | grep -qx "$_max" || continue
        ufw --force delete "$_max" >/dev/null 2>&1 || return 1
    done
    local _verify_rc
    ufw_owned_rule_exists "$spec" "$proto"; _verify_rc=$?
    # Only a confirmed absence (rc 1) is success: rules still present
    # (rc 0) and a failed verification query (rc 2) must both report
    # failure, so callers never clear ownership records on unknown state.
    # Residual TOCTOU (narrowed, not eliminated): ufw has no transaction
    # lock, so a concurrent insertion between the verify query and the
    # delete can still shift numbers onto a foreign rule. The verify
    # immediately before delete shrinks that window to a single ufw call
    # pair, mismatches retry via the loop, and the 50-round guard bounds
    # churn; any failure returns 1.
    (( _verify_rc == 1 ))
}

# M3-B2 (P0-1/P1-2A/P1-2C): re-query UFW matching rules, retrying a failed
# query twice. A single transient `ufw status numbered` failure must not
# become an empty before-image (P1-2A) or an empty after-image (P1-2C).
_ufw_matching_rules_retry() {
    local _try=0 _out _rc
    while (( _try < 3 )); do
        _out=$(_ufw_matching_rules "$1" "$2" 2>/dev/null); _rc=$?
        if (( _rc == 0 )); then printf '%s\n' "$_out"; return 0; fi
        _try=$(( _try + 1 ))
    done
    return 2
}

# M3-B2 (P0-1): owned-rule counts per family ("<v4-count> <v6-count>").
# One query only, so a caller can snapshot both families before mutating.
_ufw_owned_family_counts() {
    local spec proto records rc number is6 owned c4=0 c6=0
    spec=$(normalize_port_spec "$1") || return 2
    proto="$2"
    [[ "$proto" == tcp || "$proto" == udp ]] || return 2
    records=$(_ufw_matching_rules_retry "$spec" "$proto") || return 2
    while IFS=$'\t' read -r number is6 owned || [[ -n "$number" ]]; do
        [[ -n "$number" ]] || continue
        [[ "$owned" == 1 ]] || continue
        if (( is6 )); then c6=$(( c6 + 1 )); else c4=$(( c4 + 1 )); fi
    done <<< "$records"
    printf '%s %s\n' "$c4" "$c6"
}

# M3-B2 (P0-1): largest owned rule number of one family, or nothing.
_ufw_owned_family_max() {
    local spec proto want6 records rc number is6 owned _max=''
    spec=$(normalize_port_spec "$1") || return 2
    proto="$2"; want6="$3"
    [[ "$proto" == tcp || "$proto" == udp ]] || return 2
    [[ "$want6" == 0 || "$want6" == 1 ]] || return 2
    records=$(_ufw_matching_rules_retry "$spec" "$proto") || return 2
    while IFS=$'\t' read -r number is6 owned || [[ -n "$number" ]]; do
        [[ -n "$number" ]] || continue
        [[ "$owned" == 1 ]] || continue
        (( is6 == want6 )) || continue
        if [[ -z "$_max" || "$number" -gt "$_max" ]]; then _max="$number"; fi
    done <<< "$records"
    [[ -n "$_max" ]] && printf '%s\n' "$_max"
    return 0
}

# M3-B2 (P0-1/P1-2B1/P1-2C): delete exactly the owned rules this call added
# in one family: keep deleting the largest owned number of that family
# (re-queried before each delete) until the count is back to
# _before_count. Counting per family is immune to the number shift an
# insert causes, which a number-difference rollback is not: deleting by
# "after minus before" numbers removed the pre-existing v6 rule and left
# the new v4 rule (P0-1).
_ufw_rollback_added_family() {
    local spec proto want6 before_count _cur _max _verify _guard=0
    spec=$(normalize_port_spec "$1") || return 1
    proto="$2"; want6="$3"; before_count="$4"
    [[ "$proto" == tcp || "$proto" == udp ]] || return 1
    [[ "$want6" == 0 || "$want6" == 1 ]] || return 1
    [[ "$before_count" =~ ^[0-9]+$ ]] || return 1
    while :; do
        _cur=$(_ufw_owned_family_counts "$spec" "$proto" 2>/dev/null) || return 1
        if (( want6 )); then _cur="${_cur#* }"; else _cur="${_cur%% *}"; fi
        [[ "$_cur" =~ ^[0-9]+$ ]] || return 1
        (( _cur <= before_count )) && return 0
        ((_guard++ < 50)) || return 1
        _max=$(_ufw_owned_family_max "$spec" "$proto" "$want6" 2>/dev/null) || return 1
        [[ -n "$_max" ]] || return 1
        _verify=$(_ufw_matching_rules_retry "$spec" "$proto" 2>/dev/null) || return 1
        printf '%s\n' "$_verify" | awk -F'\t' -v n="$_max" -v w="$want6" '$1==n && $2==w && $3==1 {found=1} END {exit !found}' || continue
        ufw --force delete "$_max" >/dev/null 2>&1 || return 1
    done
}

firewalld_zone_for_abox() {
    local zone=''
    if [[ -n "${INGRESS_IF:-}" ]] && command -v firewall-cmd >/dev/null 2>&1; then
        # S28: daemon/transient error is not "no zone": the interface's
        # real zone is unknown; never fall back to the default zone.
        # R21-FWZONE: real firewalld prints "no zone" to STDERR (not
        # stdout) with rc 2 for an interface bound to no zone (od-verified
        # on firewalld 2.3.1), so the query must capture stderr (2>&1)
        # for the check to see it. On success stderr is empty (bound case
        # prints only the zone name to stdout), so the captured zone stays
        # clean. Only that exact text falls back to the default zone; any
        # other failure (empty or other output) still returns 1.
        if ! zone=$(firewall-cmd --get-zone-of-interface="$INGRESS_IF" 2>&1); then
            [[ "$zone" == 'no zone' ]] || return 1
        fi
        [[ -n "$zone" && "$zone" != 'no zone' ]] && { printf '%s\n' "$zone"; return 0; }
    fi
    # M3-B2 (P1-6c): a failed --get-default-zone is unknown, never its
    # stdout: a failing query that still prints "public" must not be
    # accepted as the zone.
    if ! zone=$(firewall-cmd --get-default-zone 2>/dev/null); then return 1; fi
    [[ -n "$zone" && "$zone" != 'no zone' ]] || return 1
    printf '%s\n' "$zone"
}

firewalld_cmd_zone() {
    local zone="$1"
    [[ -n "$zone" ]] || return 2
    shift
    command firewall-cmd --zone="$zone" "$@"
}
firewalld_cmd() {
    local zone=''
    # S28: never run without --zone: an unresolved zone used to execute
    # against the implicit default zone. Return 2 (error channel, not
    # "absent") so firewalld_port_state maps it to error, never to absent.
    zone=$(firewalld_zone_for_abox 2>/dev/null) || return 2
    [[ -n "$zone" ]] || return 2
    firewalld_cmd_zone "$zone" "$@"
}

firewalld_port_state() {
    local spec proto="$2" scope="${3:-runtime}" zone="${4:-}" fw_spec rc
    spec=$(normalize_port_spec "$1") || return 2
    [[ "$proto" == tcp || "$proto" == udp ]] || return 2
    # M3-B2 (P1-15): an unknown scope is an error (rc 2), never the
    # runtime branch: a bad scope used to return the runtime answer.
    [[ "$scope" == runtime || "$scope" == permanent ]] || return 2
    fw_spec=$(port_spec_for_firewalld "$spec") || return 2
    command -v firewall-cmd >/dev/null 2>&1 || return 2
    firewall-cmd --state >/dev/null 2>&1 || return 2
    if [[ -n "$zone" ]]; then
        if [[ "$scope" == permanent ]]; then
            command firewall-cmd --zone="$zone" --permanent --query-port="${fw_spec}/${proto}" >/dev/null 2>&1
        else
            command firewall-cmd --zone="$zone" --query-port="${fw_spec}/${proto}" >/dev/null 2>&1
        fi
    elif [[ "$scope" == permanent ]]; then
        firewalld_cmd --permanent --query-port="${fw_spec}/${proto}" >/dev/null 2>&1
    else
        firewalld_cmd --query-port="${fw_spec}/${proto}" >/dev/null 2>&1
    fi
    rc=$?
    case "$rc" in 0) return 0 ;; 1) return 1 ;; *) return 2 ;; esac
}

# R8C6-02: print the subranges of $1/$2 not yet allowed in the $3 scope
# (runtime|permanent), one colon-form spec per line; no output means the
# whole spec is already allowed. Returns 2 when the current port list
# cannot be determined, so callers die instead of recording blindly.
firewalld_uncovered_port_specs() {
    local spec proto="$2" scope="$3" zone="${4:-}" lo hi out item pfx a b line _sorted=''
    local -a covered=() merged=()
    local cur_lo cur_hi m_lo m_hi c_lo c_hi cursor u_hi
    spec=$(normalize_port_spec "$1") || return 2
    [[ "$proto" == tcp || "$proto" == udp ]] || return 2
    if [[ "$spec" == *:* ]]; then lo="${spec%%:*}"; hi="${spec##*:}"; else lo="$spec"; hi="$spec"; fi
    if [[ -n "$zone" ]]; then
        if [[ "$scope" == permanent ]]; then
            out=$(firewalld_cmd_zone "$zone" --permanent --list-ports 2>/dev/null) || return 2
        elif [[ "$scope" == runtime ]]; then
            out=$(firewalld_cmd_zone "$zone" --list-ports 2>/dev/null) || return 2
        else
            return 2
        fi
    elif [[ "$scope" == permanent ]]; then
        out=$(firewalld_cmd --permanent --list-ports 2>/dev/null) || return 2
    elif [[ "$scope" == runtime ]]; then
        out=$(firewalld_cmd --list-ports 2>/dev/null) || return 2
    else
        return 2
    fi
    for item in $out; do
        [[ "$item" == */"$proto" ]] || continue
        pfx="${item%/*}"
        if [[ "$pfx" == *-* ]]; then a="${pfx%%-*}"; b="${pfx##*-}"; else a="$pfx"; b="$pfx"; fi
        [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ ]] || return 2
        (( 10#$a <= 10#$b )) || return 2
        covered+=("$a $b")
    done
    # M3-B2 (P0-3): a failed sort must fail the query, never silently
    # yield an empty merge that reports the whole spec uncovered (and
    # gets it added a second time). Capture the sort output and its rc
    # instead of consuming it through a process substitution.
    _sorted=$(printf '%s\n' "${covered[@]}" | LC_ALL=C sort -t' ' -k1,1n -k2,2n) || return 2
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        read -r m_lo m_hi <<< "$line"
        if [[ -z "${cur_lo:-}" ]]; then cur_lo="$m_lo"; cur_hi="$m_hi"; continue; fi
        if (( 10#$m_lo <= 10#$cur_hi + 1 )); then
            (( 10#$m_hi > 10#$cur_hi )) && cur_hi="$m_hi"
        else
            merged+=("$cur_lo $cur_hi"); cur_lo="$m_lo"; cur_hi="$m_hi"
        fi
    done <<< "$_sorted"
    [[ -n "${cur_lo:-}" ]] && merged+=("$cur_lo $cur_hi")
    cursor="$lo"
    for line in "${merged[@]}"; do
        read -r c_lo c_hi <<< "$line"
        (( 10#$c_hi < 10#$lo || 10#$c_lo > 10#$hi )) && continue
        if (( 10#$c_lo > 10#$cursor )); then
            u_hi=$(( 10#$c_lo - 1 ))
            if (( 10#$cursor == 10#$u_hi )); then printf '%s\n' "$cursor"; else printf '%s:%s\n' "$cursor" "$u_hi"; fi
        fi
        (( 10#$c_hi >= 10#$cursor )) && cursor=$(( 10#$c_hi + 1 ))
        (( 10#$cursor > 10#$hi )) && break
    done
    if (( 10#$cursor <= 10#$hi )); then
        if (( 10#$cursor == 10#$hi )); then printf '%s\n' "$cursor"; else printf '%s:%s\n' "$cursor" "$hi"; fi
    fi
}
# GPT-REV-08 (20261203): the complement of firewalld_uncovered_port_specs --
# the subranges of $1 that are ALREADY allowed (same scope/zone/proto).
# allowPort snapshots these before the ADD so a rollback can restore the
# pre-existing coverage after removing the coalesced token (which would
# otherwise close a foreign allowance such as an admin's SSH port that
# happens to sit inside the requested range). Output format matches the
# uncovered helper (single port or "lo:hi"); rc 2 on query/parse failure.
firewalld_covered_port_specs() {
    local spec proto="$2" scope="$3" zone="${4:-}" lo hi out item pfx a b line _sorted=''
    local -a covered=() merged=()
    local cur_lo cur_hi m_lo m_hi c_lo c_hi _i_lo _i_hi
    spec=$(normalize_port_spec "$1") || return 2
    [[ "$proto" == tcp || "$proto" == udp ]] || return 2
    if [[ "$spec" == *:* ]]; then lo="${spec%%:*}"; hi="${spec##*:}"; else lo="$spec"; hi="$spec"; fi
    if [[ -n "$zone" ]]; then
        if [[ "$scope" == permanent ]]; then
            out=$(firewalld_cmd_zone "$zone" --permanent --list-ports 2>/dev/null) || return 2
        elif [[ "$scope" == runtime ]]; then
            out=$(firewalld_cmd_zone "$zone" --list-ports 2>/dev/null) || return 2
        else
            return 2
        fi
    elif [[ "$scope" == permanent ]]; then
        out=$(firewalld_cmd --permanent --list-ports 2>/dev/null) || return 2
    elif [[ "$scope" == runtime ]]; then
        out=$(firewalld_cmd --list-ports 2>/dev/null) || return 2
    else
        return 2
    fi
    for item in $out; do
        [[ "$item" == */"$proto" ]] || continue
        pfx="${item%/*}"
        if [[ "$pfx" == *-* ]]; then a="${pfx%%-*}"; b="${pfx##*-}"; else a="$pfx"; b="$pfx"; fi
        [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ ]] || return 2
        (( 10#$a <= 10#$b )) || return 2
        covered+=("$a $b")
    done
    # Same merge as the uncovered helper (M3-B2 P0-3): capture the sort
    # output and its rc instead of consuming it through a process
    # substitution, so a failed sort fails the query.
    _sorted=$(printf '%s\n' "${covered[@]}" | LC_ALL=C sort -t' ' -k1,1n -k2,2n) || return 2
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        read -r m_lo m_hi <<< "$line"
        if [[ -z "${cur_lo:-}" ]]; then cur_lo="$m_lo"; cur_hi="$m_hi"; continue; fi
        if (( 10#$m_lo <= 10#$cur_hi + 1 )); then
            (( 10#$m_hi > 10#$cur_hi )) && cur_hi="$m_hi"
        else
            merged+=("$cur_lo $cur_hi"); cur_lo="$m_lo"; cur_hi="$m_hi"
        fi
    done <<< "$_sorted"
    [[ -n "${cur_lo:-}" ]] && merged+=("$cur_lo $cur_hi")
    # Emit each merged interval's intersection with [lo, hi].
    for line in "${merged[@]}"; do
        read -r c_lo c_hi <<< "$line"
        (( 10#$c_hi < 10#$lo || 10#$c_lo > 10#$hi )) && continue
        _i_lo=$(( 10#$c_lo > 10#$lo ? 10#$c_lo : 10#$lo ))
        _i_hi=$(( 10#$c_hi < 10#$hi ? 10#$c_hi : 10#$hi ))
        if (( 10#$_i_lo == 10#$_i_hi )); then printf '%s\n' "$_i_lo"; else printf '%s:%s\n' "$_i_lo" "$_i_hi"; fi
    done
}
# M3-B2 (P0-4): remove a live firewalld port token only when it is
# EXACTLY the recorded range (scope $3, zone $4, exact-token removal).
# firewalld coalesces ranges, so a live subrange of the record may be
# the admin's own allowance, not A-Box's: deleting it would remove a
# foreign rule while the caller believes only its own spec is gone. A
# strictly-contained but non-exact token is left alone, flagged, and
# reported at the end (the caller keeps the record). A live token that
# merely overlaps the spec but extends beyond it is NOT removed (it may
# carry foreign allowances) -- the caller must fail and keep the record
# instead. Returns 1 when the port list cannot be determined, a
# contained token cannot be removed, or any non-exact subrange was left.
_firewalld_remove_overlapping_ports() {
    local spec proto="$2" scope="$3" zone="$4" lo hi out item pfx a b _args _failed=0
    spec=$(normalize_port_spec "$1") || return 1
    [[ "$proto" == tcp || "$proto" == udp ]] || return 1
    [[ "$scope" == runtime || "$scope" == permanent ]] || return 1
    [[ -n "$zone" ]] || return 1
    if [[ "$spec" == *:* ]]; then lo="${spec%%:*}"; hi="${spec##*:}"; else lo="$spec"; hi="$spec"; fi
    if [[ "$scope" == permanent ]]; then
        out=$(firewalld_cmd_zone "$zone" --permanent --list-ports 2>/dev/null) || return 1
    else
        out=$(firewalld_cmd_zone "$zone" --list-ports 2>/dev/null) || return 1
    fi
    for item in $out; do
        [[ "$item" == */"$proto" ]] || continue
        pfx="${item%/*}"
        if [[ "$pfx" == *-* ]]; then a="${pfx%%-*}"; b="${pfx##*-}"; else a="$pfx"; b="$pfx"; fi
        [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ ]] || return 1
        (( 10#$b < 10#$lo || 10#$a > 10#$hi )) && continue
        # Partial overlap beyond the record: refuse, do not delete
        # foreign allowance.
        (( 10#$a >= 10#$lo && 10#$b <= 10#$hi )) || return 1
        # G3-04 (arb-B): only an exactly-equal token may be removed.
        # A strictly-contained subrange may be the admin's own
        # allowance: leave it, flag failure, keep processing the rest.
        if (( 10#$a == 10#$lo && 10#$b == 10#$hi )); then
            _args=(--remove-port="${item}")
            [[ "$scope" == permanent ]] && _args=(--permanent "${_args[@]}")
            command firewall-cmd --zone="$zone" "${_args[@]}" >/dev/null 2>&1 || return 1
        else
            _failed=1
        fi
    done
    return "$_failed"
}

# M3-B2 (P1-4): roll back firewalld runtime additions made by allowPort:
# remove each recorded runtime subrange and forget its record only after
# removal succeeded AND absence is confirmed. Returns 1 when any
# subrange could not be rolled back (caller reports it, never swallows).
# FW-08 (20261203): $3 is the FULL spec that was added. firewalld
# coalesces the ADD into one merged token, so a --remove-port=<subrange>
# never matches the live token and the opening survived the rollback.
# Remove the merged token by the full spec with the exact-token helper
# (a token extending beyond the spec is refused, not deleted), then
# verify each recorded subrange is uncovered before forgetting it.
# GPT-REV-08 (20261203): $4 is the pre-existing coverage inside the spec
# (newline-separated, from firewalld_covered_port_specs, snapshotted
# before the ADD). The merged token carried it too, so restore it after
# the removal -- otherwise a foreign allowance (e.g. an admin's SSH port
# inside the range) is left closed. $5+ are the recorded subranges.
_allowport_firewalld_rollback_runtime() {
    local type="$1" zone="$2" _full_spec="$3" _covered_str="$4" _sub _sirc _rb_failed=0 _fw_spec=''
    local -a _covered=()
    shift 4
    if ! _firewalld_remove_overlapping_ports "$_full_spec" "$type" runtime "$zone"; then
        return 1
    fi
    while IFS= read -r _sub; do [[ -n "$_sub" ]] && _covered+=("$_sub"); done <<< "$_covered_str"
    for _sub in "${_covered[@]}"; do
        _fw_spec=$(port_spec_for_firewalld "$_sub" 2>/dev/null) || { _rb_failed=1; continue; }
        firewalld_cmd_zone "$zone" --add-port="${_fw_spec}/${type}" >/dev/null 2>&1 || { _rb_failed=1; continue; }
        firewalld_port_state "$_sub" "$type" runtime "$zone"; _sirc=$?
        (( _sirc == 0 )) || _rb_failed=1
    done
    for _sub in "$@"; do
        firewalld_port_state "$_sub" "$type" runtime "$zone"; _sirc=$?
        if (( _sirc == 1 )); then
            forget_native_firewall_rule "$_sub" "$type" firewalld "$zone" runtime >/dev/null 2>&1 || _rb_failed=1
        else
            _rb_failed=1
        fi
    done
    return "$_rb_failed"
}

# M3-B2 (P1-4): permanent counterpart of the runtime rollback above.
# FW-08 (20261203): same full-spec exact-token removal as the runtime
# helper -- a --remove-port=<subrange> cannot match the coalesced
# permanent token either.
_allowport_firewalld_rollback_permanent() {
    local type="$1" zone="$2" _full_spec="$3" _covered_str="$4" _sub _sirc _rb_failed=0 _fw_spec=''
    local -a _covered=()
    shift 4
    if ! _firewalld_remove_overlapping_ports "$_full_spec" "$type" permanent "$zone"; then
        return 1
    fi
    while IFS= read -r _sub; do [[ -n "$_sub" ]] && _covered+=("$_sub"); done <<< "$_covered_str"
    for _sub in "${_covered[@]}"; do
        _fw_spec=$(port_spec_for_firewalld "$_sub" 2>/dev/null) || { _rb_failed=1; continue; }
        firewalld_cmd_zone "$zone" --permanent --add-port="${_fw_spec}/${type}" >/dev/null 2>&1 || { _rb_failed=1; continue; }
        firewalld_port_state "$_sub" "$type" permanent "$zone"; _sirc=$?
        (( _sirc == 0 )) || _rb_failed=1
    done
    for _sub in "$@"; do
        firewalld_port_state "$_sub" "$type" permanent "$zone"; _sirc=$?
        if (( _sirc == 1 )); then
            forget_native_firewall_rule "$_sub" "$type" firewalld "$zone" permanent >/dev/null 2>&1 || _rb_failed=1
        else
            _rb_failed=1
        fi
    done
    return "$_rb_failed"
}

remove_native_firewall_rules() {
    [[ ! -e "$ABOX_FW_STATE" && ! -L "$ABOX_FW_STATE" ]] && return 0
    # M3-B2 (P1-14): see record_native_firewall_rule.
    _abox_fw_state_lock || return 1
    # C-2 (L10-fix pattern): save/restore the caller's RETURN trap, so
    # the unlock does not linger and refire on ancestor returns.
    local _fw_caller_trap=''
    _fw_caller_trap=$(trap -p RETURN 2>/dev/null || true)
    trap '_abox_fw_state_unlock; if [[ -n "${_fw_caller_trap:-}" ]]; then eval "$_fw_caller_trap"; else trap - RETURN; fi; true' RETURN
    validate_native_firewall_state_file "$ABOX_FW_STATE" || return 1
    local backend spec proto scope zone extra fw_spec any_failed=0 record_failed tmp _rzone='' _unc=''
    tmp=$(mktemp "$ABOX_DIR/.firewall-native.remaining.XXXXXX") || return 1
    while IFS='|' read -r backend spec proto scope zone extra || [[ -n "$backend$spec$proto$scope$zone$extra" ]]; do
        [[ -n "$backend" ]] || continue
        record_failed=0
        case "$backend" in
            ufw)
                if ! command -v ufw >/dev/null 2>&1; then
                    record_failed=1
                elif ! ufw_delete_owned_rules "$spec" "$proto"; then
                    record_failed=1
                fi
                ;;
            firewalld)
                fw_spec=$(port_spec_for_firewalld "$spec" 2>/dev/null || true)
                if [[ -z "$fw_spec" ]] || ! command -v firewall-cmd >/dev/null 2>&1 || ! firewall-cmd --state >/dev/null 2>&1; then
                    record_failed=1
                elif [[ "$scope" == runtime || "$scope" == permanent ]]; then
                    # M3-B2 (P0-5): pin the zone ONCE for this record.
                    # Resolving it separately for removal and
                    # verification lets a mid-operation default-zone
                    # change verify a different zone than the one
                    # mutated (removal fails in A, verification
                    # passes in B, record forgotten, A still open).
                    _rzone="$zone"
                    if [[ -z "$_rzone" ]]; then
                        _rzone=$(firewalld_zone_for_abox 2>/dev/null) || _rzone=''
                    fi
                    if [[ -z "$_rzone" ]]; then
                        record_failed=1
                    else
                        # M3-B2 (P0-4): remove the live token only when
                        # it is exactly the record (a strictly-contained
                        # subrange may be the admin's own allowance and
                        # is left alone, failing the call so the record
                        # is kept), then verify the WHOLE spec is
                        # uncovered -- an exact-token query can report
                        # absent while a subrange is still live.
                        _firewalld_remove_overlapping_ports "$spec" "$proto" "$scope" "$_rzone" || record_failed=1
                        if [[ "$record_failed" == 0 ]]; then
                            _unc=$(firewalld_uncovered_port_specs "$spec" "$proto" "$scope" "$_rzone" 2>/dev/null) || record_failed=1
                            if [[ "$record_failed" == 0 ]]; then
                                [[ "$_unc" == "$spec" ]] || record_failed=1
                            fi
                        fi
                    fi
                else
                    record_failed=1
                fi
                ;;
            *) record_failed=1 ;;
        esac
        if [[ "$record_failed" == 1 ]]; then
            if [[ -n "$zone" ]]; then
                printf '%s|%s|%s|%s|%s\n' "$backend" "$spec" "$proto" "$scope" "$zone" >> "$tmp" || { rm -f -- "$tmp"; return 1; }
            else
                printf '%s|%s|%s|%s\n' "$backend" "$spec" "$proto" "$scope" >> "$tmp" || { rm -f -- "$tmp"; return 1; }
            fi
            any_failed=1
        fi
    done < "$ABOX_FW_STATE"
    chown root:root "$tmp" 2>/dev/null || { rm -f -- "$tmp"; return 1; }
    chmod 600 "$tmp" 2>/dev/null || { rm -f -- "$tmp"; return 1; }
    if [[ "$any_failed" == 1 ]]; then
        mv -f -- "$tmp" "$ABOX_FW_STATE" || { rm -f -- "$tmp"; return 1; }
        return 1
    fi
    rm -f -- "$tmp" "$ABOX_FW_STATE" || return 1
    return 0
}

forget_native_firewall_rule() {
    local raw_spec="$1" proto="$2" target_backend="$3" target_zone target_scope spec tmp kept=0 rec_backend rec_spec rec_proto rec_scope rec_zone _rec_extra zone_given=0 scope_given=0 _raw
    # R3C6-07: a 4th/5th argument, when provided (even empty), restricts
    # the match to that exact zone/scope; when omitted, that dimension
    # matches all. A caller that rolled back one record must pass that
    # record's zone and scope, or it would also forget other live rules.
    if [[ $# -ge 4 ]]; then target_zone="$4"; zone_given=1; fi
    if [[ $# -ge 5 ]]; then target_scope="$5"; scope_given=1; fi
    spec=$(normalize_port_spec "$raw_spec") || return 1
    [[ "$proto" == tcp || "$proto" == udp ]] || return 1
    [[ "$target_backend" == ufw || "$target_backend" == firewalld || "$target_backend" == iptables ]] || return 1
    [[ ! -e "$ABOX_FW_STATE" && ! -L "$ABOX_FW_STATE" ]] && return 0
    # M3-B2 (P1-14): see record_native_firewall_rule.
    _abox_fw_state_lock || return 1
    # C-2 (L10-fix pattern): save/restore the caller's RETURN trap, so
    # the unlock does not linger and refire on ancestor returns.
    local _fw_caller_trap=''
    _fw_caller_trap=$(trap -p RETURN 2>/dev/null || true)
    trap '_abox_fw_state_unlock; if [[ -n "${_fw_caller_trap:-}" ]]; then eval "$_fw_caller_trap"; else trap - RETURN; fi; true' RETURN
    validate_native_firewall_state_file "$ABOX_FW_STATE" || return 1
    tmp=$(mktemp "$ABOX_DIR/.firewall-native.forget.XXXXXX") || return 1
    # M3-B2 (P1-13): survivors are written back VERBATIM. The old loop
    # re-printed each survivor from its parsed fields, so a trailing-pipe
    # line ('ufw|443|tcp|rule|') was rewritten as the canonical
    # 'ufw|443|tcp|rule' -- identical to the line already there -- and
    # the next validation rejected the file as duplicate. Parsing is
    # still used for the match decision; only the output is verbatim.
    while IFS= read -r _raw || [[ -n "$_raw" ]]; do
        # Empty lines are legal in the state file (the validator skips
        # them); forget drops them rather than copying them through,
        # as before.
        [[ -n "$_raw" ]] || continue
        IFS='|' read -r rec_backend rec_spec rec_proto rec_scope rec_zone _rec_extra <<< "$_raw"
        if [[ "$rec_backend" == "$target_backend" && "$rec_spec" == "$spec" && "$rec_proto" == "$proto" ]]; then
            if (( zone_given == 0 )) || [[ "$rec_zone" == "$target_zone" ]]; then
                if (( scope_given == 0 )) || [[ "$rec_scope" == "$target_scope" ]]; then
                    continue
                fi
            fi
        fi
        printf '%s\n' "$_raw" >> "$tmp" || { rm -f -- "$tmp"; return 1; }
        kept=1
    done < "$ABOX_FW_STATE"
    chown root:root "$tmp" 2>/dev/null || { rm -f -- "$tmp"; return 1; }
    chmod 600 "$tmp" 2>/dev/null || { rm -f -- "$tmp"; return 1; }
    if (( kept == 1 )); then
        mv -f -- "$tmp" "$ABOX_FW_STATE" || { rm -f -- "$tmp"; return 1; }
    else
        rm -f -- "$tmp" "$ABOX_FW_STATE" || return 1
    fi
    return 0
}

# M-12(2): Hy2 HTTP-01 shares the A-Box 80/tcp opening with Wallos:
# both are recorded under the same "A-Box-80-tcp" comment, so refusing
# a Wallos opening (or rolling a Wallos rule back) would also delete
# the port Hy2 ACME renewal needs. Keep 80/tcp while Hy2 HTTP-01 is
# enabled and its certificate still needs renewal: no cert on disk
# yet (HTTP-01 must be able to run to obtain one), unreadable, or
# expiring within the 30-day renewal window. A cert valid beyond the
# window does not need the port right now.
hy2_http01_port_still_needed() {
    local cert=''
    hy2_http01_enabled || return 1
    # Audit 20261203 G9b-WL-14: the reclaim loop keeps 80/tcp whenever
    # the Hy2 config carries `altPort: 80`
    # (_wallos_hy2_http01_keeps_80, src/12), regardless of certificate
    # age; the delete helpers must agree, or a refused Wallos HTTPS
    # install deletes the rule Hy2 still needs for its HTTP-01
    # renewal. A cert valid for 30+ days only means renewal is not due
    # NOW, not that the port is free. (The same regex as
    # _wallos_hy2_http01_keeps_80; src/05 cannot call that src/12
    # helper -- module order -- so the check is inlined here. Keep the
    # two in sync.)
    local _hy2cfg="${ABOX_HY2_CONFIG:-/etc/hysteria/config.yaml}"
    if [[ -f "$_hy2cfg" && ! -L "$_hy2cfg" && -r "$_hy2cfg" ]]; then
        grep -qE '^[[:space:]]*altPort:[[:space:]]*"?0*80"?[[:space:]]*(#.*)?$' "$_hy2cfg" 2>/dev/null && return 0
    else
        # Cannot determine whether Hysteria needs 80/tcp (its config
        # is missing, unreadable, or a symlink): keep, as the reclaim
        # loop does for the same unknown (_wallos_hy2_http01_keeps_80
        # rc 2). Fail closed, like the missing-cert case below.
        return 0
    fi
    for cert in /etc/hysteria/server.crt /etc/sing-box/hy2.crt; do
        [[ -f "$cert" && ! -L "$cert" ]] || continue
        command -v openssl >/dev/null 2>&1 || return 0
        if openssl x509 -in "$cert" -noout -checkend 2592000 2>/dev/null; then
            return 1
        else
            return 0
        fi
    done
    return 0
}

remove_abox_native_firewall_rule() {
    local raw_spec="$1" proto="$2" spec backend fw_spec failed=0 record _backend _spec _proto _scope _zone _extra
    local _target_scope='' _target_zone='' _scope_given=0 _zone_given=0
    # R11-B (R7-1): optional scope/zone restriction. When given (even
    # empty), that dimension matches exactly; when omitted, it matches
    # all (same "provided means restrict" convention as
    # forget_native_firewall_rule). An explicit empty/illegal scope or
    # a non-empty illegal zone fails instead of degrading to unscoped.
    if [[ $# -ge 3 ]]; then _target_scope="$3"; _scope_given=1; fi
    if [[ $# -ge 4 ]]; then _target_zone="$4"; _zone_given=1; fi
    if (( _scope_given == 1 )) && [[ "$_target_scope" != runtime && "$_target_scope" != permanent ]]; then return 1; fi
    if (( _zone_given == 1 )) && [[ -n "$_target_zone" ]] && [[ ! "$_target_zone" =~ ^[A-Za-z0-9_.:@+-]+$ ]]; then return 1; fi
    spec=$(normalize_port_spec "$raw_spec") || return 1
    [[ "$proto" == tcp || "$proto" == udp ]] || return 1
    # M-12(2): never delete the shared 80/tcp opening while Hy2
    # HTTP-01 renewal still needs it; report success (the port stays
    # open, which is what the renewal wants).
    if [[ "$spec" == 80 && "$proto" == tcp ]] && hy2_http01_port_still_needed; then
        msg "${YELLOW}[!] $(tr_msg rnfr_keep_80)${NC}" >&2
        return 0
    fi
    backend=$(firewall_backend) || return 1
    case "$backend" in
        ufw)
            (( _scope_given == 0 && _zone_given == 0 )) || return 1
            local _did_delete=0 _rlo _rhi
            if [[ -e "$ABOX_FW_STATE" || -L "$ABOX_FW_STATE" ]]; then
                validate_native_firewall_state_file "$ABOX_FW_STATE" || return 1
                while IFS='|' read -r _backend _spec _proto _scope _zone _extra || [[ -n "$_backend$_spec$_proto$_scope$_zone$_extra" ]]; do
                    [[ "$_spec" == "$spec" && "$_proto" == "$proto" && "$_backend" == ufw ]] || continue
                    [[ "$_scope" == rule && -z "$_zone" && -z "$_extra" ]] || return 1
                    # M3-B2 (P1-8): the Hy2 HTTP-01 protection is about
                    # the port, not the spelling: a '79:81' record
                    # contains the shared 80/tcp opening just as much
                    # as scalar 80. Skip it; the forget below must not
                    # run either, or the record would be dropped while
                    # its rule stays live.
                    _rlo=${_spec%%:*}; _rhi=${_spec##*:}
                    if [[ "$proto" == tcp ]] && (( 10#$_rlo <= 80 && 80 <= 10#$_rhi )) && hy2_http01_port_still_needed; then
                        continue
                    fi
                    ufw_delete_owned_rules "$spec" "$proto" || return 1
                    _did_delete=1
                    break
                done < "$ABOX_FW_STATE"
                if (( _did_delete == 1 )); then
                    local _forgot=0
                    if forget_native_firewall_rule "$spec" "$proto" ufw "" "rule"; then
                        _forgot=1
                    else
                        return 1
                    fi
                    # FW-07 (20261203): the delete above ran outside the
                    # state lock (the lock is only taken inside forget),
                    # so a replay between the delete and the forget could
                    # have re-added the rule; the forget then drops the
                    # record and the live rule is left without ownership.
                    # Re-delete after the forget: no record remains, so
                    # no replay can re-add after this point. A failure
                    # here reports failure instead of silent success.
                    # Q2-2 (GPT assembly review, 20261203): the record
                    # is already forgotten; if this re-delete fails, the
                    # rule may still be live with no ledger entry for a
                    # retry -- re-register it (best-effort; a stale
                    # record self-cleans on the next remove).
                    if ! ufw_delete_owned_rules "$spec" "$proto"; then
                        if (( _forgot == 1 )); then
                            record_native_firewall_rule ufw "$spec" "$proto" rule >/dev/null 2>&1 || true
                        fi
                        return 1
                    fi
                fi
            fi
            return 0
            ;;
        firewalld)
            [[ -e "$ABOX_FW_STATE" || -L "$ABOX_FW_STATE" ]] || return 0
            validate_native_firewall_state_file "$ABOX_FW_STATE" || return 1
            # R5-11: two passes. Pass 1 only selects and pre-checks: a
            # record that merely overlaps the request (partial overlap)
            # is rejected BEFORE anything is deleted; pass 2 then
            # deletes, verifies and forgets each selected record by
            # its own spec/zone/scope. No overlap -> idempotent success.
            local _req_lo _req_hi _lo _hi _rec _sirc _rzone2='' _unc2=''
            local -a _selected=()
            _req_lo=${spec%%:*}; _req_hi=${spec##*:}
            _req_lo=$((10#$_req_lo)); _req_hi=$((10#$_req_hi))
            while IFS='|' read -r _backend _spec _proto _scope _zone _extra || [[ -n "$_backend$_spec$_proto$_scope$_zone$_extra" ]]; do
                [[ "$_backend" == firewalld && "$_proto" == "$proto" ]] || continue
                [[ "$_scope" == runtime || "$_scope" == permanent ]] || return 1
                if (( _scope_given == 1 )) && [[ "$_scope" != "$_target_scope" ]]; then
                    continue
                fi
                if (( _zone_given == 1 )) && [[ "$_zone" != "$_target_zone" ]]; then
                    continue
                fi
                _lo=${_spec%%:*}; _hi=${_spec##*:}
                _lo=$((10#$_lo)); _hi=$((10#$_hi))
                (( _lo <= _req_hi && _hi >= _req_lo )) || continue
                if (( _lo < _req_lo || _hi > _req_hi )); then
                    return 1
                fi
                # R20b-M01: never delete the shared 80/tcp opening while
                # Hy2 HTTP-01 renewal still needs it, even when the
                # request is a range that contains it (the top gate only
                # catches an exact-80 request). Skip just the protected
                # record; the rest of the range is still deleted, and the
                # skipped record stays registered (its rule stays live).
                # M3-B2 (P1-8): the check is about the RECORD's range
                # containing 80, not the record spelling '80': a
                # '79:81' record IS the shared 80/tcp opening, and the
                # old '$_spec == 80' test let it be deleted.
                if [[ "$proto" == tcp ]] && (( _lo <= 80 && 80 <= _hi )) && hy2_http01_port_still_needed; then
                    continue
                fi
                _selected+=("$_spec|$_scope|$_zone")
            done < "$ABOX_FW_STATE"
            for _rec in "${_selected[@]}"; do
                IFS='|' read -r _spec _scope _zone <<< "$_rec"
                firewall-cmd --state >/dev/null 2>&1 || return 1
                # M3-B2 (P0-4/P0-5): pin the zone once and remove every
                # live token fully contained in the record, then verify
                # the whole record spec is uncovered (an exact-token
                # query can report absent while a subrange is live).
                _rzone2="$_zone"
                if [[ -z "$_rzone2" ]]; then
                    _rzone2=$(firewalld_zone_for_abox 2>/dev/null) || _rzone2=''
                fi
                if [[ -z "$_rzone2" ]]; then
                    failed=1
                    continue
                fi
                if ! _firewalld_remove_overlapping_ports "$_spec" "$proto" "$_scope" "$_rzone2"; then
                    failed=1
                    continue
                fi
                _unc2=''
                if _unc2=$(firewalld_uncovered_port_specs "$_spec" "$proto" "$_scope" "$_rzone2" 2>/dev/null); then
                    if [[ "$_unc2" == "$_spec" ]]; then
                        local _forgot=0
                        if forget_native_firewall_rule "$_spec" "$proto" firewalld "$_zone" "$_scope"; then
                            _forgot=1
                        else
                            failed=1
                        fi
                        # FW-07 (20261203): same race as the ufw branch
                        # -- the live delete above ran outside the state
                        # lock, so a replay between it and the forget
                        # could have re-added the port. Re-verify after
                        # the forget and delete again if it is back: no
                        # record remains, so no replay can re-add after
                        # this point.
                        if (( failed == 0 )); then
                            if _unc2=$(firewalld_uncovered_port_specs "$_spec" "$proto" "$_scope" "$_rzone2" 2>/dev/null); then
                                if [[ "$_unc2" != "$_spec" ]]; then
                                    if ! _firewalld_remove_overlapping_ports "$_spec" "$proto" "$_scope" "$_rzone2"; then
                                        failed=1
                                    elif _unc2=$(firewalld_uncovered_port_specs "$_spec" "$proto" "$_scope" "$_rzone2" 2>/dev/null); then
                                        [[ "$_unc2" == "$_spec" ]] || failed=1
                                    else
                                        failed=1
                                    fi
                                fi
                            else
                                failed=1
                            fi
                        fi
                        # Q2-2 (GPT assembly review, 20261203): the
                        # record is already forgotten here; if the
                        # post-forget re-delete/re-verify failed, the
                        # port may still be live with no ledger entry
                        # for a retry. Re-register it (best-effort):
                        # a stale record self-cleans on the next
                        # remove, while a live port keeps its retry
                        # path. (record dedupes, so re-registering an
                        # already-present record is a no-op.)
                        if (( _forgot == 1 && failed == 1 )); then
                            record_native_firewall_rule firewalld "$_spec" "$proto" "$_scope" "$_zone" >/dev/null 2>&1 || true
                        fi
                    else
                        failed=1
                    fi
                else
                    failed=1
                fi
            done
            (( failed == 0 )) || return 1
            ;;
        iptables)
            (( _scope_given == 0 && _zone_given == 0 )) || return 1
            _iptables_cmds_init
            # M3-B2 (P0-6b): the two iterations must not alias. When
            # $IPT6 names the v4 binary, the old `cmd == $IPT6` test
            # applied the v6 guard to the v4 iteration too, so BOTH
            # iterations skipped and the call reported success having
            # deleted nothing. Refuse a misconfigured family mapping.
            _iptables_family_ok || return 1
            local comment="A-Box-${spec}-${proto}" cmd check_rc _fam
            for _fam in v4 v6; do
                if [[ "$_fam" == v4 ]]; then cmd="$IPT"; else cmd="$IPT6"; fi
                if [[ "$_fam" == v6 ]]; then
                    # M3-B2 (P0-7b): $IPT6 itself must be usable. A stale
                    # path is a misconfiguration, fail -- never skip
                    # silently. Only the script's own fallback paths may
                    # be skipped when the binary is absent from the
                    # system entirely (S27 residue: this script could
                    # not have built v6 rules then).
                    if ! { [[ -x "$IPT6" ]] || command -v "$IPT6" >/dev/null 2>&1; }; then
                        if [[ "$IPT6" == /sbin/ip6tables || "$IPT6" == /usr/sbin/ip6tables ]] && ! command -v ip6tables >/dev/null 2>&1; then
                            continue
                        fi
                        return 1
                    fi
                    # M3-B2 (P0-7a): a v6 query failure is unknown state,
                    # never "no v6 rules": rules can persist while the
                    # address is temporarily unavailable. No
                    # host_has_usable_ipv6 excuse.
                    if ! _iptables_q "$IPT6" -S INPUT >/dev/null 2>&1; then
                        return 1
                    fi
                fi
                while :; do
                    if iptables_rule_check "$cmd" INPUT -p "$proto" --dport "$spec" -m comment --comment "$comment" -j ACCEPT; then check_rc=0; else check_rc=$?; fi
                    case "$check_rc" in
                        0) _iptables_do "$cmd" -D INPUT -p "$proto" --dport "$spec" -m comment --comment "$comment" -j ACCEPT >/dev/null 2>&1 || return 1 ;;
                        1) break ;;
                        *) return 1 ;;
                    esac
                done
                iptables_rule_check "$cmd" INPUT -p "$proto" --dport "$spec" -m comment --comment "$comment" -j ACCEPT
                [[ $? == 1 ]] || return 1
            done
            ;;
        *) return 1 ;;
    esac
    if [[ -e "$ABOX_FW_STATE" || -L "$ABOX_FW_STATE" ]]; then
        validate_native_firewall_state_file "$ABOX_FW_STATE" || return 1
    fi
    return 0
}

# B3-T2-R2b (GPT re-review): reverse a first-creation `ufw allow` whose
# result could not be verified. Before the allow both families were
# confirmed absent, so one allow can have added at most one owned rule
# per family. If any family now holds more than one owned rule, a
# concurrent writer contributed at least one of them: a blanket delete
# could remove the writer's rule, so refuse and report loudly instead
# of deleting. Returns 0 when no owned rule remains afterwards (or none
# was ever added), 1 when owned rules remain or their state cannot be
# determined. Reports the failure on stderr.
_ufw_rollback_first_creation() {
    local spec="$1" proto="$2" _counts='' _c4=0 _c6=0
    _counts=$(_ufw_owned_family_counts "$spec" "$proto") || {
        echo "A-Box firewall replay: cannot verify owned UFW rules for ${spec}/${proto}; refusing to delete blindly." >&2
        return 1
    }
    read -r _c4 _c6 <<< "$_counts"
    if (( _c4 > 1 || _c6 > 1 )); then
        echo "A-Box firewall replay: more owned UFW rules for ${spec}/${proto} than one allow could have added (${_c4} v4, ${_c6} v6); a concurrent writer may own some of them; refusing to delete." >&2
        return 1
    fi
    if (( _c4 == 0 && _c6 == 0 )); then
        return 0
    fi
    if ufw_delete_owned_rules "$spec" "$proto" >/dev/null 2>&1; then
        return 0
    fi
    echo "A-Box firewall replay: UFW rollback removal failed; the newly added rule(s) for ${spec}/${proto} may still be present; check manually." >&2
    return 1
}

apply_native_firewall_rules_from_state() {
    [[ ! -e "$ABOX_FW_STATE" && ! -L "$ABOX_FW_STATE" ]] && return 0
    # G3-07 (arb-B): hold the state lock for the whole replay -- read,
    # validate, apply, final verify -- like the three writers do. A
    # replay that reads the state file and then applies from stale
    # input while a cleanup deletes the rules and the records leaves a
    # live rule with no record.
    _abox_fw_state_lock || return 1
    # C-2 (L10-fix pattern): save/restore the caller's RETURN trap, so
    # the unlock does not linger and refire on ancestor returns.
    local _fw_caller_trap=''
    _fw_caller_trap=$(trap -p RETURN 2>/dev/null || true)
    trap '_abox_fw_state_unlock; if [[ -n "${_fw_caller_trap:-}" ]]; then eval "$_fw_caller_trap"; else trap - RETURN; fi; true' RETURN
    validate_native_firewall_state_file "$ABOX_FW_STATE" || return 1
    local backend spec proto scope zone extra fw_spec failed=0 _orc=0 _rrc=0 backend_out=''
    # R2-34: capture the replay input now (before the probe, which is
    # when the file can be swapped or truncated under us). After the
    # loop, the input must be unchanged and every expected record must
    # have been processed; a mid-read truncation looks like EOF and
    # would otherwise report success with work unapplied.
    local _replay_total=0 _replay_done=0 _replay_sha='' _replay_sha_now='' _replay_stat='' _replay_stat_now='' _grc=0
    # B3-T2-R2b (GPT re-review): fingerprint the replay input
    # fail-closed. The old `grep -c ... || echo 0` made a zero-line
    # file yield "0\n0", which turned the `(( done != total ))` check
    # below into a syntax error that silently evaluated false; and an
    # empty sha256sum capture compared equal to another empty capture.
    # A count is only usable when grep succeeded (rc 0) or the file is
    # genuinely empty (rc 1 with "0"); a digest is only usable when it
    # is 64 hex chars. The stat (inode/size/mtime) binds the later
    # reads to these same bytes: a file swapped between here and the
    # loop, or swapped back during the loop, no longer passes the
    # final comparisons.
    _replay_total=$(grep -c . "$ABOX_FW_STATE" 2>/dev/null); _grc=$?
    _replay_sha=$(sha256sum "$ABOX_FW_STATE" 2>/dev/null | awk '{print $1}')
    _replay_stat=$(stat -c '%i %s %y' "$ABOX_FW_STATE" 2>/dev/null)
    if (( _grc != 0 && _grc != 1 )) || [[ ! "$_replay_total" =~ ^[0-9]+$ ]] || [[ ! "$_replay_sha" =~ ^[0-9a-f]{64}$ ]] || [[ -z "$_replay_stat" ]]; then
        echo "A-Box firewall replay: cannot fingerprint the state file reliably; refusing to replay." >&2
        return 1
    fi
    # R5-12: a failed backend probe prints nothing, so the old text-only
    # test passed an empty string through this gate. Require rc 0 too.
    backend_out=$(firewall_backend 2>/dev/null) || return 1
    [[ -n "$backend_out" && "$backend_out" != 'nftables-unsupported' ]] || return 1
    # R2-34: the loop input is opened by the `done < file` redirect; a
    # file swapped for a directory (or removed) after validation would
    # make `read` fail and, under set -u, abort the subshell instead of
    # failing cleanly. Re-check the input is still a regular file
    # immediately before the loop.
    if [[ ! -f "$ABOX_FW_STATE" || -L "$ABOX_FW_STATE" ]]; then
        echo "A-Box firewall replay: state file is no longer a regular file; refusing to replay." >&2
        return 1
    fi
    # B3-T2-R2b: the probe above is when the file can be swapped under
    # us. Re-stat before opening the loop input: a mismatch means the
    # validated bytes are gone, so refuse before any record is applied.
    _replay_stat_now=$(stat -c '%i %s %y' "$ABOX_FW_STATE" 2>/dev/null)
    if [[ -z "$_replay_stat_now" || "$_replay_stat_now" != "$_replay_stat" ]]; then
        echo "A-Box firewall replay: state file changed during replay; refusing to replay." >&2
        return 1
    fi
    # FW-09 (20261203): pin the firewalld zone once for the whole
    # replay (as allowPort does, R9C6-01). Zone-less records used to
    # resolve the zone per call through firewalld_cmd /
    # firewalld_port_state, so a default-zone change between the
    # absence check and the add put the port in another zone while the
    # verify passed there. A failed pin leaves _replay_zone empty and
    # zone-less records fall back to per-call resolution (which then
    # fails closed on its own query errors, as before).
    local _replay_zone='' _rzone=''
    if [[ "$backend_out" == firewalld ]]; then
        _replay_zone=$(firewalld_zone_for_abox 2>/dev/null) || _replay_zone=''
    fi
    while IFS='|' read -r backend spec proto scope zone extra || [[ -n "$backend$spec$proto$scope$zone$extra" ]]; do
        [[ -n "$backend" ]] || continue
        _replay_done=$(( _replay_done + 1 ))
        # M3-B2 (P1-7): a record belongs to exactly one backend. Restoring
        # a firewalld record while ufw is selected (or vice versa) would
        # apply the rule to another manager and still report success.
        # Refuse foreign-backend records instead of applying them.
        if [[ "$backend" != "$backend_out" ]]; then failed=1; continue; fi
        case "$backend" in
            ufw)
                if ! command -v ufw >/dev/null 2>&1; then failed=1; continue; fi
                ufw_owned_rule_exists "$spec" "$proto"; _orc=$?
                if (( _orc == 0 )); then
                    # R5C6-03: owned means ANY family survives; a
                    # deleted v6 counterpart must still be restored.
                    # Only skip when every applicable family is present.
                    if _ufw_owned_families_complete "$spec" "$proto"; then
                        :
                    else
                        # R5-13: re-running `ufw allow` here would adopt
                        # a foreign same-spec rule in the missing family
                        # by rewriting its comment to A-Box. After
                        # completing, verify ALL families, not just any.
                        local _foreign_rc=0
                        if _ufw_missing_family_has_foreign "$spec" "$proto"; then
                            _foreign_rc=0
                        else
                            _foreign_rc=$?
                        fi
                        case "$_foreign_rc" in
                            1)
                                ufw allow proto "$proto" from any to any port "$spec" comment "A-Box-${spec}-${proto}" >/dev/null 2>&1 || { failed=1; continue; }
                                _ufw_owned_families_complete "$spec" "$proto" || { failed=1; continue; }
                                ;;
                            *)
                                failed=1
                                continue
                                ;;
                        esac
                    fi
                elif (( _orc == 2 )); then
                    # R3C6-06: unknown UFW state; never mutate on a blind "absent".
                    failed=1; continue
                elif (( _orc == 1 )); then
                    ufw_rule_exists "$spec" "$proto"; _rrc=$?
                    if (( _rrc == 0 )); then
                        # A foreign equivalent rule must never be adopted as A-Box-owned.
                        failed=1
                        continue
                    elif (( _rrc == 2 )); then
                        failed=1; continue
                    elif (( _rrc == 1 )); then
                        if ! ufw allow proto "$proto" from any to any port "$spec" comment "A-Box-${spec}-${proto}" >/dev/null 2>&1; then
                            # B3-T2-R2b: a nonzero allow can still have
                            # added one family. Reverse what it may
                            # have added instead of leaving a partial
                            # rule live while reporting failure.
                            _ufw_rollback_first_creation "$spec" "$proto" || true
                            failed=1; continue
                        fi
                        # 03d-M02: first creation must verify ALL
                        # families, not just any: a single surviving
                        # family must not count as success, or the
                        # deleted counterpart is never replenished.
                        if ! _ufw_owned_families_complete "$spec" "$proto"; then
                            # R2-32(e): both families were absent before
                            # this allow, so the only owned rule is the
                            # partial add just made: reverse it instead
                            # of leaving a half-created rule live while
                            # reporting failure.
                            _ufw_rollback_first_creation "$spec" "$proto" || true
                            failed=1; continue
                        fi
                    else
                        # R2-32(c/d): an unexpected query status (not
                        # 0/1/2) must not flow through the absent branch
                        # into a successful allow.
                        failed=1; continue
                    fi
                else
                    # R2-32(c/d): same for the owned query: only a
                    # confirmed absence (rc 1) may reach the allow.
                    failed=1; continue
                fi
                ;;
            firewalld)
                fw_spec=$(port_spec_for_firewalld "$spec") || { failed=1; continue; }
                command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 || { failed=1; continue; }
                # FW-09: a zone-less record uses the zone pinned before
                # the loop; a record with its own zone keeps it.
                _rzone="$_replay_zone"
                [[ -n "$zone" ]] && _rzone="$zone"
                if [[ "$scope" == runtime ]]; then
                    firewalld_port_state "$spec" "$proto" runtime "$_rzone"
                    case $? in
                        0) : ;;
                        1) if [[ -n "$_rzone" ]]; then command firewall-cmd --zone="$_rzone" --add-port="${fw_spec}/${proto}" >/dev/null 2>&1; else firewalld_cmd --add-port="${fw_spec}/${proto}" >/dev/null 2>&1; fi || { failed=1; continue; } ;;
                        *) failed=1; continue ;;
                    esac
                    firewalld_port_state "$spec" "$proto" runtime "$_rzone" || failed=1
                elif [[ "$scope" == permanent ]]; then
                    firewalld_port_state "$spec" "$proto" permanent "$_rzone"
                    case $? in
                        0) : ;;
                        1) if [[ -n "$_rzone" ]]; then command firewall-cmd --zone="$_rzone" --permanent --add-port="${fw_spec}/${proto}" >/dev/null 2>&1; else firewalld_cmd --permanent --add-port="${fw_spec}/${proto}" >/dev/null 2>&1; fi || { failed=1; continue; } ;;
                        *) failed=1; continue ;;
                    esac
                    firewalld_port_state "$spec" "$proto" permanent "$_rzone" || failed=1
                else
                    failed=1
                fi
                ;;
            *) failed=1 ;;
        esac
    done < "$ABOX_FW_STATE"
    # B3-T2-R2b: same binding after the loop: a swap (or a swap-back)
    # during the loop must not pass the final comparisons below.
    _replay_stat_now=$(stat -c '%i %s %y' "$ABOX_FW_STATE" 2>/dev/null)
    if [[ -z "$_replay_stat_now" || "$_replay_stat_now" != "$_replay_stat" ]]; then
        echo "A-Box firewall replay: state file changed during replay; refusing to report success." >&2
        failed=1
    fi
    # R2-34: the `(( failed == 0 ))` verdict below never checked
    # whether the loop actually read every record. A mid-read
    # truncation looks like EOF (zero more iterations, failed stays 0)
    # and an incomplete replay reports success. Fail when the input
    # changed under the loop or fewer records were processed than the
    # validated input held.
    if (( _replay_done != _replay_total )); then
        echo "A-Box firewall replay: only ${_replay_done} of ${_replay_total} state records were processed; refusing to report success." >&2
        failed=1
    fi
    _replay_sha_now=$(sha256sum "$ABOX_FW_STATE" 2>/dev/null | awk '{print $1}')
    if [[ ! "$_replay_sha_now" =~ ^[0-9a-f]{64}$ ]] || [[ "$_replay_sha_now" != "$_replay_sha" ]]; then
        echo "A-Box firewall replay: state file changed during replay; refusing to report success." >&2
        failed=1
    fi
    (( failed == 0 ))
}

# M3-B2 (P1-1): $IPT/$IPT6 may be unset when a caller never ran
# init_system_environment() (e.g. the --vless-enc CLI path): every bare
# read aborts under `set -u`. Lazily initialise both to the system
# binaries (keeping any existing non-empty value and the /sbin
# fallback), so no 05 function aborts on an unset variable.
_iptables_cmds_init() {
    : "${IPT:=$(command -v iptables || printf '%s\n' /sbin/iptables)}"
    : "${IPT6:=$(command -v ip6tables || printf '%s\n' /sbin/ip6tables)}"
}

# M3-B2 (P0-6): $IPT must not name a v6 binary and $IPT6 must not name
# a v4 binary, and the two must not be the same string. The xtables
# tools dispatch on argv[0], so a v4-named $IPT6 would silently run
# every "v6" query against the v4 table. Only provably-wrong names are
# rejected (a mock/wrapper name that is neither is allowed); the inode
# is deliberately NOT compared -- iptables and ip6tables are often one
# multi-call binary reached through different names.
_iptables_family_ok() {
    local _b4="${IPT:-}" _b6="${IPT6:-}"
    [[ -n "$_b4" && -n "$_b6" ]] || return 1
    [[ "$_b4" != "$_b6" ]] || return 1
    _b4="${_b4##*/}"; _b6="${_b6##*/}"
    [[ "$_b4" == ip6tables* ]] && return 1
    [[ "$_b6" == iptables || "$_b6" == iptables-* ]] && return 1
    return 0
}

iptables_rule_check() {
    local cmd="$1" rc; shift
    if _iptables_q "$cmd" -C "$@" 2>/dev/null; then
        return 0
    else
        rc=$?
    fi
    case "$rc" in
        1) return 1 ;;
        *) return 2 ;;
    esac
}

# M3-B2 (P1-5a): delete the A-Box ACCEPT rule for $2/$3 via $1 when
# present; 0 when it is absent afterwards, 1 when its state cannot be
# determined or the delete fails.
_iptables_delete_owned_rule() {
    local cmd="$1" proto="$2" spec="$3" _rc
    if iptables_rule_check "$cmd" INPUT -p "$proto" --dport "$spec" -m comment --comment "A-Box-${spec}-${proto}" -j ACCEPT; then _rc=0; else _rc=$?; fi
    if (( _rc == 0 )); then
        _iptables_do "$cmd" -D INPUT -p "$proto" --dport "$spec" -m comment --comment "A-Box-${spec}-${proto}" -j ACCEPT >/dev/null 2>&1 || return 1
        if iptables_rule_check "$cmd" INPUT -p "$proto" --dport "$spec" -m comment --comment "A-Box-${spec}-${proto}" -j ACCEPT; then _rc=0; else _rc=$?; fi
        (( _rc == 1 )) || return 1
    elif (( _rc != 1 )); then
        return 1
    fi
    return 0
}

# M3-B2 (P1-5): apply the v6 ACCEPT for $1/$2 (spec/proto) with $IPT6:
# 0 = present afterwards, 1 = failed (caller rolls back v4). Verifies
# presence after insert: an insert that reports success without
# installing the rule must not pass (P1-5b).
_allowport_ipt_apply_v6() {
    local spec="$1" type="$2" check_rc=0
    command -v ip6tables >/dev/null 2>&1 || return 1
    _iptables_q "$IPT6" -S INPUT >/dev/null 2>&1 || return 1
    if iptables_rule_check "$IPT6" INPUT -p "$type" --dport "$spec" -m comment --comment "A-Box-${spec}-${type}" -j ACCEPT; then check_rc=0; else check_rc=$?; fi
    case "$check_rc" in
        0) return 0 ;;
        1)
            _iptables_do "$IPT6" -I INPUT -p "$type" --dport "$spec" -m comment --comment "A-Box-${spec}-${type}" -j ACCEPT >/dev/null 2>&1 || return 1
            # G3-05 (arb-B): a failed post-insert re-check must not
            # leave the just-inserted rule live: undo it with a direct
            # -D before returning 1. (Not _iptables_delete_owned_rule:
            # it is gated on the same query that just errored, so it
            # would never issue the delete.)
            if iptables_rule_check "$IPT6" INPUT -p "$type" --dport "$spec" -m comment --comment "A-Box-${spec}-${type}" -j ACCEPT; then
                return 0
            else
                _iptables_do "$IPT6" -D INPUT -p "$type" --dport "$spec" -m comment --comment "A-Box-${spec}-${type}" -j ACCEPT >/dev/null 2>&1 || true
                return 1
            fi
            ;;
        *) return 1 ;;
    esac
}
# F12: removed zero-call restore_iptables_saved_snapshot (duplicate dead code)

allowPort() {
    local raw_port="$1" type="${2:-tcp}" backend spec fw_spec runtime=0 permanent=0 added_runtime=0 added_permanent=0 _orc=0 _rrc=0 _zone='' _uncovered_out='' _sub='' _rec_failed=0 _rb_failed=0 _sirc=0 _allow_rc=0
    local _before_counts='' _before_c4=0 _before_c6=0
    local -a _uncovered_runtime=() _uncovered_permanent=()
    # GPT-REV-08: the already-allowed subranges inside the spec,
    # snapshotted before each ADD (newline-joined) so a rollback can
    # restore the pre-existing coverage after removing the merged token.
    local _covered_out='' _covered_runtime_str='' _covered_permanent_str=''
    spec=$(normalize_port_spec "$raw_port") || die "$(tprintf fw2_bad_port "$raw_port")"
    [[ "$type" == tcp || "$type" == udp ]] || die "$(tprintf fw2_bad_proto "$type")"
    backend=$(firewall_backend)
    case "$backend" in
        iptables|ufw|firewalld) ;;
        *) die "$(tprintf fw2_nft "$backend")" ;;
    esac
    case "$backend" in
        ufw)
            ufw_owned_rule_exists "$spec" "$type"; _orc=$?
            if (( _orc == 0 )); then
                # R5-14: owned in one family is not complete; complete
                # the other family, unless it holds a foreign rule or
                # its state is unknown (die either way: the record has
                # no family dimension, so a partial success cannot be
                # recorded honestly). Verify ALL families afterwards.
                if ! _ufw_owned_families_complete "$spec" "$type"; then
                    local _foreign_rc=0
                    if _ufw_missing_family_has_foreign "$spec" "$type"; then
                        _foreign_rc=0
                    else
                        _foreign_rc=$?
                    fi
                    case "$_foreign_rc" in
                        1)
                            # M3-B2 (P0-1/P1-2A): snapshot owned-rule
                            # counts per family BEFORE completing the
                            # missing family. A failed snapshot dies
                            # here, before any mutation: a failed query
                            # must never become an empty before-image
                            # whose rollback deletes the pre-existing
                            # family's rule.
                            _before_counts=$(_ufw_owned_family_counts "$spec" "$type" 2>/dev/null) || die "$(tprintf fw2_ufw_unknown "${spec}/${type}")"
                            read -r _before_c4 _before_c6 <<< "$_before_counts"
                            # FW-10 (20261203): a non-zero `ufw allow`
                            # can still have added one family -- the old
                            # `|| die` skipped the family check and the
                            # rollback below, leaving a single-family
                            # opening with no record. Capture the rc,
                            # run the same check+rollback, then die.
                            _allow_rc=0
                            ufw allow proto "$type" from any to any port "$spec" comment "A-Box-${spec}-${type}" >/dev/null 2>&1 || _allow_rc=$?
                            if (( _allow_rc != 0 )); then
                                if ! _ufw_owned_families_complete "$spec" "$type"; then
                                    _rb_failed=0
                                    _ufw_rollback_added_family "$spec" "$type" 0 "$_before_c4" >/dev/null 2>&1 || _rb_failed=1
                                    _ufw_rollback_added_family "$spec" "$type" 1 "$_before_c6" >/dev/null 2>&1 || _rb_failed=1
                                    if (( _rb_failed == 1 )); then
                                        msg "${YELLOW}$(tprintf fw2_ufw_rb_fail "${spec}/${type}")${NC}"
                                    fi
                                fi
                                die "$(tprintf fw2_ufw_allow "${spec}/${type}")"
                            fi
                            if ! _ufw_owned_families_complete "$spec" "$type"; then
                                # M3-B2 (P1-2B1): verify failure rolls
                                # back ONLY the families this call
                                # added; a failed rollback is reported,
                                # not swallowed.
                                _rb_failed=0
                                _ufw_rollback_added_family "$spec" "$type" 0 "$_before_c4" >/dev/null 2>&1 || _rb_failed=1
                                _ufw_rollback_added_family "$spec" "$type" 1 "$_before_c6" >/dev/null 2>&1 || _rb_failed=1
                                if (( _rb_failed == 1 )); then
                                    msg "${YELLOW}$(tprintf fw2_ufw_rb_fail "${spec}/${type}")${NC}"
                                fi
                                die "$(tprintf fw2_ufw_verify "${spec}/${type}")"
                            fi
                            ;;
                        0)
                            die "$(tprintf fw2_ufw_partial_foreign "${spec}/${type}")"
                            ;;
                        *)
                            die "$(tprintf fw2_ufw_unknown "${spec}/${type}")"
                            ;;
                    esac
                fi
                if ! record_native_firewall_rule ufw "$spec" "$type" rule; then
                    # M3-B2 (P0-1/P1-2C): roll back ONLY the families
                    # this call added (count-based, immune to the
                    # number shift an insert causes). When no
                    # completion happened the counts are unset and
                    # there is nothing to roll back.
                    if [[ -n "$_before_counts" ]]; then
                        _rb_failed=0
                        _ufw_rollback_added_family "$spec" "$type" 0 "$_before_c4" >/dev/null 2>&1 || _rb_failed=1
                        _ufw_rollback_added_family "$spec" "$type" 1 "$_before_c6" >/dev/null 2>&1 || _rb_failed=1
                        if (( _rb_failed == 1 )); then
                            msg "${YELLOW}$(tprintf fw2_ufw_rb_fail "${spec}/${type}")${NC}"
                        fi
                    fi
                    die "$(tr_msg fw2_ufw_record)"
                fi
            elif (( _orc == 2 )); then
                die "$(tprintf fw2_ufw_unknown "${spec}/${type}")"
            else
                ufw_rule_exists "$spec" "$type"; _rrc=$?
                if (( _rrc == 0 )); then
                    # G3-02 (arb-B): a foreign same-spec rule must
                    # never be adopted. `ufw allow` with the A-Box
                    # comment does NOT create an independent rule:
                    # UFW rewrites the existing rule's comment, so
                    # A-Box would record it as owned and a later
                    # uninstall would delete the admin's rule. Die
                    # like the partial-family path above instead of
                    # falling through to `ufw allow`.
                    die "$(tprintf fw2_ufw_partial_foreign "${spec}/${type}")"
                elif (( _rrc == 2 )); then
                    die "$(tprintf fw2_ufw_unknown "${spec}/${type}")"
                fi
                # FW-10 (20261203): same as the completion path above:
                # a non-zero allow can still have added one family.
                # First creation had no owned rules before, so a blanket
                # delete removes only what this call added.
                _allow_rc=0
                ufw allow proto "$type" from any to any port "$spec" comment "A-Box-${spec}-${type}" >/dev/null 2>&1 || _allow_rc=$?
                if (( _allow_rc != 0 )); then
                    if ! _ufw_owned_families_complete "$spec" "$type"; then
                        if ! ufw_delete_owned_rules "$spec" "$type" >/dev/null 2>&1; then
                            msg "${YELLOW}$(tprintf fw2_ufw_rb_fail "${spec}/${type}")${NC}"
                        fi
                    fi
                    die "$(tprintf fw2_ufw_allow "${spec}/${type}")"
                fi
                # 03d-M02: first creation must verify ALL
                # families, not just any: a single surviving
                # family is a failed install, compensated by
                # deleting the partial rule, never recorded.
                if ! _ufw_owned_families_complete "$spec" "$type"; then
                    # M3-B2 (P1-2B1/B2): first creation had no owned
                    # rules before, so a blanket delete removes only
                    # what this call added; a failed rollback is
                    # reported, not swallowed.
                    if ! ufw_delete_owned_rules "$spec" "$type" >/dev/null 2>&1; then
                        msg "${YELLOW}$(tprintf fw2_ufw_rb_fail "${spec}/${type}")${NC}"
                    fi
                    die "$(tprintf fw2_ufw_verify "${spec}/${type}")"
                fi
                if ! record_native_firewall_rule ufw "$spec" "$type" rule; then
                    if ! ufw_delete_owned_rules "$spec" "$type" >/dev/null 2>&1; then
                        msg "${YELLOW}$(tprintf fw2_ufw_rb_fail "${spec}/${type}")${NC}"
                    fi
                    die "$(tprintf fw2_ufw_record_rb "${spec}/${type}")"
                fi
            fi
            return 0
            ;;
        firewalld)
            fw_spec=$(port_spec_for_firewalld "$spec") || die "$(tprintf fw2_fwd_convert "$spec")"
            # R9C6-01: pin the zone once for the whole operation.
            # Resolving it per call lets a mid-operation default-zone
            # change record an A-zone add as B-zone owned (and later
            # delete B's foreign rule while leaving the A opening).
            _zone=$(firewalld_zone_for_abox) || die "$(tr_msg fw2_fwd_runtime_q)"
            firewalld_port_state "$spec" "$type" runtime "$_zone"
            case $? in 0) runtime=1 ;; 1) runtime=0 ;; *) die "$(tr_msg fw2_fwd_runtime_q)" ;; esac
            firewalld_port_state "$spec" "$type" permanent "$_zone"
            case $? in 0) permanent=1 ;; 1) permanent=0 ;; *) die "$(tr_msg fw2_fwd_perm_q)" ;; esac
            if [[ "$runtime" == 0 ]]; then
                # R8C6-02: firewalld coalesces an added range with
                # already-allowed ports, so recording the whole range
                # would claim (and later delete) foreign allowances.
                # Snapshot the not-yet-allowed subranges first; only
                # those are recorded and, on rollback, removed.
                _uncovered_out=$(firewalld_uncovered_port_specs "$spec" "$type" runtime "$_zone") || die "$(tr_msg fw2_fwd_runtime_q)"
                _uncovered_runtime=()
                while IFS= read -r _sub; do [[ -n "$_sub" ]] && _uncovered_runtime+=("$_sub"); done <<< "$_uncovered_out"
                if (( ${#_uncovered_runtime[@]} == 0 )); then die "$(tr_msg fw2_fwd_runtime_q)"; fi
                # GPT-REV-08: snapshot the already-allowed subranges
                # inside the spec before the ADD -- the merged token
                # carries them too, so a rollback must restore them
                # (a foreign allowance inside the range, e.g. an admin's
                # SSH port, must not be left closed).
                _covered_out=$(firewalld_covered_port_specs "$spec" "$type" runtime "$_zone") || die "$(tr_msg fw2_fwd_runtime_q)"
                _covered_runtime_str="$_covered_out"
                firewalld_cmd_zone "$_zone" --add-port="${fw_spec}/${type}" >/dev/null 2>&1 || die "$(tprintf fw2_fwd_runtime_add "${fw_spec}/${type}")"
                added_runtime=1
                _rec_failed=0
                for _sub in "${_uncovered_runtime[@]}"; do
                    record_native_firewall_rule firewalld "$_sub" "$type" runtime "$_zone" || { _rec_failed=1; break; }
                done
                if (( _rec_failed == 1 )); then
                    # R5-15: mirror the permanent 2qp rollback: verify
                    # each runtime port is really gone, forget its
                    # record only then; a failed forget still counts
                    # as rollback failure (do not swallow it).
                    # FW-08: use the helper (full-spec exact-token
                    # removal) instead of the subrange --remove-port
                    # loop, which cannot match the coalesced token.
                    _rb_failed=0
                    _allowport_firewalld_rollback_runtime "$type" "$_zone" "$spec" "$_covered_runtime_str" "${_uncovered_runtime[@]}" || _rb_failed=1
                    if (( _rb_failed == 1 )); then
                        msg "${YELLOW}$(tprintf fw2_fwd_rb_fail "${fw_spec}/${type}")${NC}"
                    fi
                    die "$(tr_msg fw2_fwd_runtime_record)"
                fi
            fi
            if [[ "$permanent" == 0 ]]; then
                # M3-B2 (P1-4a): a permanent-planning failure must roll
                # back the runtime opening (and its record) added above
                # before dying -- the old `|| die` left both behind.
                if ! _uncovered_out=$(firewalld_uncovered_port_specs "$spec" "$type" permanent "$_zone"); then
                    if [[ "$added_runtime" == 1 ]]; then
                        if ! _allowport_firewalld_rollback_runtime "$type" "$_zone" "$spec" "$_covered_runtime_str" "${_uncovered_runtime[@]}"; then
                            msg "${YELLOW}$(tprintf fw2_fwd_rb_fail "${fw_spec}/${type}")${NC}"
                        fi
                    fi
                    die "$(tr_msg fw2_fwd_perm_q)"
                fi
                _uncovered_permanent=()
                while IFS= read -r _sub; do [[ -n "$_sub" ]] && _uncovered_permanent+=("$_sub"); done <<< "$_uncovered_out"
                if (( ${#_uncovered_permanent[@]} == 0 )); then die "$(tr_msg fw2_fwd_perm_q)"; fi
                # GPT-REV-08: snapshot the already-allowed permanent
                # subranges before the ADD (same reason as runtime).
                _covered_out=$(firewalld_covered_port_specs "$spec" "$type" permanent "$_zone") || die "$(tr_msg fw2_fwd_perm_q)"
                _covered_permanent_str="$_covered_out"
                if ! firewalld_cmd_zone "$_zone" --permanent --add-port="${fw_spec}/${type}" >/dev/null 2>&1; then
                    if [[ "$added_runtime" == 1 ]]; then
                        # R15C6-02: forget a runtime record only after its
                        # removal succeeded AND absence is confirmed
                        # (state query == 1). A failed removal keeps its
                        # record, or the still-open port becomes untracked.
                        # FW-08: use the helper (full-spec exact-token
                        # removal) instead of the subrange --remove-port
                        # loop, which cannot match the coalesced token.
                        _rb_failed=0
                        _allowport_firewalld_rollback_runtime "$type" "$_zone" "$spec" "$_covered_runtime_str" "${_uncovered_runtime[@]}" || _rb_failed=1
                        if (( _rb_failed == 1 )); then
                            msg "${YELLOW}$(tprintf fw2_fwd_rb_fail "${fw_spec}/${type}")${NC}"
                        fi
                    fi
                    die "$(tprintf fw2_fwd_perm_add "${fw_spec}/${type}")"
                fi
                added_permanent=1
                _rec_failed=0
                for _sub in "${_uncovered_permanent[@]}"; do
                    record_native_firewall_rule firewalld "$_sub" "$type" permanent "$_zone" || { _rec_failed=1; break; }
                done
                if (( _rec_failed == 1 )); then
                    # 2qp: mirror the R15C6-02 runtime gate for the
                    # permanent records — forget a permanent record only
                    # after its removal succeeded AND absence is
                    # confirmed (state query == 1). A failed removal
                    # keeps its record; a later cleanup finds the port
                    # already absent and forgets the stale record.
                    # FW-08: use the helpers (full-spec exact-token
                    # removal) instead of the subrange --remove-port
                    # loops, which cannot match the coalesced token.
                    _rb_failed=0
                    _allowport_firewalld_rollback_permanent "$type" "$_zone" "$spec" "$_covered_permanent_str" "${_uncovered_permanent[@]}" || _rb_failed=1
                    if (( _rb_failed == 1 )); then
                        msg "${YELLOW}$(tprintf fw2_fwd_rb_fail "${fw_spec}/${type}")${NC}"
                    fi
                    if [[ "$added_runtime" == 1 ]]; then
                        # R15C6-02: forget a runtime record only after its
                        # removal succeeded AND absence is confirmed
                        # (state query == 1). A failed removal keeps its
                        # record, or the still-open port becomes untracked.
                        _rb_failed=0
                        _allowport_firewalld_rollback_runtime "$type" "$_zone" "$spec" "$_covered_runtime_str" "${_uncovered_runtime[@]}" || _rb_failed=1
                        if (( _rb_failed == 1 )); then
                            msg "${YELLOW}$(tprintf fw2_fwd_rb_fail "${fw_spec}/${type}")${NC}"
                        fi
                    fi
                    die "$(tr_msg fw2_fwd_perm_record)"
                fi
            fi
            # M3-B2 (P1-4b): a final-verification failure must roll back
            # BOTH openings (and their records) added by this call before
            # dying -- the old `|| die` left live openings and records
            # behind while reporting failure.
            if ! firewalld_port_state "$spec" "$type" runtime "$_zone"; then
                _rb_failed=0
                if [[ "$added_runtime" == 1 ]]; then
                    _allowport_firewalld_rollback_runtime "$type" "$_zone" "$spec" "$_covered_runtime_str" "${_uncovered_runtime[@]}" || _rb_failed=1
                fi
                if [[ "$added_permanent" == 1 ]]; then
                    _allowport_firewalld_rollback_permanent "$type" "$_zone" "$spec" "$_covered_permanent_str" "${_uncovered_permanent[@]}" || _rb_failed=1
                fi
                if (( _rb_failed == 1 )); then
                    msg "${YELLOW}$(tprintf fw2_fwd_rb_fail "${fw_spec}/${type}")${NC}"
                fi
                die "$(tr_msg fw2_fwd_runtime_verify)"
            fi
            if ! firewalld_port_state "$spec" "$type" permanent "$_zone"; then
                _rb_failed=0
                if [[ "$added_runtime" == 1 ]]; then
                    _allowport_firewalld_rollback_runtime "$type" "$_zone" "$spec" "$_covered_runtime_str" "${_uncovered_runtime[@]}" || _rb_failed=1
                fi
                if [[ "$added_permanent" == 1 ]]; then
                    _allowport_firewalld_rollback_permanent "$type" "$_zone" "$spec" "$_covered_permanent_str" "${_uncovered_permanent[@]}" || _rb_failed=1
                fi
                if (( _rb_failed == 1 )); then
                    msg "${YELLOW}$(tprintf fw2_fwd_rb_fail "${fw_spec}/${type}")${NC}"
                fi
                die "$(tr_msg fw2_fwd_perm_verify)"
            fi
            return 0
            ;;
    esac
    # Item2: the --vless-enc CLI path never runs init_system_environment()
    # (menu path only) and the 06 assignment lives inside the
    # socket_probe.sh heredoc, so IPT/IPT6 may be unset here under
    # `set -u`. Lazily initialise on the shared iptables path, keeping
    # any existing non-empty value and the /sbin fallback. This is not
    # an availability proof: the v6 checks below still run.
    : "${IPT:=$(command -v iptables || printf '%s\n' /sbin/iptables)}"
    : "${IPT6:=$(command -v ip6tables || printf '%s\n' /sbin/ip6tables)}"
    # M3-B2 (P0-6a): a proven-wrong family mapping (same string, or a v6
    # name on the v4 slot / vice versa) must fail before any mutation:
    # otherwise every "v6" query silently runs against the v4 table.
    _iptables_family_ok || die "$(tprintf fw2_ipt_family "${spec}/${type}")"
    # R3C6-08 + R2-09a/b: when the host has IPv6, the v6 rule is required,
    # not optional. Fail BEFORE touching IPv4 if ip6tables is missing or
    # the v6 table cannot be queried, instead of silently skipping v6
    # and reporting success with the port still unreachable over v6.
    # The requirement is evaluated ONCE, from the OBJECTIVE check
    # host_has_usable_ipv6 -- not the preference-aware has_ipv6 (a
    # .ip-pref=ipv4 host still receives v6 traffic when it holds v6
    # addresses, and a probe that flips false mid-call must not drop
    # the v6 leg after the v4 rule was already installed).
    local _v6_required=0
    if host_has_usable_ipv6; then _v6_required=1; fi
    if (( _v6_required == 1 )); then
        command -v ip6tables >/dev/null 2>&1 || die "$(tprintf fw2_v6_missing "${spec}/${type}")"
        _iptables_q "$IPT6" -S INPUT >/dev/null 2>&1 || die "$(tprintf fw2_v6_check "${spec}/${type}")"
    fi
    local check_rc=0 _v4_added=0
    if iptables_rule_check "$IPT" INPUT -p "$type" --dport "$spec" -m comment --comment "A-Box-${spec}-${type}" -j ACCEPT; then check_rc=0; else check_rc=$?; fi
    case "$check_rc" in
        0) ;;
        1)
            _iptables_do "$IPT" -I INPUT -p "$type" --dport "$spec" -m comment --comment "A-Box-${spec}-${type}" -j ACCEPT >/dev/null 2>&1 || die "$(tprintf fw2_v4_allow "${spec}/${type}")"
            _v4_added=1
            # M3-B2 (P1-5b): an insert that reports success without
            # installing the rule must not pass: re-verify presence.
            # G3-05 (arb-B): the re-check runs AFTER _v4_added=1, and
            # a failed re-check first undoes the just-added rule with
            # a direct -D (not _iptables_delete_owned_rule: it is
            # gated on the same query that just errored, so it would
            # never issue the delete), then verifies the rule is gone
            # and warns if it cannot be proven gone, before dying.
            if iptables_rule_check "$IPT" INPUT -p "$type" --dport "$spec" -m comment --comment "A-Box-${spec}-${type}" -j ACCEPT; then
                :
            else
                _iptables_do "$IPT" -D INPUT -p "$type" --dport "$spec" -m comment --comment "A-Box-${spec}-${type}" -j ACCEPT >/dev/null 2>&1 || true
                if iptables_rule_check "$IPT" INPUT -p "$type" --dport "$spec" -m comment --comment "A-Box-${spec}-${type}" -j ACCEPT; then check_rc=0; else check_rc=$?; fi
                if (( check_rc != 1 )); then
                    msg "${YELLOW}$(tprintf fw2_ipt_rb_fail "${spec}/${type}")${NC}"
                fi
                die "$(tprintf fw2_v4_allow "${spec}/${type}")"
            fi
            ;;
        *) die "$(tprintf fw2_v4_check "${spec}/${type}")" ;;
    esac
    # R16-F06-04 + M3-B2 (P1-5a): the second v6 query (after the IPv4
    # change) must fail the function, like the pre-check above -- never
    # silently skip v6 and report success with the port still
    # unreachable over v6. A v6 failure after the v4 insert rolls the
    # v4 rule back instead of dying with the port half-open. The
    # requirement is the single evaluation above (R2-09b): re-asking
    # the probe here let a flipped answer drop the v6 leg.
    if (( _v6_required == 1 )); then
        if ! _allowport_ipt_apply_v6 "$spec" "$type"; then
            if (( _v4_added == 1 )); then
                if ! _iptables_delete_owned_rule "$IPT" "$type" "$spec" >/dev/null 2>&1; then
                    msg "${YELLOW}$(tprintf fw2_ipt_rb_fail "${spec}/${type}")${NC}"
                fi
            fi
            die "$(tprintf fw2_v6_check "${spec}/${type}")"
        fi
    fi
}

remove_ss_open_accept_rules() {
    # $1 = port (default $SS_PORT), $2 = transports (default "tcp udp").
    # Generalized for 指定 IP 连接: any deployed inbound port, per-protocol
    # transport; the no-arg SS-2022 call keeps its exact old behaviour.
    _iptables_cmds_init
    local proto failed=0 comment check_rc
    local _port="${1:-${SS_PORT:-}}" _protos="${2:-tcp udp}"
    [[ -n "$_port" ]] || return 0
    for proto in $_protos; do
        comment="A-Box-${_port}-${proto}"
        while :; do
            if iptables_rule_check "$IPT" INPUT -p "$proto" --dport "$_port" -m comment --comment "$comment" -j ACCEPT; then check_rc=0; else check_rc=$?; fi
            case "$check_rc" in
                0) ;;
                1) break ;;
                *) failed=1; break ;;
            esac
            _iptables_do "$IPT" -D INPUT -p "$proto" --dport "$_port" -m comment --comment "$comment" -j ACCEPT >/dev/null 2>&1 || { failed=1; break; }
        done
        if iptables_rule_check "$IPT" INPUT -p "$proto" --dport "$_port" -m comment --comment "$comment" -j ACCEPT; then check_rc=0; else check_rc=$?; fi
        [[ "$check_rc" == 1 ]] || failed=1
        if ! command -v ip6tables >/dev/null 2>&1; then
            # S27: binary missing: this script could not have built v6
            # rules; skip the v6 segment (accepted narrow residue: the
            # binary was removed after the rules were built).
            :
        elif ! _iptables_q "$IPT6" -S INPUT >/dev/null 2>&1; then
            # S27: query failure (permission/lock/module) means v6 rules
            # may still be present; never report the cleanup as done.
            # R16-F06-07: no address evidence can excuse this -- having
            # no IPv6 address does not prove the kernel has no IPv6
            # firewall or no leftover rules.
            failed=1
        else
            while :; do
                if iptables_rule_check "$IPT6" INPUT -p "$proto" --dport "$_port" -m comment --comment "$comment" -j ACCEPT; then check_rc=0; else check_rc=$?; fi
                case "$check_rc" in
                    0) ;;
                    1) break ;;
                    *) failed=1; break ;;
                esac
                _iptables_do "$IPT6" -D INPUT -p "$proto" --dport "$_port" -m comment --comment "$comment" -j ACCEPT >/dev/null 2>&1 || { failed=1; break; }
            done
            if iptables_rule_check "$IPT6" INPUT -p "$proto" --dport "$_port" -m comment --comment "$comment" -j ACCEPT; then check_rc=0; else check_rc=$?; fi
            [[ "$check_rc" == 1 ]] || failed=1
        fi
    done
    (( failed == 0 ))
}

__abox_normalize_managed_rule_line() {
    local line="$1"
    line=${line//\"/}
    # H-12: no backreferences in ERE (musl treats \3 as literal '3');
    # one plain -e per protocol instead of a shared \3 group.
    line=$(printf '%s\n' "$line" | sed -E -e 's/(^|[[:space:]])-p[[:space:]]+tcp[[:space:]]+-m[[:space:]]+tcp([[:space:]]|$)/\1-p tcp\2/' -e 's/(^|[[:space:]])-p[[:space:]]+udp[[:space:]]+-m[[:space:]]+udp([[:space:]]|$)/\1-p udp\2/') || return 1
    printf '%s\n' "$line"
}

# D-01: main-script copy of __abox_firewall_unlock (heredoc copy at L3032 is
# written to firewall_restore.sh and never executed by the main shell).
# $1 = lock fd value. Closes it; caller clears its own lock_fd variable.
__abox_firewall_unlock() {
    local lock_fd="$1"
    # Guard empty lock_fd: `exec >&-` would close stdout.
    if [[ "$lock_fd" =~ ^[0-9]+$ ]]; then
        eval "exec ${lock_fd}>&-" 2>/dev/null || true
    fi
}

reorder_ss_whitelist_rules_one() {
    local cmd="$1" port="$2" proto="$3" wl_suffix="$4" drop_suffix="$5"
    local wl_comment="A-Box-${port}-${proto}-${wl_suffix}" drop_comment="A-Box-${port}-${proto}-${drop_suffix}"
    local wl_re="-m comment --comment[[:space:]]+\"?${wl_comment}(:A-Box-tmp-[0-9]+-[0-9]+)?\"?([[:space:]]|$)" drop_re="-m comment --comment[[:space:]]+\"?${drop_comment}(:A-Box-tmp-[0-9]+-[0-9]+)?\"?([[:space:]]|$)"
    local save_cmd="${cmd}-save" rules_output='' recovery_snapshot='' lock_file=/run/A-Box-firewall-reorder.lock lock_fd=''
    local original_rules_output='' current_rules_output='' current_line line i j n rule_no target_idx del_idx check_rc=0 mutated=0
    # R9 (F06-2, 加固): temporary markers distinguish the copies this
    # transaction inserts from pre-existing identical copies, so a
    # content delete can never remove the wrong twin. See P1'/P2'/P4'/P5'.
    local _tmp_marker="A-Box-tmp-$$-$RANDOM$RANDOM" _marked_line='' _marked_drop_line='' _delete_norm=''
    local -a _tmp_lines=()
    local current_interleave='' original_interleave='' expected_interleave=''
    local -a rules=() argv=() current_lines=() delete_lines=() delete_target_indices=() delete_rule_numbers=()
    local -A _rules_seen=()
    local _stripped_rule=''
    local -a original_target_lines=() original_target_positions=() expected_target_lines=()
    local -a current_target_lines=() current_foreign_lines=() original_foreign_rules=()

    # S54 (argon P3-2): unload the nested helpers on every return path
    # (RETURN trap fires once, when this function returns -- not on
    # nested calls -- and unset -f on an undefined name is harmless,
    # so early returns before the definitions below are safe).
    # C-2 (Gemini): save/restore the caller's RETURN trap (L10-fix pattern): a lingering trap refires on ancestor returns (fatal under set -u) and can delete an ancestor's live temp file.
    local _reorder_caller_trap=''
    _reorder_caller_trap=$(trap -p RETURN 2>/dev/null || true)
    trap 'unset -f capture_firewall_views firewall_state_matches_expected firewall_rollback firewall_rollback_inner _marked_line_for _expected_remove_first; if [[ -n "${_reorder_caller_trap:-}" ]]; then eval "$_reorder_caller_trap"; else trap - RETURN; fi; true' RETURN

    # M3-B2 (P1-9a): a missing iptables binary is unknown state, never
    # "nothing to reorder": the whitelist order cannot be verified, so
    # the caller must fail closed (rollback + die) instead of reporting
    # success with an unverified chain.
    command -v "$cmd" >/dev/null 2>&1 || return 1
    command -v "$save_cmd" >/dev/null 2>&1 || return 1
    # M3-B2 (P1-9b): a failed -S query is unknown state, never "no
    # rules": rules can persist while the address is temporarily
    # unavailable, so the old no-address excuse is removed.
    if ! _iptables_q "$cmd" -S INPUT >/dev/null 2>&1; then
        return 1
    fi
    if iptables_rule_check "$cmd" INPUT -p "$proto" --dport "$port" -m comment --comment "$drop_comment" -j DROP; then check_rc=0; else check_rc=$?; fi
    if (( check_rc == 1 )); then
        # R26 (F06-2): the -C check above only recognises the
        # canonical DROP. After an interrupted run only
        # tmp-marked copies may remain (P4' deleted the
        # canonical rules, P5' never ran); reorder_policy's
        # scan still triggers on them, so a tmp-marked DROP is
        # also a reason to proceed and rebuild the canonical
        # rules. No DROP of either form means nothing to do.
        # A failed scan query fails closed (return 1).
        local _scan_out='' _scan_rc=0 _scan_line _found_tmp_drop=0
        _scan_out=$(_iptables_q "$cmd" -S INPUT 2>/dev/null) || _scan_rc=$?
        if (( _scan_rc != 0 )); then return 1; fi
        while IFS= read -r _scan_line; do
            if [[ "$_scan_line" =~ $drop_re ]]; then _found_tmp_drop=1; break; fi
        done <<< "$_scan_out"
        if (( _found_tmp_drop )); then check_rc=0; fi
    fi
    case "$check_rc" in 0) ;; 1) return 0 ;; *) return 1 ;; esac

    [[ -d /run && ! -L /run ]] || return 1
    if [[ -e "$lock_file" || -L "$lock_file" ]]; then
        [[ -f "$lock_file" && ! -L "$lock_file" ]] || return 1
        [[ "$(stat -c %u:%g "$lock_file" 2>/dev/null || true)" == 0:0 ]] || return 1
        local lock_mode
        lock_mode=$(stat -c %a "$lock_file" 2>/dev/null) || return 1
        if [[ "$lock_mode" =~ ^[0-7]{3,4}$ ]]; then
            (( (8#$lock_mode & 8#077) == 0 )) || return 1
        else
            return 1
        fi
    else
        (umask 077; set -o noclobber; : > "$lock_file") 2>/dev/null || return 1
    fi
    # Open+flock before chown/chmod so the critical section starts immediately.
    exec {lock_fd}>>"$lock_file" || return 1
    flock -n "$lock_fd" || { [[ "$lock_fd" =~ ^[0-9]+$ ]] && eval "exec ${lock_fd}>&-"; return 1; }
    chown root:root "$lock_file" 2>/dev/null || { [[ "$lock_fd" =~ ^[0-9]+$ ]] && eval "exec ${lock_fd}>&-"; return 1; }
    chmod 600 "$lock_file" 2>/dev/null || { [[ "$lock_fd" =~ ^[0-9]+$ ]] && eval "exec ${lock_fd}>&-"; return 1; }

    capture_firewall_views() {
        local item normalized
        current_rules_output=$(_iptables_q "$cmd" -S INPUT 2>/dev/null) || return 1
        current_target_lines=()
        current_foreign_lines=()
        current_interleave=''
        while IFS= read -r item; do
            [[ "$item" =~ ^-A[[:space:]]+INPUT[[:space:]] ]] || continue
            if [[ "$item" =~ $wl_re || "$item" =~ $drop_re ]]; then
                normalized=$(__abox_normalize_managed_rule_line "$item") || return 1
                current_target_lines+=("$normalized")
                current_interleave+='T'
            else
                current_foreign_lines+=("$item")
                current_interleave+='F'
            fi
        done <<< "$current_rules_output"
    }
    firewall_state_matches_expected() {
        capture_firewall_views || return 1
        [[ "$(printf '%s\n' "${current_target_lines[@]}")" == "$(printf '%s\n' "${expected_target_lines[@]}")" ]] || return 1
        [[ "$(printf '%s\n' "${current_foreign_lines[@]}")" == "$(printf '%s\n' "${original_foreign_rules[@]}")" ]] || return 1
        [[ "$current_interleave" == "$expected_interleave" ]]
    }
    firewall_rollback_inner() {
        local rollback_line
        local -a rollback_lines=()
        [[ -n "$recovery_snapshot" && -s "$recovery_snapshot" ]] || return 1
        capture_firewall_views || return 1
        [[ "$(printf '%s\n' "${current_target_lines[@]}")" == "$(printf '%s\n' "${expected_target_lines[@]}")" ]] || {
            printf '%s\n' "$(tprintf rb_conflict_target "$recovery_snapshot")" >&2
            return 2
        }
        [[ "$(printf '%s\n' "${current_foreign_lines[@]}")" == "$(printf '%s\n' "${original_foreign_rules[@]}")" ]] || {
            printf '%s\n' "$(tprintf rb_conflict_foreign "$recovery_snapshot")" >&2
            return 2
        }
        [[ "$current_interleave" == "$expected_interleave" ]] || {
            printf '%s\n' "$(tprintf rb_conflict_order "$recovery_snapshot")" >&2
            return 2
        }
        rollback_lines=("${current_target_lines[@]}")
        # R26 (R15-F06-01): atomic single-transaction rollback. The old
        # sequential delete-then-reinsert left a hole: after the target
        # WL/DROP rules were deleted and before they were re-inserted, a
        # pre-existing foreign ACCEPT for the same port (which sits below
        # the deleted rules) took effect. Build one iptables-restore
        # transaction instead: -D the current target lines, then -I the
        # original target lines at their original 1-based positions.
        # X-01/X-02 still apply: -I lines go in FORWARD order at absolute
        # positions; reverse insertion would scramble the chain.
        local _restore_bin="${cmd}-restore" _restore_input='*filter'
        local _cmd_ver='' _restore_ver='' _rl='' _spec=''
        # Backend matching (mirrors _ss_wl_rollback_to_snapshot): the
        # restore binary must speak the same backend (nf_tables vs
        # legacy) as the iptables binary, or the transaction would
        # silently operate on a different table. On any mismatch or a
        # missing restore binary, refuse and keep the recovery snapshot
        # (never fall back to sequential delete+reinsert).
        if ! command -v "$_restore_bin" >/dev/null 2>&1; then
            printf '%s\n' "$(tr_msg rb_no_restore)" >&2
            return 1
        fi
        _cmd_ver="$("$cmd" --version 2>/dev/null || true)"
        _restore_ver="$("$_restore_bin" --version 2>/dev/null || true)"
        if [[ "$_cmd_ver" == *'nf_tables'* && "$_restore_ver" != *'nf_tables'* ]]; then
            command -v "${cmd}-nft-restore" >/dev/null 2>&1 && _restore_bin="${cmd}-nft-restore"
        elif [[ "$_cmd_ver" != *'nf_tables'* && "$_restore_ver" == *'nf_tables'* ]]; then
            command -v "${cmd}-legacy-restore" >/dev/null 2>&1 && _restore_bin="${cmd}-legacy-restore"
        fi
        _restore_ver="$("$_restore_bin" --version 2>/dev/null || true)"
        # M3-B2 (P1-10b): an empty version string means the probe failed;
        # an unknown backend must not be treated as a match. Running the
        # restore would write to the parallel ruleset, which the
        # post-verify cannot undo. Refuse and keep the snapshot.
        if [[ -z "$_cmd_ver" || -z "$_restore_ver" ]]; then
            printf '%s\n' "$(tr_msg rb_no_backend)" >&2
            return 1
        fi
        if [[ "$_cmd_ver" == *'nf_tables'* && "$_restore_ver" != *'nf_tables'* ]] || [[ "$_cmd_ver" != *'nf_tables'* && "$_restore_ver" == *'nf_tables'* ]]; then
            printf '%s\n' "$(tr_msg rb_backend_mismatch)" >&2
            return 1
        fi
        for _rl in "${rollback_lines[@]}"; do
            [[ "$_rl" == '-A INPUT '* ]] || return 1
            _spec="${_rl#-A INPUT }"
            [[ -n "$_spec" ]] || return 1
            _restore_input+=$'\n-D INPUT '"$_spec"
        done
        for ((i=0; i<${#original_target_lines[@]}; i++)); do
            [[ "${original_target_positions[i]:-}" =~ ^[0-9]+$ ]] || return 1
            _rl="${original_target_lines[i]}"
            [[ "$_rl" == '-A INPUT '* ]] || return 1
            _spec="${_rl#-A INPUT }"
            [[ -n "$_spec" ]] || return 1
            _restore_input+=$'\n-I INPUT '"${original_target_positions[i]}"' '"$_spec"
        done
        _restore_input+=$'\nCOMMIT'
        # Strict payload guard (mirrors _ss_wl_rollback_to_snapshot):
        # *filter header, COMMIT trailer, and every other line a -D/-I
        # INPUT op; no :CHAIN/policy lines, no control characters.
        if ! awk '
            NR == 1 { if ($0 != "*filter") exit 1; next }
            { lines[NR] = $0 }
            END {
                if (NR < 2 || lines[NR] != "COMMIT") exit 1
                for (i = 2; i < NR; i++) {
                    if (lines[i] !~ /^-(D|I) INPUT /) exit 1
                }
            }
        ' <<< "$_restore_input" || [[ "${_restore_input//$'\n'/}" == *[[:cntrl:]]* ]]; then
            printf '%s\n' "$(tr_msg rb_line_guard)" >&2
            return 1
        fi
        local _restore_rc=0 _w_probe_err=''
        if "$_restore_bin" --help 2>&1 | grep -q -- '--test'; then
            if ! printf '%s\n' "$_restore_input" | "$_restore_bin" --noflush -w 5 --test >/dev/null 2>&1 &&
               ! printf '%s\n' "$_restore_input" | "$_restore_bin" --noflush --test >/dev/null 2>&1; then
                printf '%s\n' "$(tr_msg rb_test_fail)" >&2
                return 1
            fi
        fi
        _w_probe_err="$(printf '*filter\nCOMMIT\n' | "$_restore_bin" --noflush -w 0 --test 2>&1 >/dev/null || true)"
        if ! grep -qiE 'unrecognized option|unknown option|invalid option|bad argument' <<< "$_w_probe_err"; then
            printf '%s\n' "$_restore_input" | "$_restore_bin" --noflush -w 5 >/dev/null 2>&1
            _restore_rc=$?
        elif command -v flock >/dev/null 2>&1 && [[ -e /run/xtables.lock || -e /var/run/xtables.lock ]]; then
            local _xt_lock='/run/xtables.lock'
            [[ -e "$_xt_lock" ]] || _xt_lock='/var/run/xtables.lock'
            printf '%s\n' "$_restore_input" | flock -w 5 "$_xt_lock" "$_restore_bin" --noflush >/dev/null 2>&1
            _restore_rc=$?
        else
            printf '%s\n' "$(tr_msg rb_no_lock_warn)" >&2
            printf '%s\n' "$_restore_input" | "$_restore_bin" --noflush >/dev/null 2>&1
            _restore_rc=$?
        fi
        if (( _restore_rc != 0 )); then
            printf '%s\n' "$(tr_msg rb_tx_fail)" >&2
            return 1
        fi
        capture_firewall_views || return 1
        # R5-06: compare rule lines only. `iptables -S` prints the -P
        # policy line first; the policy is clamped to DROP during
        # rollback while the snapshot holds ACCEPT, so a full-string
        # comparison can never match even when every rule is restored.
        # The inner check must not require the policy to be restored;
        # that is the outer rollback's job (R5-07).
        local _current_no_policy _original_no_policy
        _current_no_policy=$(printf '%s\n' "$current_rules_output" | awk '!/^-P[[:space:]]/') || return 1
        _original_no_policy=$(printf '%s\n' "$original_rules_output" | awk '!/^-P[[:space:]]/') || return 1
        [[ "$_current_no_policy" == "$_original_no_policy" ]] || return 1
        return 0
    }
    firewall_rollback() {
        # R6C6-02: clamp INPUT policy to DROP while the inner rollback
        # deletes and re-inserts managed rules: with an ACCEPT policy
        # the gap would leave the port unfiltered. DROP makes "no rule"
        # fail closed instead of fail open.
        # R9 (F05-2/F06-1): if the clamp cannot be established (or the
        # policy cannot be read), refuse the inner rollback outright and
        # keep the recovery snapshot: deleting rules under an unclamped
        # ACCEPT policy would open the port with no fail-closed cover.
        local _saved_policy='' _clamped=0 _inner_rc=0
        _saved_policy=$("$save_cmd" -t filter 2>/dev/null | awk '/^:INPUT / && !seen {print $2; seen=1}') || _saved_policy=''
        if [[ "$_saved_policy" == ACCEPT ]]; then
            if _iptables_do "$cmd" -P INPUT DROP >/dev/null 2>&1; then
                _clamped=1
            else
                printf '%s\n' "$(tr_msg rb_clamp_fail)" >&2
                return 1
            fi
        elif [[ -z "$_saved_policy" ]]; then
            printf '%s\n' "$(tr_msg rb_policy_read_fail)" >&2
            return 1
        fi
        firewall_rollback_inner
        _inner_rc=$?
        if (( _clamped )); then
            if (( _inner_rc != 0 )); then
                # Q2-1 (GPT assembly review, 20261203): the inner
                # failure leaves the live rules unverified -- restoring
                # ACCEPT could expose the whitelisted port if its
                # terminal DROP was not restored. Restore ACCEPT only
                # when the live rules (policy excluded) match the
                # pre-rollback state; otherwise keep the DROP clamp
                # (fail closed), keep the snapshot (R5-07), and print
                # the manual restore hint below. The FW-01 concern
                # (host left default-deny) is bounded: the snapshot is
                # kept and the next probe/rollback retry restores it.
                local _now_np='' _orig_np='' _rules_ok=0
                if capture_firewall_views; then
                    _now_np=$(printf '%s\n' "$current_rules_output" | awk '!/^-P[[:space:]]/')
                    _orig_np=$(printf '%s\n' "$original_rules_output" | awk '!/^-P[[:space:]]/')
                    [[ "$_now_np" == "$_orig_np" ]] && _rules_ok=1
                fi
                if (( _rules_ok == 1 )); then
                    if ! _iptables_do "$cmd" -P INPUT "$_saved_policy" >/dev/null 2>&1; then
                        printf '%s\n' "$(tr_msg rb_policy_restore_fail)" >&2
                    fi
                fi
                printf '%s\n' "$(tprintf rb_inner_fail "$recovery_snapshot" "${cmd}-restore < $recovery_snapshot")" >&2
            elif ! _iptables_do "$cmd" -P INPUT "$_saved_policy" >/dev/null 2>&1; then
                printf '%s\n' "$(tr_msg rb_policy_restore_fail)" >&2
                _inner_rc=1
            fi
        fi
        # R5-07: the snapshot is deleted only on full success (inner ok
        # AND policy restored); every failure keeps it for manual use.
        if (( _inner_rc == 0 )); then
            if rm -f -- "$recovery_snapshot"; then
                recovery_snapshot=''
            else
                _inner_rc=1
            fi
        fi
        return "$_inner_rc"
    }
    _marked_line_for() {
        # R11-A (R9-1): one comment carries both identities. nft backends
        # keep a single comment per rule (iptables-translate drops all but
        # the last; nft rejects two comments), so the ownership comment and
        # the transaction marker share ONE comment value, "<owner>:<marker>".
        # The input must be a canonical managed rule with exactly one
        # -m comment clause (callers only pass such lines); anything else
        # fails closed instead of silently producing an unmatchable rule.
        local _in="$1"
        [[ "$_in" == *' -j '* ]] || return 1
        [[ "$_in" == *'-m comment'* ]] || return 1
        [[ "$_in" == *'-m comment'*'-m comment'* ]] && return 1
        if [[ "$_in" =~ (.*-m[[:space:]]+comment[[:space:]]+--comment[[:space:]]+\"?)([A-Za-z0-9_.-]+)(\"?)(.*) ]]; then
            printf '%s\n' "${BASH_REMATCH[1]}${BASH_REMATCH[2]}:${_tmp_marker}${BASH_REMATCH[3]}${BASH_REMATCH[4]}"
        else
            return 1
        fi
        return 0
    }
    _expected_remove_first() {
        # R9 (F06-2, 加固): remove the first occurrence of $1 from
        # expected_target_lines and its matching 'T' from
        # expected_interleave. Returns 1 if the line is not expected
        # (bookkeeping is wrong; the caller must roll back).
        local _spec="$1" _k=0 _t=0 _idx=0 _found=0 _new_interleave='' _c
        local -a _kept=()
        for (( _idx=0; _idx<${#expected_target_lines[@]}; _idx++ )); do
            if (( _found == 0 )) && [[ "${expected_target_lines[_idx]}" == "$_spec" ]]; then
                _found=1; _k=$_idx
            else
                _kept+=("${expected_target_lines[_idx]}")
            fi
        done
        (( _found )) || return 1
        expected_target_lines=("${_kept[@]}")
        for (( _idx=0; _idx<${#expected_interleave}; _idx++ )); do
            _c="${expected_interleave:_idx:1}"
            if [[ "$_c" == T ]]; then
                if (( _t == _k )); then _t=$((_t + 1)); continue; fi
                _t=$((_t + 1))
            fi
            _new_interleave+="$_c"
        done
        expected_interleave="$_new_interleave"
        return 0
    }

    recovery_snapshot=$(mktemp /run/A-Box-firewall-recovery.XXXXXX) || { __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
    if ! "$save_cmd" -t filter > "$recovery_snapshot" 2>/dev/null; then
        rm -f -- "$recovery_snapshot"
        __abox_firewall_unlock "$lock_fd"; lock_fd=''
        return 1
    fi
    original_rules_output=$(_iptables_q "$cmd" -S INPUT 2>/dev/null) || { rm -f -- "$recovery_snapshot"; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
    capture_firewall_views || { rm -f -- "$recovery_snapshot"; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
    original_target_lines=("${current_target_lines[@]}")
    original_foreign_rules=("${current_foreign_lines[@]}")
    expected_target_lines=("${original_target_lines[@]}")
    original_interleave="$current_interleave"
    expected_interleave="$current_interleave"
    for line in "${original_target_lines[@]}"; do
        if [[ "$line" =~ $wl_re ]]; then
            # R11-A (R9-1): strip a stale temporary marker left by an
            # interrupted earlier run, so the leftover copy is rebuilt as
            # its canonical rule and the old marked copy is cleaned by
            # the normal delete flow instead of being re-marked. Both the
            # legacy standalone marker clause and the composite ":tmp"
            # suffix are removed; the ownership comment is kept.
            # M-30(1): first occurrence wins -- an interrupted earlier
            # run leaves a tmp-marked twin beside the canonical rule;
            # stripping the marker without dedup re-inserts both and the
            # rule count doubles on every interrupted run.
            _stripped_rule="$(printf '%s' "$line" | sed -E -e 's/ -m comment --comment "?A-Box-tmp-[0-9]+-[0-9]+"?//g' -e 's/:A-Box-tmp-[0-9]+-[0-9]+("?)([[:space:]]|$)/\1\2/g')"
            if [[ -z "${_rules_seen["$_stripped_rule"]+x}" ]]; then
                _rules_seen["$_stripped_rule"]=1
                rules+=("$_stripped_rule")
            fi
        fi
    done
    rule_no=0
    while IFS= read -r line; do
        [[ "$line" =~ ^-A[[:space:]]+INPUT[[:space:]] ]] || continue
        rule_no=$((rule_no + 1))
        if [[ "$line" =~ $wl_re || "$line" =~ $drop_re ]]; then
            original_target_positions+=("$rule_no")
        fi
    done <<< "$original_rules_output"
    n=${#rules[@]}

    for ((i=n-1; i>=0; i--)); do
        local expected_line="${rules[i]}"
        # R9 (F06-2, 加固) P1': insert a MARKED copy, not the canonical
        # line: the marker is what lets the delete phase tell this copy
        # apart from an identical pre-existing one. expected_line stays
        # the marked line until P5' swaps in the canonical rules.
        _marked_line=$(_marked_line_for "${rules[i]}") || { firewall_rollback >/dev/null 2>&1 || printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
        expected_line="$_marked_line"
        line=${_marked_line//\"/}
        read -r -a argv <<< "$line"
        [[ "${argv[0]:-}" == -A && "${argv[1]:-}" == INPUT ]] || { firewall_rollback >/dev/null 2>&1 || printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
        firewall_state_matches_expected || {
            if (( mutated )); then
                if ! firewall_rollback; then
                    printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2
                fi
            else
                rm -f -- "$recovery_snapshot" || true
            fi
            __abox_firewall_unlock "$lock_fd"; lock_fd=''
            return 1
        }
        if ! _iptables_do "$cmd" -I INPUT 1 "${argv[@]:2}" >/dev/null 2>&1; then
            if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi
            __abox_firewall_unlock "$lock_fd"; lock_fd=''
            return 1
        fi
        mutated=1
        _tmp_lines=("$_marked_line" "${_tmp_lines[@]}")
        expected_target_lines=("$expected_line" "${expected_target_lines[@]}")
        expected_interleave="T$expected_interleave"
    done
    local expected_drop_line="-A INPUT -p ${proto} -m ${proto} --dport ${port} -m comment --comment ${drop_comment} -j DROP"
    # H-12 depth: build the canonical DROP in kernel form (-m tcp/-m udp,
    # exactly as iptables -S prints it), then normalize it like every
    # live line before it enters the expected state, so the comparison
    # stays exact whether the normalizer strips -m tcp (glibc / fixed
    # musl) or is a no-op (broken musl). A bad normalize result fails
    # closed at _marked_line_for below (it requires ' -j ' and
    # '-m comment').
    expected_drop_line=$(__abox_normalize_managed_rule_line "$expected_drop_line")
    # R9 (F06-2, 加固) P2': the DROP is a duplicated spec too (old and new
    # DROP are textually identical), so it is marked exactly like the WL
    # copies. The marked DROP is recorded in _tmp_lines at position n.
    _marked_drop_line=$(_marked_line_for "$expected_drop_line") || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
    firewall_state_matches_expected || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
    line=${_marked_drop_line//\"/}
    read -r -a argv <<< "$line"
    [[ "${argv[0]:-}" == -A && "${argv[1]:-}" == INPUT ]] || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
    if ! _iptables_do "$cmd" -I INPUT "$((n + 1))" "${argv[@]:2}" >/dev/null 2>&1; then
        if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi
        __abox_firewall_unlock "$lock_fd"; lock_fd=''
        return 1
    fi
    _tmp_lines=("${_tmp_lines[@]:0:n}" "$_marked_drop_line" "${_tmp_lines[@]:n}")
    expected_target_lines=("${expected_target_lines[@]:0:n}" "$_marked_drop_line" "${expected_target_lines[@]:n}")
    expected_interleave="${expected_interleave:0:n}T${expected_interleave:n}"

    rules_output=$(_iptables_q "$cmd" -S INPUT 2>/dev/null) || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
    current_lines=(); mapfile -t current_lines <<< "$rules_output"
    delete_lines=(); delete_target_indices=(); target_idx=0; rule_no=0
    for i in "${!current_lines[@]}"; do
        current_line="${current_lines[i]}"
        [[ "$current_line" =~ ^-A[[:space:]]+INPUT[[:space:]] ]] || continue
        rule_no=$((rule_no + 1))
        if [[ "$current_line" =~ $wl_re || "$current_line" =~ $drop_re ]]; then
            if (( target_idx > n )); then
                delete_lines+=("$current_line")
                delete_target_indices+=("$target_idx")
                delete_rule_numbers+=("$rule_no")
            fi
            target_idx=$((target_idx + 1))
        fi
    done
    for ((j=${#delete_lines[@]}-1; j>=0; j--)); do
        firewall_state_matches_expected || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
        # R9 (F06-2, 加固) P4': delete by content spec, not by number, and
        # verify the result. The pre-delete state check above already
        # failed closed on any external change; a numbered delete would
        # still be a second, unguarded window (S26's recheck and the
        # delete were two independent calls). The spec deletes the first
        # matching rule, which is the old copy: the marked copies above
        # it carry the extra marker text, so they never match a
        # canonical spec. _expected_remove_first drops the same first
        # occurrence from the expected state, but only after the delete
        # succeeds (R11-A/R9-2: updating it first would make a failed
        # delete look like an external change and self-lock the rollback);
        # the post-delete state check below proves the live chain equals
        # it -- a wrong-copy delete is caught here instead of passing
        # silently.
        line=${delete_lines[j]//\"/}
        read -r -a argv <<< "$line"
        [[ "${argv[0]:-}" == -A && "${argv[1]:-}" == INPUT ]] || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
        _delete_norm=$(__abox_normalize_managed_rule_line "${delete_lines[j]}") || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
        if ! _iptables_do "$cmd" -D INPUT "${argv[@]:2}" >/dev/null 2>&1; then
            if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi
            __abox_firewall_unlock "$lock_fd"; lock_fd=''
            return 1
        fi
        # R11-A (R9-2): only after the -D succeeds -- updating expected
        # first would make a failed delete look like an external change
        # and self-lock the rollback (live==expected mismatch, rc 2).
        _expected_remove_first "$_delete_norm" || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
        firewall_state_matches_expected || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
    done
    # R9 (F06-2, 加固) P5': swap the temporary marked copies for the
    # canonical rules at the same positions, then delete the marked
    # copies. The final state check below then sees only canonical
    # rules; any surviving marked copy fails it.
    for ((i=n-1; i>=0; i--)); do
        line=${rules[i]//\"/}
        read -r -a argv <<< "$line"
        [[ "${argv[0]:-}" == -A && "${argv[1]:-}" == INPUT ]] || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
        firewall_state_matches_expected || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
        if ! _iptables_do "$cmd" -I INPUT 1 "${argv[@]:2}" >/dev/null 2>&1; then
            if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi
            __abox_firewall_unlock "$lock_fd"; lock_fd=''
            return 1
        fi
        mutated=1
        expected_target_lines=("${rules[i]}" "${expected_target_lines[@]}")
        expected_interleave="T$expected_interleave"
    done
    firewall_state_matches_expected || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
    if ! _iptables_do "$cmd" -I INPUT "$((n + 1))" -p "$proto" -m "$proto" --dport "$port" -m comment --comment "$drop_comment" -j DROP >/dev/null 2>&1; then
        if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi
        __abox_firewall_unlock "$lock_fd"; lock_fd=''
        return 1
    fi
    expected_target_lines=("${expected_target_lines[@]:0:n}" "$expected_drop_line" "${expected_target_lines[@]:n}")
    expected_interleave="${expected_interleave:0:n}T${expected_interleave:n}"
    # Delete every temporary marked copy by content spec. Each spec is
    # unique to this transaction (marker), so the delete can only remove
    # this transaction's own copies, never an old or foreign rule.
    for ((i=0; i<${#_tmp_lines[@]}; i++)); do
        firewall_state_matches_expected || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
        line=${_tmp_lines[i]//\"/}
        read -r -a argv <<< "$line"
        [[ "${argv[0]:-}" == -A && "${argv[1]:-}" == INPUT ]] || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
        if ! _iptables_do "$cmd" -D INPUT "${argv[@]:2}" >/dev/null 2>&1; then
            if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi
            __abox_firewall_unlock "$lock_fd"; lock_fd=''
            return 1
        fi
        # R11-A (R9-2): expected state only after the -D succeeds (see P4').
        _expected_remove_first "${_tmp_lines[i]}" || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
        firewall_state_matches_expected || { if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi; __abox_firewall_unlock "$lock_fd"; lock_fd=''; return 1; }
    done
    if ! firewall_state_matches_expected; then
        if ! firewall_rollback >/dev/null 2>&1; then printf '%s\n' "$(tprintf rb_incomplete "$recovery_snapshot")" >&2; fi
        __abox_firewall_unlock "$lock_fd"; lock_fd=''
        return 1
    fi
    if ! rm -f -- "$recovery_snapshot"; then
        printf '%s\n' "A-Box firewall change completed, but recovery snapshot cleanup failed; snapshot retained at $recovery_snapshot" >&2
        __abox_firewall_unlock "$lock_fd"; lock_fd=''
        return 1
    fi
    recovery_snapshot=''
    __abox_firewall_unlock "$lock_fd"; lock_fd=''
    return 0
}

# FINAL-AUDIT fix: fail-closed IPv6 firewall pre-check for SS whitelist mode.
# If the host has IPv6 but ip6tables is missing or unusable, the IPv6 DROP
# rules would be silently skipped while IPv4 gets WL ACCEPT + DROP, leaving
# SS reachable from any IPv6 address under a default-ACCEPT INPUT policy.
# Refuse BEFORE any rule is touched. Returns 1 (callers die/return).
# Objective IPv6 availability check: ignores the user's IP-preference
# setting (read_ip_pref). has_ipv6() returns false in IPv4-preferred mode
# even when the host actually has working IPv6, which would let an
# IPv6-reachable service slip through a whitelist that only filtered IPv4.
# A host with IPv6 enabled in the kernel can be reached via link-local
# (fe80::/10) even with no global address, so we check broadly. Returns 0
# if IPv6 traffic can plausibly reach the host.
host_has_usable_ipv6() {
    # R6-02: address evidence is required, and no sysctl gate may veto
    # it: net.ipv6.conf.all.disable_ipv6=1 can still be overridden
    # per-interface back to 0 with a real IPv6 address, and a failed
    # sysctl query is not evidence that addresses are absent. Enabled-
    # but-unaddressed is still not usable (R1-12-F4).
    # Address evidence (any scope, incl. link-local). R10C6-03:
    # /proc/net/if_inet6 is procfs and reports st_size 0, so -s is
    # always false; test content, not size.
    # M3-B2 (P1-16): loopback-only is not usable. A host with only ::1
    # on lo has no address that can carry traffic, so the /proc check
    # must skip the loopback address (000...0001) and the lo device
    # instead of counting any content as evidence.
    local _if6="${ABOX_IF_INET6_FILE:-/proc/net/if_inet6}" _addr _idx _plen _scope _flags _dev
    if [[ -r "$_if6" ]]; then
        while read -r _addr _idx _plen _scope _flags _dev; do
            [[ -n "${_addr:-}" ]] || continue
            [[ "$_addr" == 00000000000000000000000000000001 ]] && continue
            [[ "${_dev:-}" == lo ]] && continue
            return 0
        done < "$_if6"
    fi
    ip -6 addr show scope global 2>/dev/null | grep -q 'inet6 ' && return 0
    ip -6 addr show scope link 2>/dev/null | grep -q 'inet6 ' && return 0
    return 1
}

# Actual ip6tables functionality probe (not just binary presence): the
# binary may exist without the kernel modules loaded.
ip6tables_usable() {
    # M3-B2 (P0-6c): $IPT6 must name the v6 binary: a v4-named $IPT6
    # makes the probe below query the v4 table and "prove" v6 usable
    # without ever touching it.
    _ip6tables_probe
    (( $? == 0 ))
}
# M3-B2 (P0-8): tri-state v6 probe. 0 = usable, 1 = the v6 binary is
# genuinely absent (no v6 tool at all), 2 = the probe failed (unknown
# state: family mismatch or a transient query failure). A transient
# failure must never be recorded as "no v6": callers abort instead,
# so a later rollback cannot silently drop the v6 rules.
_ip6tables_probe() {
    _iptables_cmds_init
    _iptables_family_ok || return 2
    { [[ -x "$IPT6" ]] || command -v "$IPT6" >/dev/null 2>&1; } || return 1
    _iptables_q "$IPT6" -S INPUT >/dev/null 2>&1 || return 2
    return 0
}

# Snapshot all A-Box SS rules for $SS_PORT before whitelist modification,
# enabling exact restoration if a later step fails mid-setup.
# Must be called before remove_ss_open_accept_rules in each whitelist flow.
# Stores newline-separated rule specs (without the leading "-A INPUT").
_ss_wl_snapshot_rules() {
    _iptables_cmds_init
    local port="${1:-${SS_PORT:-}}"
    [[ -n "$port" ]] || return 1
    # P2-01: distinguish "no rules" from "read failed". A failed iptables
    # query must abort the snapshot instead of being mistaken for empty.
    # M3-B2 (P0-9): the snapshot commits atomically. Payloads are built
    # in locals and only published to the globals on full success, so a
    # failed snapshot for port B can never leave A's payload under B's
    # label with the taken flag still set.
    local out rc _v4 _v6='' _v6_taken=0 _v6rc
    out="$(_iptables_q "$IPT" -S INPUT 2>/dev/null)"; rc=$?
    (( rc == 0 )) || return 1
    _v4="$(printf '%s\n' "$out" | grep -E -- "-m comment --comment \"?A-Box-${port}-(tcp|udp)(-(WL6?|DROP6?))?(:A-Box-tmp-[0-9]+-[0-9]+)?\"?([[:space:]]|$)" | sed 's/^-A INPUT //')"
    # S34 (GPT-13): snapshot v6 gate is ip6tables_usable alone, aligned
    # with the delete gate. The host check can go false between rule
    # build and reorder (address lost) while ip6tables stays queryable;
    # the old gate then left deleted v6 rules with no snapshot to restore.
    # M3-B2 (P0-8): the tri-state probe distinguishes a genuinely absent
    # v6 tool (proceed, v6 not taken) from a transient query failure
    # (abort: recording "no v6" would let a later rollback drop v6 rules).
    _ip6tables_probe; _v6rc=$?
    if (( _v6rc == 0 )); then
        out="$(_iptables_q "$IPT6" -S INPUT 2>/dev/null)"; rc=$?
        (( rc == 0 )) || return 1
        _v6="$(printf '%s\n' "$out" | grep -E -- "-m comment --comment \"?A-Box-${port}-(tcp|udp)(-(WL6?|DROP6?))?(:A-Box-tmp-[0-9]+-[0-9]+)?\"?([[:space:]]|$)" | sed 's/^-A INPUT //')"
        _v6_taken=1
    elif (( _v6rc == 2 )); then
        return 1
    fi
    _SS_WL_SNAP_PORT="$port"
    _SS_WL_SNAP_V4="$_v4"
    _SS_WL_SNAP_V6="$_v6"
    _SS_WL_SNAP_V6_TAKEN="$_v6_taken"
    _SS_WL_SNAP_TAKEN=1
    return 0
}

# Rollback SS whitelist firewall rules to snapshot state.
# Uses a single iptables-restore transaction per address family.
# Policy: A-Box rules are placed at chain head in snapshot order
# ("unified top" strategy). This is NOT exact restoration of original
# absolute positions - non-A-Box rules that were before A-Box rules
# will shift down. This is an explicit priority policy choice.
# CRITICAL: Never add :CHAIN declarations to the restore input.
# Even with --noflush, iptables-restore will flush any user-defined
# chain explicitly declared in the input stream.
_ss_wl_rollback_to_snapshot() {
    _iptables_cmds_init
    local ipt snap failed=0 restore_bin v4_ok=0 v6_ok=0 v6_needed=0
    [[ "${_SS_WL_SNAP_TAKEN:-0}" == 1 ]] || return 1
    [[ -n "${_SS_WL_SNAP_PORT:-}" ]] || return 1
    # Check if IPv6 was snapshotted and needs recovery
    [[ "${_SS_WL_SNAP_V6_TAKEN:-0}" == 1 ]] && v6_needed=1
    for ipt in "$IPT" "$IPT6"; do
        if [[ "$ipt" == "$IPT" ]]; then
            snap="$_SS_WL_SNAP_V4"
            # Match restore binary to actual backend (nft vs legacy).
            # update-alternatives may point iptables/iptables-restore to different
            # backends; detect via --version output.
            local ipt_ver restore_ver
            ipt_ver="$("$ipt" --version 2>/dev/null || echo "")"
            # Default to iptables-restore; refine if version strings indicate mismatch
            restore_bin="iptables-restore"
            if command -v "$restore_bin" >/dev/null 2>&1; then
                restore_ver="$("$restore_bin" --version 2>/dev/null || echo "")"
                # If $IPT reports nf_tables but restore does not (or vice versa),
                # try the alternative binary name
                if [[ "$ipt_ver" == *"nf_tables"* && "$restore_ver" != *"nf_tables"* ]]; then
                    command -v iptables-nft-restore >/dev/null 2>&1 && restore_bin="iptables-nft-restore"
                elif [[ "$ipt_ver" != *"nf_tables"* && "$restore_ver" == *"nf_tables"* ]]; then
                    command -v iptables-legacy-restore >/dev/null 2>&1 && restore_bin="iptables-legacy-restore"
                fi
            fi
            # S33 (GPT-12): re-verify the final binary. If the alternative
            # was missing, restore_bin is still the KNOWN-mismatched default;
            # executing it would write to the parallel ruleset, which the
            # post-verify cannot undo. Fail this family instead of running.
            if command -v "$restore_bin" >/dev/null 2>&1; then
                restore_ver="$("$restore_bin" --version 2>/dev/null || echo "")"
                # M3-B2 (P1-10b twin): an empty version string means the
                # probe failed; unknown backend must not be treated as a
                # match -- running restore would write to the parallel
                # ruleset, which the post-verify cannot undo.
                if [[ -z "$ipt_ver" || -z "$restore_ver" ]]; then
                    failed=1; continue
                fi
                if [[ "$ipt_ver" == *"nf_tables"* && "$restore_ver" != *"nf_tables"* ]] ||
                   [[ "$ipt_ver" != *"nf_tables"* && "$restore_ver" == *"nf_tables"* ]]; then
                    failed=1; continue
                fi
            fi
        else
            # Skip IPv6 if it was not snapshotted (unusable at snapshot time).
            [[ "$v6_needed" == 1 ]] || continue
            snap="$_SS_WL_SNAP_V6"
            # If IPv6 was snapshotted but now unusable, mark as failed
            # (don't silently skip)
            if ! ip6tables_usable; then failed=1; continue; fi
            # G7: match IPv6 restore binary to actual backend (nft vs legacy)
            local ipt6_ver restore6_ver
            ipt6_ver="$("$ipt" --version 2>/dev/null || echo "")"
            restore_bin="ip6tables-restore"
            if command -v "$restore_bin" >/dev/null 2>&1; then
                restore6_ver="$("$restore_bin" --version 2>/dev/null || echo "")"
                if [[ "$ipt6_ver" == *"nf_tables"* && "$restore6_ver" != *"nf_tables"* ]]; then
                    command -v ip6tables-nft-restore >/dev/null 2>&1 && restore_bin="ip6tables-nft-restore"
                elif [[ "$ipt6_ver" != *"nf_tables"* && "$restore6_ver" == *"nf_tables"* ]]; then
                    command -v ip6tables-legacy-restore >/dev/null 2>&1 && restore_bin="ip6tables-legacy-restore"
                fi
            fi
            # S33 (GPT-12): same re-verify as v4 -- a missing alternative
            # must not leave a known-mismatched default to be executed.
            if command -v "$restore_bin" >/dev/null 2>&1; then
                restore6_ver="$("$restore_bin" --version 2>/dev/null || echo "")"
                # M3-B2 (P1-10b twin): same empty-probe guard as v4.
                if [[ -z "$ipt6_ver" || -z "$restore6_ver" ]]; then
                    failed=1; continue
                fi
                if [[ "$ipt6_ver" == *"nf_tables"* && "$restore6_ver" != *"nf_tables"* ]] ||
                   [[ "$ipt6_ver" != *"nf_tables"* && "$restore6_ver" == *"nf_tables"* ]]; then
                    failed=1; continue
                fi
            fi
        fi
        command -v "$restore_bin" >/dev/null 2>&1 || { failed=1; continue; }
        local cur_out cur_rc
        cur_out="$(_iptables_q "$ipt" -S INPUT 2>/dev/null)"; cur_rc=$?
        if (( cur_rc != 0 )); then failed=1; continue; fi
        local cur
        cur="$(printf '%s\n' "$cur_out" | grep -E -- "-m comment --comment \"?A-Box-${_SS_WL_SNAP_PORT}-(tcp|udp)(-(WL6?|DROP6?))?(:A-Box-tmp-[0-9]+-[0-9]+)?\"?([[:space:]]|$)" | sed 's/^-A INPUT //')"
        local restore_input="*filter"
        local line pos
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            restore_input+=$'\n-D INPUT '"$line"
        done <<< "$cur"
        pos=1
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            restore_input+=$'\n-I INPUT '"$pos"' '"$line"
            (( pos++ ))
        done <<< "$snap"
        restore_input+=$'\nCOMMIT'
        # G5: strict payload guard
        if ! awk '
            NR == 1 { if ($0 != "*filter") exit 1; next }
            { lines[NR] = $0 }
            END {
                if (NR < 2 || lines[NR] != "COMMIT") exit 1
                for (i = 2; i < NR; i++) {
                    if (lines[i] !~ /^-(D|I) INPUT /) exit 1
                }
            }
        ' <<< "$restore_input" || [[ "${restore_input//$'\n'/}" == *[[:cntrl:]]* ]]; then
            printf '%s\n' "$(tr_msg ss_rb_line_guard)" >&2
            failed=1
            continue
        fi
        if "$restore_bin" --help 2>&1 | grep -q -- "--test"; then
            if ! printf '%s\n' "$restore_input" | "$restore_bin" --noflush -w 5 --test >/dev/null 2>&1 &&
               ! printf '%s\n' "$restore_input" | "$restore_bin" --noflush --test >/dev/null 2>&1; then
                printf '%s\n' "$(tr_msg ss_rb_test_fail)" >&2
                failed=1
                continue
            fi
        fi
        local restore_rc=0 w_probe_err=''
        # F10: distinguish option syntax error from lock contention timeout
        w_probe_err="$(printf '*filter\nCOMMIT\n' | "$restore_bin" --noflush -w 0 --test 2>&1 >/dev/null || true)"
        if ! grep -qiE 'unrecognized option|unknown option|invalid option|bad argument' <<< "$w_probe_err"; then
            # Modern: use built-in wait
            printf '%s\n' "$restore_input" | "$restore_bin" --noflush -w 5 >/dev/null 2>&1
            restore_rc=$?
        elif command -v flock >/dev/null 2>&1 && [[ -e /run/xtables.lock || -e /var/run/xtables.lock ]]; then
            # Legacy: wrap with flock (do not combine with -w to avoid self-deadlock)
            local lock_file="/run/xtables.lock"
            [[ -e "$lock_file" ]] || lock_file="/var/run/xtables.lock"
            printf '%s\n' "$restore_input" | flock -w 5 "$lock_file" "$restore_bin" --noflush >/dev/null 2>&1
            restore_rc=$?
        else
            # Pre-1.6.2 (e.g. 1.4.x): no -w support and no file lock.
            # 1.4.x restore never locked natively, so run unlocked best-effort.
            printf '%s\n' "$(tr_msg rb_no_lock_warn)" >&2
            printf '%s\n' "$restore_input" | "$restore_bin" --noflush >/dev/null 2>&1
            restore_rc=$?
        fi
        if (( restore_rc != 0 )); then
            failed=1
            continue
        fi
        # Verify: check that first N rules of INPUT match snapshot in order
        # (N = number of snapshot rules), proving they are at chain head.
        # Use normalized comparison to handle -m tcp / quote variations.
        local final_out final_rc
        final_out="$(_iptables_q "$ipt" -S INPUT 2>/dev/null)"; final_rc=$?
        if (( final_rc != 0 )); then failed=1; continue; fi
        local snap_count
        snap_count="$(printf '%s\n' "$snap" | grep -c -v '^$' || true)"
        local head_rules normalized_head normalized_expected
        head_rules="$(printf '%s\n' "$final_out" | grep "^-A INPUT " | head -n "$snap_count" | sed 's/^-A INPUT //')"
        # Normalize both sides for comparison
        normalized_head=""
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            line="$(__abox_normalize_managed_rule_line "$line" 2>/dev/null || printf '%s' "$line")"
            normalized_head+="$line"$'\n'
        done <<< "$head_rules"
        normalized_expected=""
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            line="$(__abox_normalize_managed_rule_line "$line" 2>/dev/null || printf '%s' "$line")"
            normalized_expected+="$line"$'\n'
        done <<< "$snap"
        if [[ "$normalized_head" != "$normalized_expected" ]]; then
            failed=1
            continue
        fi
        # Also verify full A-Box rule set matches (no extras/missing)
        # Compare normalized full sets (order-independent for this check,
        # as head-order was already verified above)
        local final normalized_final
        final="$(printf '%s\n' "$final_out" | grep -E -- "-m comment --comment \"?A-Box-${_SS_WL_SNAP_PORT}-(tcp|udp)(-(WL6?|DROP6?))?(:A-Box-tmp-[0-9]+-[0-9]+)?\"?([[:space:]]|$)" | sed 's/^-A INPUT //')"
        normalized_final=""
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            line="$(__abox_normalize_managed_rule_line "$line" 2>/dev/null || printf '%s' "$line")"
            normalized_final+="$line"$'\n'
        done <<< "$final"
        # Sort both for order-independent comparison
        if [[ "$(printf '%s' "$normalized_final" | sort)" != "$(printf '%s' "$normalized_expected" | sort)" ]]; then
            failed=1
            continue
        fi
        # S53 (argon P3-1): track each family directly; the error report
        # below synthesizes fail_fams from these, never by reverse
        # inference (the old "v4 failed iff v6 not needed or ok" logic
        # dropped IPv4 when both families failed).
        if [[ "$ipt" == "$IPT" ]]; then v4_ok=1; else v6_ok=1; fi
    done
    # Cross-family check: if IPv6 was needed but not recovered, fail overall
    if (( v6_needed == 1 && v6_ok == 0 )); then
        failed=1
    fi
    if (( failed != 0 )); then
        local fail_fams=""
        (( v4_ok == 0 )) && fail_fams="IPv4"
        (( v6_needed == 1 && v6_ok == 0 )) && fail_fams="${fail_fams:+$fail_fams,}IPv6"
        printf '%s\n' "$(tprintf ss_rb_incomplete "${fail_fams:-unknown}")" >&2
        printf '%s\n' "$(tr_msg ss_rb_check_hint)" >&2
        return 1
    fi
    _SS_WL_SNAP_TAKEN=0
    _SS_WL_SNAP_PORT=""
    return 0
}

ss_whitelist_ipv6_precheck() {
    # Use the objective check, not has_ipv6(): a host in IPv4-preferred mode
    # may still be reachable over IPv6, and the whitelist must cover it.
    # The ip6tables_usable() probe is a real functionality test, not just
    # a binary-presence check.
    if host_has_usable_ipv6; then
        ip6tables_usable || return 1
    fi
    return 0
}

enforce_ss_whitelist_order() {
    # $1 = port, $2 = transports (default "tcp udp"; 指定 IP 连接 passes
    # only the selected inbound's transport so a TCP-only node never
    # touches a same-port UDP node's rules and vice versa).
    _iptables_cmds_init
    local port="${1:-${SS_PORT:-}}" failed=0 proto
    local _protos="${2:-tcp udp}"
    if (( $# == 0 )) && [[ -z "${SS_PORT:-}" ]]; then
        return 0
    fi
    # G8: invalid port must fail, not silently succeed.
    valid_port "$port" || return 1
    case "$_protos" in tcp|udp|'tcp udp'|'udp tcp') ;; *) return 1 ;; esac
    # FINAL-AUDIT: fail closed here too (defense in depth for restore paths).
    ss_whitelist_ipv6_precheck || return 1
    for proto in $_protos; do
        reorder_ss_whitelist_rules_one "$IPT" "$port" "$proto" WL DROP || failed=1
        # Objective check (not has_ipv6()): never silently skip the IPv6 path
        # when the host is actually IPv6-reachable. The precheck above already
        # guaranteed ip6tables works in that case, so a failure here is real.
        if host_has_usable_ipv6; then
            reorder_ss_whitelist_rules_one "$IPT6" "$port" "$proto" WL6 DROP6 || failed=1
        fi
    done
    (( failed == 0 ))
}

clean_nat_rules() {
    _iptables_cmds_init
    # FW-11 (20261203): the v6 branch only checks that the ip6tables
    # binary exists but executes the configured $IPT6 -- a v4-named
    # $IPT6 would run both passes against the v4 table and leave the
    # real v6 rules untouched. Validate the family mapping at entry,
    # as the other callers do.
    _iptables_family_ok || return 1
    # R9 (F06-3): check the probe exit code, not just its output: a
    # failed probe used to fall through and delete rules. Empty output
    # is not a backend identity either (hardening on top of the R5-12
    # gate in remove_abox_native_firewall_rule).
    local backend
    backend=$(firewall_backend 2>/dev/null) || return 1
    [[ -n "$backend" ]] || return 1
    [[ "$backend" != 'nftables-unsupported' ]] || {
        msg "${RED}$(tr_msg clean_nft_unsupported)${NC}"
        return 1
    }
    local output rule failed=0 owned_re ipv6_nat_error
    local -a argv=()
    # FW-04 (20261203): the old tail `"?([ \t\r]|$)` let the space
    # inside a longer comment satisfy the terminator, so an admin rule
    # `--comment "A-Box-HY2-HOP maintenance"` matched as owned; the
    # cleaner then word-split it, the delete argv gained a stray word
    # and failed, and the loop broke before the genuine owned rules.
    # Require the closing quote when one opened, or EOL after an
    # unquoted exact value.
    owned_re='-m comment --comment ("A-Box-HY2-HOP"([ \t\r]|$)|A-Box-HY2-HOP([ \t\r]|$))'
    while :; do
        output=$(_iptables_q "$IPT" -t nat -S PREROUTING 2>/dev/null) || {
            # M-14(3): a missing nat table (container VPS without
            # iptable_nat) means "no NAT rules to clean", not a
            # failure -- same exemption as clean_chain. Any other
            # probe failure still fails the cleanup.
            # N-obs-1: the exemption below is the R2-14(b) strict
            # classifier, same as clean_chain (v8 rationale there).
            # The old substring grep treated ANY diagnostic containing
            # "protocol not supported" as "no NAT table", so the mixed
            # diagnostic "permission denied; protocol not supported by
            # diagnostic helper" (table EXISTS but unread) broke out
            # with success and left owned rules uncleaned. The whole
            # diagnostic is classified now: a veto word anywhere, or
            # a second failure on a later line, fails closed. The v6
            # branch below now uses the same strict classifier
            # (O2-02); only the P1-12a "incompatible" exemption is
            # kept there, as an anchored pattern alternative.
            # v9 (residuals-20261202 leg2): same as clean_chain --
            # see its comment (AF gate, chdir preamble, veto on
            # stripped body).
            local _nat_err
            _nat_err=$(_iptables_q "$IPT" -t nat -S PREROUTING 2>&1 >/dev/null || true)
            local _fw_nat_body="$_nat_err"
            local _fw_nat_first="${_fw_nat_body%%$'\n'*}"
            while [[ ("$_fw_nat_body" == 'modprobe: FATAL: Module '* || "$_fw_nat_body" == 'modprobe: module '*" not found"* || "$_fw_nat_body" == 'FATAL: Module '*" not found"* || "$_fw_nat_first" == 'modprobe: can'"'"'t change directory to '*': No such file or directory') && "$_fw_nat_body" == *$'\n'* ]]; do
                _fw_nat_body="${_fw_nat_body#*$'\n'}"
                _fw_nat_first="${_fw_nat_body%%$'\n'*}"
            done
            _fw_nat_first="${_fw_nat_body%%$'\n'*}"
            local _fw_nat_norm
            _fw_nat_norm=$(LC_ALL=C sed -e "s/^\(iptables\|ip6tables\)[^:]*: //" -e 's/^Failed to initialize nft: //' -e $'s/^can\\(not\\|\x27t\\|t\\) initialize \\(iptables\\|ip6tables\\) table [\x60\x27\x22]\\?nat[\x60\x27\x22]\\?: //' -e 's/ *(do you need to insmod?)[ .]*$//' -e 's/[ .]*$//' <<<"$_fw_nat_first")
            local _fw_nat_pat=$'^table (((ip|ip6)|"(ip|ip6)"|\x27(ip|ip6)\x27|`(ip|ip6)\x27) )?((nat)|"(nat)"|\x27(nat)\x27|`(nat)\x27) does not exist$|^table does not exist$|^table nat is not supported$|^protocol not supported$|^ip6?tables who[?]$'
            if [[ "${IPT##*/}" == ip6tables ]] && ! host_has_usable_ipv6; then _fw_nat_pat+='|^address family not supported by protocol$'; fi
            if ! LC_ALL=C grep -qiE 'denied|permission|not permitted|must be root|lock|resource temporarily unavailable|timed out|no such file or directory|invalid argument|eperm|eacces' <<<"$_fw_nat_body" \
                && ! printf '%s' "$_fw_nat_body" | tail -n +2 | LC_ALL=C grep -vEi '^[[:space:]]*(perhaps ip6?tables or your kernel needs to be upgraded\.?)?[[:space:]]*$' >/dev/null \
                && LC_ALL=C grep -qiE "$_fw_nat_pat" <<<"$_fw_nat_norm"; then
                break
            fi
            failed=1; break
        }
        rule=$(awk -v re="$owned_re" '$0 ~ re { sub(/^-A /,"-D "); print; exit }' <<< "$output") || { failed=1; break; }
        [[ -n "$rule" ]] || break
        rule=${rule//\"/}
        read -r -a argv <<< "$rule"
        _iptables_do "$IPT" -t nat "${argv[@]}" >/dev/null 2>&1 || { failed=1; break; }
    done
    if command -v ip6tables >/dev/null 2>&1; then
        if _iptables_q "$IPT6" -t nat -S PREROUTING >/dev/null 2>&1; then
            while :; do
                output=$(_iptables_q "$IPT6" -t nat -S PREROUTING 2>/dev/null) || { failed=1; break; }
                rule=$(awk -v re="$owned_re" '$0 ~ re { sub(/^-A /,"-D "); print; exit }' <<< "$output") || { failed=1; break; }
                [[ -n "$rule" ]] || break
                rule=${rule//\"/}
                read -r -a argv <<< "$rule"
                _iptables_do "$IPT6" -t nat "${argv[@]}" >/dev/null 2>&1 || { failed=1; break; }
            done
        else
            ipv6_nat_error=$(_iptables_q "$IPT6" -t nat -S PREROUTING 2>&1 >/dev/null || true)
            # O2-02: the v6 branch used to apply the N-obs-1 loose
            # substring whitelist here (any diagnostic merely
            # containing "protocol not supported" read as "no NAT
            # table", so a mixed diagnostic broke out with success
            # and left owned v6 NAT rules uncleaned). It now uses
            # the same R2-14(b) strict classifier as the v4 branch
            # above: veto words anywhere in the diagnostic, first-
            # line anchoring, trailing-line discipline, modprobe-
            # prefix stripping. The P1-12a "incompatible" exemption
            # is kept, as one anchored pattern alternative -- the
            # self-test requires clean_nat_rules to tolerate an
            # nft-incompatible v6 NAT table, and F2 G4.5 asserts
            # the same. Unlike "permission denied" (state may exist
            # unseen), an incompatible table was not created by the
            # iptables API, so no iptables-managed v6 NAT rules can
            # be in it; v4 has no such exemption (F2 G4.6).
            # v9 (residuals-20261202 leg2): same as clean_chain --
            # see its comment (AF gate, chdir preamble, veto on
            # stripped body).
            local _fw_nat_body="$ipv6_nat_error"
            local _fw_nat_first="${_fw_nat_body%%$'\n'*}"
            while [[ ("$_fw_nat_body" == 'modprobe: FATAL: Module '* || "$_fw_nat_body" == 'modprobe: module '*" not found"* || "$_fw_nat_body" == 'FATAL: Module '*" not found"* || "$_fw_nat_first" == 'modprobe: can'"'"'t change directory to '*': No such file or directory') && "$_fw_nat_body" == *$'\n'* ]]; do
                _fw_nat_body="${_fw_nat_body#*$'\n'}"
                _fw_nat_first="${_fw_nat_body%%$'\n'*}"
            done
            _fw_nat_first="${_fw_nat_body%%$'\n'*}"
            local _fw_nat_norm
            _fw_nat_norm=$(LC_ALL=C sed -e "s/^\(iptables\|ip6tables\)[^:]*: //" -e 's/^Failed to initialize nft: //' -e $'s/^can\\(not\\|\x27t\\|t\\) initialize \\(iptables\\|ip6tables\\) table [\x60\x27\x22]\\?nat[\x60\x27\x22]\\?: //' -e 's/ *(do you need to insmod?)[ .]*$//' -e 's/[ .]*$//' <<<"$_fw_nat_first")
            local _fw_nat_pat=$'^table (((ip|ip6)|"(ip|ip6)"|\x27(ip|ip6)\x27|`(ip|ip6)\x27) )?((nat)|"(nat)"|\x27(nat)\x27|`(nat)\x27) does not exist$|^table does not exist$|^table nat is not supported$|^protocol not supported$|^ip6?tables who[?]$|^table [\x27\x22]?nat[\x27\x22]? is incompatible, use [\x27\x22]?nft[\x27\x22]? tool$'
            if [[ "${IPT6##*/}" == ip6tables ]] && ! host_has_usable_ipv6; then _fw_nat_pat+='|^address family not supported by protocol$'; fi
            if ! LC_ALL=C grep -qiE 'denied|permission|not permitted|must be root|lock|resource temporarily unavailable|timed out|no such file or directory|invalid argument|eperm|eacces' <<<"$_fw_nat_body" \
                && ! printf '%s' "$_fw_nat_body" | tail -n +2 | LC_ALL=C grep -vEi '^[[:space:]]*(perhaps ip6?tables or your kernel needs to be upgraded\.?)?[[:space:]]*$' >/dev/null \
                && LC_ALL=C grep -qiE "$_fw_nat_pat" <<<"$_fw_nat_norm"; then
                : # Exempt: genuinely no v6 NAT table (or incompatible table).
            else
                failed=1
            fi
        fi
    elif host_has_usable_ipv6; then
        # Without the binary, previously managed IPv6 rules cannot be inspected.
        failed=1
    fi
    (( failed == 0 ))
}

clean_input_rules() {
    _iptables_cmds_init
    # FW-11 (20261203): same family-mapping validation as
    # clean_nat_rules above -- the v6 branch executes $IPT6 after only
    # checking the ip6tables binary exists.
    _iptables_family_ok || return 1
    # R9 (F06-3): check the probe exit code, not just its output: a
    # failed probe used to fall through and delete rules. Empty output
    # is not a backend identity either (hardening on top of the R5-12
    # gate in remove_abox_native_firewall_rule).
    local backend
    backend=$(firewall_backend 2>/dev/null) || return 1
    [[ -n "$backend" ]] || return 1
    [[ "$backend" != 'nftables-unsupported' ]] || {
        msg "${RED}$(tr_msg clean_nft_unsupported)${NC}"
        return 1
    }
    local output rule failed=0 owned_re
    local -a argv=()
    # FW-04 (20261203): same closing-quote fix as clean_nat_rules
    # above -- the old `"?([ \t\r]|$)` tail matched a longer comment
    # such as "A-Box-123-tcp maintenance" as owned.
    owned_re='-m comment --comment ("A-Box-[0-9]+(:[0-9]+)?-(tcp|udp)(-(WL6?|DROP6?))?(:A-Box-tmp-[0-9]+-[0-9]+)?"([ \t\r]|$)|A-Box-[0-9]+(:[0-9]+)?-(tcp|udp)(-(WL6?|DROP6?))?(:A-Box-tmp-[0-9]+-[0-9]+)?([ \t\r]|$))'
    remove_native_firewall_rules 2>/dev/null || failed=1
    while :; do
        output=$(_iptables_q "$IPT" -S INPUT 2>/dev/null) || { failed=1; break; }
        rule=$(awk -v re="$owned_re" '$0 ~ re { sub(/^-A /,"-D "); print; exit }' <<< "$output") || { failed=1; break; }
        [[ -n "$rule" ]] || break
        rule=${rule//\"/}
        read -r -a argv <<< "$rule"
        _iptables_do "$IPT" "${argv[@]}" >/dev/null 2>&1 || { failed=1; break; }
    done
    # Objective v6 gate, not preference-aware has_ipv6: SS-whitelist
    # v6 rules are created on objective reachability, so cleanup
    # must not silently skip v6 on ipv4-preference hosts.
    if command -v ip6tables >/dev/null 2>&1; then
        if _iptables_q "$IPT6" -S INPUT >/dev/null 2>&1; then
            while :; do
                output=$(_iptables_q "$IPT6" -S INPUT 2>/dev/null) || { failed=1; break; }
                rule=$(awk -v re="$owned_re" '$0 ~ re { sub(/^-A /,"-D "); print; exit }' <<< "$output") || { failed=1; break; }
                [[ -n "$rule" ]] || break
                rule=${rule//\"/}
                read -r -a argv <<< "$rule"
                _iptables_do "$IPT6" "${argv[@]}" >/dev/null 2>&1 || { failed=1; break; }
            done
        else
            # R16-F06-07: a v6 query failure is a failure, never excused
            # by address evidence (see remove_ss_open_accept_rules).
            failed=1
        fi
    elif host_has_usable_ipv6; then
        failed=1
    fi
    (( failed == 0 ))
}

add_port_pair() {
    local arr_name="$1" proto="$2" port="$3"
    [[ -n "$port" && "$port" =~ ^[0-9]+$ ]] || return 0
    # Leading zeros normalized here: tcp/0443 and tcp/443 are the same port.
    port=$((10#$port))
    printf -v "$arr_name" '%s%s/%s\n' "${!arr_name}" "$proto" "$port"
}

hy2_http01_enabled() {
    local core="${1:-${CORE_IN:-${CORE:-}}}" mode="${2:-${MODE_IN:-${MODE:-}}}"
    [[ -n "${HY2_DOMAIN:-}" && "${HY2_ACME_TYPE:-http}" == http &&
       ( "$core" == 'hysteria' || ( "$core" == 'xray' && "$mode" == *'ALL'* ) || ( "$core" == 'singbox' && "${HY2_IMPL:-}" == 'native' ) ) ]]
}

# M3-B2 (P1-1/P1-4): canonicalize an enumerated proto/port list read on
# stdin: numeric ports are reduced through 10# (tcp/0443 becomes tcp/443),
# so a non-canonical enumerator spelling cannot hide a duplicate or an
# occupied port. Blank lines and lines without '/' are skipped;
# non-numeric ports pass through unchanged.
_normalize_port_pairs() {
    local line proto port
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -n "$line" ]] || continue
        [[ "$line" == */* ]] || continue
        # GPT-review G3: exactly one separator -- ${line%/*} splits at the
        # last slash while ${line#*/} splits at the first, so tcp/a/b would
        # come out as the malformed pair tcp/a/a/b. Drop such lines.
        [[ "${line//[^\/]}" == "/" ]] || continue
        proto="${line%/*}"; port="${line#*/}"
        if [[ "$port" =~ ^[0-9]+$ ]]; then
            port=$((10#$port))
        fi
        printf '%s/%s\n' "$proto" "$port"
    done
    return 0
}

selected_port_pairs() {
    local pairs=''
    add_port_pair pairs tcp "${VLESS_PORT:-}" || return 1
    add_port_pair pairs tcp "${XHTTP_PORT:-}" || return 1
    add_port_pair pairs tcp "${SS_PORT:-}" || return 1
    add_port_pair pairs udp "${SS_PORT:-}" || return 1
    # O3-02 (audit-20261201): the wizard dup check reads only this
    # list, and vless_enc_pick_ports runs before pre_install_setup,
    # so a user-changed VLESS/SS port equal to an already-picked ENC
    # port must be caught here. Gated on VLESS_ENC==1: a stale .env
    # value while ENC is off is not a live port. (release_ports reads
    # this list too; ENC ports are live listeners there as well.)
    # Leg-gated like the build/firewall: only an ENC leg this mode
    # builds reserves its port (ALL has no xhttp leg, so a saved
    # xhttp-enc port must not dup-block the wizard). MODE_IN is the
    # deploy target when set (dynamic scope from deploy/pre_install);
    # with no mode known, both legs stay reserved (old behaviour).
    # GPT-D: ENC is xray-only -- when the deploy target core is
    # sing-box (CORE_IN dynamic scope wins over CORE), a retained
    # VLESS_ENC=1 must not reserve the old ENC ports. No core
    # information keeps the old behaviour.
    local _enc_pair_core="${CORE_IN:-${CORE:-}}"
    if [[ "${VLESS_ENC:-0}" == '1' && "$_enc_pair_core" != 'singbox' && "$_enc_pair_core" != 'sing-box' ]]; then
        local _enc_pair_mode="${MODE_IN:-${MODE:-}}"
        if [[ -z "$_enc_pair_mode" ]]; then
            add_port_pair pairs tcp "${VLESS_ENC_PORT:-}" || return 1
            add_port_pair pairs tcp "${VLESS_ENC_XHTTP_PORT:-}" || return 1
        else
            case "$_enc_pair_mode" in
                *VISION*|*ALL*|VLESS_SS) add_port_pair pairs tcp "${VLESS_ENC_PORT:-}" || return 1 ;;
            esac
            case "$_enc_pair_mode" in
                *XHTTP*) add_port_pair pairs tcp "${VLESS_ENC_XHTTP_PORT:-}" || return 1 ;;
            esac
        fi
    fi
    # S30 (GPT-8): SOCKS was never listed, so check_selected_ports_free
    # and release_ports both skipped it (XHTTP/80 dup, hopping-range and
    # occupancy all uncaught). TCP+UDP, matching deploy + fail2ban.
    add_port_pair pairs tcp "${SOCKS_PORT:-}" || return 1
    add_port_pair pairs udp "${SOCKS_PORT:-}" || return 1
    if hy2_http01_enabled; then
        add_port_pair pairs tcp 80 || return 1
    fi
    # Native Hysteria official range mode listens on the first range port; the
    # separate base port is only real for non-hopping/manual redirect modes.
    if [[ "${HY2_HOP:-}" != true || "${HY2_HOP_IMPL:-none}" != official ]]; then
        add_port_pair pairs udp "${HY2_BASE_PORT:-}" || return 1
    fi
    printf '%s' "$pairs"
}

# SYD-B E2: same-port reinstall tolerance. The old deployment still
# listens while the wizard runs (the stop moved after the wizard),
# so an A-Box-owned holder is not a conflict. Every holder line
# must resolve to a standard core binary; anything else (foreign
# process, unparseable pid, deleted-suffix aside) fails closed.
ss_holder_is_abox_owned() {
    local line pid exe srv pids _seen=0
    [[ -n "${1:-}" ]] || return 1
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -n "$line" ]] || continue
        # M3-B2 (P1-17a): a newline-only input has no holder line at all;
        # without a seen-holder proof the loop below never runs and the
        # function must not report "owned".
        _seen=1
        # R2C7-F06: validate EVERY pid on the line; the old greedy sed took
        # only the last pid, letting earlier foreign holders pass unchecked.
        pids=$(printf '%s' "$line" | grep -oE 'pid=[0-9]+' | sed 's/^pid=//' || true)
        [[ -n "$pids" ]] || return 1
        while IFS= read -r pid || [[ -n "$pid" ]]; do
            [[ -n "$pid" ]] || continue
            exe=$(readlink "/proc/$pid/exe" 2>/dev/null || true)
            exe=${exe%' (deleted)'}
            case "$exe" in
                /usr/local/bin/xray) srv=xray ;;
                /usr/local/bin/sing-box) srv=sing-box ;;
                /usr/local/bin/hysteria) srv=hysteria ;;
                /usr/local/bin/ssserver) srv=shadowsocks ;;
                /usr/local/bin/xray-latest) srv=xray-latest ;;
                *) return 1 ;;
            esac
            # R4C7-01: the exe path alone does not prove an A-Box instance
            # (an independent install at a standard path shares it); the pid
            # must be that managed service's own pid.
            [[ "$(managed_service_pid "$srv" 2>/dev/null || true)" == "$pid" ]] || return 1
        done <<< "$pids"
    done <<< "$1"
    (( _seen == 1 )) || return 1
    return 0
}

# H-26(2b): does the preserve snapshot hold an inbound bound to
# proto:port? rc 0 = yes, rc 1 = confirmed no binding (no snapshot
# file, empty snapshot, or no inbound covers it), rc 2 = unverifiable
# (jq missing / snapshot unreadable / an inbound binding is
# unparseable). Callers must only take the tolerance branch on rc 1;
# rc 2 stays fail-closed (prompt). The binding model (port ranges,
# transport sets) mirrors standalone_preserve_snapshot's drop filter.
_preserve_snapshot_binds_port() {
    local proto="$1" p="$2" _file="${ABOX_PRESERVE_FILE:-}" _res=''
    [[ -n "$_file" && -f "$_file" ]] || return 1
    command -v jq >/dev/null 2>&1 || return 2
    _res=$(jq -r --arg proto "$proto" --argjson port "$p" '
            def parse_range:
              if type == "number" then [., .]
              elif type == "string" then
                if test("^[0-9]+$") then [(tonumber), (tonumber)]
                elif test("^[0-9]+-[0-9]+$") then
                  (split("-") | map(tonumber) | if .[0] <= .[1] then . else [.[1], .[0]] end)
                else null end
              else null end;
            # 03b-M1: same shared transport rule as snapshot/restore
            # (see standalone_preserve_snapshot); a socks inbound
            # with settings.udp=true binds UDP too, so a udp:port
            # probe must see it here as well.
            def transport_set:
              if (.protocol // null) != null then
                (if .protocol == "tuic" or .protocol == "hysteria" or .protocol == "hysteria2" or .protocol == "quic" then ["udp"]
                 elif .protocol == "socks" then (if .settings.udp == true then ["tcp", "udp"] else ["tcp"] end)
                 elif .protocol == "shadowsocks" then (if (.settings.network // "tcp") == "tcp" then ["tcp"] elif (.settings.network // "tcp") == "udp" then ["udp"] else ["tcp", "udp"] end)
                 elif .protocol == "dokodemo-door" then (if (.settings.network // "tcp") == "tcp" then ["tcp"] elif (.settings.network // "tcp") == "udp" then ["udp"] else ["tcp", "udp"] end)
                 elif (.streamSettings.network // null) != null then
                   (.streamSettings.network
                    | if . == "tcp" or . == "ws" or . == "http" or . == "grpc" then ["tcp"]
                      elif . == "kcp" or . == "quic" then ["udp"]
                      elif . == "tcp,udp" or . == "udp,tcp" then ["tcp", "udp"]
                      else ["tcp"] end)
                 else ["tcp"] end)
              elif (.type // null) != null then
                # M3-B2 (P1-17b): hysteria v1 is QUIC over UDP, like
                # hysteria2; the old list fell through to the ["tcp"]
                # default and misclassified it as TCP-only.
                (if .type == "tuic" or .type == "hysteria" or .type == "hysteria2" or .type == "quic" then ["udp"]
                 elif .type == "shadowsocks" then (if .network == "tcp" then ["tcp"] elif .network == "udp" then ["udp"] else ["tcp", "udp"] end)
                 elif (.network // null) != null then (.network | split(",") | map(select(. == "tcp" or . == "udp")))
                 else ["tcp"] end)
              elif (.network // null) != null then
                (.network | split(",") | map(select(. == "tcp" or . == "udp")))
              else ["tcp"] end;
            def binding:
              ((.listen_port // .port) as $ps
               | if $ps == null then null
                 else
                   (($ps | parse_range) as $r
                    | if $r == null then {addr: (.listen // "0.0.0.0"), transports: transport_set, range: null, unparseable: true}
                      else {addr: (.listen // "0.0.0.0"), transports: transport_set, range: $r, unparseable: false} end)
                 end);
            def binds($proto; $port):
              ([.[] | (binding) as $b | select($b != null and ($b.unparseable | not) and (($b.transports | index($proto)) != null) and ($port >= $b.range[0] and $port <= $b.range[1]))] | length) > 0;
            def any_unparseable:
              ([.[] | (binding) as $b | select($b != null and $b.unparseable)] | length) > 0;
            if any_unparseable then "unknown"
            elif binds($proto; $port) then "binds"
            else "none" end' "$_file" 2>/dev/null) || return 2
    case "$_res" in
        binds) return 0 ;;
        none) return 1 ;;
        *) return 2 ;;
    esac
}

# H-26(2): preserve-mode port conflict. The selected port is held by an
# A-Box-owned process AND preserve mode would restore a standalone
# inbound onto the same port; silently tolerating it (same-port
# reinstall) lets restore drop that node without the user knowing.
# Ask the user: 1 release the preserved inbound on this port (recorded
# in ABOX_PRESERVE_DROP_PORTS; standalone_preserve_snapshot filters it
# out), 2 change port (die so the wizard is re-run with another port),
# 3 abandon preserve (the whole preserve set is dropped). A failed or
# closed read dies fail-closed. Returns 0 on 1/3.
_preserve_port_conflict() {
    local proto="$1" p="$2" _ans='' _prompt='' _rel_msg='' _aban_msg=''
    case "${ABOX_LANG:-zh}" in
        en)
            msg "${RED}[!] Port ${p}/${proto} is held by an A-Box-owned process, but preserve mode would restore a standalone inbound onto the same port; that node would be lost on restore.${NC}"
            msg "  1) Release the preserved inbound on ${p}/${proto} and continue"
            msg "  2) Change port (stop here and pick another port)"
            msg "  3) Abandon preserve and continue (no preserved nodes will be restored)"
            _prompt='Choose [1/2/3]: '
            _rel_msg="Preserved inbound on ${p}/${proto} will not be restored."
            _aban_msg='Preserve mode abandoned; no standalone nodes will be restored.'
            ;;
        ru)
            msg "${RED}[!] Порт ${p}/${proto} занят собственным процессом A-Box, а режим сохранения восстановит на этот же порт отдельный узел; при восстановлении этот узел будет потерян.${NC}"
            msg "  1) Освободить сохранённый узел на порту ${p}/${proto} и продолжить"
            msg "  2) Сменить порт (остановиться и выбрать другой порт)"
            msg "  3) Отказаться от сохранения и продолжить (сохранённые узлы не будут восстановлены)"
            _prompt='Выберите [1/2/3]: '
            _rel_msg="Сохранённый узел на порту ${p}/${proto} не будет восстановлен."
            _aban_msg='Режим сохранения отменён; сохранённые узлы не будут восстановлены.'
            ;;
        fa)
            msg "${RED}[!] پورت ${p}/${proto} توسط فرایند متعلق به A-Box اشغال شده است و حالت حفظ، یک گره مستقل را روی همین پورت بازمی‌گرداند؛ آن گره هنگام بازیابی از دست می‌رود.${NC}"
            msg "  1) گره حفظ‌شده روی ${p}/${proto} را آزاد کن و ادامه بده"
            msg "  2) تغییر پورت (اینجا توقف و انتخاب پورتی دیگر)"
            msg "  3) انصراف از حفظ و ادامه (هیچ گره حفظ‌شده‌ای بازیابی نمی‌شود)"
            _prompt='انتخاب کنید [1/2/3]: '
            _rel_msg="گره حفظ‌شده روی ${p}/${proto} بازیابی نمی‌شود."
            _aban_msg='حالت حفظ کنار گذاشته شد؛ هیچ گره حفظ‌شده‌ای بازیابی نمی‌شود.'
            ;;
        zh-tw)
            msg "${RED}[!] 連接埠 ${p}/${proto} 正由 A-Box 自有處理程序佔用，且保留模式會把一個獨立節點恢復到同一連接埠；恢復時會丟掉該節點。${NC}"
            msg "  1) 釋放該連接埠上的保留節點並繼續"
            msg "  2) 改連接埠（停在這裡，重新選連接埠）"
            msg "  3) 放棄保留並繼續（全部保留節點都不恢復）"
            _prompt='請選擇 [1/2/3]： '
            _rel_msg="該連接埠上的保留節點將不再恢復。"
            _aban_msg='已放棄保留模式；全部保留節點都不恢復。'
            ;;
        ja)
            msg "${RED}[!] ポート ${p}/${proto} は A-Box 自身のプロセスが使用しており、保持モードでは同じポートにスタンドアロンノードが復元されるため、そのノードは復元時に失われます。${NC}"
            msg "  1) このポート上の保持ノードを解放して続行"
            msg "  2) ポートを変更（ここで停止し、別のポートを選択）"
            msg "  3) 保持を破棄して続行（保持ノードはすべて破棄）"
            _prompt='選択してください [1/2/3]: '
            _rel_msg="ポート ${p}/${proto} 上の保持ノードは復元されません。"
            _aban_msg='保持モードを破棄しました。保持ノードは復元されません。'
            ;;
        *)
            msg "${RED}[!] 端口 ${p}/${proto} 正由 A-Box 自有进程占用，且保留模式会把一个独立节点恢复到同一端口；恢复时会丢掉该节点。${NC}"
            msg "  1) 释放该端口上的保留节点并继续"
            msg "  2) 改端口（停在这里，重新选端口）"
            msg "  3) 放弃保留并继续（全部保留节点都不恢复）"
            _prompt='请选择 [1/2/3]： '
            _rel_msg="该端口上的保留节点将不再恢复。"
            _aban_msg='已放弃保留模式；全部保留节点都不恢复。'
            ;;
    esac
    read -r -p "$_prompt" _ans || { die "$(tr_msg dp_cancelled)"; return 1; }
    # M-36: normalize Persian/Arabic digits (e.g. ۱ -> 1) so a digit
    # choice is not misread as invalid input and die-cancelled.
    _ans=$(normalize_fa_ar_digits "$_ans")
    case "$_ans" in
        1)
            ABOX_PRESERVE_DROP_PORTS="${ABOX_PRESERVE_DROP_PORTS:+$ABOX_PRESERVE_DROP_PORTS }${proto}:${p}"
            export ABOX_PRESERVE_DROP_PORTS
            msg "${YELLOW}[*] ${_rel_msg}${NC}"
            ;;
        2) die "$(tprintf pt_release_manual "${p}/${proto}")" ;;
        3)
            ABOX_PRESERVE_STANDALONE=0
            export ABOX_PRESERVE_STANDALONE
            msg "${YELLOW}[*] ${_aban_msg}${NC}"
            ;;
        *) die "$(tr_msg dp_cancelled)" ;;
    esac
    return 0
}

check_selected_ports_free() {
    msg "${YELLOW}[*] $(tr_msg check_selected_ports_free_checking)${NC}"
    local pairs pair proto p holder dup line _foreign_holder _hy2_p
    pairs=$(selected_port_pairs) || die "$(tr_msg pt_enum_fail)"
    pairs=$(printf '%s' "$pairs" | _normalize_port_pairs) || die "$(tr_msg pt_enum_fail)"
    pairs=$(printf '%s\n' "$pairs" | awk 'NF') || die "$(tr_msg pt_enum_fail)"
    dup=$(printf '%s\n' "$pairs" | awk 'NF { seen[$0]++ } END { for (k in seen) if (seen[k] > 1) { print k; break } }')
    [[ -n "$dup" ]] && die "$(tprintf pt_dup "$dup")"

    if [[ "${HY2_HOP:-}" == 'true' && -n "${HY2_RANGE_START:-}" && -n "${HY2_RANGE_END:-}" ]]; then
        for pair in $pairs; do
            proto=${pair%/*}; p=${pair#*/}
            if [[ "$proto" == 'udp' ]] && (( 10#$p >= 10#$HY2_RANGE_START && 10#$p <= 10#$HY2_RANGE_END )); then
                die "$(tprintf pt_hy2_range "$p" "$HY2_RANGE_START" "$HY2_RANGE_END")"
            fi
        done
    fi

    command -v ss >/dev/null 2>&1 || die "$(tr_msg pt_no_ss)"
    for pair in $pairs; do
        proto=${pair%/*}; p=${pair#*/}
        # R4C7-02: ss -l omits connected UDP sockets, whose local port is
        # still bound (a new listener gets EADDRINUSE). Enumerate all UDP
        # sockets; TCP keeps -l (only listeners block a new listener).
        if [[ "$proto" == 'udp' ]]; then
            if ! holder=$(ss -H -n -a -p -A udp 2>/dev/null); then
                die "$(tprintf pt_ss_fail "${p}/${proto}")"
            fi
        elif ! holder=$(ss -H -n -l -p -A "$proto" 2>/dev/null); then
            die "$(tprintf pt_ss_fail "${p}/${proto}")"
        fi
        holder=$(awk -v p="$p" '
            {
                # R6-03: ss -A omits Netid, so $4 is Local and $5 is
                # Peer; with Netid, $4 is Send-Q and $5 is Local.
                # Select the Local column by layout; never match Peer.
                local_addr = ($4 ~ /:/ ? $4 : $5)
                if (local_addr ~ ("[:.]" p "$"))
                    print
            }
        ' <<< "$holder") || die "$(tprintf pt_ss_fail "${p}/${proto}")"
        [[ -z "$holder" ]] && continue
        # SYD-B E2: an A-Box-owned holder is the old deployment itself
        # (still listening until release_ports runs after the wizard);
        # same-port reinstall must not die on it.
        if ss_holder_is_abox_owned "$holder"; then
            if [[ "${ABOX_PRESERVE_STANDALONE:-0}" == '1' ]]; then
                # H-26(2): in preserve mode this port belongs to a
                # standalone inbound that will be restored; the old
                # same-port tolerance would let restore silently drop
                # it. Treat it as a hard conflict instead.
                # H-26(2b): only when the preserve snapshot really
                # holds an inbound bound to this port. With no such
                # binding (no snapshot, or no inbound on this port)
                # there is nothing to lose, so the old tolerance
                # applies; an unverifiable snapshot stays fail-closed
                # (rc 2 falls through to the prompt below).
                _preserve_snapshot_binds_port "$proto" "$p"
                case "$?" in
                    1)
                        msg "${YELLOW}[*] $(tprintf check_selected_ports_free_owned_process "${p}" "${proto}")${NC}"
                        continue
                        ;;
                esac
                _preserve_port_conflict "$proto" "$p" || return 1
                continue
            fi
            msg "${YELLOW}[*] $(tprintf check_selected_ports_free_owned_process "${p}" "${proto}")${NC}"
            continue
        fi
        msg "${RED}[!] $(tprintf check_selected_ports_free_occupied "${p}" "${proto}")${NC}"
        printf '%s\n' "$holder"
        die "$(tprintf pt_release_manual "${p}/${proto}")"
    done

    if [[ "${HY2_HOP:-}" == 'true' && -n "${HY2_RANGE_START:-}" && -n "${HY2_RANGE_END:-}" ]]; then
        local ss_udp_output
        # R4C7-02: same as above; connected UDP sockets must be enumerated.
        if ! ss_udp_output=$(ss -H -n -a -p -A udp 2>/dev/null); then
            die "$(tr_msg pt_hy2_ss_fail)"
        fi
        holder=''
        if [[ -n "$ss_udp_output" ]]; then
            while IFS= read -r line; do
                # R6-03: ss -A omits Netid, so $4 is Local and $5 is
                # Peer; with Netid, $4 is Send-Q and $5 is Local. Select
                # the Local column once by layout; never fall back to
                # Peer when port extraction fails.
                p=$(awk '{ print ($4 ~ /:/ ? $4 : $5) }' <<< "$line") || die "$(tr_msg pt_hy2_ss_fail)"
                # GPT-review G4: a failed sed used to leave p empty and
                # the next line silently skipped the row; fail closed instead.
                p=$(printf '%s' "$p" | sed -nE 's/.*[:.]([0-9]+)$/\1/p') || die "$(tr_msg pt_hy2_ss_fail)"
                [[ "$p" =~ ^[0-9]+$ ]] || continue
                if (( 10#$p >= 10#$HY2_RANGE_START && 10#$p <= 10#$HY2_RANGE_END )); then
                    holder+="$line"$'\n'
                fi
            done <<< "$ss_udp_output"
        fi
        # SYD-B E2: same tolerance for the hop range: only foreign
        # holders in range are a conflict; A-Box-owned ones are the
        # old deployment still listening during the wizard.
        if [[ -n "$holder" ]]; then
            _foreign_holder=''
            while IFS= read -r line || [[ -n "$line" ]]; do
                [[ -n "$line" ]] || continue
                if ss_holder_is_abox_owned "$line"; then
                    # M3-B2 (P1-4b): in preserve mode an A-Box-owned
                    # in-range socket is not automatically harmless: if
                    # the preserve snapshot holds an inbound bound to
                    # this port, it is a hard conflict (mirror of the
                    # main loop's H-26(2b) logic).
                    if [[ "${ABOX_PRESERVE_STANDALONE:-0}" == '1' ]]; then
                        _hy2_p=$(awk '{ print ($4 ~ /:/ ? $4 : $5) }' <<< "$line" | sed -nE 's/.*[:.]([0-9]+)$/\1/p')
                        [[ "$_hy2_p" =~ ^[0-9]+$ ]] || die "$(tr_msg pt_hy2_ss_fail)"
                        _preserve_snapshot_binds_port udp "$_hy2_p"
                        case "$?" in
                            1) ;;
                            *) _preserve_port_conflict udp "$_hy2_p" || return 1 ;;
                        esac
                    fi
                else
                    _foreign_holder+="$line"$'\n'
                fi
            done <<< "$holder"
            holder="$_foreign_holder"
        fi
        if [[ -n "$holder" ]]; then
            msg "${RED}[!] $(tprintf check_selected_ports_free_hy2_range_occupied "${HY2_RANGE_START}" "${HY2_RANGE_END}")${NC}"
            printf '%s' "$holder"
            die "$(tr_msg pt_hy2_release)"
        fi
    fi
}

release_ports() {
    msg "${YELLOW}[*] $(tr_msg release_ports_stopping_services)${NC}"
    # S1-low2 (final-round-followup2-WC): record which owned services are
    # actually running before the stop, so the deploy can say plainly that
    # only the newly deployed core(s) are restarted afterwards. The
    # deploying cores come from the deployment transaction
    # (ABOX_DEPLOY_TX_TARGETS, set by begin_deployment_transaction before
    # this runs); any other running service stays stopped — and a covering
    # deploy prunes its stack (prune_owned_core_families_except), so it
    # must be re-deployed, not merely restarted. Read-only probe; a probe
    # failure simply omits that service from the list (no false warning).
    local _s1low2_stopped='' _s1low2_srv _s1low2_state
    for _s1low2_srv in xray sing-box hysteria shadowsocks; do
        abox_owns_service "$_s1low2_srv" 2>/dev/null || continue
        case " ${ABOX_DEPLOY_TX_TARGETS:-} " in *" $_s1low2_srv "*) continue ;; esac
        _s1low2_state=$(service_active_state_value "$_s1low2_srv" 2>/dev/null || true)
        [[ "$_s1low2_state" == '1' ]] || continue
        _s1low2_stopped+="$_s1low2_srv "
    done
    stop_all_managed_services || die "$(tr_msg pt_stop_all)"
    if [[ -n "$_s1low2_stopped" ]]; then
        msg "${YELLOW}[!] $(tprintf release_ports_other_stopped "${_s1low2_stopped% }")${NC}"
    fi
    sleep 1
    local pairs pair proto p holder
    pairs=$(selected_port_pairs) || die "$(tr_msg pt_enum_fail)"
    pairs=$(printf '%s' "$pairs" | _normalize_port_pairs) || die "$(tr_msg pt_enum_fail)"
    pairs=$(printf '%s\n' "$pairs" | awk 'NF') || die "$(tr_msg pt_enum_fail)"
    pairs=$(printf '%s\n' "$pairs" | sort -u) || die "$(tr_msg pt_enum_fail)"
    if [[ -z "$pairs" ]]; then
        # Fresh install / empty .env: ports are chosen in the wizard after this
        # step. Occupancy for the newly selected ports is enforced by
        # check_selected_ports_free at the end of pre_install_setup.
        msg "${YELLOW}[*] $(tr_msg release_ports_no_ports_selected)${NC}"
        return 0
    fi
    msg "${YELLOW}[*] $(tr_msg release_ports_checking_configured)${NC}"
    command -v ss >/dev/null 2>&1 || die "$(tr_msg pt_no_ss)"
    for pair in $pairs; do
        proto=${pair%/*}; p=${pair#*/}
        # R4C7-02: ss -l omits connected UDP sockets, whose local port is
        # still bound (a new listener gets EADDRINUSE). Enumerate all UDP
        # sockets; TCP keeps -l (only listeners block a new listener).
        if [[ "$proto" == 'udp' ]]; then
            if ! holder=$(ss -H -n -a -p -A udp 2>/dev/null); then
                die "$(tprintf pt_ss_fail "${p}/${proto}")"
            fi
        elif ! holder=$(ss -H -n -l -p -A "$proto" 2>/dev/null); then
            die "$(tprintf pt_ss_fail "${p}/${proto}")"
        fi
        holder=$(awk -v p="$p" '
            {
                # R6-03: ss -A omits Netid, so $4 is Local and $5 is
                # Peer; with Netid, $4 is Send-Q and $5 is Local.
                # Select the Local column by layout; never match Peer.
                local_addr = ($4 ~ /:/ ? $4 : $5)
                if (local_addr ~ ("[:.]" p "$"))
                    print
            }
        ' <<< "$holder") || die "$(tprintf pt_ss_fail "${p}/${proto}")"
        [[ -z "$holder" ]] && continue
        msg "${YELLOW}[!] $(tprintf release_ports_old_port_occupied "${p}" "${proto}")${NC}"
    done
}


write_if_changed() {
    local target="$1" tmp="$2" mode="${3:-700}"
    if [[ -f "$target" && ! -L "$target" ]] && cmp -s "$tmp" "$target"; then
        # S36 (GPT-16): same content is not "already correct" -- the
        # requested mode (and, when root, owner 0:0) must also hold,
        # else fall through to the atomic install that enforces them.
        local need_install=0 cur_mode cur_owner
        cur_mode=$(stat -c '%a' "$target" 2>/dev/null || echo '')
        if [[ -z "$cur_mode" || ! "$mode" =~ ^[0-7]{3,4}$ ]] || (( 8#$cur_mode != 8#$mode )); then
            need_install=1
        elif (( EUID == 0 )); then
            cur_owner=$(stat -c '%u:%g' "$target" 2>/dev/null || echo '')
            [[ "$cur_owner" == '0:0' ]] || need_install=1
        fi
        if (( need_install == 1 )); then
            install_file_atomically "$tmp" "$target" "$mode" || { rm -f "$tmp"; return 1; }
        fi
        rm -f "$tmp"
    else
        install_file_atomically "$tmp" "$target" "$mode" || { rm -f "$tmp"; return 1; }
        rm -f "$tmp"
    fi
}

validate_abox_script_file() {
    local f="$1" context="${2:-script}"
    [[ -s "$f" ]] || { printf '%s\n' "$(tprintf vs_empty "$context")" >&2; return 1; }
    bash -n "$f" >/dev/null 2>&1 || { printf '%s\n' "$(tprintf vs_syntax "$context")" >&2; return 1; }
    grep -q '==============================A-Box===============================' "$f" || { printf '%s\n' "$(tprintf vs_fingerprint "$context")" >&2; return 1; }
    grep -q '^main "\$@"' "$f" || { printf '%s\n' "$(tprintf vs_entry "$context")" >&2; return 1; }
}


resolve_abox_main_commit_url() {
    local api='https://api.github.com/repos/alariclin/A-Box/commits/main' json sha
    json=$(github_api_get "$api") || return 1
    sha=$(jq -r '.sha // empty' <<< "$json" 2>/dev/null)
    [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || return 1
    printf 'https://raw.githubusercontent.com/alariclin/A-Box/%s/install.sh\n' "$sha"
}

install_remote_abox_script_guarded() {
    local url="$1" dest="$2" tmp sha resolved_url
    if [[ "$url" == 'https://raw.githubusercontent.com/alariclin/A-Box/main/install.sh' ]]; then
        resolved_url=$(resolve_abox_main_commit_url) || die "$(tr_msg ir_resolve)"
        url="$resolved_url"
    fi
    tmp=$(umask 077; mktemp /tmp/A-Box-script.XXXXXX) || die "$(tr_msg ir_tmp)"
    abox_run_wait "$(tr_msg ir_dl_label)" curl -fLs --proto =https --proto-redir =https --connect-timeout 10 -m 60 "$url" -o "$tmp" || { rm -f -- "$tmp"; die "$(tr_msg ir_download)"; }
    if ! ( validate_abox_script_file "$tmp" "$(tr_msg install_remote_abox_script_guarded_remote_script)" && validate_ota_version_direction "$tmp" "$dest" ); then
        rm -f -- "$tmp"
        die "$(tr_msg ir_verify)"
    fi
    sha=$(sha256sum "$tmp" | awk '{print $1}')
    [[ "$sha" =~ ^[0-9a-fA-F]{64}$ ]] || { rm -f -- "$tmp"; die "$(tr_msg ir_hash)"; }
    msg "${YELLOW}[*] $(tprintf ir_sha256 "$sha")${NC}"
    confirm_ota_script_hash "$sha" "$url" || { rm -f -- "$tmp"; die "$(tr_msg ir_cancelled)"; }
    write_if_changed "$dest" "$tmp" 700 || { rm -f -- "$tmp"; die "$(tr_msg ir_persist)"; }
    rm -f -- "$tmp"
    # H-08: a successful OTA write must not leave a stale guard runner
    # behind: rebuild it from the running script -- but only when $0
    # is a real script file (under `curl | bash`, $0 is /bin/bash and
    # must never be copied into the runner).
    local _ota_zero_base
    _ota_zero_base=$(basename -- "$0" 2>/dev/null || printf '%s' "$0")
    if [[ "$_ota_zero_base" != 'bash' && "$_ota_zero_base" != '-bash' ]]; then
        setup_user_guard >/dev/null 2>&1 || msg "${YELLOW}[!] $(tr_msg ir_guard_refresh)${NC}" >&2
    fi
}

setup_shortcut() {
    ensure_abox_dir_owned "$ABOX_DIR" || return 1
    # S49 (argon P2-3): compare basename($0), not $0 itself: under
    # 'curl ... | /bin/bash', $0 is /bin/bash -- an existing readable
    # file that is neither bare 'bash' nor '-bash' -- so the old test
    # took the file branch and died validating the bash binary, while
    # the pipe branch (which downloads the guarded remote script) was
    # unreachable. Normal script paths are unaffected (their basename
    # is the script name, never bash/-bash, unless the script itself is
    # named bash -- a fail-safe misroute into re-downloading).
    local _zero_base
    _zero_base=$(basename -- "$0" 2>/dev/null || printf '%s' "$0")
    if [[ -f "$0" && -r "$0" && "$_zero_base" != 'bash' && "$_zero_base" != '-bash' ]]; then
        validate_abox_script_file "$0" "$(tr_msg ss2_ctx_current)" || die "$(tr_msg ss2_self_verify)"
        if [[ -f "$ABOX_DIR/A-Box.sh" ]]; then
            local current_build_epoch remote_build_epoch
            current_build_epoch=$(awk -F= '/^ABOX_BUILD_EPOCH=/{gsub(/[^0-9]/,"",$2); print $2; exit}' "$ABOX_DIR/A-Box.sh" 2>/dev/null) || die "$(tr_msg ss2_epoch_read)"
            remote_build_epoch=$(awk -F= '/^ABOX_BUILD_EPOCH=/{gsub(/[^0-9]/,"",$2); print $2; exit}' "$0" 2>/dev/null) || die "$(tr_msg ss2_epoch_read)"
            if [[ "$current_build_epoch" =~ ^[0-9]+$ && "$remote_build_epoch" =~ ^[0-9]+$ ]] && (( 10#$remote_build_epoch < 10#$current_build_epoch )); then
                confirm_yes_no "$(tr_msg ss2_downgrade_prompt)" || die "$(tr_msg ss2_refuse_downgrade)"
            fi
        fi
        if [[ ! -f "$ABOX_DIR/A-Box.sh" ]] || ! cmp -s "$0" "$ABOX_DIR/A-Box.sh"; then
            install_binary_atomically "$0" "$ABOX_DIR/A-Box.sh" || die "$(tr_msg ss2_persist)"
        fi
    else
        # A piped invocation has no readable $0 file to persist.
        if [[ -f "$ABOX_DIR/A-Box.sh" && ! -L "$ABOX_DIR/A-Box.sh" ]]; then
            # G3-01 (arb-B): the installed leaf is only worth keeping
            # when it is root-owned and not group/other-writable. A
            # leaf writable by a non-root user has no provenance:
            # keeping it would turn attacker-influenced bytes into
            # the trusted root entry (the tail chown/chmod below
            # repairs owner/perms, it does not prove origin). An
            # untrusted leaf is re-downloaded instead of kept.
            local installed_epoch=''
            if [[ "$(stat -c %u:%g "$ABOX_DIR/A-Box.sh" 2>/dev/null || echo '')" == '0:0' ]] && path_mode_has_no_group_other_write "$ABOX_DIR/A-Box.sh"; then
                installed_epoch=$(awk -F= '/^ABOX_BUILD_EPOCH=/{gsub(/[^0-9]/,"",$2); print $2; exit}' "$ABOX_DIR/A-Box.sh" 2>/dev/null) || die "$(tr_msg ss2_epoch_read)"
                if [[ "$installed_epoch" =~ ^[0-9]+$ ]] && (( 10#$installed_epoch > 10#$ABOX_BUILD_EPOCH )); then
                    msg "${YELLOW}[!] $(tprintf setup_shortcut_keep_newer "${installed_epoch}")${NC}"
                else
                    install_remote_abox_script_guarded "$SCRIPT_URL" "$ABOX_DIR/A-Box.sh"
                fi
            else
                install_remote_abox_script_guarded "$SCRIPT_URL" "$ABOX_DIR/A-Box.sh"
            fi
        else
            install_remote_abox_script_guarded "$SCRIPT_URL" "$ABOX_DIR/A-Box.sh"
        fi
    fi
    # R6-04: a content-identical install must not preserve dangerous
    # write perms on the persisted script: strip group/other write
    # (go-w only -- never force 755, which would loosen 0700/0750),
    # and refuse a symlinked destination instead of chmod-following it.
    [[ -f "$ABOX_DIR/A-Box.sh" && ! -L "$ABOX_DIR/A-Box.sh" ]] || die "$(tr_msg ss2_persist_missing)"
    validate_abox_script_file "$ABOX_DIR/A-Box.sh" "$(tr_msg ss2_ctx_persisted)" || die "$(tr_msg ss2_persist_verify)"
    # R16-F06-02: a content-identical install must not preserve a non-root
    # owner on the persisted script (the atomic install that would have
    # normalized it is skipped): repair the owner to 0:0; a failed lookup
    # or repair is fatal. Owner only -- group write is handled by go-w
    # below, and the group itself is harmless once go-w is stripped.
    local _abox_owner_uid
    _abox_owner_uid=$(stat -c %u "$ABOX_DIR/A-Box.sh" 2>/dev/null) || die "$(tr_msg ss2_chmod)"
    if [[ "$_abox_owner_uid" != 0 ]]; then
        chown 0:0 -- "$ABOX_DIR/A-Box.sh" || die "$(tr_msg ss2_chmod)"
    fi
    if ! path_mode_has_no_group_other_write "$ABOX_DIR/A-Box.sh"; then
        chmod go-w -- "$ABOX_DIR/A-Box.sh" || die "$(tr_msg ss2_chmod)"
    fi
    chmod +x -- "$ABOX_DIR/A-Box.sh" || die "$(tr_msg ss2_chmod)"

    # Shortcut entries are managed centrally (shortcut_ensure): the active
    # name set lives in /etc/ddr/.shortcut (default "ab abox"); the old
    # /usr/local/bin/sb is out of scope and is never touched here. A
    # shortcut failure never fails the install: shortcut_ensure already
    # reports the direct launch path (bash /etc/ddr/A-Box.sh).
    shortcut_ensure || true
}

# d-7/item1: restore-only shortcut repair. Return-based ONLY: this
# function must never terminate the calling shell, so the restore gate
# (and the rollback inner behind it) always gets a return status it
# can record as abort-stage: restore.
# Backup contract: a backup never contains A-Box.sh (backup excludes
# it and restore_abox_directory preserves the live file), so the only
# legitimate source is the live persisted file. The invoking script
# is never the product here: a test driver, a piped invocation, or
# any other launcher must not become the persisted script, and a
# missing/invalid persisted script fails the restore instead of
# silently passing or installing the invoker. Directory safety is
# checked with return-based helpers only; the directory was already
# ensured earlier in the same restore, so a broken directory here is
# a failure, not something to repair mid-restore.
restore_shortcut_from_restored_script() {
    local _abox_dir="${ABOX_DIR:-}" _persisted='' _uid='' _mode=''
    if [[ -z "$_abox_dir" ]]; then
        printf '%s\n' "restore shortcut: $(tr_msg rs_dir_unset)" >&2
        return 1
    fi
    _persisted="$_abox_dir/A-Box.sh"
    if [[ ! -d "$_abox_dir" || -L "$_abox_dir" ]]; then
        printf '%s\n' "restore shortcut: $(tr_msg rs_dir_not_safe)" >&2
        return 1
    fi
    path_owned_by_root "$_abox_dir" || { printf '%s\n' "restore shortcut: $(tr_msg rs_dir_not_root)" >&2; return 1; }
    path_mode_has_no_group_other_write "$_abox_dir" || { printf '%s\n' "restore shortcut: $(tr_msg rs_dir_perms_unsafe)" >&2; return 1; }
    if [[ ! -f "$_persisted" || -L "$_persisted" ]]; then
        printf '%s\n' "restore shortcut: $(tr_msg rs_no_persisted)" >&2
        return 1
    fi
    validate_abox_script_file "$_persisted" "$(tr_msg ss2_ctx_persisted)" || { printf '%s\n' "restore shortcut: $(tr_msg rs_persisted_invalid)" >&2; return 1; }
    _uid=$(stat -c %u "$_persisted" 2>/dev/null) || { printf '%s\n' "restore shortcut: $(tr_msg rs_owner_lookup_failed)" >&2; return 1; }
    # Q5-7 (fail-closed): a validator-accepted file with untrusted
    # metadata is refused, never silently repaired. Content checks
    # (banner + entry + bash -n) cannot prove the bytes were
    # trustworthy before a metadata repair, so a non-root owner or a
    # group/other-writable mode fails the restore instead of being
    # normalized with chown/chmod. The operator must inspect the
    # file and fix it by hand.
    if [[ "$_uid" != 0 ]]; then
        printf '%s\n' "restore shortcut: $(tr_msg rs_owner_refused)" >&2
        return 1
    fi
    if ! path_mode_has_no_group_other_write "$_persisted"; then
        printf '%s\n' "restore shortcut: $(tr_msg rs_perms_refused)" >&2
        return 1
    fi
    # Q5-2: chmod +x with no who is filtered by the umask (under
    # umask 0177 a mode-0600 script stays 0600). Use an explicit
    # who (u+x, umask-proof) and then verify the owner execute bit
    # from the mode itself: test -x checks executable access, not
    # u+x -- for root, an execute bit in any class suffices (a
    # mode-0010 file passes test -x while u+x is missing). Keep the
    # repair minimal (owner bit only): like the go-w strip above,
    # never add group/other bits a 0700/0750 file did not have.
    chmod u+x -- "$_persisted" || { printf '%s\n' "restore shortcut: $(tr_msg rs_exec_repair_failed)" >&2; return 1; }
    _mode=$(stat -c %a "$_persisted" 2>/dev/null) || { printf '%s\n' "restore shortcut: $(tr_msg rs_exec_repair_failed)" >&2; return 1; }
    [[ "$((8#$_mode & 0100))" != 0 ]] || { printf '%s\n' "restore shortcut: $(tr_msg rs_exec_repair_failed)" >&2; return 1; }
    # Q5-1: a shortcut failure must fail the restore, so the call
    # site's `|| return 1` can record abort-stage: restore.
    shortcut_ensure || { printf '%s\n' "restore shortcut: $(tr_msg rs_shortcut_failed)" >&2; return 1; }
    return 0
}
validate_downloaded_asset() {
    local asset_name="$1" f="${2:-/tmp/$1}" magic=''
    [[ -s "$f" ]] || { printf '%s\n' "$(tprintf va_empty "$asset_name")" >&2; return 1; }
    case "$asset_name" in
        xray_core.zip)
            unzip -tqq "$f" >/dev/null 2>&1 || { printf '%s\n' "$(tr_msg va_xray_zip)" >&2; return 1; }
            ;;
        singbox_core.tar.gz)
            tar -tzf "$f" >/dev/null 2>&1 || { printf '%s\n' "$(tr_msg va_sb_tar)" >&2; return 1; }
            ;;
        ss_core.tar.xz)
            # python3 tarfile/lzma, not tar -J: xz-utils is not in
            # ensure_commands, python3 is.
            python3 -I - "$f" <<'PY_SS_TAR_CHECK' >/dev/null 2>&1 || { printf '%s\n' "$(tr_msg va_sb_tar)" >&2; return 1; }
import sys, tarfile
with tarfile.open(sys.argv[1], 'r:xz') as tf:
    names = [m.name for m in tf if m.isfile()]
    assert names.count('ssserver') == 1
PY_SS_TAR_CHECK
            ;;
        hysteria_core)
            magic=$(head -c 4 "$f" | od -An -tx1 | tr -d ' \n' || true)
            [[ "$magic" == '7f454c46' ]] || { printf '%s\n' "$(tr_msg va_hy2_elf)" >&2; return 1; }
            ;;
        *)
            printf '%s\n' "$(tprintf va_undefined "$asset_name")" >&2
            return 1
            ;;
    esac
}


# M-15(4): temp dir for executing a staged binary/script. /tmp is often
# mounted noexec, and $TMPDIR is caller-controlled, so probe each candidate
# by actually executing a trivial script inside it; fall back to /var/tmp,
# then /etc/ddr, then /tmp. Prints the directory path. Returns 1 when no
# candidate can both hold and execute a file, so callers keep their
# fail-closed behaviour.
abox_mktemp_exec_dir() {
    local prefix="$1" base='' dir='' probe='' _mode=''
    local -a _bases=()
    _bases=("${TMPDIR:-/tmp}" /var/tmp /etc/ddr /tmp)
    for base in "${_bases[@]}"; do
        [[ "$base" == /* && -d "$base" ]] || continue
        # M3-B2 (P0-5): a world-writable base without the sticky bit
        # lets any local user replace/rename the created dir (the
        # probe below only proves the dir is usable, not that it stays
        # ours). Skip such bases -- and skip on stat failure too
        # (fail-closed: an unprovable base is not trusted).
        _mode=$(stat -c %a -- "$base" 2>/dev/null) || continue
        (( (8#$_mode & 8#002) == 0 || (8#$_mode & 8#1000) != 0 )) || continue
        dir=$(mktemp -d "$base/$prefix.XXXXXX" 2>/dev/null) || continue
        probe="$dir/.abox-exec-probe"
        if printf '#!/bin/sh\nexit 0\n' > "$probe" 2>/dev/null && chmod 700 "$probe" 2>/dev/null && "$probe" >/dev/null 2>&1; then
            rm -f -- "$probe"
            printf '%s\n' "$dir"
            return 0
        fi
        rm -rf -- "$dir"
    done
    return 1
}

# Return codes: 0 = version matches the tag; 1 = version mismatch (or
# a setup failure: bad input, extract/chmod failure, unknown asset);
# 2 = the binary could not be executed (e.g. a noexec workdir) or
# produced no output -- NOT a version mismatch; callers must report
# 2 separately (S50, argon P2-2).
validate_core_asset_binary_version() {
    local asset_name="${1:-}" f="${2:-}" expected_ref="${3:-}" workdir='' binary='' output='' _probe_out=''
    [[ -s "$f" && -n "$expected_ref" ]] || return 1
    # G3-08 (arb-B): the version probe must never run unbounded: a
    # hanging staged binary stalled the foreground forever. Hard cap
    # 10s, tightened to the remaining fetch budget when one is armed
    # (min(10, remaining)); an armed-but-spent or malformed budget
    # fails closed (rc 2). No budget armed is NOT a failure -- the
    # argo minimal-install paths fetch with no guard, so they get the
    # plain 10s cap. A missing `timeout` binary also fails closed
    # instead of running uncapped.
    local _probe_timeout=10 _remaining='' _rrc=0 _probe_max_bytes=65536 _probe_out_size=''
    command -v timeout >/dev/null 2>&1 || return 2
    _remaining=$(abox_fetch_deadline_remaining 2>/dev/null) || _rrc=$?
    if (( _rrc == 2 )); then return 2; fi
    if (( _rrc == 0 )); then
        (( _remaining <= 0 )) && return 2
        (( _remaining < _probe_timeout )) && _probe_timeout="$_remaining"
    fi
    workdir=$(abox_mktemp_exec_dir A-Box-core-version) || return 1
    case "$asset_name" in
        xray_core.zip)
            binary="$workdir/xray"
            if ! extract_zip_member_safely "$f" xray "$binary"; then rm -rf -- "$workdir"; return 1; fi
            chmod 700 "$binary" || { rm -rf -- "$workdir"; return 1; }
            # R-N11: -k forces a KILL one second after TERM: without it
            # GNU timeout only sends TERM and then waits indefinitely for
            # a probe that ignores TERM (or hangs in D-state), stalling
            # the core download/install past its budget. The output goes
            # to a file, not a command-substitution pipe, so a surviving
            # descendant holding stdout cannot block the caller either.
            _probe_out="$workdir/.probe.out"
            # q04-N3(A) (20261201): cap probe output at 64 KiB
            # (_probe_max_bytes). The probe runs in a subshell under
            # `ulimit -f` (1024-byte blocks in this bash; a shell
            # counting 512-byte blocks gets a tighter 32 KiB cap,
            # still far above any real version output), so a spewing
            # binary is killed with SIGXFSZ instead of filling the
            # disk; SIGXFSZ is ignored in the subshell (trap '' XFSZ,
            # inherited across exec) so the kill becomes a failed write
            # (EFBIG) with no signal-death notice on the installer's
            # stderr, and the cap still holds. Unlike a `head -c` pipe -- which a surviving
            # descendant holding stdout open blocks until it exits
            # (measured 8007 ms for an 8 s sleeper) -- the file
            # redirect keeps the caller unblocked: cat reads to the
            # current EOF (q04-N3(B) FALSIFIED, still unrepaired by
            # design). The size check below is the second layer in
            # case the ulimit did not take effect on some system.
            ( trap '' XFSZ 2>/dev/null; ulimit -f 64 2>/dev/null; exec timeout -k 1 "$_probe_timeout" "$binary" version >"$_probe_out" 2>&1 ) || { rm -rf -- "$workdir"; return 2; }
            _probe_out_size=$(wc -c <"$_probe_out" 2>/dev/null || echo 0)
            (( _probe_out_size <= _probe_max_bytes )) || { rm -rf -- "$workdir"; return 2; }
            # q04-N4 (20261201): a failed cat must fail the probe,
            # not silently feed a truncated prefix into version
            # validation.
            output=$(cat "$_probe_out" 2>/dev/null) || { rm -rf -- "$workdir"; return 2; }
            [[ -n "$output" ]] || { rm -rf -- "$workdir"; return 2; }
            ;;
        singbox_core.tar.gz)
            binary="$workdir/sing-box"
            if ! extract_tar_regular_basename_safely "$f" sing-box "$binary"; then rm -rf -- "$workdir"; return 1; fi
            chmod 700 "$binary" || { rm -rf -- "$workdir"; return 1; }
            # R-N11: -k forces a KILL one second after TERM: without it
            # GNU timeout only sends TERM and then waits indefinitely for
            # a probe that ignores TERM (or hangs in D-state), stalling
            # the core download/install past its budget. The output goes
            # to a file, not a command-substitution pipe, so a surviving
            # descendant holding stdout cannot block the caller either.
            _probe_out="$workdir/.probe.out"
            # q04-N3(A) (20261201): cap probe output at 64 KiB
            # (_probe_max_bytes). The probe runs in a subshell under
            # `ulimit -f` (1024-byte blocks in this bash; a shell
            # counting 512-byte blocks gets a tighter 32 KiB cap,
            # still far above any real version output), so a spewing
            # binary is killed with SIGXFSZ instead of filling the
            # disk; SIGXFSZ is ignored in the subshell (trap '' XFSZ,
            # inherited across exec) so the kill becomes a failed write
            # (EFBIG) with no signal-death notice on the installer's
            # stderr, and the cap still holds. Unlike a `head -c` pipe -- which a surviving
            # descendant holding stdout open blocks until it exits
            # (measured 8007 ms for an 8 s sleeper) -- the file
            # redirect keeps the caller unblocked: cat reads to the
            # current EOF (q04-N3(B) FALSIFIED, still unrepaired by
            # design). The size check below is the second layer in
            # case the ulimit did not take effect on some system.
            ( trap '' XFSZ 2>/dev/null; ulimit -f 64 2>/dev/null; exec timeout -k 1 "$_probe_timeout" "$binary" version >"$_probe_out" 2>&1 ) || { rm -rf -- "$workdir"; return 2; }
            _probe_out_size=$(wc -c <"$_probe_out" 2>/dev/null || echo 0)
            (( _probe_out_size <= _probe_max_bytes )) || { rm -rf -- "$workdir"; return 2; }
            # q04-N4 (20261201): a failed cat must fail the probe,
            # not silently feed a truncated prefix into version
            # validation.
            output=$(cat "$_probe_out" 2>/dev/null) || { rm -rf -- "$workdir"; return 2; }
            [[ -n "$output" ]] || { rm -rf -- "$workdir"; return 2; }
            ;;
        ss_core.tar.xz)
            binary="$workdir/ssserver"
            if ! extract_tar_regular_basename_safely "$f" ssserver "$binary" xz; then rm -rf -- "$workdir"; return 1; fi
            chmod 700 "$binary" || { rm -rf -- "$workdir"; return 1; }
            # R-N11: -k forces a KILL one second after TERM: without it
            # GNU timeout only sends TERM and then waits indefinitely for
            # a probe that ignores TERM (or hangs in D-state), stalling
            # the core download/install past its budget. The output goes
            # to a file, not a command-substitution pipe, so a surviving
            # descendant holding stdout cannot block the caller either.
            _probe_out="$workdir/.probe.out"
            # q04-N3(A) (20261201): cap probe output at 64 KiB
            # (_probe_max_bytes). The probe runs in a subshell under
            # `ulimit -f` (1024-byte blocks in this bash; a shell
            # counting 512-byte blocks gets a tighter 32 KiB cap,
            # still far above any real version output), so a spewing
            # binary is killed with SIGXFSZ instead of filling the
            # disk; SIGXFSZ is ignored in the subshell (trap '' XFSZ,
            # inherited across exec) so the kill becomes a failed write
            # (EFBIG) with no signal-death notice on the installer's
            # stderr, and the cap still holds. Unlike a `head -c` pipe -- which a surviving
            # descendant holding stdout open blocks until it exits
            # (measured 8007 ms for an 8 s sleeper) -- the file
            # redirect keeps the caller unblocked: cat reads to the
            # current EOF (q04-N3(B) FALSIFIED, still unrepaired by
            # design). The size check below is the second layer in
            # case the ulimit did not take effect on some system.
            ( trap '' XFSZ 2>/dev/null; ulimit -f 64 2>/dev/null; exec timeout -k 1 "$_probe_timeout" "$binary" --version >"$_probe_out" 2>&1 ) || { rm -rf -- "$workdir"; return 2; }
            _probe_out_size=$(wc -c <"$_probe_out" 2>/dev/null || echo 0)
            (( _probe_out_size <= _probe_max_bytes )) || { rm -rf -- "$workdir"; return 2; }
            # q04-N4 (20261201): a failed cat must fail the probe,
            # not silently feed a truncated prefix into version
            # validation.
            output=$(cat "$_probe_out" 2>/dev/null) || { rm -rf -- "$workdir"; return 2; }
            [[ -n "$output" ]] || { rm -rf -- "$workdir"; return 2; }
            ;;
        hysteria_core)
            # R6-06: a bare $f with no '/' would resolve through PATH
            # instead of the downloaded file; pin it to this directory.
            [[ "$f" == */* ]] || f="./$f"
            # M3-B2 (P1-7): never execute the downloaded file in place:
            # the download directory may be mounted noexec (or hostile).
            # Copy it into the exec-probed workdir and run the copy.
            binary="$workdir/hysteria"
            cp -- "$f" "$binary" 2>/dev/null || { rm -rf -- "$workdir"; return 1; }
            chmod 700 "$binary" || { rm -rf -- "$workdir"; return 1; }
            # R-N11: -k forces a KILL one second after TERM: without it
            # GNU timeout only sends TERM and then waits indefinitely for
            # a probe that ignores TERM (or hangs in D-state), stalling
            # the core download/install past its budget. The output goes
            # to a file, not a command-substitution pipe, so a surviving
            # descendant holding stdout cannot block the caller either.
            _probe_out="$workdir/.probe.out"
            # q04-N3(A) (20261201): cap probe output at 64 KiB
            # (_probe_max_bytes). The probe runs in a subshell under
            # `ulimit -f` (1024-byte blocks in this bash; a shell
            # counting 512-byte blocks gets a tighter 32 KiB cap,
            # still far above any real version output), so a spewing
            # binary is killed with SIGXFSZ instead of filling the
            # disk; SIGXFSZ is ignored in the subshell (trap '' XFSZ,
            # inherited across exec) so the kill becomes a failed write
            # (EFBIG) with no signal-death notice on the installer's
            # stderr, and the cap still holds. Unlike a `head -c` pipe -- which a surviving
            # descendant holding stdout open blocks until it exits
            # (measured 8007 ms for an 8 s sleeper) -- the file
            # redirect keeps the caller unblocked: cat reads to the
            # current EOF (q04-N3(B) FALSIFIED, still unrepaired by
            # design). The size check below is the second layer in
            # case the ulimit did not take effect on some system.
            ( trap '' XFSZ 2>/dev/null; ulimit -f 64 2>/dev/null; exec timeout -k 1 "$_probe_timeout" "$binary" version >"$_probe_out" 2>&1 ) || { rm -rf -- "$workdir"; return 2; }
            _probe_out_size=$(wc -c <"$_probe_out" 2>/dev/null || echo 0)
            (( _probe_out_size <= _probe_max_bytes )) || { rm -rf -- "$workdir"; return 2; }
            # q04-N4 (20261201): a failed cat must fail the probe,
            # not silently feed a truncated prefix into version
            # validation.
            output=$(cat "$_probe_out" 2>/dev/null) || { rm -rf -- "$workdir"; return 2; }
            [[ -n "$output" ]] || { rm -rf -- "$workdir"; return 2; }
            ;;
        *) rm -rf -- "$workdir"; return 1 ;;
    esac
    if ! core_binary_matches_release_ref "$expected_ref" "$output"; then
        printf '%s\n' "$(tprintf va_version_mismatch "$expected_ref" "$output")" >&2
        rm -rf -- "$workdir"
        return 1
    fi
    rm -rf -- "$workdir"
    return 0
}

extract_zip_member_safely() {
    local archive="$1" member="$2" dest="$3"
    [[ -s "$archive" && -n "$member" && -n "$dest" ]] || return 1
    python3 -I - "$archive" "$member" "$dest" <<'PY_ZIP_EXTRACT'
import os, shutil, stat, sys, zipfile
archive, member, dest = sys.argv[1:]
MAX_FILE = 512 * 1024 * 1024
created = False
try:
    if os.path.lexists(dest): raise ValueError('destination exists')
    with zipfile.ZipFile(archive) as zf:
        matches = [x for x in zf.infolist() if x.filename == member]
        if len(matches) != 1: raise ValueError('member count')
        info = matches[0]
        mode = (info.external_attr >> 16) & 0o170000
        if info.is_dir() or mode == stat.S_IFLNK: raise ValueError('not regular')
        if info.file_size <= 0 or info.file_size > MAX_FILE: raise ValueError('size')
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, 'O_NOFOLLOW'): flags |= os.O_NOFOLLOW
        fd = os.open(dest, flags, 0o600)
        created = True
        try:
            with zf.open(info, 'r') as src, os.fdopen(fd, 'wb', closefd=False) as out:
                remaining = MAX_FILE + 1
                while True:
                    chunk = src.read(min(1024 * 1024, remaining))
                    if not chunk: break
                    out.write(chunk); remaining -= len(chunk)
                    if remaining <= 0: raise ValueError('expanded size')
                out.flush(); os.fsync(out.fileno())
        finally:
            os.close(fd)
except Exception:
    if created:
        try: os.unlink(dest)
        except OSError: pass
    raise SystemExit(1)
PY_ZIP_EXTRACT
}

extract_tar_regular_basename_safely() {
    local archive="$1" basename="$2" dest="$3" _tar_mode="${4:-gz}"
    [[ -s "$archive" && "$basename" =~ ^[A-Za-z0-9._-]+$ && -n "$dest" ]] || return 1
    case "$_tar_mode" in gz|xz) ;; *) return 1 ;; esac
    python3 -I - "$archive" "$basename" "$dest" "$_tar_mode" <<'PY_TAR_EXTRACT'
import os, posixpath, sys, tarfile
import resource
# S6 (R51-M1 follow-up): bound this process's address space. tarfile
# reads PAX/GNU longname extension headers whole into memory before
# yielding the next member, so the member/size/total caps cannot bound
# them (a 100 MB header peaked at 612 MB RSS in trial; the extractor
# peaked at 912 MB). A 512 MiB cap fails closed (MemoryError -> non-zero
# exit) on a crafted giant header while leaving ~30x headroom over
# legitimate archives (baseline VSZ ~17 MB, legit RSS ~12 MB).
try:
    _hard = resource.getrlimit(resource.RLIMIT_AS)[1]
    if _hard != resource.RLIM_INFINITY:
        _cap = min(512 * 1024 * 1024, _hard)
    else:
        _cap = 512 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (_cap, _hard))
except Exception:
    raise SystemExit(1)
archive, wanted, dest = sys.argv[1:4]
tar_mode = sys.argv[4] if len(sys.argv) > 4 else 'gz'
MAX_MEMBERS = 10000
MAX_FILE = 512 * 1024 * 1024
created = False
try:
    if os.path.lexists(dest): raise ValueError('destination exists')
    with tarfile.open(archive, 'r:' + tar_mode) as tf:
        # Stream enumeration, bounded by MAX_MEMBERS: CPython caches
        # iterated TarInfo objects, so this is bounded-by-cap, not
        # constant memory. The count check runs before further
        # enumeration, so a hostile archive cannot force unbounded
        # member materialization (same discipline as the U209 validators).
        matches = []
        _count = 0
        for m in tf:
            _count += 1
            if _count > MAX_MEMBERS: raise ValueError('member count')
            raw = m.name
            if '\x00' in raw or raw.startswith('/'): raise ValueError('path')
            while raw.startswith('./'): raw = raw[2:]
            norm = posixpath.normpath(raw)
            if norm in ('', '.'):
                continue
            if norm == '..' or norm.startswith('../'): raise ValueError('path')
            if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo() or m.isdev():
                raise ValueError('special member')
            if not (m.isfile() or m.isdir()): raise ValueError('unknown member')
            if m.isfile() and posixpath.basename(norm) == wanted:
                matches.append(m)
        if len(matches) != 1: raise ValueError('binary member count')
        target = matches[0]
        if target.size <= 0 or target.size > MAX_FILE: raise ValueError('size')
        src = tf.extractfile(target)
        if src is None: raise ValueError('extract')
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, 'O_NOFOLLOW'): flags |= os.O_NOFOLLOW
        fd = os.open(dest, flags, 0o600)
        created = True
        try:
            with src, os.fdopen(fd, 'wb', closefd=False) as out:
                remaining = MAX_FILE + 1
                while True:
                    chunk = src.read(min(1024 * 1024, remaining))
                    if not chunk: break
                    out.write(chunk); remaining -= len(chunk)
                    if remaining <= 0: raise ValueError('expanded size')
                out.flush(); os.fsync(out.fileno())
        finally:
            os.close(fd)
except Exception:
    if created:
        try: os.unlink(dest)
        except OSError: pass
    raise SystemExit(1)
PY_TAR_EXTRACT
}

# B-C2 (final-round): total budget for the "services stopped, config not
# yet written" fetch segment of a (re)deployment. The guard is armed by
# abox_fetch_guard_start just before release_ports and disarmed by
# abox_fetch_guard_stop once every download is verified and staged; every
# fetch primitive checks the deadline at each retry boundary and caps its
# own curl -m at the remaining budget, so a hung download can never
# outlive the budget by more than one in-flight call. On expiry the
# caller dies and the existing deployment transaction rolls the
# pre-deployment snapshot back -- no kill, no signal trap required.
# ABOX_FETCH_TOTAL_BUDGET_SECONDS may be overridden in the environment;
# the watchdog grace is ABOX_FETCH_WATCHDOG_GRACE_SECONDS (60s).
ABOX_FETCH_TOTAL_BUDGET_SECONDS="${ABOX_FETCH_TOTAL_BUDGET_SECONDS:-300}"
ABOX_FETCH_DEADLINE_EPOCH=''
ABOX_FETCH_SEGMENT_START=''
ABOX_FETCH_SEGMENT_LABEL=''
ABOX_FETCH_WATCHDOG_DIR=''
ABOX_FETCH_WATCHDOG_PID=''
ABOX_DEPLOY_ROLLBACK_STATE_FILE='/run/A-Box-deploy-rollback-state'
ABOX_DEPLOY_WATCHDOG_STALL_FILE='/run/A-Box-deploy-watchdog-stall.log'

# Return codes: 0 = remaining seconds printed; 1 = no deadline armed;
# 2 = deadline armed but malformed, or the clock is unreadable.
abox_fetch_deadline_remaining() {
    local _now
    [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]] || return 1
    [[ "$ABOX_FETCH_DEADLINE_EPOCH" =~ ^[0-9]+$ ]] || return 2
    _now=$(date +%s 2>/dev/null) || return 2
    [[ "$_now" =~ ^[0-9]+$ ]] || return 2
    # GPT-review G1: force decimal -- a leading-zero epoch (08/09) is
    # invalid octal in $(( )), which used to make the deadline silently
    # vanish (arithmetic error -> remaining rc 1 -> callers read "unarmed").
    printf '%s\n' "$(( 10#$ABOX_FETCH_DEADLINE_EPOCH - 10#$_now ))"
    return 0
}

# Returns 0 when no budget is armed or budget remains; 1 when expired or
# the armed budget is malformed (a malformed budget must never look
# unarmed: callers would then run uncapped).
abox_fetch_deadline_check() {
    local _label="${1:-fetch}" _remaining _rrc=0
    _remaining=$(abox_fetch_deadline_remaining 2>/dev/null) || _rrc=$?
    if (( _rrc == 1 )); then return 0; fi
    if (( _rrc == 2 )); then
        printf '%s\n' "[A-Box][fetch-budget] $(tprintf fb_budget_invalid "$_label")" >&2
        return 1
    fi
    (( _remaining > 0 )) && return 0
    printf '%s\n' "[A-Box][fetch-budget] $(tprintf fb_budget_expired "${ABOX_FETCH_TOTAL_BUDGET_SECONDS:-300}" "$_label")" >&2
    return 1
}

# Prints the curl -m cap for one call: min(default, remaining budget).
# Returns 1 when the budget is already spent (caller must not start).
abox_fetch_curl_max_time() {
    local _def="${1:-60}" _remaining _rrc=0
    [[ "$_def" =~ ^[0-9]+$ ]] || _def=60
    _remaining=$(abox_fetch_deadline_remaining 2>/dev/null) || _rrc=$?
    if (( _rrc == 1 )); then printf '%s\n' "$_def"; return 0; fi
    if (( _rrc == 2 )); then return 1; fi
    (( _remaining <= 0 )) && return 1
    (( _remaining < _def )) && printf '%s\n' "$_remaining" || printf '%s\n' "$_def"
    return 0
}

abox_fetch_heartbeat() {
    [[ -n "${ABOX_FETCH_WATCHDOG_DIR:-}" && -d "$ABOX_FETCH_WATCHDOG_DIR" ]] || return 0
    : > "$ABOX_FETCH_WATCHDOG_DIR/heartbeat" 2>/dev/null || true
    return 0
}

abox_fetch_guard_start() {
    local _label="${1:-deploy}" _seconds="${2:-${ABOX_FETCH_TOTAL_BUDGET_SECONDS:-300}}" _now _srv _snap_ok=1
    [[ "$_seconds" =~ ^[0-9]+$ ]] || _seconds=300
    # R22-01: normalize to decimal -- a leading zero (08/010) would
    # otherwise be read as octal by $((...)) (08 errors and aborts
    # the guard, 010 silently means 8).
    _seconds=$((10#$_seconds))
    _now=$(date +%s 2>/dev/null || printf '0')
    ABOX_FETCH_DEADLINE_EPOCH=$(( _now + _seconds ))
    ABOX_FETCH_TOTAL_BUDGET_SECONDS="$_seconds"
    ABOX_FETCH_SEGMENT_START="$_now"
    ABOX_FETCH_SEGMENT_LABEL="$_label"
    ABOX_FETCH_WATCHDOG_DIR=$(mktemp -d /tmp/A-Box-fetch-watchdog.XXXXXX 2>/dev/null) || ABOX_FETCH_WATCHDOG_DIR=''
    # M3-B2 (P1-19): a watchdog that could not be set up must fail the
    # guard instead of arming a deadline with no timeout protection.
    # The deadline stays armed; only the "started" message is withheld.
    if [[ -z "$ABOX_FETCH_WATCHDOG_DIR" ]]; then
        msg "${YELLOW}[!] $(tprintf fb_watchdog_unavailable "$_label")${NC}" >&2
        return 1
    fi
    : > "$ABOX_FETCH_WATCHDOG_DIR/heartbeat" 2>/dev/null || true
    # Snapshot of the services running right now (pre-stop): if the
    # foreground stalls past the budget, the watchdog restarts exactly
    # these with their still-untouched configs.
    : > "$ABOX_FETCH_WATCHDOG_DIR/services" 2>/dev/null || _snap_ok=0
    for _srv in xray sing-box hysteria shadowsocks; do
        if abox_owns_service "$_srv" 2>/dev/null && is_service_running "$_srv" 2>/dev/null; then
            printf '%s\n' "$_srv" >> "$ABOX_FETCH_WATCHDOG_DIR/services" 2>/dev/null || _snap_ok=0
        fi
    done
    if (( _snap_ok == 0 )); then
        rm -rf -- "$ABOX_FETCH_WATCHDOG_DIR" 2>/dev/null || true
        ABOX_FETCH_WATCHDOG_DIR=''
        msg "${YELLOW}[!] $(tprintf fb_watchdog_unavailable "$_label")${NC}" >&2
        return 1
    fi
    ( trap - EXIT INT TERM HUP; ABOX_DIE_HOOK=''; ABOX_DEPLOY_TX_ACTIVE=0; abox_deploy_watchdog_loop "$ABOX_FETCH_WATCHDOG_DIR" "$$" "$ABOX_FETCH_DEADLINE_EPOCH" "$_label" ) & ABOX_FETCH_WATCHDOG_PID=$!
    msg "[fetch] $(tprintf fb_segment_started "$_label" "$(now_iso)" "$_seconds")"
    return 0
}

abox_fetch_guard_stop() {
    local _now _elapsed
    if [[ -n "${ABOX_FETCH_WATCHDOG_DIR:-}" && -d "$ABOX_FETCH_WATCHDOG_DIR" ]]; then
        : > "$ABOX_FETCH_WATCHDOG_DIR/done" 2>/dev/null || true
    fi
    if [[ -n "${ABOX_FETCH_WATCHDOG_PID:-}" ]]; then
        kill "$ABOX_FETCH_WATCHDOG_PID" 2>/dev/null || true
        wait "$ABOX_FETCH_WATCHDOG_PID" 2>/dev/null || true
        ABOX_FETCH_WATCHDOG_PID=''
    fi
    if [[ -n "${ABOX_FETCH_WATCHDOG_DIR:-}" ]]; then
        rm -rf -- "$ABOX_FETCH_WATCHDOG_DIR" 2>/dev/null || true
        ABOX_FETCH_WATCHDOG_DIR=''
    fi
    if [[ -n "${ABOX_FETCH_SEGMENT_START:-}" ]]; then
        _now=$(date +%s 2>/dev/null || printf '0')
        if [[ "$_now" =~ ^[0-9]+$ && "$ABOX_FETCH_SEGMENT_START" =~ ^[0-9]+$ ]]; then
            _elapsed=$(( _now - ABOX_FETCH_SEGMENT_START ))
            msg "[fetch] $(tprintf fb_segment_finished "${ABOX_FETCH_SEGMENT_LABEL:-deploy}" "$_elapsed")"
        fi
    fi
    ABOX_FETCH_DEADLINE_EPOCH=''
    ABOX_FETCH_SEGMENT_START=''
    return 0
}

# Background watchdog for the fetch segment. Runs in a child subshell;
# its first act is to drop the inherited deployment transaction traps,
# so it can never roll back from the child. It exits silently when the
# parent dies or the segment completes (done marker). Only when the
# deadline plus grace has passed with no completion does it fire once:
# it lands a stall state file and best-effort restarts the pre-stop
# snapshot services. It never kills anything and never touches config;
# the foreground, on regaining control, still hits its deadline checks
# and dies into the normal transaction rollback.
abox_deploy_watchdog_loop() {
    trap - EXIT INT TERM HUP
    ABOX_DIE_HOOK=''
    ABOX_DEPLOY_TX_ACTIVE=0
    local _dir="$1" _parent="$2" _deadline="$3" _label="$4"
    local _grace _now _stall _last_hb _srv _rc _rs_mtime _rollback_state _rs_pid _budget
    _grace="${ABOX_FETCH_WATCHDOG_GRACE_SECONDS:-60}"
    [[ "$_grace" =~ ^[0-9]+$ ]] || _grace=60
    # R22-01: normalize to decimal (see abox_fetch_guard_start) --
    # 08 would make (( _now < _deadline + _grace )) fail and the
    # watchdog would enter the recovery branch on its first poll.
    _grace=$((10#$_grace))
    _stall="${ABOX_DEPLOY_WATCHDOG_STALL_FILE:-/run/A-Box-deploy-watchdog-stall.log}"
    _rollback_state="${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}"
    while true; do
        sleep 5
        kill -0 "$_parent" 2>/dev/null || exit 0
        [[ -f "$_dir/done" ]] && exit 0
        _now=$(date +%s 2>/dev/null || printf '0')
        [[ "$_now" =~ ^[0-9]+$ ]] || continue
        (( _now < _deadline + _grace )) && continue
        # M3-B2 (P1-20): a rollback owns recovery only while it is
        # actually active. Decide by state, not by mtime alone:
        #  (1) a completed rollback ("rollback: complete") is done:
        #      the watchdog must proceed (fire);
        #  (2) a rollback whose recorded pid is still alive is live:
        #      stand down whatever its mtime is;
        #  (3) a fresh state file (mtime within the fetch budget) is a
        #      rollback that just started: stand down;
        #  (4) anything older is stale: proceed (fire).
        # A missing or unreadable state file has mtime 0 and proceeds.
        if [[ -f "$_rollback_state" ]]; then
            if grep -q '^rollback: complete' "$_rollback_state" 2>/dev/null; then
                :
            else
                _rs_pid=$(grep -oE 'pid: [0-9]+' "$_rollback_state" 2>/dev/null | tail -n 1 | sed 's/^pid: //' 2>/dev/null || true)
                if [[ "$_rs_pid" =~ ^[0-9]+$ ]] && kill -0 "$_rs_pid" 2>/dev/null; then exit 0; fi
                _rs_mtime=$(stat -c %Y "$_rollback_state" 2>/dev/null || printf '0')
                _budget="${ABOX_FETCH_TOTAL_BUDGET_SECONDS:-300}"
                [[ "$_budget" =~ ^[0-9]+$ ]] || _budget=300
                if [[ "$_rs_mtime" =~ ^[0-9]+$ ]] && (( _rs_mtime >= _now - 10#$_budget )); then exit 0; fi
            fi
        fi
        _last_hb='unknown'
        [[ -f "$_dir/heartbeat" ]] && _last_hb=$(stat -c %y "$_dir/heartbeat" 2>/dev/null || printf 'unknown')
        {
            printf 'A-Box deploy watchdog stall\n'
            printf 'label: %s\n' "$_label"
            printf 'time: %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z' 2>/dev/null || printf 'unknown')"
            printf 'watchdog_pid: %s\n' "$BASHPID"
            printf 'deadline_epoch: %s\n' "$_deadline"
            printf 'last_heartbeat: %s\n' "$_last_hb"
        } > "$_stall" 2>/dev/null || true
        if [[ -f "$_dir/services" ]]; then
            while IFS= read -r _srv || [[ -n "$_srv" ]]; do
                [[ -n "$_srv" ]] || continue
                _rc=0
                if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
                    systemctl start "$_srv" >/dev/null 2>&1 || _rc=$?
                elif command -v rc-service >/dev/null 2>&1; then
                    rc-service "$_srv" start >/dev/null 2>&1 || _rc=$?
                else
                    _rc=127
                fi
                printf 'restart %s: rc=%s\n' "$_srv" "$_rc" >> "$_stall" 2>/dev/null || true
            done < "$_dir/services"
        fi
        exit 0
    done
}

github_api_get() {
    local url="$1" attempt=1 max_attempts=3 delay=1 rc http_code tmp headers retry_after remaining reset_epoch now _api_max_time=60 _sleep_for=0 _sleep_remaining=''
    local -a args=()
    [[ -n "$url" ]] || return 1
    if [[ "${GITHUB_API_RETRY_DELAY:-1}" =~ ^[0-9]+$ ]]; then
        delay=$((10#${GITHUB_API_RETRY_DELAY:-1}))
    elif [[ -n "${GITHUB_API_RETRY_DELAY:-}" ]]; then
        return 1
    fi
    tmp=$(umask 077; mktemp /tmp/A-Box-github-api.XXXXXX) || return 1
    headers=$(umask 077; mktemp /tmp/A-Box-github-api-headers.XXXXXX) || { rm -f -- "$tmp"; return 1; }
    args=(-sS -L --proto '=https' --proto-redir '=https' --connect-timeout 10 -m 60 -D "$headers"
        -H 'Accept: application/vnd.github+json'
        -H 'X-GitHub-Api-Version: 2026-03-10' -o "$tmp")
    while (( attempt <= max_attempts )); do
        # B-C2: total fetch budget -- stop the retry course at once when
        # the deploy fetch segment budget is spent; never sleep past it.
        # Helpers are consulted only when a budget is armed
        # (ABOX_FETCH_DEADLINE_EPOCH); unarmed callers -- including
        # fixtures that extract this function standalone -- keep the
        # previous uncapped behaviour verbatim.
        _api_max_time=60
        if [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]]; then
            abox_fetch_deadline_check "github_api_get $url" || { rm -f -- "$tmp" "$headers"; return 1; }
            _api_max_time=$(abox_fetch_curl_max_time 60) || { rm -f -- "$tmp" "$headers"; return 1; }
        fi
        args=(-sS -L --proto '=https' --proto-redir '=https' --connect-timeout 10 -m "$_api_max_time" -D "$headers"
            -H 'Accept: application/vnd.github+json'
            -H 'X-GitHub-Api-Version: 2026-03-10' -o "$tmp")
        : > "$headers" || { rm -f -- "$tmp" "$headers"; return 1; }
        if [[ -n "${GITHUB_TOKEN:-}" ]]; then
            [[ "${GITHUB_TOKEN}" != *[$'\r\n"\\']* ]] || { rm -f -- "$tmp" "$headers"; return 1; }
            http_code=$(printf 'header = "Authorization: Bearer %s"\n' "$GITHUB_TOKEN" | curl "${args[@]}" -w '%{http_code}' --config - "$url" 2>/dev/null)
            rc=$?
        else
            http_code=$(curl "${args[@]}" -w '%{http_code}' "$url" 2>/dev/null)
            rc=$?
        fi
        if (( rc == 0 )) && [[ "$http_code" =~ ^2[0-9][0-9]$ ]]; then
            cat -- "$tmp"
            rc=$?
            rm -f -- "$tmp" "$headers"
            return "$rc"
        fi
        retry_after=$(awk 'tolower($1)=="retry-after:" {gsub("\r","",$2); value=$2} END {print value}' "$headers" 2>/dev/null)
        remaining=$(awk 'tolower($1)=="x-ratelimit-remaining:" {gsub("\r","",$2); value=$2} END {print value}' "$headers" 2>/dev/null)
        reset_epoch=$(awk 'tolower($1)=="x-ratelimit-reset:" {gsub("\r","",$2); value=$2} END {print value}' "$headers" 2>/dev/null)
        if (( rc == 0 )) && [[ "$http_code" =~ ^5[0-9][0-9]$ ]]; then
            :
        elif (( rc == 0 )) && { [[ "$http_code" == 429 ]] || { [[ "$http_code" == 403 ]] && { [[ "$remaining" == 0 ]] || [[ -n "$retry_after" ]]; }; }; }; then
            if [[ "$retry_after" =~ ^[0-9]+$ ]]; then
                delay=$((10#$retry_after))
            elif [[ "$reset_epoch" =~ ^[0-9]+$ ]]; then
                now=$(date +%s 2>/dev/null || printf '0')
                if [[ "$now" =~ ^[0-9]+$ ]] && (( 10#$reset_epoch > now )); then
                    delay=$((10#$reset_epoch - now))
                fi
            fi
            [[ -n "${GITHUB_TOKEN:-}" ]] || printf '%s\n' "$(tr_msg gh_rate_limit_token)" >&2
        elif (( rc == 5 || rc == 6 || rc == 7 || rc == 18 || rc == 28 || rc == 35 || rc == 52 || rc == 56 )); then
            :
        else
            if [[ "$http_code" == 403 && -z "${GITHUB_TOKEN:-}" ]]; then
                printf '%s\n' "$(tr_msg gh_403_anon)" >&2
            fi
            rm -f -- "$tmp" "$headers"
            return 1
        fi
        if (( attempt == max_attempts )); then break; fi
        if [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]]; then
            abox_fetch_deadline_check "github_api_get $url" || { rm -f -- "$tmp" "$headers"; return 1; }
        fi
        if (( delay > 30 )); then delay=30; fi
        # R22-02 (B-C2): never sleep past the remaining budget -- cap
        # the retry wait at the seconds left, and abort at once when
        # none remain. Unarmed callers keep the uncapped behaviour.
        _sleep_for=$delay
        if [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]]; then
            _sleep_remaining=$(abox_fetch_deadline_remaining 2>/dev/null) || _sleep_remaining=''
            if [[ "$_sleep_remaining" =~ ^-?[0-9]+$ ]]; then
                (( _sleep_remaining <= 0 )) && { rm -f -- "$tmp" "$headers"; return 1; }
                (( _sleep_remaining < _sleep_for )) && _sleep_for=$_sleep_remaining
            fi
        fi
        if (( _sleep_for > 0 )); then sleep "$_sleep_for"; fi
        if (( delay < 30 )); then delay=$((delay * 2)); fi
        attempt=$((attempt + 1))
    done
    rm -f -- "$tmp" "$headers"
    return 1
}

verify_github_asset_digest() {
    local file="$1" digest="${2:-}" expected actual
    if [[ -z "$digest" || "$digest" == 'null' ]]; then
        printf '%s\n' "$(tr_msg vg_missing)" >&2
        return 1
    fi
    [[ "$digest" == sha256:* ]] || { printf '%s\n' "$(tr_msg vg_not_sha)" >&2; return 1; }
    expected="${digest#sha256:}"
    [[ "$expected" =~ ^[A-Fa-f0-9]{64}$ ]] || { printf '%s\n' "$(tr_msg vg_bad_format)" >&2; return 1; }
    actual=$(sha256sum < "$file" 2>/dev/null | awk '{print $1}') || actual=''
    [[ "${actual,,}" == "${expected,,}" ]] || { printf '%s\n' "$(tr_msg vg_mismatch)" >&2; return 1; }
}

# ============ F-05: Ed25519 detached signature verification ============
# Uses ONLY openssl + python3 (both guaranteed by ensure_commands).
# .sig files are base64 text of the raw 64-byte Ed25519 signature.
# F8: probe OpenSSL Ed25519/rawin capability. Ed25519 needs OpenSSL 1.1.1+;
# -rawin for pkeyutl needs 3.0+. Cache the result.
# Contract (S41-V-C): a cached "unsupported" verdict (OK=1) means the
# platform OpenSSL CLI deterministically lacks Ed25519 or pkeyutl -rawin.
# It does NOT mean verification is impossible: the gate first tries the
# ctypes libcrypto verifier (verify_ed25519_detached_ctypes), which uses
# the same libcrypto EVP one-shot API the CLI -rawin path uses internally.
# Only when no verifier confirms the signature does the gate fail closed
# under ABOX_SIGNING_ENFORCE=1 (FATAL, return 1); under ENFORCE=0 it warns
# and returns 0. Only a definitive algorithm-unsupported error may set
# the cached verdict; anything else is PROBE_FAILED (also fail-closed).
_openssl_has_ed25519() {
    if [[ -n "${_OPENSSL_ED25519_OK:-}" ]]; then
        _OPENSSL_ED25519_PROBE_FAILED=0
        return "$_OPENSSL_ED25519_OK"
    fi
    _OPENSSL_ED25519_PROBE_FAILED=0
    # PROBE-ERROR must not be cached: only a DEFINITIVE "algorithm unsupported"
    # is a platform capability answer. Infrastructure failures (mktemp, ENOSPC)
    # are transient and must force fail-closed, not fail-open.
    local _t _err
    _t=$(mktemp -d 2>/dev/null) || { _OPENSSL_ED25519_PROBE_FAILED=1; return 1; }
    printf 'test' > "$_t/in.bin" 2>/dev/null || { _OPENSSL_ED25519_PROBE_FAILED=1; rm -rf -- "$_t"; return 1; }
    _err="$_t/err"
    if ! openssl genpkey -algorithm ed25519 -out "$_t/priv.pem" 2>"$_err"; then
        # S41 (GPT-9 + argon P1-2): cache "unsupported" ONLY on
        # algorithm-specific signals. The cached verdict is what the gate
        # treats as the DS-Q4 exemption (CentOS 7 / OpenSSL 1.0.2, warn
        # and continue even under ENFORCE), so a bare "not found" /
        # "no such" must never reach it: "command not found" (openssl
        # binary missing), a missing shared object, or a missing
        # OPENSSL_CONF file are infrastructure failures, not platform
        # capability answers. They set PROBE_FAILED, so the gate fails
        # closed (FATAL under ENFORCE, retryable) instead of silently
        # exempting. A genuine-but-unlisted message likewise fails
        # closed via PROBE_FAILED; that is the safe direction.
        if grep -qiE 'unknown[ _]algorithm|no such algorithm|unsupported algorithm|algorithm.*not found' "$_err" 2>/dev/null; then
            _OPENSSL_ED25519_OK=1
        else
            _OPENSSL_ED25519_PROBE_FAILED=1
        fi
        rm -rf -- "$_t"
        return 1
    fi
    # Probe: pkeyutl -rawin support. Note: -rawin requires file input,
    # not stdin pipe (oneshot operation needs file size).
    if ! openssl pkeyutl -sign -inkey "$_t/priv.pem" -rawin -in "$_t/in.bin" -out "$_t/sig.bin" 2>"$_err"; then
        # Only cache when the error definitively indicates -rawin is
        # unsupported (mirrors the genpkey branch). Any other failure
        # (disk, tmp, config) is transient: mark probe-failed, do NOT
        # cache, so the gate fails closed under enforcement instead of
        # permanently treating the platform as unverifiable.
        if grep -qiE 'unknown option|invalid option|unrecogni[sz]ed|not supported|no such option' "$_err" 2>/dev/null; then
            _OPENSSL_ED25519_OK=1
        else
            _OPENSSL_ED25519_PROBE_FAILED=1
        fi
        rm -rf -- "$_t"
        return 1
    fi
    rm -rf -- "$_t"
    _OPENSSL_ED25519_OK=0
    return 0
}
# Returns 0 iff ANY non-revoked pubkey in ABOX_SIGNING_PUBKEYS verifies.
verify_ed25519_detached() {
    local file="$1" sigfile="$2"
    local entry label pubkey_b64 fp keydir keypem sigbin r revoked
    [[ -f "$file" && -f "$sigfile" ]] || return 1
    command -v openssl >/dev/null 2>&1 || return 1
    command -v python3 >/dev/null 2>&1 || return 1
    command -v base64 >/dev/null 2>&1 || return 1
    # S42 (GPT-10): sha256sum joins the front checks as dual insurance.
    # The fingerprint below is Python-computed, but the environment
    # contract stays fail-closed: a missing sha256sum must never again
    # silently disable the revocation check.
    command -v sha256sum >/dev/null 2>&1 || return 1
    keydir=$(umask 077; mktemp -d /tmp/A-Box-ed25519.XXXXXX 2>/dev/null) || return 1
    keypem="$keydir/pub.pem"
    sigbin="$keydir/sig.bin"
    # Signature must decode to exactly 64 raw bytes (Ed25519).
    if ! base64 -d "$sigfile" > "$sigbin" 2>/dev/null || [[ $(wc -c < "$sigbin") -ne 64 ]]; then
        rm -rf -- "$keydir"
        return 1
    fi
    # H-14: the CLI path needs pkeyutl -rawin (OpenSSL 3.0+); on hosts
    # without it (e.g. OpenSSL 1.1.1) delegate to the ctypes libcrypto
    # verifier instead of rejecting every valid signature. rc 0 =
    # verified; any other rc (invalid signature, or 2 = no verifier
    # available) maps to 1, preserving the fail-closed contract of the
    # direct callers (e.g. run_mirrored_test_script, which deliberately
    # bypasses abox_verify_sig_gate).
    if ! _openssl_has_ed25519; then
        if verify_ed25519_detached_ctypes "$file" "$sigfile"; then
            rm -rf -- "$keydir"
            return 0
        fi
        rm -rf -- "$keydir"
        return 1
    fi
    for entry in "${ABOX_SIGNING_PUBKEYS[@]}"; do
        label="${entry%%:*}"
        pubkey_b64="${entry#*:}"
        # Malformed entry (no colon) or empty key: skip.
        [[ -n "$label" && -n "$pubkey_b64" && "$pubkey_b64" != "$entry" ]] || continue
        # S42 (GPT-10 + argon P1-6b): fingerprint = SHA-256 hex of the
        # raw 32-byte pubkey, computed by Python (not the shell
        # pipeline). A decode failure or a length other than 32 yields
        # no fingerprint, and a key without a valid fingerprint is
        # skipped -- never silently treated as unrevoked (the old
        # pipeline hashed empty input to e3b0c442... on decode failure,
        # and yielded empty -- hence "unrevoked" -- when sha256sum was
        # missing). The 64-hex check states the invariant explicitly.
        fp=$(python3 -I -c "
import base64, hashlib, sys
try:
    raw = base64.b64decode(sys.argv[1], validate=True)
except Exception:
    sys.exit(1)
if len(raw) != 32:
    sys.exit(1)
print(hashlib.sha256(raw).hexdigest())
" "$pubkey_b64" 2>/dev/null)
        [[ "$fp" =~ ^[0-9a-f]{64}$ ]] || continue
        revoked=0
        for r in "${ABOX_REVOKED_PUBKEY_FPS[@]}"; do
            if [[ "${r,,}" == "${fp,,}" ]]; then revoked=1; break; fi
        done
        (( revoked == 0 )) || continue
        # Convert base64 raw 32-byte pubkey -> PEM (SubjectPublicKeyInfo).
        # Uses python3 -c (not heredoc) to avoid multi-level escaping fragility.
        if ! python3 -I -c "
import base64, sys
try:
    raw = base64.b64decode(sys.argv[1], validate=True)
except Exception:
    sys.exit(1)
if len(raw) != 32:
    sys.exit(1)
der = bytes.fromhex('302a300506032b6570032100') + raw
pem = '-----BEGIN PUBLIC KEY-----' + chr(10) + base64.encodebytes(der).decode().strip() + chr(10) + '-----END PUBLIC KEY-----' + chr(10)
open(sys.argv[2], 'w').write(pem)
" "$pubkey_b64" "$keypem" 2>/dev/null; then
            continue
        fi
        if openssl pkeyutl -verify -pubin -inkey "$keypem" -rawin -in "$file" -sigfile "$sigbin" >/dev/null 2>&1; then
            rm -rf -- "$keydir"
            return 0
        fi
    done
    rm -rf -- "$keydir"
    return 1
}

# F-05 anti-replay: metadata timestamp (ISO UTC, e.g. 2026-10-15T02:30:00Z
# or already-compact YYYYMMDDHHMMSS) must not be older than
# ABOX_SIGNING_MIN_TIMESTAMP_UTC. Returns 0 iff acceptable.
# M3-B2 (P1-8): a timestamp is a real calendar date, not just 14 digits.
# Validates YYYY MM DD hh mm ss with month lengths and the leap-year rule.
# Returns 0 iff $1 is exactly 14 digits forming a valid calendar instant
# (a leap second of 60 is rejected: it is never a valid wall-clock second
# here).
_abox_timestamp_components_valid() {
    local ts="${1:-}" y mo d h mi s dim
    [[ "$ts" =~ ^[0-9]{14}$ ]] || return 1
    y=$((10#${ts:0:4})); mo=$((10#${ts:4:2})); d=$((10#${ts:6:2}))
    h=$((10#${ts:8:2})); mi=$((10#${ts:10:2})); s=$((10#${ts:12:2}))
    (( mo >= 1 && mo <= 12 )) || return 1
    case "$mo" in
        1|3|5|7|8|10|12) dim=31 ;;
        4|6|9|11) dim=30 ;;
        2)
            if (( (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 )); then dim=29; else dim=28; fi
            ;;
    esac
    (( d >= 1 && d <= dim )) || return 1
    (( h <= 23 && mi <= 59 && s <= 59 )) || return 1
    return 0
}

abox_signing_timestamp_ok() {
    local ts compact min_ts min_compact
    ts="${1:-}"
    # Normalize: strip everything except digits.
    compact=$(printf '%s' "$ts" | tr -cd '0-9')
    _abox_timestamp_components_valid "$compact" || return 1
    # S46 (argon P1-6a): normalize the floor the same way. A raw floor
    # must never reach the comparison below: an ISO floor such as
    # 2026-10-15T00:00:00Z is not a digit string, so it cannot be
    # ordered against the stamp. (SC2071, CI fix: numeric -ge -- both
    # sides are validated digit strings here, "0" or exactly 14 digits;
    # the old > was a string comparison, which happens to agree on
    # equal-length digit strings but is the wrong operator for numbers.
    # GPT arbitration: plain -ge reads a leading zero as octal, so a
    # year-0999 floor/stamp containing 8/9 errored ("value too great
    # for base") -- force decimal with 10#, the idiom the validator
    # above already uses; 14 digits fit in signed 64-bit arithmetic.)
    min_ts="${ABOX_SIGNING_MIN_TIMESTAMP_UTC:-0}"
    # M3-B2 (P1-8): only the exact raw value "0" means "no floor"; any
    # other string whose digits strip to "0" (e.g. "floor0") is malformed.
    # A floor must also be a real calendar date (fractional-second ISO
    # floors strip to more than 14 digits and fail closed).
    if [[ "$min_ts" == '0' ]]; then
        min_compact='0'
    else
        min_compact=$(printf '%s' "$min_ts" | tr -cd '0-9')
        _abox_timestamp_components_valid "$min_compact" || return 1
    fi
    (( 10#$compact >= 10#$min_compact )) || return 1
    return 0
}

# V-C: Ed25519 detached verification via python3 ctypes calling libcrypto EVP.
# Used ONLY when the OpenSSL CLI path is unavailable (no pkeyutl -rawin, i.e.
# OpenSSL 1.1.1): the underlying libcrypto has the same one-shot EVP API in
# 1.1.1 and 3.x; only the CLI flag is missing. Returns 0 = verified,
# 1 = signature invalid (or malformed input), 2 = no verifier available
# (python3/base64/sha256sum/mktemp missing, or libcrypto unloadable).
# Front checks (file/sig existence, 64-byte sig, 32-byte pubkey, fingerprint,
# revocation) mirror verify_ed25519_detached exactly.
verify_ed25519_detached_ctypes() {
    local file="$1" sigfile="$2"
    local entry label pubkey_b64 fp keydir sigbin py r revoked rc _py_write_rc
    [[ -f "$file" && -f "$sigfile" ]] || return 1
    command -v python3 >/dev/null 2>&1 || return 2
    command -v base64 >/dev/null 2>&1 || return 2
    command -v sha256sum >/dev/null 2>&1 || return 2
    keydir=$(umask 077; mktemp -d /tmp/A-Box-ed25519ct.XXXXXX 2>/dev/null) || return 2
    sigbin="$keydir/sig.bin"
    if ! base64 -d "$sigfile" > "$sigbin" 2>/dev/null || [[ $(wc -c < "$sigbin") -ne 64 ]]; then
        rm -rf -- "$keydir"
        return 1
    fi
    py="$keydir/ctypes_verify.py"
    cat > "$py" <<'PYEOF'
import base64, ctypes, ctypes.util, sys
pub_b64 = sys.argv[1]
msg_path = sys.argv[2]
sig_path = sys.argv[3]
try:
    pub = base64.b64decode(pub_b64, validate=True)
    msg = open(msg_path, 'rb').read()
    sig = open(sig_path, 'rb').read()
except Exception:
    sys.exit(1)
if len(pub) != 32 or len(sig) != 64:
    sys.exit(1)
def _capable(cand):
    try:
        cand.OBJ_sn2nid.restype = ctypes.c_int
        cand.OBJ_sn2nid.argtypes = [ctypes.c_char_p]
        _nid = cand.OBJ_sn2nid(b'ED25519')
        if _nid == 0:
            return False
        for _sym in ('EVP_MD_CTX_new', 'EVP_MD_CTX_free', 'EVP_PKEY_new_raw_public_key', 'EVP_PKEY_free', 'EVP_DigestVerifyInit', 'EVP_DigestVerify'):
            getattr(cand, _sym)
        # Trial operation: a symbol-complete but algorithm-incapable lib
        # (no-ec build, missing provider) answers the NID query yet cannot
        # create an Ed25519 key. Only a working method passes this.
        cand.EVP_PKEY_new_raw_public_key.restype = ctypes.c_void_p
        cand.EVP_PKEY_new_raw_public_key.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
        cand.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
        _trial = cand.EVP_PKEY_new_raw_public_key(_nid, None, bytes(32), 32)
        if not _trial:
            return False
        cand.EVP_PKEY_free(_trial)
        return True
    except Exception:
        return False
lib = None
for name in ('libcrypto.so.1.1', 'libcrypto.so.3', 'libcrypto.so'):
    try:
        _cand = ctypes.CDLL(name)
    except Exception:
        continue
    if _capable(_cand):
        lib = _cand
        break
if lib is None:
    try:
        found = ctypes.util.find_library('crypto')
        if found:
            _cand = ctypes.CDLL(found)
            if _capable(_cand):
                lib = _cand
    except Exception:
        pass
if lib is None:
    sys.exit(2)
ctx = None
pkey = None
try:
    lib.OBJ_sn2nid.restype = ctypes.c_int
    lib.OBJ_sn2nid.argtypes = [ctypes.c_char_p]
    nid = lib.OBJ_sn2nid(b'ED25519')
    if nid == 0:
        sys.exit(1)
    lib.EVP_MD_CTX_new.restype = ctypes.c_void_p
    lib.EVP_MD_CTX_new.argtypes = []
    lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_MD_CTX_free.restype = None
    lib.EVP_PKEY_new_raw_public_key.restype = ctypes.c_void_p
    lib.EVP_PKEY_new_raw_public_key.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_free.restype = None
    lib.EVP_DigestVerifyInit.restype = ctypes.c_int
    lib.EVP_DigestVerifyInit.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    lib.EVP_DigestVerify.restype = ctypes.c_int
    lib.EVP_DigestVerify.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
    pkey = lib.EVP_PKEY_new_raw_public_key(nid, None, pub, len(pub))
    if not pkey:
        sys.exit(1)
    ctx = lib.EVP_MD_CTX_new()
    if not ctx:
        sys.exit(1)
    if lib.EVP_DigestVerifyInit(ctx, None, None, None, pkey) != 1:
        sys.exit(1)
    rc = lib.EVP_DigestVerify(ctx, sig, len(sig), msg, len(msg))
    sys.exit(0 if rc == 1 else 1)
finally:
    if ctx:
        lib.EVP_MD_CTX_free(ctx)
    if pkey:
        lib.EVP_PKEY_free(pkey)
PYEOF
    # R6-01: a failed/empty script write must never read as "verified":
    # python3 exits 0 on an empty script, and a truncated-but-complete
    # prefix can execute and exit 0 without verifying anything. The cat
    # status (not just -s) is the guard for partial writes.
    _py_write_rc=$?
    if (( _py_write_rc != 0 )) || [[ ! -s "$py" ]]; then
        rm -rf -- "$keydir"
        return 2
    fi
    for entry in "${ABOX_SIGNING_PUBKEYS[@]}"; do
        label="${entry%%:*}"
        pubkey_b64="${entry#*:}"
        [[ -n "$label" && -n "$pubkey_b64" && "$pubkey_b64" != "$entry" ]] || continue
        fp=$(python3 -I -c "
import base64, hashlib, sys
try:
    raw = base64.b64decode(sys.argv[1], validate=True)
except Exception:
    sys.exit(1)
if len(raw) != 32:
    sys.exit(1)
print(hashlib.sha256(raw).hexdigest())
" "$pubkey_b64" 2>/dev/null)
        [[ "$fp" =~ ^[0-9a-f]{64}$ ]] || continue
        revoked=0
        for r in "${ABOX_REVOKED_PUBKEY_FPS[@]}"; do
            if [[ "${r,,}" == "${fp,,}" ]]; then revoked=1; break; fi
        done
        (( revoked == 0 )) || continue
        python3 -I "$py" "$pubkey_b64" "$file" "$sigbin" >/dev/null 2>&1
        rc=$?
        if [[ "$rc" == "0" ]]; then rm -rf -- "$keydir"; return 0; fi
        if [[ "$rc" == "2" ]]; then rm -rf -- "$keydir"; return 2; fi
    done
    rm -rf -- "$keydir"
    return 1
}

# F-05 enforcement gate for a downloaded metadata file + its .sig.
#   $1 = metadata file path, $2 = .sig file path, $3 = description
# Returns 0 if signature verifies (CLI or ctypes), or if enforcement is off (warns).
# Returns 1 (fail-closed) iff ABOX_SIGNING_ENFORCE is not explicitly 0
# and sig missing/invalid/unverifiable (M3-B2 P0-4: only an explicit 0
# disables enforcement; unset, 1, or any other value enforces).
abox_verify_sig_gate() {
    local file="$1" sigfile="$2" desc="${3:-metadata}"
    # V-C: CLI path unavailable; try the ctypes libcrypto verifier first.
    # ctypes rc: 0 = verified, 1 = signature invalid, 2 = no verifier.
    if ! _openssl_has_ed25519; then
        local _ct_rc=2
        if [[ -f "$sigfile" ]]; then
            verify_ed25519_detached_ctypes "$file" "$sigfile"
            _ct_rc=$?
            if [[ "$_ct_rc" == "0" ]]; then
                return 0
            fi
        fi
        if [[ ! -f "$sigfile" ]]; then
            printf '[A-Box][F-05] WARNING: %s\n' "$(tprintf sg_missing_sig "$desc" "$sigfile")" >&2
        elif [[ "$_ct_rc" == "1" ]]; then
            printf '[A-Box][F-05] WARNING: %s\n' "$(tprintf sg_invalid_sig "$desc")" >&2
        elif [[ "${_OPENSSL_ED25519_PROBE_FAILED:-0}" == '1' ]]; then
            printf '[A-Box][F-05] WARNING: %s\n' "$(tprintf sg_probe_failed "$desc")" >&2
        else
            printf '[A-Box][F-05] WARNING: %s\n' "$(tprintf sg_no_ctypes "$desc")" >&2
        fi
        if [[ "${ABOX_SIGNING_ENFORCE:-1}" != '0' ]]; then
            printf '[A-Box][F-05] FATAL: %s\n' "$(tprintf sg_enforce_reject "$desc")" >&2
            return 1
        fi
        return 0
    fi
    if [[ -f "$sigfile" ]]; then
        if verify_ed25519_detached "$file" "$sigfile"; then
            return 0
        fi
        printf '[A-Box][F-05] WARNING: %s\n' "$(tprintf sg_invalid_sig "$desc")" >&2
    else
        printf '[A-Box][F-05] WARNING: %s\n' "$(tprintf sg_missing_sig "$desc" "$sigfile")" >&2
    fi
    if [[ "${ABOX_SIGNING_ENFORCE:-1}" != '0' ]]; then
        printf '[A-Box][F-05] FATAL: %s\n' "$(tprintf sg_enforce_reject "$desc")" >&2
        return 1
    fi
    return 0
}
# ========== end F-05 verification ==========

valid_github_download_url() {
    local repo="$1" url="$2" expected_ref="${3:-}" expected_asset="${4:-}"
    local repo_lower="${repo,,}" url_lower="${url,,}"
    [[ "$repo_lower" =~ ^[a-z0-9_.-]+/[a-z0-9_.-]+$ ]] || return 1
    [[ "$url" != *$'\r'* && "$url" != *$'\n'* && "$url" != *$'\t'* ]] || return 1
    if [[ -n "$expected_ref" ]]; then
        [[ "$expected_ref" =~ ^[A-Za-z0-9._/-]+$ ]] || return 1
        if [[ -n "$expected_asset" ]]; then
            python3 -I - "$url" "$repo" "$expected_ref" "$expected_asset" <<'PY_GITHUB_URL'
from urllib.parse import urlsplit, unquote
import sys
url, repo, ref, asset = sys.argv[1:]
try:
    u = urlsplit(url)
except ValueError:
    raise SystemExit(1)
if u.scheme != 'https' or u.hostname != 'github.com' or u.username or u.password or u.query or u.fragment:
    raise SystemExit(1)
# M3-B2 (P1-11): only the default HTTPS port is allowed; an explicit
# :443 is fine, any other port is rejected. .port raises ValueError for
# an out-of-range port, which is also a rejection.
try:
    _port = u.port
except ValueError:
    raise SystemExit(1)
if _port is not None and _port != 443:
    raise SystemExit(1)
# R6C7-01: normalize percent-encoding before comparison:
# a namespaced tag URL may carry %2F where the expected
# ref has a literal slash. Single unquote + exact match
# keeps encoded traversal rejected (it cannot equal the
# expected path).
if unquote(u.path) != f'/{repo}/releases/download/{ref}/{asset}':
    raise SystemExit(1)
raise SystemExit(0)
PY_GITHUB_URL
            return $?
        fi
        [[ "$url" == "https://github.com/${repo}/releases/download/${expected_ref}/"* ]] || return 1
        local tail="${url#https://github.com/${repo}/releases/download/${expected_ref}/}"
        [[ -n "$tail" && "$tail" != */* && "$tail" != *'?'* && "$tail" != *'#'* && "$tail" != *'..'* && "$tail" != *'\\'* ]] || return 1
    else
        [[ "$url_lower" == "https://github.com/${repo_lower}/releases/download/"* ]] || return 1
        local tail="${url_lower#https://github.com/${repo_lower}/releases/download/}"
        [[ -n "$tail" && "$tail" != *'?'* && "$tail" != *'#'* && "$tail" != *'..'* && "$tail" != *'\\'* ]] || return 1
    fi
}

singbox_asset_regex() {
    if [[ "${release:-}" == 'alpine' ]]; then
        printf '%s\n' "^sing-box-.*-linux-${SB_ARCH}-musl\.tar\.gz$"
    else
        printf '%s\n' "^sing-box-.*-linux-${SB_ARCH}-glibc\.tar\.gz$"
    fi
}

# shadowsocks-rust release asset: shadowsocks-<tag>.<arch>-unknown-linux-<libc>.tar.xz
# (gnu on glibc distros, musl on Alpine; same libc fail-closed rule as sing-box).
shadowsocks_asset_regex() {
    if [[ "${release:-}" == 'alpine' ]]; then
        printf '%s\n' "^shadowsocks-v[0-9]+\.[0-9]+\.[0-9]+\.${SS_ARCH}-unknown-linux-musl\.tar\.xz$"
    else
        printf '%s\n' "^shadowsocks-v[0-9]+\.[0-9]+\.[0-9]+\.${SS_ARCH}-unknown-linux-gnu\.tar\.xz$"
    fi
}
shadowsocks_asset_leaf() { # $1=tag -> upstream/mirror asset filename
    if [[ "${release:-}" == 'alpine' ]]; then
        printf 'shadowsocks-%s.%s-unknown-linux-musl.tar.xz\n' "$1" "$SS_ARCH"
    else
        printf 'shadowsocks-%s.%s-unknown-linux-gnu.tar.xz\n' "$1" "$SS_ARCH"
    fi
}

decimal_component_compare() {
    local a="${1:-}" b="${2:-}" LC_ALL=C
    [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ ]] || return 2
    a="${a#"${a%%[!0]*}"}"; b="${b#"${b%%[!0]*}"}"
    [[ -n "$a" ]] || a='0'
    [[ -n "$b" ]] || b='0'
    if (( ${#a} < ${#b} )); then printf '%s\n' -1; return 0; fi
    if (( ${#a} > ${#b} )); then printf '%s\n' 1; return 0; fi
    # Equal-length digit strings order identically lexicographically
    # and numerically; a string compare avoids int64 overflow on
    # absurdly large components that 10# arithmetic would wrap.
    # shellcheck disable=SC2071
    if [[ "$a" == "$b" ]]; then printf '%s\n' 0; elif [[ "$a" < "$b" ]]; then printf '%s\n' -1; else printf '%s\n' 1; fi
}

xray_version_at_least() {
    local version="${1:-}" min_major="${2:-0}" min_minor="${3:-0}" min_patch="${4:-0}" major minor patch cmp pre=''
    version="${version#v}"
    [[ "$version" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)(-([0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*))?$ ]] || return 2
    major="${BASH_REMATCH[1]}"; minor="${BASH_REMATCH[2]}"; patch="${BASH_REMATCH[3]}"; pre="${BASH_REMATCH[5]:-}"
    cmp=$(decimal_component_compare "$major" "$min_major") || return 2
    (( cmp > 0 )) && return 0; (( cmp < 0 )) && return 1
    cmp=$(decimal_component_compare "$minor" "$min_minor") || return 2
    (( cmp > 0 )) && return 0; (( cmp < 0 )) && return 1
    cmp=$(decimal_component_compare "$patch" "$min_patch") || return 2
    (( cmp > 0 )) && return 0; (( cmp < 0 )) && return 1
    # Equal numeric triple: a prerelease precedes its own release (SemVer),
    # so it is NOT at least the release version. Malformed input still
    # returns 2, so the explicit ML-KEM path keeps dying on real garbage.
    [[ -n "$pre" ]] && return 1
    return 0
}

xray_version_compare() {
    local a="${1:-}" b="${2:-}" am aj ap bm bj bp cmp
    a="${a#v}"; b="${b#v}"
    [[ "$a" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || return 2
    am="${BASH_REMATCH[1]}"; aj="${BASH_REMATCH[2]}"; ap="${BASH_REMATCH[3]}"
    [[ "$b" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || return 2
    bm="${BASH_REMATCH[1]}"; bj="${BASH_REMATCH[2]}"; bp="${BASH_REMATCH[3]}"
    cmp=$(decimal_component_compare "$am" "$bm") || return 2; (( cmp != 0 )) && { printf '%s\n' "$cmp"; return 0; }
    cmp=$(decimal_component_compare "$aj" "$bj") || return 2; (( cmp != 0 )) && { printf '%s\n' "$cmp"; return 0; }
    decimal_component_compare "$ap" "$bp"
}

# Extract a semantic version from the first-line output of a core binary.
core_version_from_output() {
    local output="${1:-}" first line
    first="${output%%$'\n'*}"
    if [[ "$first" =~ (^|[^[:alnum:]])(v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?)([^[:alnum:]]|$) ]]; then
        printf '%s\n' "${BASH_REMATCH[2]}"
        return 0
    fi
    # GPT-review G6: a real `hysteria version` banner carries the version
    # in a labelled `Version:` field, not on line 1 (logo, description,
    # authors, blank line, then Version:/BuildDate:/...). Fall back to
    # that field only; other lines are never scanned, so a later-line
    # decoy (e.g. a library version) still cannot be picked up. A
    # `Version:` field that holds no parseable version fails closed.
    [[ "$output" == *$'\n'* ]] || return 1
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ ^Version:[[:space:]]*(.*)$ ]] || continue
        line="${BASH_REMATCH[1]}"
        if [[ "$line" =~ (^|[^[:alnum:]])(v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?)([^[:alnum:]]|$) ]]; then
            printf '%s\n' "${BASH_REMATCH[2]}"
            return 0
        fi
        return 1
    done <<< "${output#*$'\n'}"
    return 1
}

# Compare SemVer tags, including prerelease tags and release refs such as app/v2.13.0.
# Prints -1/0/1 for target ordering and 2 on malformed input.
core_version_compare() {
    local a="${1:-}" b="${2:-}" a_pre='' b_pre='' cmp i id_a id_b norm_a norm_b
    local LC_ALL=C
    local -a a_ids=() b_ids=()
    a="${a##*/}"; b="${b##*/}"; a="${a#v}"; b="${b#v}"
    [[ "$a" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)(-([0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*))?$ ]] || return 2
    local am="${BASH_REMATCH[1]}" aj="${BASH_REMATCH[2]}" ap="${BASH_REMATCH[3]}"
    a_pre="${BASH_REMATCH[5]:-}"
    [[ "$b" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)(-([0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*))?$ ]] || return 2
    local bm="${BASH_REMATCH[1]}" bj="${BASH_REMATCH[2]}" bp="${BASH_REMATCH[3]}"
    b_pre="${BASH_REMATCH[5]:-}"
    cmp=$(xray_version_compare "$am.$aj.$ap" "$bm.$bj.$bp") || return 2
    if (( cmp != 0 )); then printf '%s\n' "$cmp"; return 0; fi
    if [[ -z "$a_pre" && -n "$b_pre" ]]; then printf '%s\n' 1; return 0; fi
    if [[ -n "$a_pre" && -z "$b_pre" ]]; then printf '%s\n' -1; return 0; fi
    if [[ -z "$a_pre" && -z "$b_pre" ]]; then printf '%s\n' 0; return 0; fi
    IFS='.' read -r -a a_ids <<< "$a_pre"
    IFS='.' read -r -a b_ids <<< "$b_pre"
    for ((i=0; i<${#a_ids[@]} && i<${#b_ids[@]}; i++)); do
        id_a="${a_ids[i]}"; id_b="${b_ids[i]}"
        [[ "$id_a" == "$id_b" ]] && continue
        if [[ "$id_a" =~ ^[0-9]+$ && "$id_b" =~ ^[0-9]+$ ]]; then
            norm_a="$id_a"; norm_b="$id_b"
            while [[ "${#norm_a}" -gt 1 && "$norm_a" == 0* ]]; do norm_a="${norm_a#0}"; done
            while [[ "${#norm_b}" -gt 1 && "$norm_b" == 0* ]]; do norm_b="${norm_b#0}"; done
            if (( ${#norm_a} < ${#norm_b} )); then cmp=-1
            elif (( ${#norm_a} > ${#norm_b} )); then cmp=1
            elif [[ "$norm_a" < "$norm_b" ]]; then cmp=-1
            elif [[ "$norm_a" > "$norm_b" ]]; then cmp=1
            else continue
            fi
        elif [[ "$id_a" =~ ^[0-9]+$ ]]; then
            cmp=-1
        elif [[ "$id_b" =~ ^[0-9]+$ ]]; then
            cmp=1
        elif [[ "$id_a" < "$id_b" ]]; then
            cmp=-1
        else
            cmp=1
        fi
        printf '%s\n' "$cmp"
        return 0
    done
    if (( ${#a_ids[@]} < ${#b_ids[@]} )); then printf '%s\n' -1
    elif (( ${#a_ids[@]} > ${#b_ids[@]} )); then printf '%s\n' 1
    else printf '%s\n' 0
    fi
}

# Return codes: 0=proceed, 1=explicit downgrade needs opt-in, 2=invalid versions,
# 3=installed version is newer than the default pin (safe no-op), 4=already pinned.
core_binary_matches_release_ref() {
    local expected_ref="${1:-}" output="${2:-}" expected actual cmp
    [[ -n "$expected_ref" && -n "$output" ]] || return 1
    expected="${expected_ref##*/}"
    expected="${expected#v}"
    actual=$(core_version_from_output "$output" 2>/dev/null) || return 1
    actual="${actual#v}"
    cmp=$(core_version_compare "$actual" "$expected" 2>/dev/null) || return 1
    [[ "$cmp" == '0' ]]
}

core_version_upgrade_decision() {
    local current="${1:-}" target="${2:-}" explicit="${3:-0}" allow="${4:-0}" cmp
    [[ "$explicit" == 0 || "$explicit" == 1 ]] || return 2
    [[ "$allow" == 0 || "$allow" == 1 ]] || return 2
    cmp=$(core_version_compare "$current" "$target") || return 2
    [[ "$allow" == 1 ]] && return 0
    if (( cmp > 0 )); then
        [[ "$explicit" == 1 ]] && return 1
        return 3
    fi
    if (( cmp == 0 )) && [[ "$explicit" == 0 ]]; then return 4; fi
    return 0
}

core_version_downgrade_allowed() {
    core_version_upgrade_decision "${1:-}" "${2:-}" 1 "${3:-0}"
}

# A present binary whose version command failed is not safe to replace silently:
# it may be a newer/custom build that the version guard cannot order.
core_version_probe_safe() {
    local binary_path="${1:-}" output="${2:-}" allow="${3:-0}"
    [[ "$allow" == 0 || "$allow" == 1 ]] || return 2
    if [[ -e "$binary_path" || -L "$binary_path" ]]; then
        [[ -n "$output" || "$allow" == 1 ]]
    else
        return 0
    fi
}

core_release_ref_valid() {
    local repo="${1:-}" ref="${2:-}"
    case "$repo" in
        XTLS/Xray-core|SagerNet/sing-box|shadowsocks/shadowsocks-rust) [[ "$ref" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]] ;;
        HyNetworks/hysteria) [[ "$ref" =~ ^app/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]] ;;
        *) return 1 ;;
    esac
}

core_latest_stable_tag_from_json() {
    local repo="${1:-}" release_json="${2:-}" pattern tag
    case "$repo" in
        XTLS/Xray-core|SagerNet/sing-box|shadowsocks/shadowsocks-rust) pattern='^v[0-9]+\.[0-9]+\.[0-9]+$' ;;
        HyNetworks/hysteria) pattern='^app/v[0-9]+\.[0-9]+\.[0-9]+$' ;;
        *) return 1 ;;
    esac
    [[ -n "$release_json" ]] || return 1
    # GitHub's release feed is ordered by publication time, not semantic version.
    # Sort the validated stable tags numerically so a late-published older release
    # cannot shadow a newer version. Prereleases and drafts are filtered above.
    tag=$(jq -er --arg pattern "$pattern" '
        if type != "array" then empty
        else
          [ .[]?
            | select(.draft == false and .prerelease == false)
            | select(((.tag_name // "") | type) == "string")
            | select((.tag_name // "") | test($pattern))
          ]
          | sort_by(
              .tag_name
              | capture("^(?:app/)?v(?<major>[0-9]+)\\.(?<minor>[0-9]+)\\.(?<patch>[0-9]+)$")
              | [(.major | length), .major, (.minor | length), .minor, (.patch | length), .patch]
            )
          | last
          | .tag_name // empty
        end
    ' <<< "$release_json" 2>/dev/null) || return 1
    core_release_ref_valid "$repo" "$tag" || return 1
    printf '%s\n' "$tag"
}

core_latest_stable_release_ref() {
    # Return codes: 0 = qualified stable tag printed; 1 = bad repo/call;
    # 2 = upstream API request failed; 3 = API worked but the release list
    # has no qualified stable candidate; 4 = API returned a response that
    # is not a valid release list. Callers must not collapse these codes.
    local repo="${1:-}" json tag page=1 count
    case "$repo" in
        XTLS/Xray-core|SagerNet/sing-box|HyNetworks/hysteria|shadowsocks/shadowsocks-rust) ;;
        *) return 1 ;;
    esac
    # M3-B2 (P1-13): the release list is paginated (100 per page): a repo
    # whose first page holds only prereleases still has a stable tag on a
    # later page. Walk pages 1..10 in publication order.
    # GPT-review G7: GitHub orders by publication time, not version, so the
    # first page holding a candidate is not necessarily the maximum: a
    # maintenance release published later can sit on page 1 while a higher
    # stable major sits on page 2. Keep the best tag across all pages and
    # return the global maximum; a short page (<100 records) ends the walk
    # early. A later-page failure never discards an already-validated
    # candidate: the best tag found so far is returned instead.
    local best='' _cmp=0 _rc=3
    while (( page <= 10 )); do
        json=$(github_api_get "https://api.github.com/repos/$repo/releases?per_page=100&page=$page") || { _rc=2; break; }
        # A successful request with a corrupt response must not be
        # misreported as "no stable candidate": every record must be an
        # object carrying a string tag_name.
        jq -e '
            if type == "array"
            then all(.[]; type == "object" and (((.tag_name // null) | type) == "string"))
            else false
            end
        ' <<< "$json" >/dev/null 2>&1 || { _rc=4; break; }
        if tag=$(core_latest_stable_tag_from_json "$repo" "$json" 2>/dev/null); then
            if [[ -z "$best" ]]; then
                best="$tag"
            else
                _cmp=$(core_version_compare "$tag" "$best" 2>/dev/null) || _cmp=0
                (( _cmp > 0 )) && best="$tag"
            fi
        fi
        count=$(jq -r 'length' <<< "$json" 2>/dev/null) || { _rc=4; break; }
        [[ "$count" =~ ^[0-9]+$ ]] || { _rc=4; break; }
        (( count < 100 )) && break
        page=$((page + 1))
    done
    if [[ -n "$best" ]]; then
        printf '%s\n' "$best"
        return 0
    fi
    return "$_rc"
}

core_release_mirror_version() {
    case "${1:-}" in
        XTLS/Xray-core) printf '%s\n' "$ABOX_XRAY_MIRROR_VERSION" ;;
        SagerNet/sing-box) printf '%s\n' "$ABOX_SINGBOX_MIRROR_VERSION" ;;
        HyNetworks/hysteria) printf '%s\n' "$ABOX_HYSTERIA_MIRROR_VERSION" ;;
        shadowsocks/shadowsocks-rust) printf '%s\n' "$ABOX_SHADOWSOCKS_MIRROR_VERSION" ;;
        *) return 1 ;;
    esac
}

core_latest_mirror_tag_from_text() {
    local repo="${1:-}" versions="${2:-}" key ref
    case "$repo" in XTLS/Xray-core) key='Xray' ;; SagerNet/sing-box) key='sing-box' ;; HyNetworks/hysteria) key='Hysteria' ;; shadowsocks/shadowsocks-rust) key='Shadowsocks' ;; *) return 1 ;; esac
    [[ -n "$versions" ]] || return 1
    ref=$(awk -F= -v key="$key" '$1 == key {sub(/^[^=]*=/, ""); print; found=1; exit} END {if (!found) exit 1}' <<< "$versions") || return 1
    core_release_ref_valid "$repo" "$ref" || return 1
    [[ "$ref" != *-* ]] || return 1
    printf '%s\n' "$ref"
}

core_latest_mirror_release_ref() {
    local repo="${1:-}" base='' workdir='' expected='' actual='' versions='' _f05_ts='' _m_max_time=15
    case "$repo" in XTLS/Xray-core|SagerNet/sing-box|HyNetworks/hysteria|shadowsocks/shadowsocks-rust) ;; *) return 1 ;; esac
    base="${ABOX_CORE_MIRROR_BASE:-$ABOX_CORE_MIRROR_BASE_DEFAULT}"
    [[ -n "$base" ]] || return 1
    case "$base" in
        https://*) ;;
        *) msg "${RED}[!] $(tr_msg cm_plain_mirror)${NC}" >&2; return 1 ;;
    esac
    workdir=$(mktemp -d /tmp/A-Box-core-mirror-meta.XXXXXX) || return 1
    # M3-B2 (P1-10): the mirror fetch honours the fetch budget: an expired
    # deadline fails before any network call, and each curl call is capped
    # at the remaining budget (recomputed before the manifest fetch).
    if [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]]; then
        abox_fetch_deadline_check "core mirror metadata $repo" || { rm -rf -- "$workdir"; return 1; }
        _m_max_time=$(abox_fetch_curl_max_time 15) || { rm -rf -- "$workdir"; return 1; }
    fi
    if ! curl -fLsS --proto =https --proto-redir =https --connect-timeout 5 -m "$_m_max_time" "${base%/}/CORE-VERSIONS" -o "$workdir/CORE-VERSIONS"; then
        rm -rf -- "$workdir"; return 1
    fi
    if [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]]; then
        abox_fetch_deadline_check "core mirror metadata $repo" || { rm -rf -- "$workdir"; return 1; }
        _m_max_time=$(abox_fetch_curl_max_time 15) || { rm -rf -- "$workdir"; return 1; }
    fi
    if ! curl -fLsS --proto =https --proto-redir =https --connect-timeout 5 -m "$_m_max_time" "${base%/}/SHA256SUMS" -o "$workdir/SHA256SUMS"; then
        rm -rf -- "$workdir"; return 1
    fi
    # F-05: fetch detached signatures (best-effort); gate enforces when on.
    # GPT-review G2: recompute the cap here too -- the manifest fetch may
    # have consumed the remaining budget, and a .sig fetch must not start
    # after the deadline (nor with a stale, now-too-large cap).
    if [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]]; then
        abox_fetch_deadline_check "core mirror metadata $repo" || { rm -rf -- "$workdir"; return 1; }
        _m_max_time=$(abox_fetch_curl_max_time 15) || { rm -rf -- "$workdir"; return 1; }
    fi
    curl -fLsS --proto =https --proto-redir =https --connect-timeout 5 -m "$_m_max_time" "${base%/}/CORE-VERSIONS.sig" -o "$workdir/CORE-VERSIONS.sig" 2>/dev/null || true
    curl -fLsS --proto =https --proto-redir =https --connect-timeout 5 -m "$_m_max_time" "${base%/}/SHA256SUMS.sig" -o "$workdir/SHA256SUMS.sig" 2>/dev/null || true
    if ! abox_verify_sig_gate "$workdir/CORE-VERSIONS" "$workdir/CORE-VERSIONS.sig" "core mirror CORE-VERSIONS"; then
        rm -rf -- "$workdir"; return 1
    fi
    if ! abox_verify_sig_gate "$workdir/SHA256SUMS" "$workdir/SHA256SUMS.sig" "core mirror SHA256SUMS"; then
        rm -rf -- "$workdir"; return 1
    fi
    # F-05 anti-replay: CORE-VERSIONS timestamp must not predate trust floor.
    _f05_ts=$(awk -F= '$1=="updated_at_utc" {print $2; exit}' "$workdir/CORE-VERSIONS" 2>/dev/null || true)
    if [[ -z "$_f05_ts" ]]; then
        if [[ "${ABOX_SIGNING_ENFORCE:-1}" != '0' ]]; then
            printf '[A-Box][F-05] FATAL: %s\n' "$(tr_msg cm_ts_missing_fatal)" >&2
            rm -rf -- "$workdir"; return 1
        fi
        printf '[A-Box][F-05] WARNING: %s\n' "$(tr_msg cm_ts_missing_warn)" >&2
    elif ! abox_signing_timestamp_ok "$_f05_ts"; then
        if [[ "${ABOX_SIGNING_ENFORCE:-1}" != '0' ]]; then
            printf '[A-Box][F-05] FATAL: %s\n' "$(tprintf cm_ts_old_fatal "$_f05_ts" "${ABOX_SIGNING_MIN_TIMESTAMP_UTC:-0}")" >&2
            rm -rf -- "$workdir"; return 1
        fi
        printf '[A-Box][F-05] WARNING: %s\n' "$(tprintf cm_ts_old_warn "$_f05_ts" "${ABOX_SIGNING_MIN_TIMESTAMP_UTC:-0}")" >&2
    fi
    expected=$(awk '$2 == "CORE-VERSIONS" {print $1; exit}' "$workdir/SHA256SUMS")
    actual=$(sha256sum "$workdir/CORE-VERSIONS" 2>/dev/null | awk '{print $1}') || actual=''
    if [[ ! "$expected" =~ ^[A-Fa-f0-9]{64}$ || "${actual,,}" != "${expected,,}" ]]; then rm -rf -- "$workdir"; return 1; fi
    versions=$(cat "$workdir/CORE-VERSIONS") || { rm -rf -- "$workdir"; return 1; }
    rm -rf -- "$workdir"
    core_latest_mirror_tag_from_text "$repo" "$versions"
}

core_mirror_asset_leaf() {
    local repo="${1:-}" output_file="${2:-}" version="${3:-}" prefer_versioned="${4:-0}" pin='' sb_ver='' hysteria_leaf=''
    pin=$(core_release_mirror_version "$repo") || return 1
    core_release_ref_valid "$repo" "$version" || return 1
    case "$repo:$output_file" in
        XTLS/Xray-core:xray_core.zip)
            if [[ "$version" == "$pin" && "$prefer_versioned" != '1' ]]; then
                printf 'Xray-linux-%s.zip\n' "$XRAY_ARCH"
            else
                printf 'Xray-%s-linux-%s.zip\n' "$version" "$XRAY_ARCH"
            fi
            ;;
        SagerNet/sing-box:singbox_core.tar.gz)
            sb_ver="${version#v}"
            if [[ "${release:-}" == 'alpine' ]]; then
                printf 'sing-box-%s-linux-%s-musl.tar.gz\n' "$sb_ver" "$SB_ARCH"
            else
                printf 'sing-box-%s-linux-%s-glibc.tar.gz\n' "$sb_ver" "$SB_ARCH"
            fi
            ;;
        HyNetworks/hysteria:hysteria_core)
            if [[ "$version" == "$pin" && "$prefer_versioned" != '1' ]]; then
                printf 'hysteria-linux-%s\n' "$HY2_ARCH"
            else
                hysteria_leaf=$(tr '/' '-' <<< "$version" | tr -d '\n')
                printf 'hysteria-%s-linux-%s\n' "$hysteria_leaf" "$HY2_ARCH"
            fi
            ;;
        shadowsocks/shadowsocks-rust:ss_core.tar.xz)
            shadowsocks_asset_leaf "$version"
            ;;
        *) return 1 ;;
    esac
}

core_resolved_version() {
    case "${1:-}" in
        XTLS/Xray-core) printf '%s\n' "${ABOX_RESOLVED_XRAY_VERSION:-}" ;;
        SagerNet/sing-box) printf '%s\n' "${ABOX_RESOLVED_SINGBOX_VERSION:-}" ;;
        HyNetworks/hysteria) printf '%s\n' "${ABOX_RESOLVED_HYSTERIA_VERSION:-}" ;;
        shadowsocks/shadowsocks-rust) printf '%s\n' "${ABOX_RESOLVED_SHADOWSOCKS_VERSION:-}" ;;
        *) return 1 ;;
    esac
}

core_resolved_source() {
    case "${1:-}" in
        XTLS/Xray-core) printf '%s\n' "${ABOX_RESOLVED_XRAY_SOURCE:-}" ;;
        SagerNet/sing-box) printf '%s\n' "${ABOX_RESOLVED_SINGBOX_SOURCE:-}" ;;
        HyNetworks/hysteria) printf '%s\n' "${ABOX_RESOLVED_HYSTERIA_SOURCE:-}" ;;
        shadowsocks/shadowsocks-rust) printf '%s\n' "${ABOX_RESOLVED_SHADOWSOCKS_SOURCE:-}" ;;
        *) return 1 ;;
    esac
}

core_set_resolved_target() {
    local repo="${1:-}" ref="${2:-}" source="${3:-}"
    core_release_ref_valid "$repo" "$ref" || return 1
    case "$source" in upstream|mirror|mirror-latest|mirror-exact|explicit|pinned) ;; *) return 1 ;; esac
    case "$repo" in
        XTLS/Xray-core) ABOX_RESOLVED_XRAY_VERSION="$ref"; ABOX_RESOLVED_XRAY_SOURCE="$source" ;;
        SagerNet/sing-box) ABOX_RESOLVED_SINGBOX_VERSION="$ref"; ABOX_RESOLVED_SINGBOX_SOURCE="$source" ;;
        HyNetworks/hysteria) ABOX_RESOLVED_HYSTERIA_VERSION="$ref"; ABOX_RESOLVED_HYSTERIA_SOURCE="$source" ;;
        shadowsocks/shadowsocks-rust) ABOX_RESOLVED_SHADOWSOCKS_VERSION="$ref"; ABOX_RESOLVED_SHADOWSOCKS_SOURCE="$source" ;;
        *) return 1 ;;
    esac
}

clear_core_release_resolution() {
    case "${1:-}" in
        XTLS/Xray-core) ABOX_RESOLVED_XRAY_VERSION=''; ABOX_RESOLVED_XRAY_SOURCE='' ;;
        SagerNet/sing-box) ABOX_RESOLVED_SINGBOX_VERSION=''; ABOX_RESOLVED_SINGBOX_SOURCE='' ;;
        HyNetworks/hysteria) ABOX_RESOLVED_HYSTERIA_VERSION=''; ABOX_RESOLVED_HYSTERIA_SOURCE='' ;;
        shadowsocks/shadowsocks-rust) ABOX_RESOLVED_SHADOWSOCKS_VERSION=''; ABOX_RESOLVED_SHADOWSOCKS_SOURCE='' ;;
        *) return 1 ;;
    esac
}

core_update_policy() {
    # Returns the update policy for a core repo: 'pinned' or 'auto-stable'.
    # All three cores default to auto-stable (latest stable);
    # the ML-KEM compat risk is handled by the version threshold, not by
    # pinning. Explicit ABOX_*_VERSION overrides always win.
    case "${1:-}" in
        XTLS/Xray-core) printf '%s\n' "${ABOX_XRAY_UPDATE_POLICY:-auto-stable}" ;;
        SagerNet/sing-box) printf '%s\n' "${ABOX_SINGBOX_UPDATE_POLICY:-auto-stable}" ;;
        HyNetworks/hysteria) printf '%s\n' "${ABOX_HYSTERIA_UPDATE_POLICY:-auto-stable}" ;;
        shadowsocks/shadowsocks-rust) printf '%s\n' "${ABOX_SHADOWSOCKS_UPDATE_POLICY:-auto-stable}" ;;
        *) return 1 ;;
    esac
}

resolve_core_release_target() {
    local repo="${1:-}" override='' latest='' target='' source='' resolved='' resolved_source='' default_ref='' latest_rc=0 _policy=''
    case "$repo" in
        XTLS/Xray-core) override="${ABOX_XRAY_VERSION:-}"; default_ref="$ABOX_XRAY_DEFAULT_VERSION" ;;
        SagerNet/sing-box) override="${ABOX_SINGBOX_VERSION:-}"; default_ref="$ABOX_SINGBOX_DEFAULT_VERSION" ;;
        HyNetworks/hysteria) override="${ABOX_HYSTERIA_APP_VERSION:-}"; default_ref="$ABOX_HYSTERIA_DEFAULT_VERSION" ;;
        shadowsocks/shadowsocks-rust) override="${ABOX_SHADOWSOCKS_VERSION:-}"; default_ref="$ABOX_SHADOWSOCKS_DEFAULT_VERSION" ;;
        *) return 1 ;;
    esac
    if [[ -n "$override" ]]; then
        core_release_ref_valid "$repo" "$override" || { msg "${RED}[!] $(tprintf rc_bad_override "$repo" "$override")${NC}" >&2; return 1; }
        target="$override"; source='explicit'
    else
        resolved=$(core_resolved_version "$repo" 2>/dev/null || true)
        resolved_source=$(core_resolved_source "$repo" 2>/dev/null || true)
        _policy=$(core_update_policy "$repo" 2>/dev/null || true)
        if core_release_ref_valid "$repo" "$resolved" && [[ "$resolved_source" == 'upstream' || "$resolved_source" == 'mirror' || "$resolved_source" == 'mirror-latest' || "$resolved_source" == 'mirror-exact' || "$resolved_source" == 'pinned' ]]; then
            target="$resolved"; source="$resolved_source"
        elif [[ "${ABOX_TRY_LATEST_CORE_STABLE:-0}" == '1' ]] || [[ "$_policy" == 'auto-stable' ]]; then
            if latest=$(core_latest_stable_release_ref "$repo" 2>/dev/null); then
                latest_rc=0
            else
                latest_rc=$?
            fi
            if (( latest_rc == 0 )) && core_release_ref_valid "$repo" "$latest" && [[ "$latest" != *-* ]]; then
                # No cooling period (2026-11-10 policy): the latest stable
                # release is adopted immediately; draft/prerelease are
                # already excluded by core_latest_stable_release_ref.
                # Binary verification, config check and health gate still apply.
                target="$latest"; source='upstream'
            else
                # C2 (D2): distinguish why there is no upstream candidate
                # before entering the mirror branch. Return codes from
                # core_latest_stable_release_ref: 2 = API request failed,
                # 3 = no qualified stable candidate, 4 = invalid response.
                # A 0 return with an invalid tag is an internal
                # inconsistency, not an API failure.
                case "$latest_rc" in
                    2) msg "${YELLOW}[!] $(tprintf rc_upstream_unavailable "$repo")${NC}" >&2 ;;
                    3) msg "${YELLOW}[!] $(tprintf rc_no_stable_candidate "$repo")${NC}" >&2 ;;
                    4) msg "${YELLOW}[!] $(tprintf rc_upstream_bad_response "$repo")${NC}" >&2 ;;
                    *) msg "${RED}[!] $(tprintf fg_resolve "$repo")${NC}" >&2; return 1 ;;
                esac
                # No usable upstream candidate: try mirror-latest.
                latest=$(core_latest_mirror_release_ref "$repo" || true)
                # S1 F2: mirror metadata may not carry this core yet
                # (ss-rust assets added after the other cores), so
                # core_latest_mirror_release_ref fails on the missing
                # CORE-VERSIONS line even though the pinned mirror
                # asset is present and SHA/signature/version-verified
                # by fetch_abox_mirror_asset. Fall back to the pinned
                # mirror version instead of hard-failing the deploy
                # (GitHub API rate limit + binary already installed).
                if ! core_release_ref_valid "$repo" "$latest"; then
                    latest=$(core_release_mirror_version "$repo" 2>/dev/null || true)
                fi
                if core_release_ref_valid "$repo" "$latest" && [[ "$latest" != *-* ]]; then
                    # No local cooling check (2026-11-10 policy): the current
                    # verified mirror version is adopted immediately.
                    target="$latest"; source='mirror-latest'
                    msg "${YELLOW}[!] $(tprintf rc_mirror_fallback "$repo" "$target")${NC}" >&2
                else msg "${RED}[!] $(tr_msg resolve_core_release_target_metadata_unavailable)${NC}" >&2; return 1; fi
            fi
        elif [[ "$_policy" == 'pinned' ]]; then
            core_release_ref_valid "$repo" "$default_ref" || return 1; target="$default_ref"; source='pinned'
        else
            msg "${RED}[!] $(tprintf rc_unknown_policy "$_policy" "$repo")${NC}" >&2
            return 1
        fi
    fi
    core_set_resolved_target "$repo" "$target" "$source"
}


effective_xray_version() {
    # Explicit operator override (ABOX_XRAY_VERSION) always wins first;
    # otherwise prefer the actual installed binary version over intent-based values.
    # ABOX_XRAY_VERSION_PROBE_SKIP=1 disables the binary probe (self-test).
    local actual _probe_rc=0
    if [[ -n "${ABOX_XRAY_VERSION:-}" ]]; then
        printf '%s\n' "$ABOX_XRAY_VERSION"
        return 0
    fi
    if [[ "${ABOX_XRAY_VERSION_PROBE_SKIP:-0}" != '1' && -x /usr/local/bin/xray ]]; then
        actual=$(/usr/local/bin/xray version 2>/dev/null) || _probe_rc=$?
        if (( _probe_rc == 0 )); then
            actual=$(core_version_from_output "$actual" 2>/dev/null || true)
        else
            actual=''
        fi
        if [[ -n "$actual" ]]; then
            # Normalize to v-prefixed tag for downstream comparisons.
            [[ "$actual" == v* ]] || actual="v$actual"
            printf '%s\n' "$actual"
            return 0
        fi
    fi
    if [[ -n "${ABOX_RESOLVED_XRAY_VERSION:-}" ]]; then
        printf '%s\n' "$ABOX_RESOLVED_XRAY_VERSION"
    else
        printf '%s\n' "$ABOX_XRAY_DEFAULT_VERSION"
    fi
}

xray_reality_requires_mlkem() {
    local threshold="${ABOX_XRAY_REALITY_MLKEM_MIN_VERSION#v}" min_major min_minor min_patch
    IFS=. read -r min_major min_minor min_patch <<< "$threshold"
    [[ "$min_major" =~ ^[0-9]+$ && "$min_minor" =~ ^[0-9]+$ && "$min_patch" =~ ^[0-9]+$ ]] || return 2
    xray_version_at_least "$(effective_xray_version)" "$min_major" "$min_minor" "$min_patch"
}

clash_reality_mlkem_enabled() {
    [[ "${CORE:-}" == 'xray' ]] || return 1
    xray_reality_requires_mlkem
}

# N1: print "R X" Reality/XHTTP presence flags for an Xray config file.
# Fail-open silent: missing/unreadable/malformed config (or no jq) prints
# "0 0" and returns 0 -- this is an optional notice, never a deploy failure.
xray_config_reality_flags() {
    local cfg="${1:-$XRAY_SLOT_CFG}" _r='0' _x='0'
    if [[ -n "$cfg" && -r "$cfg" ]] && command -v jq >/dev/null 2>&1; then
        if jsonc_strip_comments "$cfg" 2>/dev/null | jq -e 'any(.inbounds[]?; (.protocol == "vless" or .protocol == "trojan") and .streamSettings.security == "reality")' >/dev/null 2>&1; then _r='1'; fi
        if jsonc_strip_comments "$cfg" 2>/dev/null | jq -e 'any(.inbounds[]?; .protocol == "vless" and .streamSettings.security == "reality" and .streamSettings.network == "xhttp")' >/dev/null 2>&1; then _x='1'; fi
    fi
    printf '%s %s\n' "$_r" "$_x"
}

# N1: deploy-time REALITY compatibility notice (tr_msg, RED+BOLD).
# $1: XHTTP flag (1 = this install includes an XHTTP+Reality leg).
# $2: trojan flag (1 = trojan path: print the trojan-variant mihomo line
# instead of the standard one, which refers to YAML that does not exist
# on the trojan path). Prints nothing and returns 0 when the installed
# Xray version does not require ML-KEM (or the version is unparsable).
show_reality_mlkem_notice() {
    local _xhttp="${1:-0}" _trojan="${2:-0}"
    xray_reality_requires_mlkem || return 0
    msg "${RED}${BOLD}$(tr_msg reality_mlkem_notice_title)${NC}"
    msg "${RED}${BOLD}$(tr_msg reality_mlkem_notice_cannot)${NC}"
    if [[ "$_trojan" == '1' ]]; then
        msg "${RED}${BOLD}$(tr_msg reality_mlkem_notice_mihomo_trojan)${NC}"
    else
        msg "${RED}${BOLD}$(tr_msg reality_mlkem_notice_mihomo)${NC}"
    fi
    msg "${RED}${BOLD}$(tr_msg reality_mlkem_notice_ok)${NC}"
    if [[ "$_xhttp" == '1' ]]; then
        msg "${RED}${BOLD}$(tr_msg reality_mlkem_notice_xhttp)${NC}"
    fi
    msg "${RED}${BOLD}$(tr_msg reality_mlkem_notice_unverified)${NC}"
}

singbox_asset_json_from_release() {
    local release_json="${1:-}" preferred asset_json
    preferred="$(singbox_asset_regex)"
    # Fail closed on libc selection. A generic linux-ARCH asset is not accepted
    # because it can silently select the wrong libc family and fail after install.
    asset_json=$(jq -c --arg re "$preferred" 'first(.assets[]? | select(.name | test($re)) | {name:.name,url:.browser_download_url,digest:(.digest // "")}) // empty' <<< "$release_json")
    [[ -n "$asset_json" && "$asset_json" != 'null' ]] || return 1
    printf '%s\n' "$asset_json"
}

core_fetch_upstream_release_asset() {
    local repo="${1:-}" output_file="${2:-}" dest_file="${3:-}" release_ref="${4:-}" asset_re="${5:-}" source="${6:-upstream}"
    local api_url release_json asset_array count asset_json asset_name download_url digest mirror tmp_file require_stable=1 _core_ver_rc _up_max_time=180 _up_retry=2
    api_url="https://api.github.com/repos/${repo}/releases/tags/${release_ref//\//%2F}"
    release_json=$(github_api_get "$api_url" 2>/dev/null) || { msg "${YELLOW}[!] $(tprintf core_fetch_upstream_release_asset_api_unavailable "${repo}" "${release_ref}")${NC}" >&2; return 1; }
    [[ "$source" == 'explicit' || "$source" == 'pinned' ]] && require_stable=0
    if ! jq -e --arg tag "$release_ref" --argjson stable "$require_stable" '
        type == "object" and .tag_name == $tag and .draft == false
        and (if $stable == 1 then .prerelease == false else true end)
    ' <<< "$release_json" >/dev/null 2>&1; then
        msg "${YELLOW}[!] $(tprintf core_fetch_upstream_release_asset_metadata_mismatch "${repo}" "${release_ref}")${NC}" >&2; return 1
    fi
    if [[ "$repo:$output_file" == 'SagerNet/sing-box:singbox_core.tar.gz' ]]; then asset_re="$(singbox_asset_regex)"; fi
    asset_array=$(jq -c --arg re "$asset_re" '[.assets[]? | select(((.name // "") | type) == "string") | select((.name // "") | test($re)) | {name:.name,url:(.browser_download_url // ""),digest:(.digest // "")}]' <<< "$release_json" 2>/dev/null) || return 1
    count=$(jq -r 'length' <<< "$asset_array" 2>/dev/null) || return 1
    [[ "$count" == '1' ]] || { msg "${YELLOW}[!] $(tprintf core_fetch_upstream_release_asset_asset_match_count "${count:-0}" "${repo}" "${release_ref}")${NC}" >&2; return 1; }
    asset_json=$(jq -c '.[0]' <<< "$asset_array") || return 1
    asset_name=$(jq -r '.name // ""' <<< "$asset_json"); download_url=$(jq -r '.url // ""' <<< "$asset_json"); digest=$(jq -r '.digest // ""' <<< "$asset_json")
    [[ -n "$asset_name" ]] || return 1
    valid_github_download_url "$repo" "$download_url" "$release_ref" "$asset_name" || { msg "${YELLOW}[!] $(tr_msg core_fetch_upstream_release_asset_url_mismatch)${NC}" >&2; return 1; }
    [[ "$digest" == sha256:* && "${digest#sha256:}" =~ ^[A-Fa-f0-9]{64}$ ]] || { msg "${YELLOW}[!] $(tr_msg core_fetch_upstream_release_asset_digest_missing)${NC}" >&2; return 1; }
    # R10C7-01: refuse a directory target before any download; mv would
    # otherwise move the verified asset INTO the directory, report success,
    # and update resolved state while the requested path holds no file.
    if [[ -e "$dest_file" && -d "$dest_file" ]]; then msg "${YELLOW}[!] $(tprintf core_fetch_upstream_release_asset_dest_is_dir "${dest_file}")${NC}" >&2; return 1; fi
    for mirror in '' 'https://ghp.ci/' 'https://gh-proxy.com/'; do
        # B-C2: total fetch budget -- one spent budget ends the mirror
        # course; with a budget armed, curl gets no per-call retries so
        # a single attempt can never overrun the remaining budget.
        _up_max_time=180
        _up_retry=2
        if [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]]; then
            abox_fetch_deadline_check "core_fetch_upstream_release_asset $repo $release_ref" || return 1
            _up_max_time=$(abox_fetch_curl_max_time 180) || return 1
            abox_fetch_deadline_remaining >/dev/null 2>&1 && _up_retry=0
        fi
        tmp_file=$(mktemp "${dest_file}.download.XXXXXX") || return 1
        if abox_run_wait "$(tprintf core_fetch_upstream_release_asset_downloading "${asset_name}")" curl -fLsS --proto =https --proto-redir =https --retry "$_up_retry" --retry-delay 2 --connect-timeout 10 -m "$_up_max_time" "${mirror}${download_url}" -o "$tmp_file"; then
            # S31 (GPT-11): digest first -- the digest is already in hand
            # from release metadata, so the cheap SHA-256 check must reject
            # a bad archive before the expensive full-archive parse runs.
            if ! verify_github_asset_digest "$tmp_file" "$digest"; then rm -f -- "$tmp_file"; msg "${YELLOW}[!] $(tr_msg core_fetch_upstream_release_asset_digest_mismatch)${NC}" >&2; continue; fi
            if ! validate_downloaded_asset "$output_file" "$tmp_file"; then rm -f -- "$tmp_file"; msg "${YELLOW}[!] $(tr_msg core_fetch_upstream_release_asset_archive_invalid)${NC}" >&2; continue; fi
            validate_core_asset_binary_version "$output_file" "$tmp_file" "$release_ref"; _core_ver_rc=$?
            if (( _core_ver_rc == 2 )); then rm -f -- "$tmp_file"; msg "${YELLOW}[!] $(tr_msg core_fetch_upstream_release_asset_binary_not_executable)${NC}" >&2; continue; fi
            if (( _core_ver_rc != 0 )); then rm -f -- "$tmp_file"; msg "${YELLOW}[!] $(tr_msg core_fetch_upstream_release_asset_binary_version_mismatch)${NC}" >&2; continue; fi
            # R9 (F06-5): recheck for a clear diagnostic; -T prevents
            # moving INTO a directory even if the target changes after
            # this check (mirrors the fetch_abox_mirror_asset commit).
            if [[ -d "$dest_file" ]]; then
                rm -f -- "$tmp_file"
                msg "${YELLOW}[!] $(tprintf core_fetch_upstream_release_asset_dest_is_dir "${dest_file}")${NC}" >&2
                return 1
            fi
            mv -fT -- "$tmp_file" "$dest_file" || { rm -f -- "$tmp_file"; return 1; }

            # Best-effort post-commit check before updating resolved state.
            # This does not prevent a later concurrent replacement.
            if [[ ! -f "$dest_file" ]]; then
                msg "${YELLOW}[!] $(tprintf core_fetch_upstream_release_asset_committed_not_file "${dest_file}")${NC}" >&2
                return 1
            fi
            ABOX_LAST_CORE_RELEASE_REF="$release_ref"; ABOX_LAST_CORE_SOURCE="$source"
            core_set_resolved_target "$repo" "$release_ref" "$source" || return 1
            msg "${GREEN}$(tprintf core_fetch_upstream_release_asset_candidate_verified "${repo}" "${release_ref}")${NC}"
            return 0
        fi
        rm -f -- "$tmp_file"
    done
    msg "${YELLOW}[!] $(tr_msg core_fetch_upstream_release_asset_all_channels_fail)${NC}" >&2
    return 1
}

fetch_github_release() {
    local repo="${1:-}" output_file="${2:-}" dest_file="${3:-}" asset_re='' target_ref='' target_source='' mirror_ref='' _pin_ref=''
    case "$repo:$output_file" in XTLS/Xray-core:xray_core.zip) asset_re="^Xray-linux-${XRAY_ARCH}[.]zip$" ;; SagerNet/sing-box:singbox_core.tar.gz) asset_re="$(singbox_asset_regex)" ;; HyNetworks/hysteria:hysteria_core) asset_re="^hysteria-linux-${HY2_ARCH}$" ;; shadowsocks/shadowsocks-rust:ss_core.tar.xz) asset_re="$(shadowsocks_asset_regex)" ;; *) die "$(tprintf fg_no_rule "$repo" "$output_file")" ;; esac
    resolve_core_release_target "$repo" || die "$(tprintf fg_resolve "$repo")"
    target_ref=$(core_resolved_version "$repo") || die "$(tprintf fg_read_ver "$repo")"
    target_source=$(core_resolved_source "$repo") || die "$(tprintf fg_read_src "$repo")"
    core_release_ref_valid "$repo" "$target_ref" || die "$(tprintf fg_bad_ref "$repo" "$target_ref")"
    [[ -n "$dest_file" ]] || { local tmp_dir; tmp_dir=$(mktemp -d /tmp/A-Box-asset.XXXXXX) || die "$(tr_msg fg_tmpdir)"; dest_file="$tmp_dir/$output_file"; }
    mkdir -p "$(dirname "$dest_file")" || die "$(tr_msg fg_outdir)"
    if [[ "$repo:$output_file" == 'XTLS/Xray-core:xray_core.zip' ]]; then
        if ABOX_XRAY_VERSION="$target_ref" xray_reality_requires_mlkem; then msg "${YELLOW}[!] $(tprintf fg_mlkem "$target_ref")${NC}"; else local mlkem_rc=$?; (( mlkem_rc == 1 )) || die "$(tr_msg fg_unparsable)"; fi
    fi
    msg "${YELLOW}$(tprintf fetch_github_release_candidate "${repo}" "${target_ref}" "${target_source}")${NC}"
    probe_core_sources_banner "$repo" "$target_ref"

    if [[ "$target_source" == 'mirror-exact' ]]; then
        if fetch_abox_mirror_asset "$repo" "$output_file" "$dest_file" "$target_ref" 1; then return 0; fi
        mirror_ref=$(core_release_mirror_version "$repo") || die "$(tprintf fg_no_pin "$repo")"
        if [[ "$target_ref" == "$mirror_ref" ]] && fetch_abox_mirror_asset "$repo" "$output_file" "$dest_file" "$target_ref" 0; then return 0; fi
        die "$(tprintf fg_exact_unavail "$target_ref")"
    fi

    if [[ "$target_source" == 'upstream' || "$target_source" == 'explicit' || "$target_source" == 'pinned' ]]; then
        if core_fetch_upstream_release_asset "$repo" "$output_file" "$dest_file" "$target_ref" "$asset_re" "$target_source"; then return 0; fi
        # F-02 fix: for auto-stable (source=upstream), try the same-tag versioned
        # mirror after upstream failure; if unavailable, try the current verified
        # mirror version (source=mirror). There is no fixed-pin fallback.
        if [[ "$target_source" == 'upstream' ]]; then
            if fetch_abox_mirror_asset "$repo" "$output_file" "$dest_file" "$target_ref" 1; then
                core_set_resolved_target "$repo" "$target_ref" mirror-exact || die "$(tr_msg fg_record_exact)"
                ABOX_LAST_CORE_RELEASE_REF="$target_ref"; ABOX_LAST_CORE_SOURCE='mirror-exact'
                msg "${GREEN}$(tprintf fetch_github_release_mirror_versioned_restored "${target_ref}")${NC}"
                return 0
            fi
            # R9 (F06-4): same-tag fixed-name retry for Xray/Hysteria only.
            # The versioned attempt above (prefer_versioned=1) and the
            # fixed-name asset are different download targets; when the
            # mirror pin equals the target, the fixed name is a valid
            # same-version recovery. sing-box has no fixed-name leaf
            # (core_mirror_asset_leaf always returns the versioned leaf),
            # so it is excluded. A failed pin read skips this optional
            # retry and falls through to C2; it never dies here.
            if [[ "$repo:$output_file" == 'XTLS/Xray-core:xray_core.zip' ||
                  "$repo:$output_file" == 'HyNetworks/hysteria:hysteria_core' ]] &&
                _pin_ref=$(core_release_mirror_version "$repo") &&
                [[ "$target_ref" == "$_pin_ref" ]] &&
                fetch_abox_mirror_asset "$repo" "$output_file" "$dest_file" "$target_ref" 0; then
                core_set_resolved_target "$repo" "$target_ref" mirror-exact || die "$(tr_msg fg_record_exact)"
                ABOX_LAST_CORE_RELEASE_REF="$target_ref"; ABOX_LAST_CORE_SOURCE='mirror-exact'
                msg "${GREEN}$(tprintf fetch_github_release_mirror_pinned_restored "${target_ref}")${NC}"
                return 0
            fi
            msg "${YELLOW}[!] $(tr_msg fetch_github_release_mirror_unavailable)${NC}" >&2
        fi
        if [[ "$target_source" == 'explicit' || "$target_source" == 'pinned' ]]; then
            if fetch_abox_mirror_asset "$repo" "$output_file" "$dest_file" "$target_ref" 1; then
                core_set_resolved_target "$repo" "$target_ref" mirror-exact || die "$(tr_msg fg_record_exact)"
                ABOX_LAST_CORE_RELEASE_REF="$target_ref"; ABOX_LAST_CORE_SOURCE='mirror-exact'
                msg "${GREEN}$(tr_msg fetch_github_release_explicit_mirror_restored)${NC}"
                return 0
            fi
            mirror_ref=$(core_release_mirror_version "$repo") || die "$(tprintf fg_no_pin "$repo")"
            if [[ "$target_ref" == "$mirror_ref" ]] && fetch_abox_mirror_asset "$repo" "$output_file" "$dest_file" "$target_ref" 0; then
                core_set_resolved_target "$repo" "$target_ref" mirror-exact || die "$(tr_msg fg_record_exact)"
                ABOX_LAST_CORE_RELEASE_REF="$target_ref"; ABOX_LAST_CORE_SOURCE='mirror-exact'
                msg "${GREEN}$(tr_msg fetch_github_release_explicit_pinned_restored)${NC}"
                return 0
            fi
            die "$(tprintf fg_explicit_unavail "$target_ref")"
        fi
    fi

    # S55 (argon P3-3a): the (upstream && TRY_LATEST) clause duplicated
    # the mirror-exact fallback above with identical arguments (and
    # mislabeled a second-attempt success as mirror-latest); upstream
    # is already covered there, so this block is mirror-latest only.
    if [[ "$target_source" == 'mirror-latest' || "$target_source" == 'mirror' ]]; then
        if fetch_abox_mirror_asset "$repo" "$output_file" "$dest_file" "$target_ref" 1; then
            core_set_resolved_target "$repo" "$target_ref" "$target_source" || die "$(tr_msg fg_record_latest)"
            ABOX_LAST_CORE_RELEASE_REF="$target_ref"; ABOX_LAST_CORE_SOURCE="$target_source"
            msg "${GREEN}$(tprintf fetch_github_release_latest_mirror_verified "${target_ref}")${NC}"
            return 0
        fi
        # R9 (F06-4): same-tag fixed-name retry for Xray/Hysteria only (see
        # the upstream branch above for the rationale). Bookkeeping copies
        # this branch's versioned-success block: source stays $target_source.
        if [[ "$repo:$output_file" == 'XTLS/Xray-core:xray_core.zip' ||
              "$repo:$output_file" == 'HyNetworks/hysteria:hysteria_core' ]] &&
            _pin_ref=$(core_release_mirror_version "$repo") &&
            [[ "$target_ref" == "$_pin_ref" ]] &&
            fetch_abox_mirror_asset "$repo" "$output_file" "$dest_file" "$target_ref" 0; then
            core_set_resolved_target "$repo" "$target_ref" "$target_source" || die "$(tr_msg fg_record_latest)"
            ABOX_LAST_CORE_RELEASE_REF="$target_ref"; ABOX_LAST_CORE_SOURCE="$target_source"
            msg "${GREEN}$(tprintf fetch_github_release_latest_pinned_verified "${target_ref}")${NC}"
            return 0
        fi
        msg "${YELLOW}[!] $(tr_msg fetch_github_release_latest_mirror_unavailable)${NC}" >&2
    fi

    # C2 (latest-first): no fixed-pin fallback HERE. Auto-stable sources may
    # fall back to the current verified mirror version (source 'mirror');
    # explicit/pinned/mirror-exact sources must fail instead of silently
    # switching to a different version. A mirror candidate equal to the
    # failed target was already tried as the same-tag mirror above, as was
    # the fixed-name asset where it applies (R9 F06-4).
    if [[ "$target_source" == 'upstream' || "$target_source" == 'mirror-latest' ]]; then
        mirror_ref=$(core_latest_mirror_release_ref "$repo" || true)
        # S1 F2: same missing-CORE-VERSIONS-line fallback as resolve:
        # the pinned mirror version is a verified candidate.
        if ! core_release_ref_valid "$repo" "$mirror_ref"; then
            mirror_ref=$(core_release_mirror_version "$repo" 2>/dev/null || true)
        fi
        if core_release_ref_valid "$repo" "$mirror_ref" && [[ "$mirror_ref" != *-* ]] && [[ "$mirror_ref" != "$target_ref" ]] && fetch_abox_mirror_asset "$repo" "$output_file" "$dest_file" "$mirror_ref"; then
            core_set_resolved_target "$repo" "$mirror_ref" mirror || die "$(tr_msg fg_record_pin)"
            ABOX_LAST_CORE_RELEASE_REF="$mirror_ref"; ABOX_LAST_CORE_SOURCE='mirror'
            msg "${GREEN}$(tprintf fetch_github_release_current_mirror_verified "${mirror_ref}")${NC}"
            return 0
        fi
    fi
    die "$(tr_msg fg_none_valid)"
}

# Geo upstream leg (extracted from fetch_geo_data, die -> return 1).
# Downloads $3 (tmp file) from the GitHub Release named by $2 for asset $1,
# verifying the official API digest. Prints the failure reason to stderr
# and returns 1 on any failure; the caller decides whether to fall back.
# Never dies: a failure here must not abort the install before the mirror
# leg has been tried. GEO-F3: $3 is left in place on failure -- the
# caller owns it (mktemp, 0600); deleting it here would make the mirror
# leg's curl -o recreate it under the ambient umask.
fetch_geo_upstream_data() {
    local file_name="${1:-}" official_url="${2:-}" tmp_out="${3:-}"
    local repo asset release_json asset_json asset_name download_url digest release_ref _geo_max_time=90
    [[ -n "$file_name" && -n "$official_url" && -n "$tmp_out" ]] || return 1
    [[ "$official_url" =~ ^https://github.com/([^/]+/[^/]+)/releases/latest/download/([^/?#]+)$ ]] || return 1
    repo="${BASH_REMATCH[1]}"
    asset="${BASH_REMATCH[2]}"
    if [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]]; then
        abox_fetch_deadline_check "fetch_geo_data ${file_name} (release metadata)" || return 1
    fi
    release_json=$(github_api_get "https://api.github.com/repos/${repo}/releases/latest" 2>/dev/null) || release_json=''
    [[ -n "$release_json" ]] || { printf '%s\n' "$(tprintf gd_api "$repo")" >&2; return 1; }
    asset_json=$(jq -c --arg name "$asset" 'first(.assets[]? | select(.name == $name) | {name:.name,url:.browser_download_url,digest:(.digest // "")}) // empty' <<< "$release_json")
    [[ -n "$asset_json" && "$asset_json" != 'null' ]] || { printf '%s\n' "$(tprintf gd_asset_missing "$asset")" >&2; return 1; }
    asset_name=$(jq -r '.name // ""' <<< "$asset_json")
    release_ref=$(jq -r '.tag_name // ""' <<< "$release_json")
    download_url=$(jq -r '.url' <<< "$asset_json")
    digest=$(jq -r '.digest // ""' <<< "$asset_json")
    [[ -n "$asset_name" && -n "$release_ref" ]] || { printf '%s\n' "$(tr_msg gd_meta_missing)" >&2; return 1; }
    valid_github_download_url "$repo" "$download_url" "$release_ref" "$asset_name" || { printf '%s\n' "$(tr_msg gd_url_mismatch)" >&2; return 1; }
    _geo_max_time=90
    if [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]]; then
        abox_fetch_deadline_check "fetch_geo_data ${file_name} (download)" || return 1
        _geo_max_time=$(abox_fetch_curl_max_time 90) || return 1
    fi
    abox_run_wait "$(tprintf gd_dl_label "$file_name")" curl -fLs --proto =https --proto-redir =https --connect-timeout 10 -m "$_geo_max_time" "$download_url" -o "$tmp_out" || { printf '%s\n' "$(tprintf gd_download "$file_name")" >&2; return 1; }
    if ! verify_github_asset_digest "$tmp_out" "$digest"; then
        printf '%s\n' "$(tprintf gd_digest "$file_name")" >&2
        return 1
    fi
}

# Geo mirror fallback (test-tools-mirror trust model, same verification
# strength as the upstream leg, never weaker):
#   1. Fetch SHA256SUMS + SHA256SUMS.sig from the A-Box geo-mirror Release
#      (https only; ABOX_GEO_MIRROR_BASE override must also be https).
#   2. Verify the detached Ed25519 signature DIRECTLY with
#      verify_ed25519_detached (the run_mirrored_test_script P3-02 pattern),
#      NOT the degradable abox_verify_sig_gate: a missing or invalid
#      signature rejects the mirror even when ABOX_SIGNING_ENFORCE=0.
#   3. Fetch geo-manifest.txt, SHA-256-check it against the signed
#      SHA256SUMS, and enforce the freshness gate (F-1): the signed
#      retrieved_at_utc must be a real instant at/after the signing
#      floor, not future-dated beyond clock skew, and no older than
#      ABOX_GEO_MIRROR_MAX_AGE_DAYS (default 30). A stale or unverifiable
#      manifest rejects the mirror -- ancient routing data is never
#      served silently just because its signature still verifies.
#   4. Download the asset and SHA-256-check it against the signed sums.
# Any failure returns 1 (mirror file refused, never executed/installed);
# the caller keeps the old geo file and dies only after both legs fail.
# Propagation window: after CI clobbers the fixed-name assets, the
# Release CDN can serve a mixed generation (new SHA256SUMS with the
# old manifest/asset/signature) for over a minute (measured
# 2026-12-04: still inconsistent after ~55s). fetch_geo_mirror_data
# therefore retries the whole verified fetch up to 3 times with
# 5/15/30s backoff (max +50s sleep per file, deadline-budget aware),
# and between fixed-name attempts tries the generation-suffixed
# assets (geoip.<tag>.dat etc., immutable names with no propagation
# ambiguity) for the tag hinted by the fixed-name manifest. The hint
# is UNVERIFIED and only selects which generation to fetch; the
# generation bundle must pass the identical signature, hash,
# freshness and rollback gates, so a forged hint can at worst select
# an older signed generation that those gates then judge. Retries
# never weaken verification: a deterministically bad signature,
# stale manifest or rolled-back generation is refused after the
# retries are exhausted, exactly as a single attempt refused it.
# $1=file_name (geoip.dat|geosite.dat only), $2=tmp file to fill.
# On success ABOX_GEO_MIRROR_UPSTREAM_TAG / _RETRIEVED_AT carry the
# signed provenance for the caller's recovery message.

# F-1 freshness/provenance gate for the signed geo-manifest.txt.
# $1=manifest file, $2=verified SHA256SUMS file. Returns 0 iff the
# manifest is well-formed, its per-asset hashes agree with the signed
# sums, and the data is fresh; 2 iff well-formed but stale; 3 iff the
# upstream generation rolls back below the highest generation this
# host has already accepted; 1 on any malformation. Sets the
# provenance globals on 0, 2 and 3.
# Freshness is judged on the DATA, not the download: when the signed
# manifest carries upstream_published_at_utc (the upstream release
# instant), that age must also pass the gate, so daily CI re-signing
# of stopped/rolled-back upstream data cannot keep retrieved_at_utc
# forever fresh. Legacy manifests without the field fall back to the
# retrieved gate alone. Generation monotonicity: upstream tags are
# YYYYMMDDHHMM; a lower tag than the recorded accepted generation is
# refused, an equal tag (legitimate re-publish of unchanged data) and
# a higher tag are accepted and recorded.
geo_mirror_manifest_check() {
    local manifest="${1:-}" sums="${2:-}"
    local _line _key _val _repo='' _tag='' _retrieved='' _published='' _ip_sha='' _site_sha=''
    local _sums_ip='' _sums_site='' _max_days='' _age_rc=0 _state_file='' _state_tag=''
    [[ -n "$manifest" && -n "$sums" && -f "$manifest" && ! -L "$manifest" && -f "$sums" ]] || return 1
    # Manifest is a handful of key=value lines; anything large is wrong.
    local _msize
    _msize=$(wc -c < "$manifest" 2>/dev/null | tr -d ' ')
    [[ "$_msize" =~ ^[0-9]+$ ]] && (( _msize > 0 && _msize <= 65536 )) || return 1
    while IFS= read -r _line || [[ -n "$_line" ]]; do
        [[ -n "$_line" ]] || continue
        [[ "$_line" == *=* ]] || return 1
        _key="${_line%%=*}"; _val="${_line#*=}"
        case "$_key" in
            upstream_repo) [[ -z "$_repo" ]] || return 1; _repo="$_val" ;;
            upstream_tag) [[ -z "$_tag" ]] || return 1; _tag="$_val" ;;
            retrieved_at_utc) [[ -z "$_retrieved" ]] || return 1; _retrieved="$_val" ;;
            upstream_published_at_utc) [[ -z "$_published" ]] || return 1; _published="$_val" ;;
            geoip.dat.sha256) [[ -z "$_ip_sha" ]] || return 1; _ip_sha="$_val" ;;
            geosite.dat.sha256) [[ -z "$_site_sha" ]] || return 1; _site_sha="$_val" ;;
            *) ;; # forward-compatible: unknown keys are ignored, never trusted
        esac
    done < "$manifest"
    [[ "$_repo" == 'Loyalsoldier/v2ray-rules-dat' ]] || return 1
    [[ "$_tag" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || return 1
    [[ "$_retrieved" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] || return 1
    if [[ -n "$_published" ]]; then
        [[ "$_published" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] || return 1
        abox_signing_timestamp_ok "$_published" || return 1
    fi
    [[ "$_ip_sha" =~ ^[A-Fa-f0-9]{64}$ && "$_site_sha" =~ ^[A-Fa-f0-9]{64}$ ]] || return 1
    # Anti-replay floor shared with all F-05 signed metadata.
    abox_signing_timestamp_ok "$_retrieved" || return 1
    # Neon-A: exactly one signed record per asset. The first-match awk
    # below must never silently pick one of two disagreeing records
    # (the fetch-side duplicate check only covered the requested file).
    local _dup_name
    for _dup_name in geoip.dat geosite.dat geo-manifest.txt; do
        [[ "$(awk -v f="$_dup_name" '$2==f || $2==("*" f) {n++} END {print n+0}' "$sums")" == '1' ]] || return 1
    done
    _sums_ip=$(awk '$2=="geoip.dat" || $2=="*geoip.dat" {print $1; exit}' "$sums") || _sums_ip=''
    _sums_site=$(awk '$2=="geosite.dat" || $2=="*geosite.dat" {print $1; exit}' "$sums") || _sums_site=''
    [[ "${_ip_sha,,}" == "${_sums_ip,,}" && "${_site_sha,,}" == "${_sums_site,,}" ]] || return 1
    _max_days="${ABOX_GEO_MIRROR_MAX_AGE_DAYS:-${ABOX_GEO_MIRROR_MAX_AGE_DAYS_DEFAULT:-30}}"
    [[ "$_max_days" =~ ^[0-9]{1,4}$ ]] && (( 10#$_max_days <= 3650 )) || return 1
    ABOX_GEO_MIRROR_UPSTREAM_TAG="$_tag"
    ABOX_GEO_MIRROR_RETRIEVED_AT="$_retrieved"
    ABOX_GEO_MIRROR_MAX_AGE_DAYS_EFFECTIVE="$_max_days"
    # Generation monotonicity against the highest accepted tag.
    _state_file="${ABOX_GEO_MIRROR_STATE_FILE:-${ABOX_DIR:-}/A-Box-geo-mirror-state}"
    if [[ "$_tag" =~ ^[0-9]{12}$ && -f "$_state_file" && ! -L "$_state_file" ]]; then
        _state_tag=$(head -c 64 -- "$_state_file" 2>/dev/null | tr -d '[:space:]') || _state_tag=''
        if [[ "$_state_tag" =~ ^[0-9]{12}$ && "$_tag" < "$_state_tag" ]]; then
            return 3
        fi
    fi
    # Age arithmetic in python3 (contract dependency; GNU date -d is
    # absent on BusyBox/Alpine). rc 0 fresh, 2 stale, 1 malformed/future.
    # Both instants are gated: retrieved (mirror liveness) and, when
    # present, upstream published (data age).
    python3 -I - "$_retrieved" "$_published" "$_max_days" <<'PY_GEO_AGE' || _age_rc=$?
import datetime, sys
try:
    max_age = int(sys.argv[3]) * 86400
    stamps = [sys.argv[1]] + ([sys.argv[2]] if sys.argv[2] else [])
    now = datetime.datetime.now(datetime.timezone.utc)
    for raw in stamps:
        ts = datetime.datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        age = (now - ts).total_seconds()
        if age < -86400:
            sys.exit(1)
        if age > max_age:
            sys.exit(2)
except SystemExit:
    raise
except Exception:
    sys.exit(1)
sys.exit(0)
PY_GEO_AGE
    # Neon-A: do NOT record the generation here. This check runs
    # before the asset is downloaded and hash-verified; advancing the
    # accepted-generation state on a manifest alone poisons rollback
    # protection when the asset leg then fails (a later legitimate
    # older generation is refused as a rollback). The caller records
    # via geo_mirror_record_accepted_generation after verification.
    return "$_age_rc"
}

# Record a geo-mirror generation as accepted. Call ONLY after the
# asset bytes have been downloaded and SHA-256-verified against the
# signed sums. Best-effort: an unwritable state dir degrades rollback
# protection, never blocks a verified fresh mirror; a non-generation
# tag is refused (rc 1) and records nothing.
geo_mirror_record_accepted_generation() {
    local _tag="${1:-}" _state_file='' _state_dir='' _state_tmp=''
    [[ "$_tag" =~ ^[0-9]{12}$ ]] || return 1
    _state_file="${ABOX_GEO_MIRROR_STATE_FILE:-${ABOX_DIR:-}/A-Box-geo-mirror-state}"
    _state_dir=$(dirname -- "$_state_file")
    if [[ -d "$_state_dir" && ! -L "$_state_file" ]]; then
        _state_tmp=$(umask 077; mktemp "$_state_dir/.geo-mirror-state.XXXXXX" 2>/dev/null) || _state_tmp=''
        if [[ -n "$_state_tmp" ]]; then
            printf '%s\n' "$_tag" > "$_state_tmp" 2>/dev/null && chmod 600 "$_state_tmp" 2>/dev/null && mv -f -- "$_state_tmp" "$_state_file" 2>/dev/null || rm -f -- "$_state_tmp"
        fi
    fi
    return 0
}
fetch_geo_mirror_data_once() {
    local file_name="${1:-}" tmp_out="${2:-}" gen_tag="${3:-}"
    local base='' sum_dir='' sums='' sums_sig='' manifest='' expected='' expected_manifest='' actual='' _m_max_time=90 _m_retry=2 _manifest_rc=0
    local sums_name='SHA256SUMS' manifest_name='geo-manifest.txt' asset_name=''
    # Return 2 = non-retryable (bad arguments/config, spent fetch
    # budget): retrying cannot change the outcome. Return 1 =
    # retryable verification/download failure (propagation lag
    # and deterministic tampering look identical on one attempt;
    # the wrapper retries boundedly and still refuses at the end).
    ABOX_GEO_MIRROR_UPSTREAM_TAG=''; ABOX_GEO_MIRROR_RETRIEVED_AT=''; ABOX_GEO_MIRROR_MAX_AGE_DAYS_EFFECTIVE=''
    [[ -n "$file_name" && -n "$tmp_out" ]] || return 2
    case "$file_name" in geoip.dat|geosite.dat) ;; *) return 2 ;; esac
    asset_name="$file_name"
    if [[ -n "$gen_tag" ]]; then
        [[ "$gen_tag" =~ ^[0-9]{12}$ ]] || return 2
        sums_name="SHA256SUMS.$gen_tag"
        manifest_name="geo-manifest.$gen_tag.txt"
        asset_name="${file_name%.dat}.$gen_tag.dat"
    fi
    base="${ABOX_GEO_MIRROR_BASE:-${ABOX_GEO_MIRROR_BASE_DEFAULT:-}}"
    [[ -n "$base" ]] || return 2
    case "$base" in
        https://*) ;;
        *) printf '%s\n' "[fetch] $(tr_msg gd_mirror_base_plain)" >&2; return 2 ;;
    esac
    if [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]]; then
        abox_fetch_deadline_check "fetch_geo_mirror_data ${file_name} (SHA256SUMS)" || return 2
        _m_max_time=$(abox_fetch_curl_max_time 90) || return 2
        _m_retry=0
    fi
    sum_dir=$(mktemp -d /tmp/A-Box-geo-mirror.XXXXXX) || return 1
    sums="$sum_dir/SHA256SUMS"; sums_sig="$sum_dir/SHA256SUMS.sig"
    if ! curl -fLsS --proto =https --proto-redir =https --retry "$_m_retry" --retry-delay 2 --connect-timeout 10 -m "$_m_max_time" "${base%/}/${sums_name}" -o "$sums" 2>/dev/null; then
        rm -rf -- "$sum_dir"; return 1
    fi
    # GEO-F1: re-check the budget and recompute the per-call cap
    # before the .sig request: the manifest fetch above may have
    # consumed most of it, and reusing the pre-manifest value lets
    # this request overrun by up to one _m_max_time (<=90s). The
    # asset stage below already recomputes the same way.
    if [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]]; then
        abox_fetch_deadline_check "fetch_geo_mirror_data ${file_name} (SHA256SUMS.sig)" || { rm -rf -- "$sum_dir"; return 2; }
        _m_max_time=$(abox_fetch_curl_max_time 90) || { rm -rf -- "$sum_dir"; return 2; }
    fi
    curl -fLsS --proto =https --proto-redir =https --retry "$_m_retry" --retry-delay 2 --connect-timeout 10 -m "$_m_max_time" "${base%/}/${sums_name}.sig" -o "$sums_sig" 2>/dev/null || true
    if [[ -L "$sums" || ( -e "$sums_sig" && -L "$sums_sig" ) ]]; then rm -rf -- "$sum_dir"; return 1; fi
    if ! verify_ed25519_detached "$sums" "$sums_sig" >/dev/null 2>&1; then
        printf '%s\n' "[fetch] $(tprintf gd_mirror_sig_fail "$file_name")" >&2
        rm -rf -- "$sum_dir"; return 1
    fi
    expected=$(awk -v f="$file_name" '$2==f || $2==("*" f) {print $1; exit}' "$sums") || expected=''
    if [[ ! "$expected" =~ ^[A-Fa-f0-9]{64}$ ]]; then rm -rf -- "$sum_dir"; return 1; fi
    # F-1: exactly one signed record each for the asset and the manifest;
    # a duplicated record would let the first-match awk above and a
    # stricter consumer disagree about which hash was signed.
    local _dup_check
    for _dup_check in "$file_name" geo-manifest.txt; do
        if [[ "$(awk -v f="$_dup_check" '$2==f || $2==("*" f) {n++} END {print n+0}' "$sums")" != '1' ]]; then
            printf '%s\n' "[fetch] $(tprintf gd_mirror_manifest_fail "$file_name")" >&2
            rm -rf -- "$sum_dir"; return 1
        fi
    done
    expected_manifest=$(awk '$2=="geo-manifest.txt" || $2=="*geo-manifest.txt" {print $1; exit}' "$sums") || expected_manifest=''
    if [[ ! "$expected_manifest" =~ ^[A-Fa-f0-9]{64}$ ]]; then
        printf '%s\n' "[fetch] $(tprintf gd_mirror_manifest_fail "$file_name")" >&2
        rm -rf -- "$sum_dir"; return 1
    fi
    if [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]]; then
        abox_fetch_deadline_check "fetch_geo_mirror_data ${file_name} (geo-manifest.txt)" || { rm -rf -- "$sum_dir"; return 2; }
        _m_max_time=$(abox_fetch_curl_max_time 90) || { rm -rf -- "$sum_dir"; return 2; }
    fi
    manifest="$sum_dir/geo-manifest.txt"
    if ! curl -fLsS --proto =https --proto-redir =https --retry "$_m_retry" --retry-delay 2 --connect-timeout 10 -m "$_m_max_time" "${base%/}/${manifest_name}" -o "$manifest" 2>/dev/null; then
        printf '%s\n' "[fetch] $(tprintf gd_mirror_manifest_fail "$file_name")" >&2
        rm -rf -- "$sum_dir"; return 1
    fi
    if [[ -L "$manifest" ]]; then rm -rf -- "$sum_dir"; return 1; fi
    actual=$(sha256sum < "$manifest" 2>/dev/null | awk '{print $1}') || actual=''
    if [[ "${actual,,}" != "${expected_manifest,,}" ]]; then
        printf '%s\n' "[fetch] $(tprintf gd_mirror_manifest_fail "$file_name")" >&2
        rm -rf -- "$sum_dir"; return 1
    fi
    geo_mirror_manifest_check "$manifest" "$sums" || _manifest_rc=$?
    if (( _manifest_rc == 2 )); then
        printf '%s\n' "[fetch] $(tprintf gd_mirror_stale "${ABOX_GEO_MIRROR_RETRIEVED_AT:-unknown}" "${ABOX_GEO_MIRROR_MAX_AGE_DAYS_EFFECTIVE:-30}")" >&2
        rm -rf -- "$sum_dir"; return 1
    fi
    if (( _manifest_rc == 3 )); then
        printf '%s\n' "[fetch] $(tprintf gd_mirror_rollback "${ABOX_GEO_MIRROR_UPSTREAM_TAG:-unknown}")" >&2
        rm -rf -- "$sum_dir"; return 1
    fi
    if (( _manifest_rc != 0 )); then
        printf '%s\n' "[fetch] $(tprintf gd_mirror_manifest_fail "$file_name")" >&2
        rm -rf -- "$sum_dir"; return 1
    fi
    if [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]]; then
        abox_fetch_deadline_check "fetch_geo_mirror_data ${file_name} (asset)" || { rm -rf -- "$sum_dir"; return 2; }
        _m_max_time=$(abox_fetch_curl_max_time 90) || { rm -rf -- "$sum_dir"; return 2; }
    fi
    if ! abox_run_wait "$(tprintf gd_dl_label "$file_name")" curl -fLs --proto =https --proto-redir =https --retry "$_m_retry" --retry-delay 2 --connect-timeout 10 -m "$_m_max_time" "${base%/}/${asset_name}" -o "$tmp_out"; then
        rm -rf -- "$sum_dir"; return 1
    fi
    rm -rf -- "$sum_dir"
    actual=$(sha256sum < "$tmp_out" 2>/dev/null | awk '{print $1}') || actual=''
    if [[ "${actual,,}" != "${expected,,}" ]]; then
        printf '%s\n' "[fetch] $(tprintf gd_mirror_sha_mismatch "$file_name")" >&2
        return 1
    fi
    # Neon-A: asset verified -- now the generation counts as accepted.
    geo_mirror_record_accepted_generation "${ABOX_GEO_MIRROR_UPSTREAM_TAG:-}" || true
}

# Unverified generation hint: fetch the fixed-name manifest and print
# its upstream_tag iff it is a strict 12-digit generation. The result
# only selects generation-suffixed asset names; it is never trusted
# for content (the generation bundle is fully verified by
# fetch_geo_mirror_data_once). Any failure prints nothing, rc 1.
geo_mirror_generation_hint() {
    local base='' _dir='' _tag='' _m_max_time=90
    base="${ABOX_GEO_MIRROR_BASE:-${ABOX_GEO_MIRROR_BASE_DEFAULT:-}}"
    [[ -n "$base" ]] || return 1
    case "$base" in https://*) ;; *) return 1 ;; esac
    if [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]]; then
        abox_fetch_deadline_check "fetch_geo_mirror_data (generation hint)" || return 1
        _m_max_time=$(abox_fetch_curl_max_time 90) || return 1
    fi
    _dir=$(mktemp -d /tmp/A-Box-geo-mirror-hint.XXXXXX) || return 1
    if ! curl -fLsS --proto =https --proto-redir =https --connect-timeout 10 --max-filesize 65536 -m "$_m_max_time" "${base%/}/geo-manifest.txt" -o "$_dir/geo-manifest.txt" 2>/dev/null; then
        rm -rf -- "$_dir"; return 1
    fi
    if [[ -L "$_dir/geo-manifest.txt" ]]; then rm -rf -- "$_dir"; return 1; fi
    _tag=$(sed -n 's/^upstream_tag=//p' "$_dir/geo-manifest.txt" 2>/dev/null | head -n 1)
    rm -rf -- "$_dir"
    [[ "$_tag" =~ ^[0-9]{12}$ ]] || return 1
    printf '%s\n' "$_tag"
}

# Bounded-retry wrapper (propagation window, see header comment):
# initial attempt + up to 3 retries, 5/15/30s backoff (max +50s sleep
# per file; a second file normally succeeds at once once the first
# has waited out propagation). Each round tries the fixed names,
# then the generation-suffixed bundle hinted by the manifest. The
# fetch deadline budget can cut the backoff short (fail closed, never
# overrun). Non-retryable failures (rc 2 from the single attempt)
# return at once. Final refusal is rc 1, as before.
fetch_geo_mirror_data() {
    local file_name="${1:-}" tmp_out="${2:-}"
    local _attempt _delay _rc=1 _hint='' _remaining=''
    local -a _delays=(5 15 30)
    for _attempt in 1 2 3 4; do
        fetch_geo_mirror_data_once "$file_name" "$tmp_out" && return 0
        _rc=$?
        (( _rc == 2 )) && return 1
        _hint=$(geo_mirror_generation_hint) || _hint=''
        if [[ -n "$_hint" ]]; then
            fetch_geo_mirror_data_once "$file_name" "$tmp_out" "$_hint" && return 0
            _rc=$?
            (( _rc == 2 )) && return 1
        fi
        (( _attempt == 4 )) && break
        _delay="${_delays[$((_attempt - 1))]}"
        if [[ -n "${ABOX_FETCH_DEADLINE_EPOCH:-}" ]]; then
            _remaining=$(abox_fetch_deadline_remaining 2>/dev/null) || _remaining=''
            if [[ "$_remaining" =~ ^-?[0-9]+$ ]] && (( _remaining <= _delay )); then
                return 1
            fi
        fi
        printf '%s\n' "[fetch] $(tprintf gd_mirror_retry "$file_name" "$_delay" "$((_attempt + 1))" 4)" >&2
        sleep "$_delay"
    done
    return 1
}

# GEO-F4: payload gate shared by both legs. Returns 0 iff $1 is a
# regular file larger than 500000 bytes whose first 256 bytes are not
# an HTML error page. Never dies: the caller decides whether to try
# the other leg. A failed validation is a leg failure, not a local
# error -- only the atomic commit below still dies.
validate_geo_payload() {
    local _f="${1:-}" _size _head_out
    [[ -n "$_f" && -f "$_f" && ! -L "$_f" ]] || return 1
    _size=$(wc -c < "$_f" 2>/dev/null | tr -d ' ')
    [[ -n "$_size" && "$_size" -gt 500000 ]] || return 1
    # M3-B2 (P1-17): head's failure must fail closed. A pipeline
    # cannot tell "head failed" from "no HTML found" (grep returns 1
    # either way), so capture head's output and check its rc first.
    _head_out=$(head -c 256 "$_f" 2>/dev/null) || return 1
    if grep -Eiq '<(html|!doctype)' <<< "$_head_out"; then
        return 1
    fi
    return 0
}

fetch_geo_data() {
    local file_name official_url out tmp_out out_created=0 _geo_t0 _geo_now _geo_leg_ok=0
    file_name="${1:-}"
    official_url="${2:-}"
    out="${3:-}"
    [[ -n "$file_name" && -n "$official_url" ]] || die "$(tr_msg gd_params)"
    [[ "$file_name" =~ ^[A-Za-z0-9._-]+$ ]] || die "$(tprintf gd_bad_name "$file_name")"
    if [[ -z "$out" ]]; then
        out="$(umask 077; mktemp "/tmp/${file_name}.XXXXXX")" || die "$(tr_msg gd_out_tmp)"
        out_created=1
        rm -f -- "$out" || die "$(tr_msg gd_out_init)"
    fi
    [[ ! -L "$out" && ! -d "$out" ]] || die "$(tprintf gd_out_notfile "$out")"
    mkdir -p "$(dirname "$out")" || die "$(tr_msg gd_out_dir)"
    _geo_t0=$(date +%s 2>/dev/null || printf '0')
    msg "[fetch] geo ${file_name}: $(tprintf gd_started "$(now_iso)")"
    tmp_out=$(umask 077; mktemp "${out}.download.XXXXXX") || { (( out_created == 1 )) && rm -f -- "$out"; die "$(tr_msg gd_tmp)"; }

    if [[ "$official_url" =~ ^https://github.com/([^/]+/[^/]+)/releases/latest/download/([^/?#]+)$ ]]; then
        # Upstream first; on ANY upstream failure (API rate-limit included)
        # fall back to the A-Box signed mirror before giving up. A non-GitHub
        # URL still refuses outright below (URL contract unchanged).
        # GEO-F4: a leg only counts when its payload passes
        # validate_geo_payload (size + HTML gates). A digest-valid but
        # too-small/HTML upstream payload falls back to the mirror
        # instead of dying here; only both legs failing dies.
        if fetch_geo_upstream_data "$file_name" "$official_url" "$tmp_out"; then
            if validate_geo_payload "$tmp_out"; then
                _geo_leg_ok=1
            else
                msg "[fetch] geo ${file_name}: $(tr_msg gd_upstream_invalid)"
            fi
        fi
        if (( _geo_leg_ok == 0 )) && fetch_geo_mirror_data "$file_name" "$tmp_out"; then
            if validate_geo_payload "$tmp_out"; then
                _geo_leg_ok=1
                msg "[fetch] geo ${file_name}: $(tprintf gd_mirror_recovered "${ABOX_GEO_MIRROR_RELEASE:-geo-mirror} upstream ${ABOX_GEO_MIRROR_UPSTREAM_TAG:-unknown} retrieved ${ABOX_GEO_MIRROR_RETRIEVED_AT:-unknown}")"
            else
                msg "[fetch] geo ${file_name}: $(tr_msg gd_mirror_invalid)"
            fi
        fi
        if (( _geo_leg_ok == 0 )); then
            rm -f -- "$tmp_out"; (( out_created == 1 )) && rm -f -- "$out"
            die "$(tprintf gd_both_failed "$file_name")"
        fi
    else
        rm -f -- "$tmp_out"
        die "$(tprintf gd_no_digest "$file_name")"
    fi
    # R9C7-01: re-check the target just before commit: $out may have
    # been swapped for a directory during the (up to 90s) download, and a
    # plain mv would silently move the validated file INTO it and report
    # success while the expected file path never materializes.
    [[ ! -L "$out" && ! -d "$out" ]] || { rm -f -- "$tmp_out"; (( out_created == 1 )) && rm -f -- "$out"; die "$(tprintf gd_commit "$file_name")"; }
    mv -fT -- "$tmp_out" "$out" || { rm -f -- "$tmp_out"; (( out_created == 1 )) && rm -f -- "$out"; die "$(tprintf gd_commit "$file_name")"; }
    # Post-commit verification: even a final-microsecond swap must not
    # pass silently. If $out is now a directory, the file landed inside
    # it; remove the misplaced file and fail loudly.
    if [[ ! -f "$out" ]]; then
        [[ -d "$out" ]] && rm -f -- "$out/$(basename "$tmp_out")" 2>/dev/null
        die "$(tprintf gd_commit "$file_name")"
    fi
    _geo_now=$(date +%s 2>/dev/null || printf '0')
    if [[ "$_geo_t0" =~ ^[0-9]+$ && "$_geo_now" =~ ^[0-9]+$ ]]; then
        msg "[fetch] geo ${file_name}: $(tprintf gd_finished "$(( _geo_now - _geo_t0 ))")"
    fi
}

desired_state_valid() { [[ "${1:-}" =~ ^(RUNNING|TRAFFIC_BLOCKED|MANUAL_STOPPED|MAINTENANCE)$ ]]; }
traffic_period_valid() { [[ "${1:-}" =~ ^[0-9]{4}-(0[1-9]|1[0-2])$ ]]; }

# Authoritative traffic state is PAIR ("DESIRED|PERIOD"; PERIOD empty => no block).
# Legacy .desired_state / .traffic-block-state are derived ONLY after pair publish
# succeeds, for older helper readers that have not yet migrated.
read_traffic_pair_fields() {
    local line _second_line desired period uid gid mode
    [[ -r "$ABOX_TRAFFIC_PAIR_STATE" && -f "$ABOX_TRAFFIC_PAIR_STATE" && ! -L "$ABOX_TRAFFIC_PAIR_STATE" ]] || return 1
    uid=$(stat -c %u "$ABOX_TRAFFIC_PAIR_STATE" 2>/dev/null) || return 1
    gid=$(stat -c %g "$ABOX_TRAFFIC_PAIR_STATE" 2>/dev/null) || return 1
    mode=$(stat -c %a "$ABOX_TRAFFIC_PAIR_STATE" 2>/dev/null) || return 1
    [[ "$uid" == 0 && "$gid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 8#077) == 0 )) || return 1
    # M3-B2 (P1-22): the pair file is exactly one line. The old code
    # read only the first line, so a second line -- e.g. a second
    # TRAFFIC_BLOCKED record -- was silently ignored. Both reads run
    # in one block on one open file: any second line at all (even
    # blank) is corrupt; EOF on the second read is the clean case.
    {
        IFS= read -r line || return 1
        # A08-13: a second line WITHOUT a trailing newline still
        # proves a second record exists (read returns 1 on EOF but
        # still assigns the partial line), so it must be rejected
        # too; only a clean EOF (empty _second_line) is valid.
        if IFS= read -r _second_line; then return 1; fi
        if [[ -n "$_second_line" ]]; then return 1; fi
    } < "$ABOX_TRAFFIC_PAIR_STATE"
    [[ "$line" == *'|'* ]] || return 1
    desired=${line%%|*}
    period=${line#*|}
    desired_state_valid "$desired" || return 1
    if [[ -n "$period" ]]; then
        traffic_period_valid "$period" || return 1
    fi
    printf '%s\n%s\n' "$desired" "$period"
}

# BUG-28: hoisted from commit_traffic_pair_state().
# Restores traffic state files from backups. Args are triplets:
# $1/$2/$3=pair_existed/pair_backup/pair_target, $4/$5/$6=desired_*, $7/$8/$9=block_*.
__abox_traffic_state_rollback() {
    local pair_existed="$1" pair_backup="$2" pair_target="$3"
    local desired_existed="$4" desired_backup="$5" desired_target="$6"
    local block_existed="$7" block_backup="$8" block_target="$9"
    local restore_failed=0
    # S45 (argon P1-4): write-back never follows a symlink. If a target
    # was swapped for a link after the snapshot, rm -f breaks the link
    # first so cp creates a fresh regular file; if the break fails,
    # that file is not written at all (cp would write through to the
    # link's target).
    if (( pair_existed == 1 )); then
        # S45: break a swapped-in link before cp (never follow).
        if [[ -L "$pair_target" ]] && ! rm -f -- "$pair_target" 2>/dev/null; then
            restore_failed=1
        # M3-B2 (P0-1): a directory (or FIFO/socket) target must never
        # be "restored" by cp: cp -p into a directory succeeds and
        # writes the backup INSIDE it, then the backups are deleted
        # and the call reports success. Refuse instead.
        elif [[ -e "$pair_target" && ! -f "$pair_target" ]]; then
            restore_failed=1
        else
            cp -p -- "$pair_backup" "$pair_target" 2>/dev/null || restore_failed=1
        fi
    elif (( pair_existed == 2 )); then
        # M3-B2 (P0-2): the target existed but could not be backed up
        # (FIFO, socket, directory -- cp cannot copy it). The rollback
        # cannot restore it, but must not delete it either: leave it
        # alone while it is still the same non-regular file; if it is
        # gone or was replaced by a regular file, the restore is
        # incomplete.
        if [[ ! -e "$pair_target" || -f "$pair_target" ]]; then
            restore_failed=1
        fi
    else
        rm -f -- "$pair_target" 2>/dev/null || restore_failed=1
    fi
    if (( desired_existed == 1 )); then
        # S45: break a swapped-in link before cp (never follow).
        if [[ -L "$desired_target" ]] && ! rm -f -- "$desired_target" 2>/dev/null; then
            restore_failed=1
        elif [[ -e "$desired_target" && ! -f "$desired_target" ]]; then
            restore_failed=1
        else
            cp -p -- "$desired_backup" "$desired_target" 2>/dev/null || restore_failed=1
        fi
    elif (( desired_existed == 2 )); then
        if [[ ! -e "$desired_target" || -f "$desired_target" ]]; then
            restore_failed=1
        fi
    else
        rm -f -- "$desired_target" 2>/dev/null || restore_failed=1
    fi
    if (( block_existed == 1 )); then
        # S45: break a swapped-in link before cp (never follow).
        if [[ -L "$block_target" ]] && ! rm -f -- "$block_target" 2>/dev/null; then
            restore_failed=1
        elif [[ -e "$block_target" && ! -f "$block_target" ]]; then
            restore_failed=1
        else
            cp -p -- "$block_backup" "$block_target" 2>/dev/null || restore_failed=1
        fi
    elif (( block_existed == 2 )); then
        if [[ ! -e "$block_target" || -f "$block_target" ]]; then
            restore_failed=1
        fi
    else
        rm -f -- "$block_target" 2>/dev/null || restore_failed=1
    fi
    # Keep the transaction backups when the restore failed: they are
    # the only manual-recovery material left.
    if (( restore_failed == 0 )); then
        rm -f -- "$pair_backup" "$desired_backup" "$block_backup"
    fi
    return "$restore_failed"
}
commit_traffic_pair_state() {
    local desired="$1" period="${2:-}"
    local pair_backup="" desired_backup="" block_backup=""
    local pair_existed=0 desired_existed=0 block_existed=0
    local restore_failed=0
    desired_state_valid "$desired" || return 1
    if [[ -n "$period" ]]; then
        traffic_period_valid "$period" || return 1
    fi
    ensure_abox_dir_owned "$ABOX_DIR" >/dev/null || return 1
    # Snapshot all three files for full transactional rollback.
    # S45 (argon P1-4): a symlink is damaged, not a file to snapshot
    # (-f alone is true for a link to a regular file, so require ! -L).
    # A linked state file then fails loudly at the atomic-write step
    # (the writer refuses -L) and rollback removes the link itself.
    # M3-B2 (P0-2): existence is -e, not -f: a pre-existing FIFO,
    # socket or directory is not a regular file, so it cannot be
    # backed up by cp -- but recording it as absent (existed=0) makes
    # rollback delete it. Such files are marked existed=2 (present,
    # unbacked-up); rollback leaves an intact one alone.
    if [[ -e "$ABOX_TRAFFIC_PAIR_STATE" && ! -L "$ABOX_TRAFFIC_PAIR_STATE" ]]; then
        if [[ -f "$ABOX_TRAFFIC_PAIR_STATE" ]]; then
            pair_existed=1; pair_backup=$(mktemp) || return 1
            cp -p -- "$ABOX_TRAFFIC_PAIR_STATE" "$pair_backup" || { rm -f -- "$pair_backup"; return 1; }
        else
            pair_existed=2
        fi
    fi
    if [[ -e "$ABOX_DESIRED_STATE" && ! -L "$ABOX_DESIRED_STATE" ]]; then
        if [[ -f "$ABOX_DESIRED_STATE" ]]; then
            desired_existed=1; desired_backup=$(mktemp) || { rm -f -- "$pair_backup"; return 1; }
            cp -p -- "$ABOX_DESIRED_STATE" "$desired_backup" || { rm -f -- "$pair_backup" "$desired_backup"; return 1; }
        else
            desired_existed=2
        fi
    fi
    if [[ -e "$ABOX_TRAFFIC_BLOCK_STATE" && ! -L "$ABOX_TRAFFIC_BLOCK_STATE" ]]; then
        if [[ -f "$ABOX_TRAFFIC_BLOCK_STATE" ]]; then
            block_existed=1; block_backup=$(mktemp) || { rm -f -- "$pair_backup" "$desired_backup"; return 1; }
            cp -p -- "$ABOX_TRAFFIC_BLOCK_STATE" "$block_backup" || { rm -f -- "$pair_backup" "$desired_backup" "$block_backup"; return 1; }
        else
            block_existed=2
        fi
    fi
    # Rollback helper: restore all three files to snapshot state. Reports failure.
    # 1) Atomic pair publish (sole authority for modern readers).
    write_file_atomically_from_stdin "$ABOX_TRAFFIC_PAIR_STATE" 600 <<< "${desired}|${period}" || { __abox_traffic_state_rollback "$pair_existed" "$pair_backup" "$ABOX_TRAFFIC_PAIR_STATE" "$desired_existed" "$desired_backup" "$ABOX_DESIRED_STATE" "$block_existed" "$block_backup" "$ABOX_TRAFFIC_BLOCK_STATE" || msg "${RED}[!] $(tr_msg ts_rollback_incomplete)${NC}" >&2; return 1; }
    # 2) Derive legacy files only after pair is durable.
    if ! write_file_atomically_from_stdin "$ABOX_DESIRED_STATE" 600 <<< "$desired"; then
        __abox_traffic_state_rollback "$pair_existed" "$pair_backup" "$ABOX_TRAFFIC_PAIR_STATE" "$desired_existed" "$desired_backup" "$ABOX_DESIRED_STATE" "$block_existed" "$block_backup" "$ABOX_TRAFFIC_BLOCK_STATE" || msg "${RED}[!] $(tr_msg ts_rollback_incomplete)${NC}" >&2
        return 1
    fi
    if [[ -n "$period" ]]; then
        if ! write_file_atomically_from_stdin "$ABOX_TRAFFIC_BLOCK_STATE" 600 <<< "$period"; then
            __abox_traffic_state_rollback "$pair_existed" "$pair_backup" "$ABOX_TRAFFIC_PAIR_STATE" "$desired_existed" "$desired_backup" "$ABOX_DESIRED_STATE" "$block_existed" "$block_backup" "$ABOX_TRAFFIC_BLOCK_STATE" || msg "${RED}[!] $(tr_msg ts_rollback_incomplete)${NC}" >&2
            return 1
        fi
    else
        if [[ -e "$ABOX_TRAFFIC_BLOCK_STATE" || -L "$ABOX_TRAFFIC_BLOCK_STATE" ]]; then
            path_tree_has_mountpoint "$ABOX_TRAFFIC_BLOCK_STATE" && { __abox_traffic_state_rollback "$pair_existed" "$pair_backup" "$ABOX_TRAFFIC_PAIR_STATE" "$desired_existed" "$desired_backup" "$ABOX_DESIRED_STATE" "$block_existed" "$block_backup" "$ABOX_TRAFFIC_BLOCK_STATE" >/dev/null 2>&1 || msg "${RED}[!] $(tr_msg ts_rollback_incomplete)${NC}" >&2; return 1; }
            rm -f -- "$ABOX_TRAFFIC_BLOCK_STATE" || { __abox_traffic_state_rollback "$pair_existed" "$pair_backup" "$ABOX_TRAFFIC_PAIR_STATE" "$desired_existed" "$desired_backup" "$ABOX_DESIRED_STATE" "$block_existed" "$block_backup" "$ABOX_TRAFFIC_BLOCK_STATE" >/dev/null 2>&1 || msg "${RED}[!] $(tr_msg ts_rollback_incomplete)${NC}" >&2; return 1; }
            [[ ! -e "$ABOX_TRAFFIC_BLOCK_STATE" && ! -L "$ABOX_TRAFFIC_BLOCK_STATE" ]] || { __abox_traffic_state_rollback "$pair_existed" "$pair_backup" "$ABOX_TRAFFIC_PAIR_STATE" "$desired_existed" "$desired_backup" "$ABOX_DESIRED_STATE" "$block_existed" "$block_backup" "$ABOX_TRAFFIC_BLOCK_STATE" >/dev/null 2>&1 || msg "${RED}[!] $(tr_msg ts_rollback_incomplete)${NC}" >&2; return 1; }
        fi
    fi
    rm -f -- "$pair_backup" "$desired_backup" "$block_backup"
}

get_desired_state() {
    local state='RUNNING' uid gid mode pair desired period
    # S22: a pair file that exists but is unreadable/corrupt is an error,
    # not a cue to fall back to legacy or the RUNNING default (a quota
    # block or MANUAL_STOPPED state must never be silently flipped).
    if traffic_pair_file_exists && ! pair=$(read_traffic_pair_fields); then
        return 1
    fi
    if [[ -n "${pair:-}" ]]; then
        IFS= read -r desired <<< "$pair"
        printf '%s\n' "$desired"
        return 0
    fi
    if [[ -e "$ABOX_DESIRED_STATE" || -L "$ABOX_DESIRED_STATE" ]]; then
        [[ -r "$ABOX_DESIRED_STATE" && -f "$ABOX_DESIRED_STATE" && ! -L "$ABOX_DESIRED_STATE" ]] || return 1
        uid=$(stat -c %u "$ABOX_DESIRED_STATE" 2>/dev/null) || return 1
        gid=$(stat -c %g "$ABOX_DESIRED_STATE" 2>/dev/null) || return 1
        mode=$(stat -c %a "$ABOX_DESIRED_STATE" 2>/dev/null) || return 1
        [[ "$uid" == 0 && "$gid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
        (( (8#$mode & 8#077) == 0 )) || return 1
        IFS= read -r state < "$ABOX_DESIRED_STATE" || return 1
        desired_state_valid "$state" || return 1
    fi
    printf '%s\n' "$state"
}

# FINAL-AUDIT fix: distinguish "pair file does not exist" (safe to create
# with defaults) from "pair file exists but is unreadable/corrupt" (must
# refuse to overwrite, or a quota block could be silently cleared / a
# MANUAL_STOPPED state silently flipped by committing defaults).
traffic_pair_file_exists() {
    [[ -e "$ABOX_TRAFFIC_PAIR_STATE" || -L "$ABOX_TRAFFIC_PAIR_STATE" ]]
}

set_desired_state() {
    local state="$1" period='' _pair
    desired_state_valid "$state" || return 1
    # G3-09 (arb-B): hold the state lock for the whole read-merge-
    # publish below (same pattern as the native-firewall writers):
    # without it, two concurrent setters can each read the other's
    # field stale and write it back, losing the other's update.
    _abox_fw_state_lock || return 1
    local _fw_caller_trap=''
    _fw_caller_trap=$(trap -p RETURN 2>/dev/null || true)
    trap '_abox_fw_state_unlock; if [[ -n "${_fw_caller_trap:-}" ]]; then eval "$_fw_caller_trap"; else trap - RETURN; fi; true' RETURN
    if traffic_pair_file_exists && ! read_traffic_pair_fields >/dev/null 2>&1; then
        msg "${RED}[!] $(tr_msg ts_pair_corrupt)${NC}" >&2
        return 1
    fi
    if traffic_pair_file_exists; then
        # M3-B2 (P0-3): the period must come from a successful re-read.
        # get_traffic_block_period returns 1 both for "no block" and
        # for "read failed", so its empty result cannot tell the two
        # apart -- and an empty period would clear an existing quota
        # block. A failed re-read fails the call instead.
        _pair=$(read_traffic_pair_fields 2>/dev/null) || return 1
        if [[ "$_pair" == *$'\n'* ]]; then period=${_pair#*$'\n'}; else period=''; fi
    else
        period=$(get_traffic_block_period 2>/dev/null || true)
    fi
    # S22: when no pair exists, the period must come from the legacy block
    # file; a block file that exists but yields no period is corrupt, not
    # "no block" -- refusing beats letting commit delete it as a side effect.
    if ! traffic_pair_file_exists && [[ -e "$ABOX_TRAFFIC_BLOCK_STATE" || -L "$ABOX_TRAFFIC_BLOCK_STATE" ]] && [[ -z "$period" ]]; then
        msg "${RED}[!] $(tr_msg ts_block_corrupt)${NC}" >&2
        return 1
    fi
    commit_traffic_pair_state "$state" "$period"
}

get_traffic_block_period() {
    local period uid gid mode pair desired
    if pair=$(read_traffic_pair_fields); then
        desired=${pair%%$'\n'*}
        # FIX: When the period is empty, command substitution strips the
        # trailing newline, so pair="RUNNING" with no newline at all. The
        # naive ${pair#*$'\n'} then returns "RUNNING" unchanged (no match),
        # which passes -n and later fails commit validation. Detect the
        # missing newline explicitly and treat the period as empty.
        if [[ "$pair" == *$'\n'* ]]; then
            period=${pair#*$'\n'}
        else
            period=""
        fi
        [[ -n "$period" ]] || return 1
        printf '%s\n' "$period"
        return 0
    fi
    # R2F05: a present-but-unreadable/corrupt pair must fail, not
    # silently fall back to a stale legacy period; legacy is only a
    # migration path when no pair ever existed.
    if traffic_pair_file_exists; then
        return 1
    fi
    [[ -r "$ABOX_TRAFFIC_BLOCK_STATE" && -f "$ABOX_TRAFFIC_BLOCK_STATE" && ! -L "$ABOX_TRAFFIC_BLOCK_STATE" ]] || return 1
    uid=$(stat -c %u "$ABOX_TRAFFIC_BLOCK_STATE" 2>/dev/null) || return 1
    gid=$(stat -c %g "$ABOX_TRAFFIC_BLOCK_STATE" 2>/dev/null) || return 1
    mode=$(stat -c %a "$ABOX_TRAFFIC_BLOCK_STATE" 2>/dev/null) || return 1
    [[ "$uid" == 0 && "$gid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 8#077) == 0 )) || return 1
    IFS= read -r period < "$ABOX_TRAFFIC_BLOCK_STATE" || return 1
    traffic_period_valid "$period" || return 1
    printf '%s\n' "$period"
}

set_traffic_block_period() {
    local period="$1" state
    traffic_period_valid "$period" || return 1
    # G3-09 (arb-B): hold the state lock for the whole read-merge-
    # publish below; see set_desired_state.
    _abox_fw_state_lock || return 1
    local _fw_caller_trap=''
    _fw_caller_trap=$(trap -p RETURN 2>/dev/null || true)
    trap '_abox_fw_state_unlock; if [[ -n "${_fw_caller_trap:-}" ]]; then eval "$_fw_caller_trap"; else trap - RETURN; fi; true' RETURN
    if traffic_pair_file_exists && ! read_traffic_pair_fields >/dev/null 2>&1; then
        msg "${RED}[!] $(tr_msg ts_pair_corrupt)${NC}" >&2
        return 1
    fi
    state=$(get_desired_state) || return 1
    commit_traffic_pair_state "$state" "$period"
}

clear_traffic_block_period() {
    local state pair_fields _second
    # G3-09 (arb-B): hold the state lock for the whole read-decide-
    # publish below; see set_desired_state. The early returns below
    # release it via the RETURN trap.
    _abox_fw_state_lock || return 1
    local _fw_caller_trap=''
    _fw_caller_trap=$(trap -p RETURN 2>/dev/null || true)
    trap '_abox_fw_state_unlock; if [[ -n "${_fw_caller_trap:-}" ]]; then eval "$_fw_caller_trap"; else trap - RETURN; fi; true' RETURN
    # B-03 fix: if the block file is absent AND the pair state exists but is
    # unreadable/corrupt, that is an error, not "nothing to clean".
    # If neither file ever existed (fresh box / never configured), there is
    # genuinely nothing to clean.
    if [[ ! -e "$ABOX_TRAFFIC_BLOCK_STATE" && ! -L "$ABOX_TRAFFIC_BLOCK_STATE" ]]; then
        if [[ ! -e "$ABOX_TRAFFIC_PAIR_STATE" && ! -L "$ABOX_TRAFFIC_PAIR_STATE" ]]; then
            return 0
        fi
        if ! pair_fields=$(read_traffic_pair_fields 2>/dev/null); then
            msg "${RED}[!] $(tr_msg ts_pair_not_clean)${NC}" >&2
            return 1
        fi
        # M3-B2 (P1-24): a failed sed prints nothing, which the old
        # test read as "no second line, already clean". A failed
        # probe is unknown state, never clean.
        _second=$(sed -n '2p' <<< "$pair_fields") || return 1
        [[ -z "$_second" ]] && return 0
    fi
    state=$(get_desired_state) || return 1
    commit_traffic_pair_state "$state" ""
}

validate_abox_env_file_for_write() {
    [[ -f "$ABOX_ENV" && ! -L "$ABOX_ENV" ]] || return 1
    path_owned_by_root "$ABOX_ENV" || return 1
    path_mode_has_no_group_other_write "$ABOX_ENV" || return 1
    load_abox_env "$ABOX_ENV" >/dev/null 2>&1 || return 1
}

remove_abox_env_file() {
    [[ ! -e "$ABOX_ENV" && ! -L "$ABOX_ENV" ]] && return 0
    validate_abox_env_file_for_write || return 1
    path_tree_has_mountpoint "$ABOX_ENV" && return 1
    rm -f -- "$ABOX_ENV" || return 1
    [[ ! -e "$ABOX_ENV" && ! -L "$ABOX_ENV" ]]
}

remove_owned_runtime_helper() {
    local path="$1"
    [[ ! -e "$path" && ! -L "$path" ]] && return 0
    auxiliary_content_is_abox_managed "$path" "$path" || return 1
    path_tree_has_mountpoint "$path" && return 1
    rm -f -- "$path" || return 1
    [[ ! -e "$path" && ! -L "$path" ]]
}

update_traffic_state_atomically() {
    local limit="${1:-}" mode="${2:-}" tmp _env_backup=''
    # M3-B2 (P1-25): validate the limit and mode BEFORE creating
    # .env -- an invalid limit used to leave an empty .env behind.
    # The checks below stay as defense-in-depth.
    if [[ -n "$limit" ]]; then
        valid_traffic_limit_gb "$limit" || return 1
        [[ "$mode" =~ ^(total|rx|tx)$ ]] || return 1
    fi
    # Fresh boxes may have no .env yet (no deployment); create it securely
    # so a traffic limit can be set standalone.
    if [[ ! -e "$ABOX_ENV" && ! -L "$ABOX_ENV" ]]; then
        ensure_abox_dir_owned "$ABOX_DIR" >/dev/null || return 1
        install -m 600 /dev/null "$ABOX_ENV" || return 1
        if [[ $EUID -eq 0 ]]; then chown root:root "$ABOX_ENV" || { rm -f -- "$ABOX_ENV"; return 1; }; fi
    fi
    validate_abox_env_file_for_write || return 1
    ensure_abox_dir_owned "$ABOX_DIR" >/dev/null || return 1
    # H-05 (Carbon): a standalone quota must not leave INGRESS_IF unset —
    # the per-minute monitor fail-closes to TRAFFIC_BLOCKED on a missing
    # interface before any traffic query. When a non-empty limit is set
    # and .env carries no valid INGRESS_IF, infer the active interface
    # now and persist it alongside the limit. An empty or multi-value
    # inference is a hard failure: never persist an empty value.
    local _iface='' _inferred='' _write_iface=0
    if [[ -n "$limit" ]]; then
        # M3-B2 (P1-26): a failed interface read is a failure, not
        # "no interface" -- the old || true let a failed awk (or a
        # failed inference that still printed a name) be treated as
        # missing, silently rewriting INGRESS_IF and returning 0.
        _iface=$(awk -F= '$1=="INGRESS_IF" {print substr($0, length($1)+2); exit}' "$ABOX_ENV" 2>/dev/null) || return 1
        # Strip one layer of shell quoting (%q/env_quote output).
        case "$_iface" in
            \"*\") _iface="${_iface#\"}"; _iface="${_iface%\"}";;
            \'*\') _iface="${_iface#\'}"; _iface="${_iface%\'}";;
        esac
        if valid_interface_name "$_iface" 2>/dev/null; then
            _write_iface=0
        else
            _inferred=$(get_active_interface 2>/dev/null) || return 1
            if [[ -z "$_inferred" || "$_inferred" == *$'\n'* ]] || ! valid_interface_name "$_inferred" 2>/dev/null; then
                return 1
            fi
            _iface="$_inferred"; _write_iface=1
        fi
    fi
    tmp=$(mktemp "$ABOX_DIR/.env.A-Box-update.XXXXXX") || return 1
    if (( _write_iface == 1 )); then
        awk '!/^TRAFFIC_LIMIT_GB=/ && !/^TRAFFIC_LIMIT_MODE=/ && !/^INGRESS_IF=/' "$ABOX_ENV" > "$tmp" || { rm -f "$tmp"; return 1; }
    else
        awk '!/^TRAFFIC_LIMIT_GB=/ && !/^TRAFFIC_LIMIT_MODE=/' "$ABOX_ENV" > "$tmp" || { rm -f "$tmp"; return 1; }
    fi
    if [[ -n "$limit" ]]; then
        valid_traffic_limit_gb "$limit" || { rm -f "$tmp"; return 1; }
        [[ "$mode" =~ ^(total|rx|tx)$ ]] || { rm -f "$tmp"; return 1; }
        if (( _write_iface == 1 )); then
            printf 'INGRESS_IF=%q\n' "$_iface" >> "$tmp" || { rm -f "$tmp"; return 1; }
        fi
        printf 'TRAFFIC_LIMIT_GB=%q\nTRAFFIC_LIMIT_MODE=%q\n' "$limit" "$mode" >> "$tmp" || { rm -f "$tmp"; return 1; }
    fi
    chmod 600 "$tmp" || { rm -f "$tmp"; return 1; }
    if [[ $EUID -eq 0 ]]; then chown root:root "$tmp" || { rm -f "$tmp"; return 1; }; fi
    _abox_sync_file "$tmp" || { rm -f "$tmp"; return 1; }
    # G3-10 (arb-B): snapshot the current .env before publishing the
    # new one, so a directory-sync failure after the mv can restore
    # the old configuration instead of leaving the new one visible
    # while reporting failure. A backup failure fails before the mv.
    _env_backup=$(mktemp "$ABOX_DIR/.env.abox-backup.XXXXXX") || { rm -f "$tmp"; return 1; }
    cp -p -- "$ABOX_ENV" "$_env_backup" || { rm -f "$tmp" "$_env_backup"; return 1; }
    chmod 600 "$_env_backup" || { rm -f "$tmp" "$_env_backup"; return 1; }
    if [[ $EUID -eq 0 ]]; then chown root:root "$_env_backup" || { rm -f "$tmp" "$_env_backup"; return 1; }; fi
    # R-N12: sync the backup too, before it can ever be restored. The
    # old code only synced the new config, so a directory-sync failure
    # after publish restored an unsynced backup: a power loss right
    # after rollback could leave a torn/empty .env instead of the old
    # configuration. A backup-sync failure fails before the mv, leaving
    # the live .env untouched.
    _abox_sync_file "$_env_backup" || { rm -f "$tmp" "$_env_backup"; return 1; }
    # M3-B2 (P1-25): -T -- a directory swapped in for $ABOX_ENV
    # between the check and the publish must fail, not swallow $tmp.
    mv -fT "$tmp" "$ABOX_ENV" || { rm -f "$tmp" "$_env_backup"; return 1; }
    if ! _abox_sync_file "$ABOX_DIR"; then
        # The new .env is visible but its durability is unproven:
        # restore the snapshot so a reported failure means
        # "unchanged". A failed restore keeps the backup file for a
        # manual recovery and warns that the new configuration is
        # visible but its durability is unknown.
        if mv -fT "$_env_backup" "$ABOX_ENV" 2>/dev/null; then
            _abox_sync_file "$ABOX_DIR" 2>/dev/null || true
            return 1
        fi
        msg "${RED}[!] $(tprintf update_traffic_state_dir_sync_restore_failed "$_env_backup")${NC}" >&2
        return 1
    fi
    rm -f -- "$_env_backup"
    return 0
}

reset_protocol_vars() {
    unset UUID VLESS_SNI VISION_SNI XHTTP_SNI VLESS_PORT XHTTP_PORT HY2_BASE_PORT HY2_DOMAIN HY2_UP HY2_DOWN HY2_MASQ_URL
    unset SS_PORT SS_WHITELIST_IP PUBLIC_KEY PBK SHORT_ID HY2_PASS HY2_OBFS SS_PASS
    unset HY2_CERT_SHA256_FP HY2_CERT_PUBKEY_SHA256_B64 HY2_HOP HY2_HOP_IMPL HY2_MONITOR_PORT
    unset HY2_ACME_TYPE HY2_ACME_DNS_PROVIDER HY2_ACME_DNS_CF_API_TOKEN
    unset HY2_URI_PORTS HY2_CLASH_PORTS HY2_SB_PORTS HY2_RANGE_START HY2_RANGE_END ENABLE_KEEPALIVE
    unset SOCKS_PORT SOCKS_USER SOCKS_PASS SOCKS_PROTO TROJAN_PORT XHTTP_CDN_PORT XHTTP_CDN_DOMAIN
}

path_parent_chain_safe() {
    local target="$1" current
    [[ "$target" == /* ]] || return 1
    # M3-B2 (P1-27): a failing dirname returns an empty string, so
    # the loop below never reaches '/' and spins forever. Check the
    # rc and the result at the first call and on every iteration.
    current=$(dirname -- "$target") || return 1
    [[ -n "$current" ]] || return 1
    while :; do
        [[ "$current" == '/' ]] && return 0
        [[ ! -L "$current" ]] || return 1
        if [[ -e "$current" && ! -d "$current" ]]; then
            return 1
        fi
        current=$(dirname -- "$current") || return 1
        [[ -n "$current" ]] || return 1
    done
}

# S37 (GPT-17): sync one file (or directory) to stable storage,
# distinguishing "sync -f unsupported" from a real I/O failure.
# Returns 0 on success or on an option error (busybox sync on Alpine
# may not accept -f: that is "unsupported", not a failure, and stays
# best-effort); returns 1 on a real I/O failure so callers never
# report persistence they did not get.
_abox_sync_file() {
    local target="$1" err
    # R6C7-02: capture diagnostics under LC_ALL=C before
    # classifying: under a translated locale an old sync
    # option error would not match the English patterns
    # and be misjudged as an IO failure.
    err=$(LC_ALL=C sync -f "$target" 2>&1) || {
        case "$err" in
            *'invalid option'*|*'unrecognized option'*|*'illegal option'*) return 0 ;;
            *) return 1 ;;
        esac
    }
    return 0
}

