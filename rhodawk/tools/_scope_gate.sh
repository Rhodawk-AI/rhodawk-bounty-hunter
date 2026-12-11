# shellcheck shell=bash
# =============================================================================
# _scope_gate.sh — shared fail-closed scope gate for the active shell tools.
#
# Sourced (never executed). Mirrors recon_engine.sh's Commit 3 gate so every
# downstream scanner inherits the same contract:
#
#   rhodawk_scope_gate_init <recon_dir_or_""> <target_or_"">
#       Resolves the scope manifest from, in order:
#         1. $RHODAWK_SCOPE_MANIFEST (explicit — wins over everything);
#         2. <recon_dir>/scope/compiled_scope.json (session artifact);
#         3. ${RHODAWK_HOME:-~/.rhodawk}/recon/<target>/scope/compiled_scope.json
#            (target-derived default, same keying as rtw_adapter.manifest_path);
#         4. v2.0.7: the shared Python resolver
#            (scope_checker.py --resolve-manifest <target>) — auto-matches the
#            UNIQUE compiled manifest covering the target under
#            ${RHODAWK_HOME:-~/.rhodawk}, so `scope-compile <handle>` +
#            `<scanner> <recon_dir_of_target>` works when handle != target.
#            An ambiguous match (or only tampered candidates) FAILS CLOSED.
#       No manifest resolvable -> FAIL CLOSED (returns 3; JSONL audit entry;
#       0 probes). The operator must run `rhodawk scope-compile <handle>`,
#       set RHODAWK_SCOPE_MANIFEST, or explicitly opt out for authorized
#       local testing via RHODAWK_SCOPE_UNSAFE=1 (a visible warning goes to
#       stderr whenever the bypass is active). The bypass NEVER skips
#       integrity validation: a manifest that resolves and then fails the
#       SHA-256 check is still a hard stop.
#       A manifest that is MISSING or FAILS the SHA-256 integrity check is a
#       hard stop: audited to hunt-memory/audit.jsonl, returns 3 (caller exits).
#
#   rhodawk_scope_gate_check <url_or_host>
#       When the gate is active, the target must be inside the verified
#       manifest. Returns 3 (after auditing) when out of scope; no-op when the
#       gate is inactive.
#
#   rhodawk_scope_gate_filter <url_file> [dropped_file]
#       When the gate is active, filters the file IN PLACE through the
#       manifest (quarantining dropped lines when [dropped_file] is given).
#       A checker failure aborts the caller (returns 3) instead of letting it
#       probe unfiltered data.
#
# Exit code 3 = SCOPE BLOCK, matching recon_engine.sh.
# =============================================================================

_SCOPE_GATE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_SCOPE_GATE_MANIFEST=""
_SCOPE_GATE_ACTIVE=0
_SCOPE_GATE_TARGET=""
_SCOPE_GATE_TOOL="$(basename "${BASH_SOURCE[0]}")"

_rhodawk_scope_audit_block() {
    # Schema-validated writer when the adapter can run; same JSON fields as the
    # manual fallback otherwise (recon_engine.sh behavior).
    if command -v python3 >/dev/null 2>&1; then
        if python3 "$_SCOPE_GATE_DIR/rtw_adapter.py" audit-block \
            --target "${_SCOPE_GATE_TARGET:-unknown}" --reason "$1" \
            >/dev/null 2>&1; then
            return 0
        fi
    fi
    local _hm="${RHODAWK_HOME:-$HOME/.rhodawk}/hunt-memory"
    mkdir -p "$_hm" 2>/dev/null || return 0
    local _safe_reason
    _safe_reason="$(printf '%s' "$1" | tr -d '"\\')"
    printf '{"ts":"%s","url":"https://%s","method":"GET","scope_check":"fail","error":"%s: %s","schema_version":1}\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${_SCOPE_GATE_TARGET:-unknown}" \
        "${_SCOPE_GATE_TOOL}" "$_safe_reason" \
        >> "$_hm/audit.jsonl" 2>/dev/null || true
}

rhodawk_scope_gate_init() {
    _SCOPE_GATE_TARGET="${2:-}"
    # Worker-scope seam (live ephemeral-worker fix): list-mode invocations
    # (param_discovery.sh -l <file>, secrets_hunter.sh --js-bundle <dir>,
    # cve_scan.sh pass "" as the target) previously resolved NOTHING and the
    # gate fail-closed with `target '<none>'` even though the parent
    # (rhodawk-agent / engine.py) had verified a compiled manifest. Fall back
    # to the normalized run target the parent exports as RHODAWK_TARGET
    # (flows through safe_scanner_env()). No security change: the target only
    # feeds the SAME resolution paths 3-4 and the forbidden-target check, and
    # a manifest must still verify (SHA-256) and cover every probe; with no
    # manifest resolvable the gate still fails closed.
    if [ -z "$_SCOPE_GATE_TARGET" ] && [ -n "${RHODAWK_TARGET:-}" ]; then
        _SCOPE_GATE_TARGET="$RHODAWK_TARGET"
    fi
    _SCOPE_GATE_MANIFEST="${RHODAWK_SCOPE_MANIFEST:-}"
    _SCOPE_GATE_ACTIVE=0

    # v2.1.4 Bug #2: link-local / cloud metadata targets are forbidden scan
    # targets on EVERY gate — 169.254.0.0/16 (cloud metadata), fe80::/10,
    # fd00:ec2::254 and metadata.google.internal are hard-blocked here too
    # (0 probes), even when a manifest/env authority names them. The only
    # override is the explicit authorized-lab opt-in RHODAWK_SCOPE_UNSAFE=1,
    # which prints a loud warning (same contract as the missing-manifest
    # bypass below).
    if [ -n "$_SCOPE_GATE_TARGET" ] && [ "${RHODAWK_SCOPE_UNSAFE:-}" != "1" ] \
        && command -v python3 >/dev/null 2>&1 \
        && python3 "$_SCOPE_GATE_DIR/scope_checker.py" \
             --forbidden-target-check "$_SCOPE_GATE_TARGET" >/dev/null 2>&1; then
        echo "[-] SCOPE BLOCK: link-local/cloud metadata target forbidden: $_SCOPE_GATE_TARGET (169.254.0.0/16, fe80::/10, fd00:ec2::254, metadata.google.internal are never scan targets) — 0 probes sent" >&2
        echo "    Explicit authorized-lab override: RHODAWK_SCOPE_UNSAFE=1" >&2
        _rhodawk_scope_audit_block "link-local/cloud metadata target forbidden: $_SCOPE_GATE_TARGET (RHODAWK_SCOPE_UNSAFE=1 is the explicit opt-in)"
        return 3
    fi
    if [ -n "$_SCOPE_GATE_TARGET" ] && [ "${RHODAWK_SCOPE_UNSAFE:-}" = "1" ] \
        && command -v python3 >/dev/null 2>&1 \
        && python3 "$_SCOPE_GATE_DIR/scope_checker.py" \
             --forbidden-target-check "$_SCOPE_GATE_TARGET" >/dev/null 2>&1; then
        echo "[!] SCOPE GATE BYPASSED: link-local/cloud metadata target '$_SCOPE_GATE_TARGET' is FORBIDDEN — proceeding ONLY because RHODAWK_SCOPE_UNSAFE=1 is set (authorized lab testing)." >&2
    fi

    if [ -z "$_SCOPE_GATE_MANIFEST" ] && [ -n "${1:-}" ] \
        && [ -f "${1}/scope/compiled_scope.json" ]; then
        _SCOPE_GATE_MANIFEST="${1}/scope/compiled_scope.json"
    fi
    if [ -z "$_SCOPE_GATE_MANIFEST" ] && [ -n "$_SCOPE_GATE_TARGET" ]; then
        # Reduce URL/host to the manifest directory key (rtw_adapter.host_key
        # semantics: strip scheme, userinfo, path, port; lowercase; no dot).
        local _key
        _key="$(printf '%s' "$_SCOPE_GATE_TARGET" \
            | tr '[:upper:]' '[:lower:]' \
            | sed -e 's#^[a-z][a-z0-9+.-]*://##' \
                  -e 's#[/?].*$##' \
                  -e 's#^.*@##' \
                  -e 's#:.*$##' \
                  -e 's#\.$##')"
        if [ -n "$_key" ] && [ -f "${RHODAWK_HOME:-$HOME/.rhodawk}/recon/$_key/scope/compiled_scope.json" ]; then
            _SCOPE_GATE_MANIFEST="${RHODAWK_HOME:-$HOME/.rhodawk}/recon/$_key/scope/compiled_scope.json"
        fi
    fi
    if [ -z "$_SCOPE_GATE_MANIFEST" ] && [ -n "$_SCOPE_GATE_TARGET" ] \
        && command -v python3 >/dev/null 2>&1; then
        # v2.0.7 P0: same shared resolver recon_engine.sh uses — scope-compile
        # keys manifests by program handle while scanners often only know the
        # session target, so auto-match the unique manifest covering the
        # target under $RHODAWK_HOME. Exit 0 = resolved; 2 = none (fall
        # through to the fail-closed block below); 3 = ambiguous / only
        # tampered candidates -> fail closed right here.
        local _sg_err _sg_out _sg_rc
        _sg_err="$(mktemp "${TMPDIR:-/tmp}/scope_gate_resolve.XXXXXX")"
        _sg_out="$(python3 "$_SCOPE_GATE_DIR/scope_checker.py" \
            --resolve-manifest "$_SCOPE_GATE_TARGET" 2>"$_sg_err")"
        _sg_rc=$?
        if [ "$_sg_rc" = "0" ] && [ -n "$_sg_out" ]; then
            _SCOPE_GATE_MANIFEST="$(printf '%s\n' "$_sg_out" | head -n1)"
        elif [ "$_sg_rc" = "3" ]; then
            echo "[-] SCOPE BLOCK: scope manifest auto-match failed closed for '${_SCOPE_GATE_TARGET}' (ambiguous or tampered candidates)" >&2
            sed 's/^/    /' "$_sg_err" >&2
            _rhodawk_scope_audit_block "scope manifest auto-match ambiguous/tampered for '${_SCOPE_GATE_TARGET}' — pass RHODAWK_SCOPE_MANIFEST (fail-closed, 0 probes)"
            rm -f "$_sg_err"
            return 3
        fi
        rm -f "$_sg_err"
        unset _sg_err _sg_out _sg_rc
    fi

    if [ -z "$_SCOPE_GATE_MANIFEST" ]; then
        # Layer 2 hardening (live-sandbox finding): with no compiled scope
        # manifest resolvable, the old behavior was FAIL-OPEN (gate inactive,
        # return 0) — scanners then probed with zero scope validation. Fail
        # closed instead; RHODAWK_SCOPE_UNSAFE=1 is the explicit opt-out for
        # authorized local testing and still prints a visible warning.
        if [ "${RHODAWK_SCOPE_UNSAFE:-}" = "1" ]; then
            echo "[!] SCOPE GATE BYPASSED: RHODAWK_SCOPE_UNSAFE=1 — running UNSCOPED (authorized local testing only). No scope constraints apply." >&2
            return 0
        fi
        echo "[-] SCOPE BLOCK: no compiled scope manifest resolved for target '${_SCOPE_GATE_TARGET:-<none>}' — 0 probes sent (fail-closed)." >&2
        echo "    To authorize scanning, run:  rhodawk scope-compile <handle>" >&2
        echo "    (writes <recon_dir>/scope/compiled_scope.json), or set" >&2
        echo "    RHODAWK_SCOPE_MANIFEST=/path/to/compiled_scope.json, or set" >&2
        echo "    RHODAWK_SCOPE_UNSAFE=1 to opt out explicitly for authorized local testing." >&2
        _rhodawk_scope_audit_block "no compiled scope manifest resolved — run blocked (fail-closed)"
        return 3
    fi

    if [ ! -f "$_SCOPE_GATE_MANIFEST" ]; then
        echo "[-] SCOPE BLOCK: scope manifest not found: $_SCOPE_GATE_MANIFEST" >&2
        _rhodawk_scope_audit_block "scope manifest not found: $_SCOPE_GATE_MANIFEST"
        return 3
    fi
    if ! command -v python3 >/dev/null 2>&1; then
        echo "[-] SCOPE BLOCK: python3 unavailable — cannot verify manifest integrity" >&2
        _rhodawk_scope_audit_block "python3 unavailable — manifest integrity unverifiable"
        return 3
    fi
    if ! python3 "$_SCOPE_GATE_DIR/scope_checker.py" --manifest "$_SCOPE_GATE_MANIFEST" \
        >/dev/null 2>&1; then
        echo "[-] SCOPE BLOCK: scope manifest failed SHA-256 integrity validation: $_SCOPE_GATE_MANIFEST" >&2
        _rhodawk_scope_audit_block "scope manifest failed SHA-256 integrity validation: $_SCOPE_GATE_MANIFEST"
        return 3
    fi

    _SCOPE_GATE_ACTIVE=1
    echo "[*] Scope gate: compiled manifest verified ($_SCOPE_GATE_MANIFEST)"
    return 0
}

rhodawk_scope_gate_check() {
    [ "$_SCOPE_GATE_ACTIVE" = "1" ] || return 0
    local _probe="${1:-}"
    [ -n "$_probe" ] || return 0
    case "$_probe" in
        *"://"*) : ;;
        *) _probe="https://$_probe" ;;
    esac
    if ! python3 "$_SCOPE_GATE_DIR/scope_checker.py" --manifest "$_SCOPE_GATE_MANIFEST" \
        "$_probe" >/dev/null 2>&1; then
        echo "[-] SCOPE BLOCK: '$_probe' is outside the verified scope manifest" >&2
        _rhodawk_scope_audit_block "target '$_probe' is outside the verified scope manifest ($_SCOPE_GATE_MANIFEST)"
        return 3
    fi
    return 0
}

rhodawk_scope_gate_filter() {
    [ "$_SCOPE_GATE_ACTIVE" = "1" ] || return 0
    local _file="${1:-}"
    local _dropped="${2:-}"
    [ -n "$_file" ] && [ -f "$_file" ] || return 0
    if ! python3 "$_SCOPE_GATE_DIR/scope_checker.py" \
        --manifest "$_SCOPE_GATE_MANIFEST" --filter-file "$_file" \
        ${_dropped:+"--dropped-file" "$_dropped"} \
        >/dev/null 2>&1; then
        echo "[-] SCOPE BLOCK: scope filter FAILED for $_file — aborting instead of probing unfiltered data" >&2
        _rhodawk_scope_audit_block "scope filter FAILED for $_file (checker error) — run aborted"
        return 3
    fi
    return 0
}
