# shellcheck shell=bash
# =============================================================================
# _port_pin.sh — port-scope bleed guard for the recon pipeline (v2.3.2, fix 13)
#
# Sourced (never executed) by recon_engine.sh. When the target carries an
# EXPLICIT port (scheme://host:port or host:port), the probe/live corpus must
# NEVER bleed onto the bare host: a port-less entry for "$TARGET" (from any
# RTW stage, subdomain enum, or redirect) makes httpx probe :80/:443 and
# ffuf/nuclei fuzz an UNRELATED default-port service, even though only e.g.
# :18080 was targeted.
#
#   _rhodawk_pin_target_port <file> <kind>
#       kind=host  rewrite bare "$TARGET" entries to "$TARGET:$TARGET_PORT"
#                  (the pre-httpx probe list)
#       kind=url   rewrite URLs for "$TARGET" to the targeted port and DROP
#                  wrong-port URLs for the same host (the post-httpx live
#                  corpus consumed by ffuf/nuclei/config-exposure)
#
# Subdomain entries are never touched (their own ports are their own
# authority). Requires the caller's TARGET / TARGET_PORT globals. No-op when
# TARGET_PORT is empty (the overwhelmingly common bare-domain case).
# =============================================================================

_rhodawk_pin_target_port() {
    [ -n "$TARGET_PORT" ] || return 0
    local _f="$1" _kind="$2"
    [ -f "$_f" ] && [ -s "$_f" ] || return 0
    python3 - "$_f" "$TARGET" "$TARGET_PORT" "$_kind" <<'PYEOF' 2>/dev/null || true
import re, sys
path, target, port, kind = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
if kind == "host":
    out = [f"{target}:{port}" if ln.strip() == target else ln for ln in lines]
    dropped = sum(1 for ln in lines if ln.strip() == target)
else:
    pat = re.compile(r"^(https?)://" + re.escape(target) + r"(:\d+)?(/.*)?$")
    out, dropped = [], 0
    for ln in lines:
        m = pat.match(ln.strip())
        if not m:
            out.append(ln)
            continue
        if m.group(2) and m.group(2) != f":{port}":
            dropped += 1          # wrong explicit port for the target host
            continue
        out.append(f"{m.group(1)}://{target}:{port}{m.group(3) or '/'}")
open(path, "w", encoding="utf-8").write(
    "".join(l + "\n" for l in out if l.strip() != ""))
print(f"[port-pin:{kind}] {target}:{port} — rewrote/dropped {dropped} "
      f"bare/wrong-port line(s)", file=sys.stderr)
PYEOF
}
