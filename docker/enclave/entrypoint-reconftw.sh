#!/bin/bash
# entrypoint-reconftw.sh — air-gapped FULL reconFTW runner shim (v2.2.0).
#
# Verifies the 3-plane PEP wiring BEFORE any reconFTW code runs, then
# execs reconftw.sh with the arguments given (the LOCKED compiled config
# from rhodawk/tools/reconftw_compiler.py):
#     rhodawk-reconftw-entrypoint.sh -d <target> -r \
#         -f /path/rhodawk_reconftw.cfg -i in_scope.txt -x out_of_scope.txt \
#         -o /path/out
# Every egress route is enforced OUTSIDE this process (pentest_net is
# internal: true; the shim only fails fast with an actionable message).
set -eu

PROXY_IP="${RHODAWK_PROXY_IP:-10.208.0.2}"
HTTP_PORT="${RHODAWK_PROXY_PORT:-8080}"
DNS_PORT="${RHODAWK_PROXY_DNS_PORT:-53}"
SOCKS_PORT="${RHODAWK_PROXY_SOCKS_PORT:-1080}"
HTTP_PROXY_URL="http://${PROXY_IP}:${HTTP_PORT}"
SOCKS_URL="socks5://${PROXY_IP}:${SOCKS_PORT}"
CA_PUB_DIR="${RHODAWK_PROXY_CA_PUB_DIR:-/etc/rhodawk/ca}"
CA_CERT="${CA_PUB_DIR}/mitmproxy-ca-cert.pem"
RTW_HOME="${RHODAWK_RECONFTW_HOME:-/opt/reconftw}"

# ── fail-fast environment verification ───────────────────────────────────
missing=0
if [ ! -f "${CA_CERT}" ]; then
    echo "[-] reconftw-runner: public CA cert missing at ${CA_CERT} — " \
         "is the 3-plane PEP up? (rhodawk proxy up --scope <handle>)" >&2
    missing=1
fi
if [ ! -x "${RTW_HOME}/reconftw.sh" ]; then
    echo "[-] reconftw-runner: reconftw.sh not found at ${RTW_HOME}/reconftw.sh " \
         "— set RHODAWK_RECONFTW_HOME to the reconFTW checkout inside the image" >&2
    missing=1
fi
if [ "$missing" -ne 0 ]; then
    exit 3
fi

# Route HTTP/HTTPS through Plane 1, DNS through Plane 2 (compose `dns:`
# already pins resolv.conf, export the explicit resolvers for tools that
# read them), SOCKS5 through Plane 3 for proxychains-based tools.
export HTTP_PROXY="${HTTP_PROXY_URL}" HTTPS_PROXY="${HTTP_PROXY_URL}" ALL_PROXY="${HTTP_PROXY_URL}"
export http_proxy="${HTTP_PROXY_URL}" https_proxy="${HTTP_PROXY_URL}" all_proxy="${HTTP_PROXY_URL}"
export NO_PROXY="localhost,127.0.0.1,${PROXY_IP}"
export no_proxy="${NO_PROXY}"
export SSL_CERT_FILE="${CA_CERT}" REQUESTS_CA_BUNDLE="${CA_CERT}" CURL_CA_BUNDLE="${CA_CERT}"
export RHODAWK_PROXY_SOCKS_URL="${SOCKS_URL}"

# Locked proxychains conf (Live-Docker Fix 2, v2.2.0): the bundle's
# strict_chain + proxy_dns + socks5 <PEP> :1080 conf arrives via the exec
# env (run_reconftw passes RHODAWK_RECONFTW_PROXYCHAINS_CONF at the
# IN-CONTAINER path). proxychains4 honors PROXYCHAINS_CONF_FILE; the
# Rhodawk-facing name is kept exported too. Fail-closed: when the conf is
# requested but missing, the SOCKS plane would silently degrade to an
# upstream default — refuse to run instead.
if [ -n "${RHODAWK_RECONFTW_PROXYCHAINS_CONF:-}" ]; then
    if [ ! -f "${RHODAWK_RECONFTW_PROXYCHAINS_CONF}" ]; then
        echo "[-] reconftw-runner: locked proxychains.conf missing at " \
             "${RHODAWK_RECONFTW_PROXYCHAINS_CONF} — the bundle is not " \
             "mounted correctly; refusing to run with a non-Rhodawk " \
             "proxychains config (fail-closed)" >&2
        exit 4
    fi
    export PROXYCHAINS_CONF_FILE="${RHODAWK_RECONFTW_PROXYCHAINS_CONF}"
    export RHODAWK_RECONFTW_PROXYCHAINS="${RHODAWK_RECONFTW_PROXYCHAINS_CONF}"
    echo "[reconftw-runner] proxychains locked to bundle conf " \
         "${RHODAWK_RECONFTW_PROXYCHAINS_CONF} (strict_chain → " \
         "socks5 ${PROXY_IP}:${SOCKS_PORT})" >&2
else
    # No bundle conf requested (idle keep-alive / manual exec): keep the
    # legacy knob pass-through so nothing silently changes.
    export RHODAWK_RECONFTW_PROXYCHAINS="${RHODAWK_RECONFTW_PROXYCHAINS:-}"
fi

echo "[reconftw-runner] egress locked to 3-plane PEP ${PROXY_IP} " \
     "(http:${HTTP_PORT} dns:${DNS_PORT} socks5:${SOCKS_PORT})" >&2

# ── offline resolver pre-bake (v2.3.2) ───────────────────────────────────────
# The locked cfg sets update_resolvers=false + generate_resolvers=false, but
# upstream still READS resolvers.txt from its checkout at startup; a missing
# file sent preflight down the "fetch resolvers from trickest (github)" path
# (BLOCKed → preflight stall) or left DNS resolution with no resolver pool at
# all. Bake the Plane 2 Scoped-DNS address as the single resolver BEFORE any
# reconFTW code runs. The checkout is chowned to the runner UID at build time,
# so the runner can (re)write this file on every start (covers custom subnets).
RTW_RESOLVERS="${RTW_HOME}/resolvers.txt"
if ! printf '%s\n' "${PROXY_IP}" > "${RTW_RESOLVERS}" 2>/dev/null; then
    echo "[reconftw-runner] WARN: could not pre-bake ${RTW_RESOLVERS} " \
         "(read-only checkout) — the locked cfg bundle resolvers remain " \
         "authoritative" >&2
else
    echo "[reconftw-runner] resolvers pre-baked to Plane 2 Scoped DNS " \
         "${PROXY_IP}:${DNS_PORT} (${RTW_RESOLVERS})" >&2
fi

# Tail dispatch (Live-Docker Fix 1, v2.2.0 — the rc=128→rc=137 race):
# compose runs the ENTRYPOINT with CMD ["sleep", "infinity"], so $#=2 and a
# bare `[ "$#" -eq 0 ]` test fell through to `reconftw.sh sleep infinity` —
# reconftw.sh printed its usage for ~2s, exited 128, Docker restarted the
# container and SIGKILLed (137) any `docker compose exec` recon run that was
# in flight. Dispatch on the FIRST argument instead:
#   ""     → idle keep-alive (exec sessions never pass zero args);
#   sleep  → compose idle keep-alive — exec it verbatim, NEVER forward to
#            reconftw.sh;
#   *      → a real reconFTW run: exec reconftw.sh with the given argv.
case "${1:-}" in
    "")
        exec sleep infinity
        ;;
    sleep)
        # Compose idle keep-alive (`command: ["sleep", "infinity"]`) —
        # NEVER pass "sleep infinity" to reconftw.sh.
        exec "$@"
        ;;
esac
cd "${RTW_HOME}"

# v2.3.3 (live-VPS Issue 4): reconftw.sh runs WITHOUT `exec` so the shim can
# sync outputs after it exits. Upstream modes.sh calls core.sh output() when
# -o is passed — which DELETES the /reconftw/Recon/<domain> workspace before
# build_hotlist / the RESULTS summary / write_perf_summary (.log/) /
# generate_consolidated_report (report/) run, leaving "mkdir: cannot create
# directory '.tmp'", "hotlist.txt: No such file or directory",
# ".log/perf_summary.json: No such file or directory" and
# "[FAIL] Failed to create directories: report" plus a 0/0 RESULTS block
# (EMPTY_SURFACE) even on productive runs. The LOCKED run path (enclave.py)
# no longer passes -o; reconftw.sh keeps its default workspace intact for the
# WHOLE run, and the shim copies it into the bind-mounted bundle output dir
# (RHODAWK_RECONFTW_OUTPUT_DIR) afterwards — the host-side
# sync_runner_outputs()/recon_fusion path reads from there as before.
# An explicit `-o` in a MANUAL shim invocation is still forwarded verbatim.
for _a in "$@"; do
    if [ "$_a" = "-o" ]; then
        exec bash ./reconftw.sh "$@"   # legacy manual -o: upstream behavior
    fi
done

if [ -n "${RHODAWK_RECONFTW_OUTPUT_DIR:-}" ]; then
    mkdir -p "${RHODAWK_RECONFTW_OUTPUT_DIR}" 2>/dev/null || true
fi

set +e
bash ./reconftw.sh "$@"
RTW_RC=$?
set -e

if [ -n "${RHODAWK_RECONFTW_OUTPUT_DIR:-}" ]; then
    # Default reconFTW workspace: ${RTW_HOME}/Recon/<domain> (domain from -d).
    RTW_DOMAIN=""
    _prev=""
    for _a in "$@"; do
        if [ "${_prev}" = "-d" ]; then RTW_DOMAIN="${_a}"; break; fi
        _prev="${_a}"
    done
    RTW_WS="${RTW_HOME}/Recon/${RTW_DOMAIN}"
    if [ -n "${RTW_DOMAIN}" ] && [ -d "${RTW_WS}" ]; then
        if cp -a "${RTW_WS}/." "${RHODAWK_RECONFTW_OUTPUT_DIR}/" 2>/dev/null; then
            echo "[reconftw-runner] workspace synced intact: ${RTW_WS} -> " \
                 "${RHODAWK_RECONFTW_OUTPUT_DIR}" >&2
        else
            echo "[reconftw-runner] WARN: workspace sync failed " \
                 "(${RTW_WS} -> ${RHODAWK_RECONFTW_OUTPUT_DIR})" >&2
        fi
    else
        echo "[reconftw-runner] WARN: default reconFTW workspace not found " \
             "at ${RTW_WS} — nothing to sync" >&2
    fi
fi
exit "${RTW_RC}"
