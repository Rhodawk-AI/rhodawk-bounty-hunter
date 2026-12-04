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

# ── ProjectDiscovery Go tools → Plane 1 HTTP PEP (v2.3.3 follow-up) ──────────
# Go binaries IGNORE proxychains4 (LD_PRELOAD) and the pinned httpx/katana/
# subfinder/urlfinder/nuclei builds ignore HTTP_PROXY/HTTPS_PROXY env for
# their direct probes; inside air-gapped pentest_net (internal: true) those
# direct TCP probes time out silently (live evidence: webprobe_full 38s with
# ZERO plane:"http" audit entries → Web hosts: 0 → EMPTY_SURFACE). Their ONLY
# reliable route is each tool's DEFAULT config file
# ($HOME/.config/<tool>/config.yaml) — verified flag types from tool source:
#   httpx     -proxy/-http-proxy  StringVar   → scalar YAML  (runner/options.go
#               StringVarP(&options.Proxy, "proxy", "http-proxy", ...))
#   katana    -proxy              StringVar   → scalar YAML
#   subfinder -proxy              StringVar   → scalar YAML
#   urlfinder -proxy              string      → scalar YAML
#   nuclei    -proxy              StringSlice → YAML LIST (goflags
#               StringSliceVarP; goflags setConfigValue handles both scalar
#               and list, list is the canonical marshaled form for slices)
# Proxy-only keys: every other knob stays CLI-driven (reconftw passes its own
# flags; goflags applies the config BEFORE CLI parsing, so explicit CLI flags
# always win and nothing else can drift). Secret-free by construction: the
# only value is the Plane 1 PEP URL.
write_pd_proxy_configs() {
    local conf_dir="${HOME}/.config"
    local proxy_url="${HTTP_PROXY_URL}"
    local tool
    for tool in httpx katana subfinder nuclei urlfinder; do
        mkdir -p "${conf_dir}/${tool}" 2>/dev/null || true
    done
    printf 'proxy: "%s"\n' "${proxy_url}" \
        > "${conf_dir}/httpx/config.yaml"
    printf 'proxy: "%s"\n' "${proxy_url}" \
        > "${conf_dir}/katana/config.yaml"
    printf 'proxy: "%s"\n' "${proxy_url}" \
        > "${conf_dir}/subfinder/config.yaml"
    printf 'proxy:\n  - "%s"\n' "${proxy_url}" \
        > "${conf_dir}/nuclei/config.yaml"
    printf 'proxy: "%s"\n' "${proxy_url}" \
        > "${conf_dir}/urlfinder/config.yaml"
    chmod 600 "${conf_dir}/httpx/config.yaml" \
              "${conf_dir}/katana/config.yaml" \
              "${conf_dir}/subfinder/config.yaml" \
              "${conf_dir}/nuclei/config.yaml" \
              "${conf_dir}/urlfinder/config.yaml" 2>/dev/null || true
    echo "[reconftw-runner] ProjectDiscovery proxy configs locked to " \
         "${proxy_url} (httpx/katana/subfinder/urlfinder: proxy=; " \
         "nuclei: proxy=[list])" >&2
}

# nuclei templates: reconftw passes `-t "${NUCLEI_TEMPLATES_PATH}"` (= $HOME/
# nuclei-templates) EXPLICITLY on every nuclei invocation, so the live
# "[FTL] Could not run nuclei: no templates provided for scan" means that
# path did not resolve to a populated dir. The Dockerfile symlinks
# $HOME/nuclei-templates -> /root/nuclei-templates only when the base image
# kept templates there; repair the link from any known populated candidate
# so nuclei_check works as soon as web hosts exist. (templates-directory in
# nuclei's config.yaml is deliberately NOT set: reconftw's explicit -t always
# wins and an extra key only adds drift risk.)
resolve_nuclei_templates() {
    local tpl_home="${HOME}/nuclei-templates"
    if [ -d "${tpl_home}" ] && [ -n "$(ls -A "${tpl_home}" 2>/dev/null)" ]; then
        return 0
    fi
    local cand
    for cand in /root/nuclei-templates "${RTW_HOME}/nuclei-templates" \
                /reconftw/nuclei-templates /opt/nuclei-templates; do
        if [ -d "${cand}" ] && [ -n "$(ls -A "${cand}" 2>/dev/null)" ]; then
            if ln -sfn "${cand}" "${tpl_home}" 2>/dev/null; then
                echo "[reconftw-runner] nuclei templates linked: " \
                     "${tpl_home} -> ${cand}" >&2
                return 0
            fi
        fi
    done
    echo "[reconftw-runner] WARN: no populated nuclei templates found " \
         "(checked /root/nuclei-templates, ${RTW_HOME}/nuclei-templates, " \
         "/reconftw/nuclei-templates, /opt/nuclei-templates) — nuclei scans " \
         "will fail until templates are provisioned" >&2
}

write_pd_proxy_configs
resolve_nuclei_templates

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

# v2.3.3 follow-up 2 (dnsx open-stdin hang): `docker compose exec -T` keeps
# stdin as an OPEN PIPE (not a TTY), and Go tools (dnsx, subfinder, httpx…)
# read a non-TTY stdin even when `-l <file>`/`-d <domain>` is supplied —
# `sub_active` (dnsx -l .tmp/subs_no_resolved.txt) waited forever with ZERO
# DNS queries sent (live A/B: open_stdin_rc=124 vs devnull_stdin_rc=0).
# Both run paths below inherit stdin from this shell, so point the shell's
# inherited stdin at EOF BEFORE dispatching to reconftw.sh. This does NOT
# touch tools inside reconFTW that explicitly pipe or redirect (`< file`,
# `cmd < input` still work — it only changes the shell's own inherited
# stdin). The idle `exec sleep infinity`/`exec "$@"` branches above stay
# interactive on purpose (manual `exec` sessions keep their terminal).
exec </dev/null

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
