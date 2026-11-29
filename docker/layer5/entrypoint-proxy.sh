#!/bin/sh
# entrypoint-proxy.sh — PEP container entrypoint (non-root `pep`).
#
# 1. Boot mitmdump with the scope-enforcement addon (generates the CA into
#    $RHODAWK_PROXY_CA_DIR on first run, private key 0600).
# 2. Export ONLY the public CA cert (0644) into $RHODAWK_PROXY_CA_PUB_DIR,
#    which the runner mounts read-only. The private key NEVER leaves
#    $RHODAWK_PROXY_CA_DIR (never mounted into rhodawk-runner).
set -eu

CA_DIR="${RHODAWK_PROXY_CA_DIR:-/var/lib/rhodawk-proxy/ca}"
CA_PUB_DIR="${RHODAWK_PROXY_CA_PUB_DIR:-/var/lib/rhodawk-proxy/ca-pub}"
LISTEN_HOST="${RHODAWK_PROXY_BIND_HOST:-0.0.0.0}"
LISTEN_PORT="${RHODAWK_PROXY_PORT:-8080}"
export RHODAWK_PROXY_BIND_HOST="${LISTEN_HOST}"
export RHODAWK_PROXY_PORT="${LISTEN_PORT}"

mkdir -p "${CA_DIR}" "${CA_PUB_DIR}"

# Fail fast with an actionable message when the bind-mounted confdir is not
# writable by the (deliberately non-root) container user — otherwise mitmdump
# dies with bare PermissionError tracebacks on config.yaml / mitmproxy-ca.pem.
if ! ( : > "${CA_DIR}/.pep-write-probe" ) 2>/dev/null; then
    echo "[pep] FATAL: confdir ${CA_DIR} is NOT writable by uid=$(id -u) " \
         "gid=$(id -g) — the host-side bind-mount source must be chowned to " \
         "the container user (enclave.py does this automatically; for manual " \
         "docker compose runs see RHODAWK_PROXY_USER in .env.example). " \
         "Refusing to start (fail-closed)." >&2
    exit 1
fi
rm -f "${CA_DIR}/.pep-write-probe"

# Resolve the scope-enforcement addon from the INSTALLED package at runtime.
# Dockerfile.proxy pip-installs rhodawk into site-packages (and removes its
# build staging dir), so a hardcoded path would point at a file that does
# not exist in the image. `|| true` keeps the friendly fatal below reachable
# under set -e when the import itself fails.
ADDON_PATH="$(python3 -c 'import pathlib, rhodawk.proxy.addon as m; print(pathlib.Path(m.__file__).resolve())' || true)"
if [ -z "${ADDON_PATH}" ] || [ ! -f "${ADDON_PATH}" ]; then
    echo "[-] scope-proxy fatal: could not resolve rhodawk.proxy.addon script path" >&2
    exit 3
fi

# Wait (bounded) for the addon's BOOT audit entry, i.e. for mitmdump to be
# up; then keep exporting the public cert as it (re)appears.
(
    i=0
    while [ "$i" -lt 60 ]; do
        if [ -f "${CA_DIR}/mitmproxy-ca-cert.pem" ]; then
            cp "${CA_DIR}/mitmproxy-ca-cert.pem" \
               "${CA_PUB_DIR}/mitmproxy-ca-cert.pem.tmp" 2>/dev/null || true
            if [ -f "${CA_PUB_DIR}/mitmproxy-ca-cert.pem.tmp" ]; then
                chmod 0644 "${CA_PUB_DIR}/mitmproxy-ca-cert.pem.tmp"
                mv "${CA_PUB_DIR}/mitmproxy-ca-cert.pem.tmp" \
                   "${CA_PUB_DIR}/mitmproxy-ca-cert.pem"
                echo "[pep] public CA cert exported to ${CA_PUB_DIR}"
            fi
            break
        fi
        i=$((i + 1))
        sleep 1
    done
) &

exec mitmdump \
    -s "${ADDON_PATH}" \
    --listen-host "${LISTEN_HOST}" \
    --listen-port "${LISTEN_PORT}" \
    --set "confdir=${CA_DIR}" \
    --set command_history=false \
    --set block_global=false
