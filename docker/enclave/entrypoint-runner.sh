#!/bin/bash
# entrypoint-runner.sh — air-gapped runner entrypoint (non-root `hunter`).
#
# Waits (bounded) for the PEP's exported PUBLIC CA cert, then exports the
# proxy/CA environment and execs the requested command. The proxy address
# and CA paths are 100% environment-driven — zero hardcoded subnets/paths.
set -eu

CA_PUB_DIR="${RHODAWK_PROXY_CA_PUB_DIR:-/etc/rhodawk/ca}"
CA_CERT="${CA_PUB_DIR}/mitmproxy-ca-cert.pem"
PROXY_IP="${RHODAWK_PROXY_IP:-10.208.0.2}"
PROXY_PORT="${RHODAWK_PROXY_PORT:-8080}"
PROXY_URL="http://${PROXY_IP}:${PROXY_PORT}"

# Bounded wait for the PEP's public cert (the compose healthcheck gates on
# the proxy port, this guards the cert export race).
i=0
while [ ! -f "${CA_CERT}" ] && [ "$i" -lt 60 ]; do
    i=$((i + 1))
    sleep 1
done
if [ ! -f "${CA_CERT}" ]; then
    echo "[rhodawk-runner] WARNING: public CA cert not found at ${CA_CERT} " \
         "after 60s — continuing (TLS-intercepted tools will fail closed)" >&2
fi

# Route EVERYTHING through the PEP and trust ONLY its exported public cert.
export HTTP_PROXY="${PROXY_URL}" HTTPS_PROXY="${PROXY_URL}" ALL_PROXY="${PROXY_URL}"
export http_proxy="${PROXY_URL}" https_proxy="${PROXY_URL}" all_proxy="${PROXY_URL}"
export NO_PROXY="localhost,127.0.0.1,${PROXY_IP}"
export no_proxy="${NO_PROXY}"
# v2.2.0 3-Plane endpoints for the chaos harness (HTTP :8080, Scoped DNS
# :53, Scoped SOCKS5 :1080 — all configurable).
export RHODAWK_PROXY_DNS="${RHODAWK_PROXY_DNS:-${PROXY_IP}:${RHODAWK_PROXY_DNS_PORT:-53}}"
export RHODAWK_PROXY_SOCKS5="${RHODAWK_PROXY_SOCKS5:-${PROXY_IP}:${RHODAWK_PROXY_SOCKS_PORT:-1080}}"
if [ -f "${CA_CERT}" ]; then
    export SSL_CERT_FILE="${CA_CERT}"
    export REQUESTS_CA_BUNDLE="${CA_CERT}"
    export CURL_CA_BUNDLE="${CA_CERT}"
    export NODE_EXTRA_CA_CERTS="${CA_CERT}"
fi
export RHODAWK_SCOPE_MANIFEST="${RHODAWK_SCOPE_MANIFEST:-/etc/rhodawk/compiled_scope.json}"

echo "[rhodawk-runner] egress locked to PEP ${PROXY_URL} (air-gapped pentest_net)" >&2
if [ "$#" -eq 0 ]; then
    # Idle keep-alive (live-Docker Fix 1): compose starts the runner with
    # `sleep infinity`, and `docker compose exec` sessions must find it Up.
    # An interactive `exec bash` would exit 0 immediately without a TTY,
    # killing the container right after its banner (the reported bug).
    exec sleep infinity
fi
exec "$@"
