#!/usr/bin/env bash
# host_iptables_guard.sh — optional host-side defense-in-depth for the
# Layer 5 air-gapped enclave (v2.1.0).
#
# Even though pentest_net is `internal: true` (no gateway route), a
# compromised container could still reach host-forwarded routes. This
# idempotent DOCKER-USER chain drops any FORWARDed packet leaving
# pentest_net that is NOT addressed to the PEP. It is OPTIONAL hardening;
# the compose topology already isolates the runner.
#
# All parameters are flags or env vars — nothing is hardcoded:
#   ./host_iptables_guard.sh apply  --subnet 172.28.0.0/16 --proxy-ip 172.28.0.2 --proxy-port 8080
#   ./host_iptables_guard.sh status
#   ./host_iptables_guard.sh remove
#
# Env equivalents: RHODAWK_PROXY_SUBNET, RHODAWK_PROXY_IP,
# RHODAWK_PROXY_PORT. Requires root and iptables.
set -euo pipefail

CHAIN="RHODAWK_LAYER5_GUARD"

usage() {
    echo "usage: $0 {apply|status|remove} [--subnet <cidr>] [--proxy-ip <ip>] [--proxy-port <port>]" >&2
    exit 2
}

ACTION="${1:-}"; shift || true
SUBNET="${RHODAWK_PROXY_SUBNET:-}"
PROXY_IP="${RHODAWK_PROXY_IP:-}"
PROXY_PORT="${RHODAWK_PROXY_PORT:-8080}"

while [ $# -gt 0 ]; do
    case "$1" in
        --subnet) SUBNET="$2"; shift 2 ;;
        --proxy-ip) PROXY_IP="$2"; shift 2 ;;
        --proxy-port) PROXY_PORT="$2"; shift 2 ;;
        *) usage ;;
    esac
done

require_root() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "host_iptables_guard.sh: must run as root (iptables DOCKER-USER)" >&2
        exit 1
    fi
}

case "${ACTION}" in
    apply)
        [ -n "${SUBNET}" ] || usage
        [ -n "${PROXY_IP}" ] || usage
        require_root
        command -v iptables >/dev/null || {
            echo "iptables not found — install iptables (or skip this optional guard)" >&2
            exit 1
        }
        # Idempotent: (re)create the chain, then wire the jump once.
        iptables -n -L "${CHAIN}" >/dev/null 2>&1 || iptables -N "${CHAIN}"
        iptables -n -L DOCKER-USER >/dev/null 2>&1 || {
            echo "DOCKER-USER chain not found — Docker not running or too old" >&2
            exit 1
        }
        iptables -F "${CHAIN}"
        # Allow established/related back through.
        iptables -A "${CHAIN}" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
        # Allow traffic addressed TO the PEP (the lone sanctioned egress).
        iptables -A "${CHAIN}" -d "${PROXY_IP}" -p tcp --dport "${PROXY_PORT}" -j RETURN
        iptables -A "${CHAIN}" -d "${PROXY_IP}" -p udp --dport 53 -j RETURN
        # Everything else from pentest_net: DROP (air-gap enforcement).
        iptables -A "${CHAIN}" -s "${SUBNET}" -j DROP
        if ! iptables -n -L DOCKER-USER | grep -q "${CHAIN}"; then
            iptables -I DOCKER-USER 1 -j "${CHAIN}"
        fi
        echo "[+] ${CHAIN} applied: ${SUBNET} -> only ${PROXY_IP}:${PROXY_PORT} allowed"
        ;;
    status)
        if iptables -n -L "${CHAIN}" >/dev/null 2>&1; then
            iptables -n -L "${CHAIN}"
            iptables -n -L DOCKER-USER | grep -q "${CHAIN}" \
                && echo "[+] jump from DOCKER-USER present" \
                || echo "[!] chain exists but no DOCKER-USER jump"
        else
            echo "[!] ${CHAIN} not present (guard not applied)"
        fi
        ;;
    remove)
        require_root
        if iptables -n -L DOCKER-USER >/dev/null 2>&1; then
            iptables -D DOCKER-USER -j "${CHAIN}" 2>/dev/null || true
        fi
        iptables -F "${CHAIN}" 2>/dev/null || true
        iptables -X "${CHAIN}" 2>/dev/null || true
        echo "[+] ${CHAIN} removed"
        ;;
    *)
        usage
        ;;
esac
