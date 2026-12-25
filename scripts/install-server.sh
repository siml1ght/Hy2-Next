#!/usr/bin/env bash
set -euo pipefail

REPO="siml1ght/Hy2-Next"
INSTALL_DIR="/opt/hynext"
UNIT_FILE="/etc/systemd/system/hynext-server.service"
ENV_FILE="${INSTALL_DIR}/server.env"
CUR_LINK="${INSTALL_DIR}/hynext-server-current"

VERSION=""
LISTEN="auto"
DOMAIN=""
TLS_CERT=""
TLS_KEY=""
OBFS_MODE="auto"
MAX_RATE_MBPS="180"
PORT_RANGE="auto"
DECOY_UPSTREAM=""
UNINSTALL=0

usage() {
  cat <<'EOF'
Hy2-Next Server Installer / Upgrader

Usage:
  curl -fsSL https://raw.githubusercontent.com/siml1ght/Hy2-Next/main/scripts/install-server.sh | sudo bash
  sudo bash install-server.sh [options]

Options:
  --version vX.Y.Z        Install a specific release tag (default: latest)
  --listen auto|:PORT     Listen address (default: auto random high port 20000-54999)
  --domain HOST           Domain/SNI for certificate & share URI
  --tls-cert PATH         Path to existing TLS certificate chain
  --tls-key PATH          Path to existing TLS private key
  --obfs-mode MODE        auto | raw | stun (default: auto)
  --max-rate-mbps N       AdaptiveHumanCC ceiling in Mbps (default: 180)
  --port-range MODE       auto | none | START-END (default: auto random range via nftables)
  --decoy-upstream ADDR   Optional HTTP decoy upstream (e.g. 127.0.0.1:18080)
  --uninstall             Stop service and remove /opt/hynext
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)        VERSION="$2"; shift 2 ;;
    --listen)         LISTEN="$2"; shift 2 ;;
    --domain)         DOMAIN="$2"; shift 2 ;;
    --tls-cert)       TLS_CERT="$2"; shift 2 ;;
    --tls-key)        TLS_KEY="$2"; shift 2 ;;
    --obfs-mode)      OBFS_MODE="$2"; shift 2 ;;
    --max-rate-mbps)  MAX_RATE_MBPS="$2"; shift 2 ;;
    --port-range)     PORT_RANGE="$2"; shift 2 ;;
    --decoy-upstream) DECOY_UPSTREAM="$2"; shift 2 ;;
    --uninstall)      UNINSTALL=1; shift ;;
    -h|--help)        usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: please run as root (sudo)." >&2
  exit 1
fi

if [[ "$UNINSTALL" -eq 1 ]]; then
  systemctl stop hynext-server 2>/dev/null || true
  systemctl disable hynext-server 2>/dev/null || true
  rm -f "$UNIT_FILE"
  systemctl daemon-reload
  rm -rf "$INSTALL_DIR"
  echo "Hy2-Next server removed."
  exit 0
fi

OS="$(uname -s)"
ARCH="$(uname -m)"
if [[ "$OS" != "Linux" ]]; then
  echo "Error: Linux is required (detected: $OS)." >&2
  exit 1
fi
if [[ "$ARCH" != "x86_64" && "$ARCH" != "amd64" ]]; then
  echo "Error: unsupported architecture '$ARCH' (only amd64/x86_64 release binary is published)." >&2
  exit 1
fi

for cmd in curl sha256sum systemctl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: required command '$cmd' not found." >&2
    exit 1
  fi
done

if [[ -z "$VERSION" ]]; then
  TAG="$(curl -fsSL -H "User-Agent: Hy2-Next-Installer" "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [[ -z "$TAG" ]]; then
    echo "Error: failed to resolve latest release tag from GitHub." >&2
    exit 1
  fi
else
  TAG="v${VERSION#v}"
fi

BIN_NAME="hynext-server-${TAG}-linux-amd64"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== Downloading Hy2-Next ${TAG} ==="
curl -fSL --retry 3 -o "${TMP_DIR}/${BIN_NAME}" "${BASE_URL}/${BIN_NAME}"
curl -fSL --retry 3 -o "${TMP_DIR}/SHA256SUMS.txt" "${BASE_URL}/SHA256SUMS.txt"

EXPECTED_HASH="$(awk -v f="$BIN_NAME" '$2==f || $2=="*"f {print tolower($1); exit}' "${TMP_DIR}/SHA256SUMS.txt")"
if [[ -z "$EXPECTED_HASH" ]]; then
  echo "Error: checksum entry for ${BIN_NAME} not found in SHA256SUMS.txt." >&2
  exit 1
fi
ACTUAL_HASH="$(sha256sum "${TMP_DIR}/${BIN_NAME}" | awk '{print tolower($1)}')"
if [[ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]]; then
  echo "Error: SHA-256 mismatch! expected=${EXPECTED_HASH} actual=${ACTUAL_HASH}" >&2
  exit 1
fi
echo "SHA-256 verified: ${ACTUAL_HASH}"

mkdir -p "$INSTALL_DIR"
DEST_BIN="${INSTALL_DIR}/${BIN_NAME}"
install -m 0755 "${TMP_DIR}/${BIN_NAME}" "${DEST_BIN}.tmp"
mv -f "${DEST_BIN}.tmp" "$DEST_BIN"

# Upgrade path: preserve existing server.env and systemd flags
if [[ -f "$UNIT_FILE" && -f "$ENV_FILE" ]]; then
  echo "=== Upgrading existing hynext-server to ${TAG} ==="
  PREV_BIN=""
  if [[ -L "$CUR_LINK" ]]; then
    PREV_BIN="$(readlink -f "$CUR_LINK" || true)"
  else
    PREV_BIN="$(awk '/^ExecStart=/ {sub(/^ExecStart=/, "", $0); print $1; exit}' "$UNIT_FILE" || true)"
  fi

  cp -a "$UNIT_FILE" "${UNIT_FILE}.bak-pre-${TAG}"
  ln -sfn "$DEST_BIN" "$CUR_LINK"
  sed -i "s|^Description=.*|Description=hynext-server ${TAG}|" "$UNIT_FILE"
  sed -i -E "s|^ExecStart=[^ ]+|ExecStart=${CUR_LINK}|" "$UNIT_FILE"

  systemctl daemon-reload
  systemctl restart hynext-server
  sleep 2
  if ! systemctl is-active --quiet hynext-server; then
    echo "Error: hynext-server failed to start after upgrade; rolling back." >&2
    if [[ -n "$PREV_BIN" && -f "$PREV_BIN" ]]; then
      ln -sfn "$PREV_BIN" "$CUR_LINK"
    fi
    cp -a "${UNIT_FILE}.bak-pre-${TAG}" "$UNIT_FILE"
    systemctl daemon-reload
    systemctl restart hynext-server || true
    journalctl -u hynext-server -n 30 --no-pager || true
    exit 1
  fi
  echo "Upgraded successfully to ${TAG}."
  systemctl status hynext-server --no-pager -l | head -n 10
  exit 0
fi

# Fresh install path
echo "=== Fresh install of hynext-server ${TAG} ==="
if ! command -v openssl >/dev/null 2>&1; then
  echo "Error: openssl is required for fresh install (PSK / self-signed cert generation)." >&2
  exit 1
fi

PSK="$(openssl rand -hex 32)"
umask 077
printf 'HYNEXT_PSK=%s\n' "$PSK" > "$ENV_FILE"
chmod 600 "$ENV_FILE"

SNI="${DOMAIN:-hynext.local}"
if [[ -z "$TLS_CERT" || -z "$TLS_KEY" ]]; then
  TLS_CERT="${INSTALL_DIR}/tls.crt"
  TLS_KEY="${INSTALL_DIR}/tls.key"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$TLS_KEY" -out "$TLS_CERT" \
    -days 3650 -subj "/CN=${SNI}" >/dev/null 2>&1
  chmod 600 "$TLS_KEY"
  chmod 644 "$TLS_CERT"
fi

rand_u16() {
  od -An -N2 -tu2 /dev/urandom | tr -d '[:space:]'
}

port_in_use() {
  local p="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -Huln 2>/dev/null | awk '{print $4}' | grep -Eq ":${p}$" && return 0
    ss -Htln 2>/dev/null | awk '{print $4}' | grep -Eq ":${p}$" && return 0
  fi
  return 1
}

if [[ "$LISTEN" == "auto" ]]; then
  PICKED_PORT=""
  for _ in $(seq 1 20); do
    CAND=$((20000 + ($(rand_u16) % 35000)))
    if ! port_in_use "$CAND"; then
      PICKED_PORT="$CAND"
      break
    fi
  done
  if [[ -z "$PICKED_PORT" ]]; then
    PICKED_PORT=$((20000 + ($(rand_u16) % 35000)))
  fi
  LISTEN=":${PICKED_PORT}"
fi

PORT="${LISTEN##*:}"
ln -sfn "$DEST_BIN" "$CUR_LINK"
EXEC_ARGS="-listen ${LISTEN} -quic=true -quic-obfs=true -quic-obfs-mode ${OBFS_MODE} -max-rate-mbps ${MAX_RATE_MBPS} -tls=true -tls-cert ${TLS_CERT} -tls-key ${TLS_KEY} -mimic-hop builtin"
if [[ -n "$DECOY_UPSTREAM" ]]; then
  EXEC_ARGS="${EXEC_ARGS} -decoy-upstream ${DECOY_UPSTREAM}"
fi

cat > "$UNIT_FILE" <<EOF
[Unit]
Description=hynext-server ${TAG}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${ENV_FILE}
ExecStart=${CUR_LINK} ${EXEC_ARGS}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

ACTIVE_PORT_RANGE=""
if [[ "$PORT_RANGE" == "auto" ]]; then
  if command -v nft >/dev/null 2>&1; then
    for _ in $(seq 1 20); do
      WIDTH=$((120 + ($(rand_u16) % 141)))
      START=$((20000 + ($(rand_u16) % 39501)))
      END=$((START + WIDTH))
      if [[ "$END" -le 59999 ]] && { [[ "$PORT" -lt "$START" ]] || [[ "$PORT" -gt "$END" ]]; }; then
        ACTIVE_PORT_RANGE="${START}-${END}"
        break
      fi
    done
  fi
elif [[ "$PORT_RANGE" != "none" && -n "$PORT_RANGE" ]]; then
  ACTIVE_PORT_RANGE="$PORT_RANGE"
fi

if [[ -n "$ACTIVE_PORT_RANGE" ]] && command -v nft >/dev/null 2>&1; then
  nft add table ip hynext_nat 2>/dev/null || true
  nft 'add chain ip hynext_nat prerouting { type nat hook prerouting priority dstnat; policy accept; }' 2>/dev/null || true
  nft add rule ip hynext_nat prerouting udp dport "$ACTIVE_PORT_RANGE" redirect to ":$PORT" 2>/dev/null || true
fi

systemctl daemon-reload
systemctl enable --now hynext-server
sleep 2
if ! systemctl is-active --quiet hynext-server; then
  echo "Error: hynext-server failed to start." >&2
  journalctl -u hynext-server -n 30 --no-pager || true
  exit 1
fi

HOST="${DOMAIN:-}"
if [[ -z "$HOST" ]]; then
  HOST="$(curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null || echo 'YOUR_SERVER_IP')"
fi

URI="hynext://${PSK}@${HOST}:${PORT}?transport=auto&obfs_mode=stun&sni=${SNI}&mimic_hop=1"
if [[ -n "$ACTIVE_PORT_RANGE" ]]; then
  URI="${URI}&udp_range=${ACTIVE_PORT_RANGE}"
fi
URI="${URI}#HyNext"
echo ""
echo "=== Hy2-Next ${TAG} is running ==="
echo "Service:    systemctl status hynext-server"
echo "Listen:     ${LISTEN}"
if [[ -n "$ACTIVE_PORT_RANGE" ]]; then
  echo "Port hop:   ${ACTIVE_PORT_RANGE} (nftables UDP redirect -> :${PORT})"
else
  echo "Port hop:   disabled (install nftables or pass --port-range START-END)"
fi
echo "Share URI (keep secret):"
echo "  ${URI}"
if [[ -n "$ACTIVE_PORT_RANGE" ]]; then
  echo "CLI client example:"
  echo "  hynext-client-current.exe -listen 127.0.0.1:1088 -udp-port-range ${ACTIVE_PORT_RANGE} -uri \"${URI}\""
fi
if [[ "$TLS_CERT" == "${INSTALL_DIR}/tls.crt" ]]; then
  echo ""
  echo "Note: a self-signed certificate was generated."
  echo "Enable 'insecure' on the client or re-run with real --tls-cert / --tls-key."
fi
