#!/usr/bin/env bash
# Start real proxy daemons (tinyproxy, squid, dante) and run
# `tests/real_proxies.rs` against both `rustls` and `native-tls`.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONF_DIR="$REPO_ROOT/tests/real_proxies"

TINYPROXY_PORT="${TINYPROXY_PORT:-18881}"
TINYPROXY_AUTH_PORT="${TINYPROXY_AUTH_PORT:-18882}"
SQUID_HTTP_PORT="${SQUID_HTTP_PORT:-13128}"
SQUID_AUTH_HTTP_PORT="${SQUID_AUTH_HTTP_PORT:-13129}"
SQUID_HTTPS_PORT="${SQUID_HTTPS_PORT:-13443}"
SQUID_AUTH_HTTPS_PORT="${SQUID_AUTH_HTTPS_PORT:-13444}"
DANTE_PORT="${DANTE_PORT:-11081}"
DANTE_AUTH_PORT="${DANTE_AUTH_PORT:-11082}"

TINYPROXY_USER="tpuser"
TINYPROXY_PASS="tp-real-secret-991"
SQUID_USER="squser"
SQUID_PASS="sq-real-secret-992"
DANTE_USER="oplproxytest"
DANTE_PASS="dt-real-secret-993"

if [ "$(id -u)" -eq 0 ]; then
  SUDO=""
  EFFECTIVE_USER_LINE="cache_effective_user proxy"
else
  SUDO="sudo"
  EFFECTIVE_USER_LINE=""
fi

for cmd in tinyproxy squid danted openssl htpasswd python3 cargo; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "missing required command: $cmd" >&2
    exit 1
  fi
done

RUNTIME_DIR="$(mktemp -d /tmp/opl-real-proxies.XXXXXX)"
chmod 777 "$RUNTIME_DIR"
# Ubuntu's default AppArmor profile for tinyproxy restricts config files to
# /etc/tinyproxy/** and log files to /var/log/tinyproxy/**.
TP_RUN_ID="opl-test-$$"
TP_CONF_DIR="/etc/tinyproxy"
TP_LOG_DIR="/var/log/tinyproxy"
PIDS=()

cleanup() {
  set +e
  for pid in "${PIDS[@]}"; do
    if [ -n "$pid" ]; then
      $SUDO kill "$pid" 2>/dev/null || kill "$pid" 2>/dev/null || true
    fi
  done
  if [ -f "$RUNTIME_DIR/squid.pid" ]; then
    $SUDO kill "$(cat "$RUNTIME_DIR/squid.pid")" 2>/dev/null || kill "$(cat "$RUNTIME_DIR/squid.pid")" 2>/dev/null || true
  fi
  sleep 0.2
  $SUDO rm -f \
    "$TP_CONF_DIR/$TP_RUN_ID.conf" \
    "$TP_CONF_DIR/$TP_RUN_ID-auth.conf" \
    "$TP_CONF_DIR/$TP_RUN_ID.filter" \
    "$TP_LOG_DIR/$TP_RUN_ID.log" \
    "$TP_LOG_DIR/$TP_RUN_ID-auth.log" 2>/dev/null || true
  $SUDO rm -rf "$RUNTIME_DIR" 2>/dev/null || rm -rf "$RUNTIME_DIR" 2>/dev/null || true
}
trap cleanup EXIT

wait_for_port() {
  local port="$1"
  local name="$2"
  local diag_file="${3:-}"
  for _ in $(seq 1 50); do
    if python3 -c "import socket; s = socket.create_connection(('127.0.0.1', $port), 0.5); s.close()" 2>/dev/null; then
      return 0
    fi
    sleep 0.2
  done
  echo "timed out waiting for $name on 127.0.0.1:$port" >&2
  if [ -n "$diag_file" ] && [ -f "$diag_file" ]; then
    echo "--- $diag_file ---" >&2
    cat "$diag_file" >&2
  fi
  return 1
}

render_template() {
  local src="$1"
  local dst="$2"
  sed \
    -e "s|@RUNTIME_DIR@|$RUNTIME_DIR|g" \
    -e "s|@TP_CONF_DIR@|$TP_CONF_DIR|g" \
    -e "s|@TP_LOG_DIR@|$TP_LOG_DIR|g" \
    -e "s|@TP_RUN_ID@|$TP_RUN_ID|g" \
    -e "s|@EFFECTIVE_USER_LINE@|$EFFECTIVE_USER_LINE|g" \
    -e "s|@TINYPROXY_PORT@|$TINYPROXY_PORT|g" \
    -e "s|@TINYPROXY_AUTH_PORT@|$TINYPROXY_AUTH_PORT|g" \
    -e "s|@TINYPROXY_USER@|$TINYPROXY_USER|g" \
    -e "s|@TINYPROXY_PASS@|$TINYPROXY_PASS|g" \
    -e "s|@SQUID_HTTP_PORT@|$SQUID_HTTP_PORT|g" \
    -e "s|@SQUID_AUTH_HTTP_PORT@|$SQUID_AUTH_HTTP_PORT|g" \
    -e "s|@SQUID_HTTPS_PORT@|$SQUID_HTTPS_PORT|g" \
    -e "s|@SQUID_AUTH_HTTPS_PORT@|$SQUID_AUTH_HTTPS_PORT|g" \
    -e "s|@DANTE_PORT@|$DANTE_PORT|g" \
    -e "s|@DANTE_AUTH_PORT@|$DANTE_AUTH_PORT|g" \
    "$src" > "$dst"
}

# 1. Start tinyproxy (open + filter, and BasicAuth) using AppArmor-permitted paths.
$SUDO mkdir -p "$TP_CONF_DIR" "$TP_LOG_DIR"
render_template "$CONF_DIR/tinyproxy.conf.in" "$RUNTIME_DIR/tinyproxy.conf"
render_template "$CONF_DIR/tinyproxy-auth.conf.in" "$RUNTIME_DIR/tinyproxy-auth.conf"
$SUDO cp "$CONF_DIR/tinyproxy.filter" "$TP_CONF_DIR/$TP_RUN_ID.filter"
$SUDO cp "$RUNTIME_DIR/tinyproxy.conf" "$TP_CONF_DIR/$TP_RUN_ID.conf"
$SUDO cp "$RUNTIME_DIR/tinyproxy-auth.conf" "$TP_CONF_DIR/$TP_RUN_ID-auth.conf"
$SUDO chmod 644 "$TP_CONF_DIR/$TP_RUN_ID.filter" "$TP_CONF_DIR/$TP_RUN_ID.conf" "$TP_CONF_DIR/$TP_RUN_ID-auth.conf"
$SUDO touch "$TP_LOG_DIR/$TP_RUN_ID.log" "$TP_LOG_DIR/$TP_RUN_ID-auth.log"
$SUDO chmod 666 "$TP_LOG_DIR/$TP_RUN_ID.log" "$TP_LOG_DIR/$TP_RUN_ID-auth.log"

nohup tinyproxy -d -c "$TP_CONF_DIR/$TP_RUN_ID.conf" >"$RUNTIME_DIR/tinyproxy.stdout" 2>&1 </dev/null &
PIDS+=("$!")
nohup tinyproxy -d -c "$TP_CONF_DIR/$TP_RUN_ID-auth.conf" >"$RUNTIME_DIR/tinyproxy-auth.stdout" 2>&1 </dev/null &
PIDS+=("$!")

wait_for_port "$TINYPROXY_PORT" "tinyproxy open" "$RUNTIME_DIR/tinyproxy.stdout"
wait_for_port "$TINYPROXY_AUTH_PORT" "tinyproxy auth" "$RUNTIME_DIR/tinyproxy-auth.stdout"

# 2. Generate ephemeral CA and TLS certificate for squid https_port.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout "$RUNTIME_DIR/ca.key" -out "$RUNTIME_DIR/ca.crt" \
  -subj "/CN=RealProxyTestCA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

openssl req -newkey rsa:2048 -nodes \
  -keyout "$RUNTIME_DIR/squid.key" -out "$RUNTIME_DIR/squid.csr" \
  -subj "/CN=127.0.0.1" 2>/dev/null

cat > "$RUNTIME_DIR/squid-ext.cnf" <<'EOF'
basicConstraints=CA:FALSE
subjectAltName=IP:127.0.0.1,DNS:localhost
extendedKeyUsage=serverAuth
EOF

openssl x509 -req -in "$RUNTIME_DIR/squid.csr" \
  -CA "$RUNTIME_DIR/ca.crt" -CAkey "$RUNTIME_DIR/ca.key" -CAcreateserial \
  -out "$RUNTIME_DIR/squid.crt" -days 1 \
  -extfile "$RUNTIME_DIR/squid-ext.cnf" 2>/dev/null

htpasswd -nbB "$SQUID_USER" "$SQUID_PASS" > "$RUNTIME_DIR/squid.passwd"
chmod -R a+rX "$RUNTIME_DIR"
chmod 777 "$RUNTIME_DIR"

# 3. Start squid-openssl (HTTP open/auth + HTTPS open/auth).
render_template "$CONF_DIR/squid.conf.in" "$RUNTIME_DIR/squid.conf"
touch "$RUNTIME_DIR/squid-access.log" "$RUNTIME_DIR/squid-cache.log"
chmod 666 "$RUNTIME_DIR/squid-access.log" "$RUNTIME_DIR/squid-cache.log"
nohup squid -N -f "$RUNTIME_DIR/squid.conf" >"$RUNTIME_DIR/squid.stdout" 2>&1 </dev/null &
PIDS+=("$!")

wait_for_port "$SQUID_HTTP_PORT" "squid http" "$RUNTIME_DIR/squid-cache.log"
wait_for_port "$SQUID_AUTH_HTTP_PORT" "squid auth http" "$RUNTIME_DIR/squid-cache.log"
wait_for_port "$SQUID_HTTPS_PORT" "squid https" "$RUNTIME_DIR/squid-cache.log"
wait_for_port "$SQUID_AUTH_HTTPS_PORT" "squid auth https" "$RUNTIME_DIR/squid-cache.log"

# 4. Ensure system user exists for Dante SOCKS5 username authentication.
if ! id "$DANTE_USER" >/dev/null 2>&1; then
  $SUDO useradd -M -s /usr/sbin/nologin "$DANTE_USER"
fi
printf '%s:%s\n' "$DANTE_USER" "$DANTE_PASS" | $SUDO chpasswd

# 5. Start Dante SOCKS5 (open + auth).
render_template "$CONF_DIR/dante-noauth.conf.in" "$RUNTIME_DIR/dante-noauth.conf"
render_template "$CONF_DIR/dante-auth.conf.in" "$RUNTIME_DIR/dante-auth.conf"
touch "$RUNTIME_DIR/dante-noauth.log" "$RUNTIME_DIR/dante-auth.log"
chmod 666 "$RUNTIME_DIR/dante-noauth.log" "$RUNTIME_DIR/dante-auth.log"

nohup $SUDO danted -f "$RUNTIME_DIR/dante-noauth.conf" >"$RUNTIME_DIR/dante-noauth.stdout" 2>&1 </dev/null &
PIDS+=("$!")
nohup $SUDO danted -f "$RUNTIME_DIR/dante-auth.conf" >"$RUNTIME_DIR/dante-auth.stdout" 2>&1 </dev/null &
PIDS+=("$!")

wait_for_port "$DANTE_PORT" "dante open" "$RUNTIME_DIR/dante-noauth.log"
wait_for_port "$DANTE_AUTH_PORT" "dante auth" "$RUNTIME_DIR/dante-auth.log"

export REAL_PROXY_TINYPROXY="127.0.0.1:$TINYPROXY_PORT"
export REAL_PROXY_TINYPROXY_AUTH="127.0.0.1:$TINYPROXY_AUTH_PORT"
export REAL_PROXY_TINYPROXY_USER="$TINYPROXY_USER"
export REAL_PROXY_TINYPROXY_PASS="$TINYPROXY_PASS"
export REAL_PROXY_TINYPROXY_LOG="$TP_LOG_DIR/$TP_RUN_ID.log"
export REAL_PROXY_TINYPROXY_AUTH_LOG="$TP_LOG_DIR/$TP_RUN_ID-auth.log"

export REAL_PROXY_SQUID_HTTP="127.0.0.1:$SQUID_HTTP_PORT"
export REAL_PROXY_SQUID_AUTH_HTTP="127.0.0.1:$SQUID_AUTH_HTTP_PORT"
export REAL_PROXY_SQUID_HTTPS="127.0.0.1:$SQUID_HTTPS_PORT"
export REAL_PROXY_SQUID_AUTH_HTTPS="127.0.0.1:$SQUID_AUTH_HTTPS_PORT"
export REAL_PROXY_SQUID_USER="$SQUID_USER"
export REAL_PROXY_SQUID_PASS="$SQUID_PASS"
export REAL_PROXY_SQUID_CA_CERT="$RUNTIME_DIR/ca.crt"
export REAL_PROXY_SQUID_LOG="$RUNTIME_DIR/squid-access.log"

export REAL_PROXY_DANTE="127.0.0.1:$DANTE_PORT"
export REAL_PROXY_DANTE_AUTH="127.0.0.1:$DANTE_AUTH_PORT"
export REAL_PROXY_DANTE_USER="$DANTE_USER"
export REAL_PROXY_DANTE_PASS="$DANTE_PASS"
export REAL_PROXY_DANTE_LOG="$RUNTIME_DIR/dante-noauth.log"
export REAL_PROXY_DANTE_AUTH_LOG="$RUNTIME_DIR/dante-auth.log"

cd "$REPO_ROOT"
echo "=== Running real-proxy integration tests (rustls) ==="
cargo test --test real_proxies -- --ignored --nocapture

echo "=== Running real-proxy integration tests (native-tls) ==="
cargo test --test real_proxies --no-default-features --features native-tls -- --ignored --nocapture
