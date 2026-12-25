#!/usr/bin/env bash
# Start real proxy daemons (apache2 mod_proxy, squid-openssl, dante-server) and
# run `tests/real_proxies.rs` against both `rustls` and `native-tls`.
#
# All passwords are generated randomly per run. Dante SOCKS5 username/password
# auth requires a system account on Linux, so that test only runs when CI=true
# (or when REAL_PROXY_ALLOW_TEMP_USER=1 is explicitly set); the temporary
# non-login account is randomly named and always removed on exit.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONF_DIR="$REPO_ROOT/tests/real_proxies"

APACHE_PORT="${APACHE_PORT:-18881}"
APACHE_AUTH_PORT="${APACHE_AUTH_PORT:-18882}"
SQUID_HTTP_PORT="${SQUID_HTTP_PORT:-13128}"
SQUID_AUTH_HTTP_PORT="${SQUID_AUTH_HTTP_PORT:-13129}"
SQUID_HTTPS_PORT="${SQUID_HTTPS_PORT:-13443}"
SQUID_AUTH_HTTPS_PORT="${SQUID_AUTH_HTTPS_PORT:-13444}"
DANTE_PORT="${DANTE_PORT:-11081}"
DANTE_AUTH_PORT="${DANTE_AUTH_PORT:-11082}"

for cmd in apache2 squid danted openssl htpasswd python3 cargo; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "missing required command: $cmd" >&2
    exit 1
  fi
done

APACHE_USER="apuser"
APACHE_PASS="$(openssl rand -hex 16)"
SQUID_USER="squser"
SQUID_PASS="$(openssl rand -hex 16)"

RUN_DANTE_AUTH=0
if [ "${CI:-}" = "true" ] || [ "${REAL_PROXY_ALLOW_TEMP_USER:-}" = "1" ]; then
  RUN_DANTE_AUTH=1
fi

if [ "$(id -u)" -eq 0 ]; then
  SUDO=""
  EFFECTIVE_USER_LINE="cache_effective_user proxy"
  APACHE_USER_GROUP_LINES="User www-data\nGroup www-data"
  DANTE_NOAUTH_USER_LINES="user.privileged: root\nuser.unprivileged: nobody"
else
  SUDO="sudo"
  EFFECTIVE_USER_LINE=""
  APACHE_USER_GROUP_LINES=""
  DANTE_NOAUTH_USER_LINES="user.unprivileged: $(id -un)"
fi

RUNTIME_DIR="$(mktemp -d /tmp/opl-real-proxies.XXXXXX)"
chmod 777 "$RUNTIME_DIR"
PIDS=()
CREATED_DANTE_USER=""

cleanup() {
  set +e
  for pid in "${PIDS[@]}"; do
    if [ -n "$pid" ]; then
      kill "$pid" 2>/dev/null || { [ "$RUN_DANTE_AUTH" -eq 1 ] && $SUDO kill "$pid" 2>/dev/null; } || true
    fi
  done
  for pf in "$RUNTIME_DIR/apache2.pid" "$RUNTIME_DIR/squid.pid"; do
    if [ -f "$pf" ]; then
      kill "$(cat "$pf")" 2>/dev/null || { [ "$RUN_DANTE_AUTH" -eq 1 ] && $SUDO kill "$(cat "$pf")" 2>/dev/null; } || true
    fi
  done
  sleep 0.2
  if [ -n "$CREATED_DANTE_USER" ]; then
    $SUDO userdel "$CREATED_DANTE_USER" 2>/dev/null || true
  fi
  rm -rf "$RUNTIME_DIR" 2>/dev/null || { [ "$RUN_DANTE_AUTH" -eq 1 ] && $SUDO rm -rf "$RUNTIME_DIR" 2>/dev/null; } || true
}
trap cleanup EXIT

wait_for_port() {
  local port="$1"
  local name="$2"
  shift 2
  for _ in $(seq 1 50); do
    if python3 -c "import socket; s = socket.create_connection(('127.0.0.1', $port), 0.5); s.close()" 2>/dev/null; then
      return 0
    fi
    sleep 0.2
  done
  echo "timed out waiting for $name on 127.0.0.1:$port" >&2
  for diag_file in "$@"; do
    if [ -n "$diag_file" ] && [ -s "$diag_file" ]; then
      echo "--- $diag_file ---" >&2
      cat "$diag_file" >&2
    fi
  done
  return 1
}

render_template() {
  local src="$1"
  local dst="$2"
  sed \
    -e "s|@RUNTIME_DIR@|$RUNTIME_DIR|g" \
    -e "s|@EFFECTIVE_USER_LINE@|$EFFECTIVE_USER_LINE|g" \
    -e "s|@APACHE_USER_GROUP_LINES@|$APACHE_USER_GROUP_LINES|g" \
    -e "s|@DANTE_NOAUTH_USER_LINES@|$DANTE_NOAUTH_USER_LINES|g" \
    -e "s|@APACHE_PORT@|$APACHE_PORT|g" \
    -e "s|@APACHE_AUTH_PORT@|$APACHE_AUTH_PORT|g" \
    -e "s|@SQUID_HTTP_PORT@|$SQUID_HTTP_PORT|g" \
    -e "s|@SQUID_AUTH_HTTP_PORT@|$SQUID_AUTH_HTTP_PORT|g" \
    -e "s|@SQUID_HTTPS_PORT@|$SQUID_HTTPS_PORT|g" \
    -e "s|@SQUID_AUTH_HTTPS_PORT@|$SQUID_AUTH_HTTPS_PORT|g" \
    -e "s|@DANTE_PORT@|$DANTE_PORT|g" \
    -e "s|@DANTE_AUTH_PORT@|$DANTE_AUTH_PORT|g" \
    "$src" > "$dst"
}

run_cargo_real_proxies() {
  local label="$1"
  local expected_passed="$2"
  shift 2
  local out_file="$RUNTIME_DIR/cargo-$label.out"

  echo "=== Running real-proxy integration tests ($label) ==="
  set +e
  "$@" 2>&1 | tee "$out_file"
  local status="${PIPESTATUS[0]}"
  set -e
  if [ "$status" -ne 0 ]; then
    return "$status"
  fi
  if ! grep -q "test result: ok\. ${expected_passed} passed; 0 failed;" "$out_file"; then
    echo "expected ${expected_passed} passed tests in $label run, got:" >&2
    grep "test result:" "$out_file" >&2 || true
    return 1
  fi
}

# 1. Start Apache mod_proxy (open + ProxyMatch rule block, and BasicAuth).
htpasswd -nbB "$APACHE_USER" "$APACHE_PASS" > "$RUNTIME_DIR/apache2.passwd"
render_template "$CONF_DIR/apache2.conf.in" "$RUNTIME_DIR/apache2.conf"
touch "$RUNTIME_DIR/apache2-access.log" "$RUNTIME_DIR/apache2-error.log"
chmod 666 "$RUNTIME_DIR/apache2-access.log" "$RUNTIME_DIR/apache2-error.log"
chmod 644 "$RUNTIME_DIR/apache2.passwd" "$RUNTIME_DIR/apache2.conf"

nohup apache2 -DFOREGROUND -f "$RUNTIME_DIR/apache2.conf" >"$RUNTIME_DIR/apache2.stdout" 2>&1 </dev/null &
PIDS+=("$!")

wait_for_port "$APACHE_PORT" "apache2 open" "$RUNTIME_DIR/apache2.stdout" "$RUNTIME_DIR/apache2-error.log"
wait_for_port "$APACHE_AUTH_PORT" "apache2 auth" "$RUNTIME_DIR/apache2.stdout" "$RUNTIME_DIR/apache2-error.log"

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

wait_for_port "$SQUID_HTTP_PORT" "squid http" "$RUNTIME_DIR/squid.stdout" "$RUNTIME_DIR/squid-cache.log"
wait_for_port "$SQUID_AUTH_HTTP_PORT" "squid auth http" "$RUNTIME_DIR/squid.stdout" "$RUNTIME_DIR/squid-cache.log"
wait_for_port "$SQUID_HTTPS_PORT" "squid https" "$RUNTIME_DIR/squid.stdout" "$RUNTIME_DIR/squid-cache.log"
wait_for_port "$SQUID_AUTH_HTTPS_PORT" "squid auth https" "$RUNTIME_DIR/squid.stdout" "$RUNTIME_DIR/squid-cache.log"

# 4. Start Dante SOCKS5 (open; no system user or sudo required).
render_template "$CONF_DIR/dante-noauth.conf.in" "$RUNTIME_DIR/dante-noauth.conf"
touch "$RUNTIME_DIR/dante-noauth.log"
chmod 666 "$RUNTIME_DIR/dante-noauth.log"
nohup danted -f "$RUNTIME_DIR/dante-noauth.conf" >"$RUNTIME_DIR/dante-noauth.stdout" 2>&1 </dev/null &
PIDS+=("$!")
wait_for_port "$DANTE_PORT" "dante open" "$RUNTIME_DIR/dante-noauth.stdout" "$RUNTIME_DIR/dante-noauth.log"

# 5. Start Dante SOCKS5 username-auth ONLY in CI (or explicit local opt-in),
#    using a fresh randomly named non-login account removed on exit.
TEST_FILTER_ARGS=()
EXPECTED_TESTS=5
if [ "$RUN_DANTE_AUTH" -eq 1 ]; then
  DANTE_USER="opltest-$(openssl rand -hex 4)"
  DANTE_PASS="$(openssl rand -hex 16)"
  if id "$DANTE_USER" >/dev/null 2>&1; then
    echo "refusing to modify pre-existing system account: $DANTE_USER" >&2
    exit 1
  fi
  INTERRUPTED=0
  trap 'INTERRUPTED=1' INT TERM HUP
  CREATED_DANTE_USER="$DANTE_USER"
  (trap '' INT TERM HUP; $SUDO useradd --no-create-home --shell /usr/sbin/nologin "$DANTE_USER")
  trap - INT TERM HUP
  if [ "$INTERRUPTED" -eq 1 ]; then exit 130; fi
  printf '%s:%s\n' "$DANTE_USER" "$DANTE_PASS" | $SUDO chpasswd

  render_template "$CONF_DIR/dante-auth.conf.in" "$RUNTIME_DIR/dante-auth.conf"
  touch "$RUNTIME_DIR/dante-auth.log"
  chmod 666 "$RUNTIME_DIR/dante-auth.log"
  nohup $SUDO danted -f "$RUNTIME_DIR/dante-auth.conf" >"$RUNTIME_DIR/dante-auth.stdout" 2>&1 </dev/null &
  PIDS+=("$!")
  wait_for_port "$DANTE_AUTH_PORT" "dante auth" "$RUNTIME_DIR/dante-auth.stdout" "$RUNTIME_DIR/dante-auth.log"

  export REAL_PROXY_DANTE_AUTH="127.0.0.1:$DANTE_AUTH_PORT"
  export REAL_PROXY_DANTE_USER="$DANTE_USER"
  export REAL_PROXY_DANTE_PASS="$DANTE_PASS"
  export REAL_PROXY_DANTE_AUTH_LOG="$RUNTIME_DIR/dante-auth.log"
  EXPECTED_TESTS=6
else
  echo "Notice: skipping dante_socks5_auth_read_write_list_64mib_and_errors outside CI (requires creating a temporary system user; set REAL_PROXY_ALLOW_TEMP_USER=1 to opt in locally)."
  TEST_FILTER_ARGS=(--skip dante_socks5_auth_read_write_list_64mib_and_errors)
fi

export REAL_PROXY_APACHE="127.0.0.1:$APACHE_PORT"
export REAL_PROXY_APACHE_AUTH="127.0.0.1:$APACHE_AUTH_PORT"
export REAL_PROXY_APACHE_USER="$APACHE_USER"
export REAL_PROXY_APACHE_PASS="$APACHE_PASS"
export REAL_PROXY_APACHE_LOG="$RUNTIME_DIR/apache2-access.log"

export REAL_PROXY_SQUID_HTTP="127.0.0.1:$SQUID_HTTP_PORT"
export REAL_PROXY_SQUID_AUTH_HTTP="127.0.0.1:$SQUID_AUTH_HTTP_PORT"
export REAL_PROXY_SQUID_HTTPS="127.0.0.1:$SQUID_HTTPS_PORT"
export REAL_PROXY_SQUID_AUTH_HTTPS="127.0.0.1:$SQUID_AUTH_HTTPS_PORT"
export REAL_PROXY_SQUID_USER="$SQUID_USER"
export REAL_PROXY_SQUID_PASS="$SQUID_PASS"
export REAL_PROXY_SQUID_CA_CERT="$RUNTIME_DIR/ca.crt"
export REAL_PROXY_SQUID_LOG="$RUNTIME_DIR/squid-access.log"

export REAL_PROXY_DANTE="127.0.0.1:$DANTE_PORT"
export REAL_PROXY_DANTE_LOG="$RUNTIME_DIR/dante-noauth.log"

cd "$REPO_ROOT"
run_cargo_real_proxies "rustls" "$EXPECTED_TESTS" \
  cargo test --test real_proxies -- --include-ignored --nocapture "${TEST_FILTER_ARGS[@]}"

run_cargo_real_proxies "native-tls" "$EXPECTED_TESTS" \
  cargo test --test real_proxies --no-default-features --features native-tls -- --include-ignored --nocapture "${TEST_FILTER_ARGS[@]}"
