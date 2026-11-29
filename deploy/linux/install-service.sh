#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCOPE_FLAG=""
BIN_PATH=""

for arg in "$@"; do
  if [[ "$arg" == "--user" ]]; then
    SCOPE_FLAG="--user"
  elif [[ -z "$BIN_PATH" ]]; then
    BIN_PATH="$arg"
  fi
done

if [[ -z "$BIN_PATH" ]]; then
  if [[ -x "$APP_DIR/sshward" ]]; then
    BIN_PATH="$APP_DIR/sshward"
  else
    BIN_PATH="$APP_DIR/target/release/sshward"
  fi
fi

if [[ ! -x "$BIN_PATH" ]]; then
  echo "Binary not found or not executable: $BIN_PATH" >&2
  echo "Use a prebuilt release archive or build from source with: cargo build --release --locked" >&2
  exit 1
fi

DATA_DIR="$APP_DIR/data"
ENV_FILE="$DATA_DIR/secrets.env"
if [[ ! -f "$ENV_FILE" ]]; then
  mkdir -p "$DATA_DIR"
  gen_hex32() {
    if command -v openssl >/dev/null 2>&1; then
      openssl rand -hex 32
    else
      od -An -tx1 -N32 /dev/urandom | tr -d ' \n'
    fi
  }
  cat > "$ENV_FILE" <<EOF
SSHWARD_JWT_SECRET="$(gen_hex32)"
SSHWARD_VAULT_MASTER_KEY="$(gen_hex32)"
SSHWARD_INIT_ADMIN_USER="admin"
SSHWARD_INIT_ADMIN_PASSWORD="ChangeMe@2026!"
RUST_LOG="info"
EOF
  chmod 600 "$ENV_FILE"
  echo "Generated $ENV_FILE with random secrets (default initial login: admin / ChangeMe@2026!). Back up SSHWARD_VAULT_MASTER_KEY safely."
fi

if [[ "$SCOPE_FLAG" == "--user" ]]; then
  "$BIN_PATH" --work-dir "$APP_DIR" --env-file "$ENV_FILE" service install --user
else
  "$BIN_PATH" --work-dir "$APP_DIR" --env-file "$ENV_FILE" service install
fi
