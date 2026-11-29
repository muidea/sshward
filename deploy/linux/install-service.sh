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
  if [[ -x "$APP_DIR/bastion-gateway" ]]; then
    BIN_PATH="$APP_DIR/bastion-gateway"
  else
    BIN_PATH="$APP_DIR/target/release/bastion-gateway"
  fi
fi

if [[ ! -x "$BIN_PATH" ]]; then
  echo "Binary not found or not executable: $BIN_PATH" >&2
  echo "Use a prebuilt release archive or build from source with: cargo build --release --locked" >&2
  exit 1
fi

ENV_FILE="$APP_DIR/data/secrets.env"
if [[ ! -f "$ENV_FILE" ]]; then
  echo "Missing secrets file: $ENV_FILE" >&2
  echo "Create it first from deploy/secrets.env.example (chmod 600 data/secrets.env)." >&2
  exit 1
fi

if [[ "$SCOPE_FLAG" == "--user" ]]; then
  "$BIN_PATH" --work-dir "$APP_DIR" --env-file "$ENV_FILE" service install --user
else
  "$BIN_PATH" --work-dir "$APP_DIR" --env-file "$ENV_FILE" service install
fi
