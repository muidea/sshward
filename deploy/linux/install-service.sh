#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN_PATH="${1:-$APP_DIR/target/release/bastion-gateway}"
SCOPE_FLAG="${2:-}"

if [[ ! -x "$BIN_PATH" ]]; then
  echo "Binary not found or not executable: $BIN_PATH" >&2
  echo "Build first with: cargo build --release --locked" >&2
  exit 1
fi

if [[ "$SCOPE_FLAG" == "--user" ]]; then
  "$BIN_PATH" --work-dir "$APP_DIR" --env-file "$APP_DIR/data/secrets.env" service install --user
else
  "$BIN_PATH" --work-dir "$APP_DIR" --env-file "$APP_DIR/data/secrets.env" service install
fi
