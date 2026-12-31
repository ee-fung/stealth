#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
cargo build -p stealth-payload
PAYLOAD_SO="$ROOT/target/debug/libstealth_payload.so" cargo test --workspace
bash "$ROOT/tests/service_pid_test.sh"
