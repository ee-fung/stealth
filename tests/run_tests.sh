#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$ROOT/build"
g++ -std=c++20 -O2 -Wall -Wextra -D_GNU_SOURCE -I"$ROOT/src" "$ROOT/tests/path_rules_test.cpp" -o "$ROOT/build/path_rules_test"
"$ROOT/build/path_rules_test"
bash "$ROOT/tests/service_pid_test.sh"
