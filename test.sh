#!/usr/bin/env bash
# OpenBase test script (Linux / macOS) — runs the automated test suite.
set -e
cd "$(dirname "$0")"
if ! command -v go >/dev/null 2>&1; then
  echo "[ERROR] Go was not found on PATH. Install from https://go.dev/dl/"
  exit 1
fi
echo "=== OpenBase test suite ==="
echo
go vet .
go test -count=1 -v .
echo
echo "All tests passed."
