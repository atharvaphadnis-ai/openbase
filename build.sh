#!/usr/bin/env bash
# OpenBase build script (Linux / macOS).
# Checks for Go, downloads dependencies and builds the `openbase` binary
# with the embedded dashboard frontend.
set -e
cd "$(dirname "$0")"

echo
echo "=== OpenBase build ==="
echo

if ! command -v go >/dev/null 2>&1; then
  echo "[ERROR] Go was not found on PATH."
  echo "Install Go 1.22 or newer from https://go.dev/dl/ and retry."
  exit 1
fi
echo "[1/3] Using $(go version)"

echo "[2/3] Downloading dependencies (modernc.org/sqlite, x/crypto, paho.mqtt)..."
go mod download

echo "[3/3] Building openbase (frontend is embedded automatically)..."
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o openbase .

echo
echo "Build succeeded: ./openbase"
echo "Run it with ./run.sh (or: ./openbase)"
