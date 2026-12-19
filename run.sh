#!/usr/bin/env bash
# OpenBase launcher (Linux / macOS).
cd "$(dirname "$0")"
if [ ! -f ./openbase ]; then
  echo "openbase binary not found. Run ./build.sh first."
  exit 1
fi
echo "Starting OpenBase... Dashboard: http://localhost:8080"
echo "Press Ctrl+C to stop."
exec ./openbase "$@"
