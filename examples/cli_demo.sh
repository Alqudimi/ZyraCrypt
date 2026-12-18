#!/usr/bin/env bash
# Full CLI walkthrough: install-free tour of the `zyracrypt` command.
# Run:  bash examples/cli_demo.sh
set -euo pipefail

cd "$(mktemp -d)"

echo "== version & capabilities =="
zyracrypt --version
zyracrypt info | head -6

echo "== generate password & key =="
PW=$(zyracrypt generate-password --length 24)
KEY=$(zyracrypt keygen)
echo "password: $PW"
echo "key:      $KEY"

echo "== encrypt / decrypt text =="
BLOB=$(zyracrypt encrypt-text "hello from the CLI 🚀" -p "$PW")
zyracrypt decrypt-text "$BLOB" -p "$PW"

echo "== encrypt / decrypt a file =="
echo "top secret contents" > demo.txt
zyracrypt encrypt demo.txt -p "$PW"
zyracrypt decrypt demo.txt.zc -p "$PW"
cat demo.txt

echo "== hash =="
zyracrypt hash demo.txt

echo "== environment health check =="
zyracrypt doctor | tail -8
zyracrypt doctor --json | python3 -c "import json, sys; report = json.load(sys.stdin); sys.exit(0 if report['status'] == 'ok' else 1)"
echo "environment status: ok"

echo "== wrong password fails safely =="
if zyracrypt decrypt demo.txt.zc -p "wrong-password" 2>/dev/null; then
  echo "ERROR: should have failed"; exit 1
else
  echo "rejected as expected ✔"
fi

echo "All CLI demo steps passed ✔ (see docs/16-cli-guide.md)"
