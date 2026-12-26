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

echo "== hybrid signing: keygen / sign / verify =="
HP="key-passphrase-demo"
zyracrypt hybrid-keygen --bundle signer.zck --public-out signer.pub.json -p "$HP"
zyracrypt sign demo.txt --bundle signer.zck -p "$HP"
zyracrypt verify demo.txt --sig demo.txt.sig.json --public signer.pub.json
zyracrypt verify demo.txt --sig demo.txt.sig.json --public signer.pub.json --json \
  | python3 -c "import json, sys; v = json.load(sys.stdin); sys.exit(0 if v['valid'] is True else 1)"
echo "json verdict: valid"
cp demo.txt demo.orig                  # snapshot the untampered file
echo "payload" >> demo.txt             # tamper
if zyracrypt verify demo.txt --sig demo.txt.sig.json --public signer.pub.json 2>/dev/null; then
  echo "ERROR: tampered file should not verify"; exit 1
else
  echo "tampering rejected as expected ✔"
fi
# verify exits 1 for the tampered file BY DESIGN; neutralize its exit code
# inside the pipe (pipefail) while the verdict JSON still flows to python
{ zyracrypt verify demo.txt --sig demo.txt.sig.json --public signer.pub.json --json 2>/dev/null || true; } \
  | python3 -c "import json, sys; v = json.load(sys.stdin); sys.exit(0 if v['valid'] is False else 1)"
echo "json verdict: fail-closed ✔"
mv demo.orig demo.txt                  # restore the untampered file

echo "== wrong password fails safely =="
if zyracrypt decrypt demo.txt.zc -p "wrong-password" 2>/dev/null; then
  echo "ERROR: should have failed"; exit 1
else
  echo "rejected as expected ✔"
fi

echo "All CLI demo steps passed ✔ (see docs/16-cli-guide.md)"
