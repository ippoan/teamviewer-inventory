#!/usr/bin/env bash
# Signature interop test with a THROWAWAY key (never the production key):
#   openssl makes an RSA 3072 key -> the Worker's src/sign.ts signs agent/body.ps1 ->
#   openssl verifies -> (if pwsh is installed) the launcher's PowerShell verify function checks it.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

VERSION=7
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$tmp/key.pem" 2>/dev/null
openssl pkey -in "$tmp/key.pem" -pubout -out "$tmp/pub.pem"
node scripts/pem-to-xml.mjs "$tmp/pub.pem" > "$tmp/pub.xml"
node scripts/sign-with-worker.mjs "$tmp/key.pem" "$VERSION" agent/body.ps1 > "$tmp/sig.bin"

msg() { printf 'tv-inventory-agent\n%s\n' "$1"; cat "$2"; }

msg "$VERSION" agent/body.ps1 > "$tmp/msg.bin"
openssl dgst -sha256 -verify "$tmp/pub.pem" -signature "$tmp/sig.bin" "$tmp/msg.bin"

# negative: one changed byte, and the same script under another version
cp agent/body.ps1 "$tmp/tampered.ps1"
printf 'X' | dd of="$tmp/tampered.ps1" bs=1 seek=0 conv=notrunc status=none
msg "$VERSION" "$tmp/tampered.ps1" > "$tmp/msg-tampered.bin"
if openssl dgst -sha256 -verify "$tmp/pub.pem" -signature "$tmp/sig.bin" "$tmp/msg-tampered.bin" >/dev/null 2>&1; then
  echo "FAIL: tampered script verified"; exit 1
fi
msg "$((VERSION + 1))" agent/body.ps1 > "$tmp/msg-ver.bin"
if openssl dgst -sha256 -verify "$tmp/pub.pem" -signature "$tmp/sig.bin" "$tmp/msg-ver.bin" >/dev/null 2>&1; then
  echo "FAIL: signature accepted under another version"; exit 1
fi
echo "openssl: tampered byte and other version are rejected"

if command -v pwsh >/dev/null 2>&1; then
  pwsh -NoProfile -File agent/tests/launcher.tests.ps1 \
    -PublicKeyXmlPath "$tmp/pub.xml" -ScriptPath agent/body.ps1 -SignaturePath "$tmp/sig.bin" -Version "$VERSION"
elif [ "${REQUIRE_PWSH:-}" = "1" ]; then
  echo "FAIL: pwsh is required (REQUIRE_PWSH=1) but not installed"; exit 1
else
  echo "pwsh not found: PowerShell verification skipped (CI runs it)"
fi
