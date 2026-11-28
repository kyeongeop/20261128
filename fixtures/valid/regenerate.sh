#!/usr/bin/env bash
# Regenerate the binary fixtures used by the test suite.
# Requirement: gcc, ar, gzip on a Linux host. Run from this directory.
set -euo pipefail

cd "$(dirname "$0")"

mkdir -p bin lib dist

printf 'int main(void) { return 0; }\n' > bin/app.c
gcc -O2 -o bin/app bin/app.c

# Minimal WebAssembly module: magic/version, one () -> () type, name section.
python3 - <<'PY'
data = b"\x00asm\x01\x00\x00\x00"
data += b"\x01\x04\x01\x60\x00\x00"
payload = b"\x04name\x00\x00"
data += b"\x00" + bytes([len(payload)]) + payload
open("bin/app.wasm", "wb").write(data)
PY

printf 'release notes sample\n' > dist/notes.txt
gzip -n -k -f dist/notes.txt

printf 'artifact manifest\nline two\n' > dist/manifest.txt
ar rcs lib/libapp.a dist/manifest.txt

echo "fixtures regenerated in $(pwd)"
