#!/usr/bin/env bash
# Regenerates the reproducible-build comparison fixtures.
# Simulates one commit built on two machines (build-a, build-b).
set -euo pipefail
cd "$(dirname "$0")"

rm -rf build-a build-b
mkdir -p build-a/bin build-a/lib build-a/etc build-a/share
mkdir -p build-b/bin build-b/lib build-b/etc build-b/share

# --- ELF binaries -------------------------------------------------------
cat > /tmp/repro_fixture_app.c <<'C'
#include <stdio.h>
int main(void) { puts("release-app 1.4.2"); return 0; }
C
gcc -O2 -o build-a/bin/app /tmp/repro_fixture_app.c
cp build-a/bin/app build-b/bin/app
# Toolchain skew: different producer string in .comment.
printf 'GCC: (GNU) 15.2.0\0' > /tmp/comment-a.bin
printf 'GCC: (GNU) 14.3.1\0' > /tmp/comment-b.bin
objcopy --update-section .comment=/tmp/comment-a.bin build-a/bin/app
objcopy --update-section .comment=/tmp/comment-b.bin build-b/bin/app

# Volatile metadata only: identical binary except the build-id note.
gcc -O2 -o build-a/bin/helper /tmp/repro_fixture_app.c
cp build-a/bin/helper build-b/bin/helper
objcopy --dump-section .note.gnu.build-id=/tmp/buildid.bin build-a/bin/helper
python3 - <<'PY'
data = bytearray(open('/tmp/buildid.bin', 'rb').read())
data[-1] ^= 0xFF  # flip one build-id byte, keep size/layout
open('/tmp/buildid-b.bin', 'wb').write(bytes(data))
PY
objcopy --update-section .note.gnu.build-id=/tmp/buildid-b.bin build-b/bin/helper

# Metadata-only difference: same content, different permission bits.
printf '#!/bin/sh\necho helper\n' > build-a/bin/tool.sh
printf '#!/bin/sh\necho helper\n' > build-b/bin/tool.sh
chmod 755 build-a/bin/tool.sh
chmod 644 build-b/bin/tool.sh

# --- Text files ---------------------------------------------------------
cat > build-a/lib/config.txt <<'EOF'
app=release-app
version=1.4.2
built_at=2026-11-28T04:33:16Z
builder=builder-a
EOF
cat > build-b/lib/config.txt <<'EOF'
app=release-app
version=1.4.2
built_at=2026-11-28T04:41:02Z
builder=builder-b
EOF

# --- Binary file with unexplained difference ----------------------------
printf 'PAYLOAD\x00\x01\x02\x03fixed-region' > build-a/lib/data.bin
printf 'PAYLOAD\x00\x01\x02\x03mutated-region' > build-b/lib/data.bin

# --- File-set differences (source divergence) ---------------------------
echo "legacy module only shipped by builder A" > build-a/share/only-in-a.txt
echo "new module only shipped by builder B" > build-b/share/only-in-b.txt

# --- Identical file -----------------------------------------------------
for d in build-a build-b; do
  printf 'log_level=info\nthreads=8\n' > "$d/etc/settings.conf"
done

# --- Build manifests ------------------------------------------------------
cat > build-a/build-manifest.json <<'EOF'
{
  "commit": "ff17fcf8c123b039bee6a390cf117f5263b98ab8",
  "source_digest": "sha256:9f2c1c7a-source-tree",
  "builder": "builder-a",
  "toolchain": { "name": "gcc", "version": "15.2.0", "linker": "ld.bfd 2.44" }
}
EOF
cat > build-b/build-manifest.json <<'EOF'
{
  "commit": "ff17fcf8c123b039bee6a390cf117f5263b98ab8",
  "source_digest": "sha256:9f2c1c7a-source-tree",
  "builder": "builder-b",
  "toolchain": { "name": "gcc", "version": "14.3.1", "linker": "ld.bfd 2.44" }
}
EOF

echo "fixtures regenerated"
