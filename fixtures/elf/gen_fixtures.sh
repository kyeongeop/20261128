#!/usr/bin/env bash
# Regenerate the ELF fixtures under fixtures/elf/bundle.
# The bundle models one installed application:
#   app                 executable, RPATH '$ORIGIN/lib::/opt/legacy/lib'
#   lib/libmid.so       RUNPATH '$ORIGIN/../vendor:' (trailing empty entry)
#   vendor/libleaf.so.1 no search paths (multi-level chain leaf)
#   lib/libplain.so     RUNPATH '/opt/app/lib' (clean, allowed by config)
#   lib/librel.so       RPATH 'lib:$ORIGIN/sub' (relative entry)
#   lib/libbroken.so    NEEDED libghost.so (missing from the bundle)
set -euo pipefail

cd "$(dirname "$0")"
BUNDLE=bundle
rm -rf "$BUNDLE"
mkdir -p "$BUNDLE/lib" "$BUNDLE/vendor"

CC=${CC:-cc}
CFLAGS="-O1 -fPIC"

# Leaf library with a SONAME; sits in vendor/.
$CC $CFLAGS -shared src/leaf.c \
    -Wl,-soname,libleaf.so.1 \
    -o "$BUNDLE/vendor/libleaf.so.1"

# Mid-level library: RUNPATH with $ORIGIN escape and a trailing empty entry.
$CC $CFLAGS -shared src/mid.c "$BUNDLE/vendor/libleaf.so.1" \
    -Wl,-soname,libmid.so \
    -Wl,--enable-new-dtags,-rpath,'$ORIGIN/../vendor:' \
    -o "$BUNDLE/lib/libmid.so"

# Executable: classic RPATH (no new dtags) with an empty middle entry and a
# directory outside the allowed set.
$CC $CFLAGS -no-pie src/main.c -L"$BUNDLE/lib" -lmid \
    -Wl,--no-as-needed \
    -Wl,--disable-new-dtags,-rpath,'$ORIGIN/lib::/opt/legacy/lib' \
    -o "$BUNDLE/app"

# Clean library: everything it searches is allowed by the fixture config.
$CC $CFLAGS -shared src/plain.c \
    -Wl,-soname,libplain.so \
    -Wl,--enable-new-dtags,-rpath,/opt/app/lib \
    -o "$BUNDLE/lib/libplain.so"

# Library with a relative RPATH entry.
$CC $CFLAGS -shared src/rel.c \
    -Wl,-soname,librel.so \
    -Wl,--disable-new-dtags,-rpath,'lib:$ORIGIN/sub' \
    -o "$BUNDLE/lib/librel.so"

# Library depending on a library that is not shipped in the bundle.
$CC $CFLAGS -shared src/leaf.c -Wl,-soname,libghost.so -o /tmp/libghost.so.$$
$CC $CFLAGS -shared src/rel.c \
    -Wl,--no-as-needed /tmp/libghost.so.$$ -Wl,--as-needed \
    -Wl,-soname,libbroken.so \
    -o "$BUNDLE/lib/libbroken.so"
rm -f /tmp/libghost.so.$$

echo "fixtures generated under $BUNDLE"
