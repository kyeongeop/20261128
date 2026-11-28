#!/bin/sh
# Regenerate the in-repo ELF fixtures used by the release-gate tests.
# Every fixture is built from fixtures/src with a different hardening
# profile so the gate sees pass/fail/unknown outcomes for each check.
set -eu

cd "$(dirname "$0")"
mkdir -p bin
CC=${CC:-cc}

HARDENED="-fstack-protector-strong -O2 -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now"

# Executables
$CC $HARDENED -fPIE -pie -o bin/app-hardened src/app.c
$CC $HARDENED -no-pie -o bin/app-no-pie src/app.c
$CC $HARDENED -fPIE -pie -Wl,-z,execstack -o bin/app-execstack src/app.c
$CC -fstack-protector-strong -O2 -fPIE -pie -Wl,-z,relro,-z,lazy -o bin/app-partial-relro src/app.c
$CC -fno-stack-protector -no-pie -Wl,-z,norelro -o bin/app-unprotected src/app.c

# Shared libraries
$CC $HARDENED -fPIC -shared -o bin/libhardened.so src/lib.c
$CC -fPIC -shared -fno-stack-protector -Wl,-z,norelro -o bin/libweak.so src/lib.c

# Static libraries
$CC -fstack-protector-strong -O2 -c -o bin/libgood_app.o src/app.c
$CC -fstack-protector-strong -O2 -c -o bin/libgood_lib.o src/lib.c
ar rcs bin/libgood.a bin/libgood_app.o bin/libgood_lib.o
$CC -fno-stack-protector -O0 -c -o bin/libplain_lib.o src/lib.c
ar rcs bin/libplain.a bin/libplain_lib.o
rm -f bin/*.o

echo "fixtures built in fixtures/bin"
