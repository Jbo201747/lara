#!/usr/bin/env bash
# Build and run the UAT memory logic on this machine, under ASan and UBSan.
#
#   ./tools/hosttest.sh          # 5 seconds, 4 threads
#   ./tools/hosttest.sh 10       # 10 seconds
#   CC=gcc ./tools/hosttest.sh   # another compiler
#
# The code under test is lara/kexploit/uat_core.h, the same header the phone build
# includes. A bad write fails here, with a stack, in seconds.
set -euo pipefail

cd "$(dirname "$0")/.."

CC=${CC:-clang}
SECS=${1:-5}
OUT=${TMPDIR:-/tmp}/lara_hosttest.$$
SAN="-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all"

cleanup() { rm -f "$OUT"; }
trap cleanup EXIT

echo "hosttest: compiler $($CC --version | head -1)"
$CC -std=c11 -O1 -g -pthread -Wall -Wextra $SAN -o "$OUT" tools/hosttest.c

export ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:handle_segv=1"
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"

"$OUT" "$SECS"

# The same fault v8 made on the phone: a write into memory that was given back.
# It must fail here. If it passes, the harness is not catching bad writes.
if "$OUT" --inject >/dev/null 2>&1; then
    echo "hosttest: FAIL - the bad-write check did not fire" >&2
    exit 1
fi
echo "hosttest: bad-write check fired as it should"
echo "hosttest: PASS"
