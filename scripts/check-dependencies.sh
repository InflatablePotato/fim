#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fails if a release program needs anything that is not part of every installation of the system.
#
# Usage: check-dependencies.sh linux|macos|windows <program>
set -euo pipefail

system=$1
program=$2
fail() {
    echo "$program: $*" >&2
    exit 1
}
test -f "$program" || fail "no such file"

case $system in
linux)
    # ldd calls a static program "not a dynamic executable" (and fails) or "statically linked".
    libraries=$(ldd "$program" 2>&1) || true
    echo "$libraries"
    grep -qE 'not a dynamic executable|statically linked|Not a valid dynamic program' \
        <<<"$libraries" || fail "has dynamic dependencies"
    headers=$(readelf --wide --program-headers --dynamic "$program")
    grep -q 'GNU_STACK' <<<"$headers" || fail "readelf does not show the program headers"
    if grep -E 'INTERP|\(NEEDED\)' <<<"$headers"; then
        fail "needs a dynamic loader or a library"
    fi
    ;;
macos)
    architectures=$(lipo -archs "$program" | tr ' ' '\n' | sort | xargs)
    echo "Architectures: $architectures"
    test "$architectures" = "arm64 x86_64" || fail "is not universal"
    for architecture in $architectures; do
        libraries=$(otool -arch "$architecture" -L "$program" | tail -n +2)
        echo "$architecture:"
        echo "$libraries"
        others=$(awk '{ print $1 }' <<<"$libraries" | grep -vx '/usr/lib/libSystem.B.dylib' || true)
        test -n "$libraries" || fail "otool shows nothing"
        test -z "$others" || fail "needs $others"
    done
    codesign --verify --strict "$program" || fail "has no valid ad-hoc signature"
    ;;
windows)
    vswhere="$(cygpath -u "${PROGRAMFILES} (x86)")/Microsoft Visual Studio/Installer/vswhere.exe"
    dumpbin=$("$vswhere" -latest -products '*' -find '**/Hostx64/x64/dumpbin.exe' | sed -n 1p)
    libraries=$("$(cygpath -u "${dumpbin//$'\r'/}")" -nologo -dependents "$(cygpath -w "$program")" |
        tr -d '\r' | grep -iE '^ +[^ ]+\.dll$' | tr -d ' ' | tr '[:upper:]' '[:lower:]' | sort -u)
    echo "$libraries"
    test -n "$libraries" || fail "dumpbin shows nothing"
    # All of these are part of every Windows. The C runtime is not among them.
    allowed='advapi32|bcrypt|crypt32|kernel32|ntdll|shell32|user32|ws2_32'
    others=$(grep -vxE "($allowed)\.dll" <<<"$libraries" || true)
    test -z "$others" || fail "needs $others"
    ;;
*)
    fail "unknown system: $system"
    ;;
esac
echo "$program: no unexpected dependencies"
