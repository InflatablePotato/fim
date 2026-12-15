#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Tests one architecture of the universal macOS programs. Each program is cut down to that one
# slice first, so that the system cannot choose the other: on Apple silicon, x86_64 then runs only
# under Rosetta, which GitHub's runners have.
#
# Usage: test-macos-slice.sh <arch> <fim> <directory that has tests/walk_probe and tests/test_*>
set -eu

arch=$1
fim=$2
programs=$3
source=$(cd "$(dirname "$0")/.." && pwd)
slice=$(mktemp -d)
trap 'rm -rf "$slice"' EXIT
mkdir "$slice/tests"

thin() { # <universal program> <copy>
    lipo "$1" -thin "$arch" -output "$2"
    if [ "$(lipo -archs "$2")" != "$arch" ]; then
        echo "$2 is not only $arch" >&2
        exit 1
    fi
}

thin "$fim" "$slice/fim"
# This is what is shipped, so its signature must still hold.
codesign --verify --strict "$slice/fim"
thin "$programs/tests/walk_probe" "$slice/tests/walk_probe"
for program in "$programs"/tests/test_* "$programs"/tests/replay_*; do
    case $program in
    *.*) continue ;; # not a program, such as a file that CTest made
    esac
    thin "$program" "$slice/tests/$(basename "$program")"
done

echo "Testing the $arch slice on $(uname -m)"
"$slice/fim" --version
for program in "$slice"/tests/test_*; do
    echo "$program"
    "$program"
done
for name in baseline checksums reports signature; do
    "$slice/tests/replay_$name" "$source"/tests/fuzz/corpus/"$name"/*
done
python3 "$source/tests/integration/test_cli.py" --fim "$slice/fim" --probe "$slice/tests/walk_probe"
