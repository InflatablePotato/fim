#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Checks that every source file says which license it has. Vendored files stay as they are.
set -eu
cd "$(dirname "$0")/.."
missing=$(git ls-files -- '*.c' '*.h' '*.h.in' '*.py' '*.sh' '*.yml' '*.cmake' '*CMakeLists.txt' \
    ':!third_party' | while IFS= read -r file; do
    head -n 2 -- "$file" | grep -q 'SPDX-License-Identifier: Apache-2\.0' || echo "$file"
done)
if [ -n "$missing" ]; then
    echo "No SPDX header in:" >&2
    echo "$missing" >&2
    exit 1
fi
