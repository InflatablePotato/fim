#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Checks that the documents name the fingerprint of the release key in docs/fim-release.pub.
# Prints the fingerprint. With --required, it is an error if there is no key yet.
set -eu
cd "$(dirname "$0")/.."
key=docs/fim-release.pub
if [ ! -f "$key" ]; then
    echo "There is no $key yet. docs/releasing.md explains how to make it." >&2
    test "${1:-}" != --required
    exit
fi
fingerprint=$(openssl pkey -pubin -in "$key" -outform DER | sha256sum | cut -d ' ' -f 1)
for file in README.md SECURITY.md docs/verify-download.md; do
    if ! grep -q "sha256:$fingerprint" "$file"; then
        echo "$file does not have the fingerprint of $key" >&2
        exit 1
    fi
done
echo "sha256:$fingerprint"
