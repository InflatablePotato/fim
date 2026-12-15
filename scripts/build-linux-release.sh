#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Builds the static Linux release. Runs as root in an Alpine container, so that the C library is
# musl. The repository must be mounted at the path that it has outside, where the tests then run.
#
# Usage: build-linux-release.sh <user ID>:<group ID>    the owner of what is built
set -eu
cd "$(dirname "$0")/.."
apk add --no-cache build-base cmake curl linux-headers perl python3
scripts/build-openssl.sh "linux-$(uname -m)" /opt/openssl
# The Python of the computer that runs the tests.
OPENSSL_ROOT_DIR=/opt/openssl cmake --preset release-static -DPython3_EXECUTABLE=/usr/bin/python3
cmake --build --preset release-static --parallel
chown -R "$1" build
