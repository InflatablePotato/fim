#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Builds the static libcrypto of the Linux and macOS releases, from a pinned and checked archive.
# Windows uses vcpkg; keep the version in vcpkg.json the same.
#
# Usage: build-openssl.sh <OpenSSL target> <install directory>
set -eu

version=3.5.10
sha256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

target=$1
prefix=$2
url="https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
curl -fsSL --retry 3 -o openssl.tar.gz "$url"
if command -v sha256sum >/dev/null; then
    echo "$sha256  openssl.tar.gz" | sha256sum -c -
else
    echo "$sha256  openssl.tar.gz" | shasum -a 256 -c -
fi
tar -xzf openssl.tar.gz
cd "openssl-$version"

# FIM needs only the built-in algorithms, and no network. Nothing may be loaded at run time, and no configuration
# file may be read, so openssldir is a place that does not exist.
./Configure "$target" --prefix="$prefix" --libdir=lib --openssldir=/nonexistent \
    no-shared no-module no-dso no-engine no-async no-autoload-config no-sock no-apps no-docs no-tests
jobs=$(getconf _NPROCESSORS_ONLN)
make -j "$jobs" build_libs >build.log 2>&1 || { tail -n 50 build.log; exit 1; }
make install_dev >/dev/null
