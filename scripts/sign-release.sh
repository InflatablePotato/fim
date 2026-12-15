#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Writes SHA256SUMS for the archives in a directory, signs it with fim and checks the signature
# with the public key that users have.
#
# Usage: sign-release.sh <fim> <directory> <public key>
#
# The private key and its passphrase come from the environment variables FIM_RELEASE_KEY and
# FIM_RELEASE_PASSPHRASE. Neither is ever an argument of a program, where other users could see it,
# and neither is printed.
set -eu
set +x # whatever the caller has set

fim=$(realpath "$1")
directory=$2
public_key=$(realpath "$3")

case ${FIM_RELEASE_KEY:-} in
*"BEGIN ENCRYPTED PRIVATE KEY"*) ;;
*)
    echo "FIM_RELEASE_KEY is not set, or is not an encrypted private key" >&2
    exit 1
    ;;
esac
if [ -z "${FIM_RELEASE_PASSPHRASE:-}" ]; then
    echo "FIM_RELEASE_PASSPHRASE is not set" >&2
    exit 1
fi

cd "$directory"
sha256sum fim-*.tar.gz fim-*.zip >SHA256SUMS

secrets=$(mktemp -d) # only for this user
trap 'rm -rf "$secrets"' EXIT
trap 'exit 1' HUP INT TERM
# printf is part of the shell, so the key is not an argument of any process.
(umask 077 && printf '%s\n' "$FIM_RELEASE_KEY" >"$secrets/release.key")
unset FIM_RELEASE_KEY

"$fim" sign SHA256SUMS --key "$secrets/release.key" --passphrase-env FIM_RELEASE_PASSPHRASE
rm -rf "$secrets"
unset FIM_RELEASE_PASSPHRASE

# Fails if the secret is not the key that has been published.
"$fim" verify --checksum-file SHA256SUMS --pubkey "$public_key"
