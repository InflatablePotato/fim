# Security policy

## Reporting a vulnerability

Please report it privately, not in a public issue or pull request:

1. Open the [Security tab](https://github.com/InflatablePotato/fim/security) of this repository.
2. Choose **Report a vulnerability**.

Only you and the maintainer can then see the report. Please include the version (`fim --version`), the operating
system, what happens, and how to make it happen. Do not send private keys, passphrases or baselines of real systems.

FIM is maintained by one person in their free time, so there is no guaranteed time for an answer. Please give the
maintainer a chance to release a correction before you publish the details. You will be named in the release notes if
you like.

## Supported versions

| Version | Security fixes |
| --- | --- |
| The newest 0.9.x | Yes |
| Anything older | No, please update |

## In scope

- A change that FIM should report but does not, or a scan that exits 0 although something was not checked.
- A signature that FIM accepts but should not, or any use of a baseline or checksum file before it was verified.
- Memory errors, crashes or endless loops caused by a baseline, signature, report, checksum file or key file.
- Leaving the scanned directory, or following a link without `--follow-symlinks`.
- Writing to, deleting or running a file that FIM only has to read.
- Leaking a private key or a passphrase, or access that others should not have to files that FIM creates.
- Names of files that can control the terminal, or run as a formula in an exported CSV file.
- The release workflow, and the files of a release.

## Out of scope

- Attackers who already are root, an administrator or in the kernel of the scanned system.
- Baselines that were changed when `--pubkey` was not used.
- What the [threat model](docs/threat-model.md) or the [limitations](README.md#limitations) already describe, unless
  it is worse than described there.
- The warnings of Windows and macOS about programs without a paid certificate.
- Errors in OpenSSL, yyjson, utf8proc or musl that do not affect FIM. Please report those to their projects. If they
  do affect FIM, report them here as well.

## Checking a release

The releases are signed with the key that has this fingerprint:

```
sha256:047b33a11d65910855167ff9bd62f0466e6cdeae40523764584661c867bda7fc
```

[docs/verify-download.md](docs/verify-download.md) explains how to use it.
