# Verify your download

Do this before you run a downloaded `fim`. Every [release](https://github.com/InflatablePotato/fim/releases) has:

| File | What it is |
| --- | --- |
| `fim-<version>-<system>.tar.gz` or `.zip` | The program, its licenses and its man page |
| `SHA256SUMS` | The digest of each archive |
| `SHA256SUMS.sig` | The signature of `SHA256SUMS`, made by `fim sign` |
| `fim-release.pub` | The public key for that signature |

**Do not use the new `fim` to check itself.** A manipulated program would say that everything is fine. Use the tools
of your system as shown here, or a `fim` that you already trust.

Download the archive, `SHA256SUMS` and `SHA256SUMS.sig` into one directory, and open a terminal there.

## 1. Check the archive

This finds a damaged or exchanged archive.

Linux:

```
sha256sum --check --ignore-missing SHA256SUMS
```

macOS:

```
shasum -a 256 --check --ignore-missing SHA256SUMS
```

Both must print the name of your archive and `OK`.

Windows, in PowerShell. It must print `True`:

```
$file = "fim-0.9.0-windows-x64.zip"
$line = Select-String -Path SHA256SUMS -SimpleMatch $file
(Get-FileHash $file -Algorithm SHA256).Hash -eq $line.Line.Split(" ")[0]
```

Someone who can exchange the archive can usually exchange `SHA256SUMS` too. Step 2 is for that.

## 2. Check the signature

This shows that `SHA256SUMS` was signed with the release key. You need OpenSSL 3 (`openssl version`). On macOS,
install it with `brew install openssl@3`, because the `openssl` of the system cannot do this. On Windows, use Git
Bash, which has it.

Get the key **from the repository, not from the release**, so that it comes from a second place:
[docs/fim-release.pub](fim-release.pub). Its fingerprint must be

```
sha256:047b33a11d65910855167ff9bd62f0466e6cdeae40523764584661c867bda7fc
```

Compare it with what this prints:

```
openssl pkey -pubin -in fim-release.pub -outform DER | openssl dgst -sha256
```

Then verify the signature:

```
sed -n 's/.*"signature": *"\([^"]*\)".*/\1/p' SHA256SUMS.sig | openssl base64 -d -A > signature.raw
openssl pkeyutl -verify -rawin -pubin -inkey fim-release.pub -in SHA256SUMS -sigfile signature.raw
```

It must print `Signature Verified Successfully`.

If you already have an older `fim` that you trust, it does steps 1 and 2 at once:

```
fim verify --checksum-file SHA256SUMS --pubkey fim-release.pub --ignore-missing
```

It must end with `ALL VERIFIED (exit 0)`.

## 3. Check where it was built

An attestation from GitHub shows which workflow built the archive, and from which commit. With the
[GitHub CLI](https://cli.github.com):

```
gh attestation verify fim-0.9.0-linux-x86_64.tar.gz --repo InflatablePotato/fim
```

Attestations exist only for releases made after this repository became public. The text of a release says so if it
has none.

## What this proves

| Check | It shows that | It does not show that |
| --- | --- | --- |
| 1. Digest | The archive is the one that `SHA256SUMS` describes | `SHA256SUMS` is genuine |
| 2. Signature | `SHA256SUMS` was signed with the release key | The key was used by the right person |
| 3. Attestation | The archive was built by this repository's workflow | The source code has no errors |

The key, its fingerprint and the releases are all on GitHub. Someone who takes over the GitHub account of the project
could change all of them. If you need more certainty, note the fingerprint when you first use FIM and compare it with
every later release, or build FIM yourself.

If a check fails, do not run the program. Please [report it](../SECURITY.md).
