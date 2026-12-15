# Using signatures

A baseline is only as trustworthy as the place where it is kept. A signature lets you keep it anywhere:
whoever changes it cannot make a new signature without your private key.

There is one rule: **to verify, pass `--pubkey`.** Without it, FIM does not check the signature, and only warns
that there is one.

## Step by step

1. Make a key pair, on a computer other than the one you monitor:

   ```
   $ fim keygen --out signing.key
   Passphrase for signing.key:
   Repeat the passphrase for signing.key:
   Private key: signing.key
   Encrypted:   yes
   Public key:  signing.pub
   Fingerprint: sha256:a1b2c3d4...
   ```

   Keep `signing.key` there, or on a removable drive. Write the fingerprint down, so that you can recognise
   the public key later.

2. Make a baseline on the monitored computer while you trust it, and bring it to the computer with the key.

3. Look at it, then sign it. `fim sign` shows what you are about to vouch for before it asks for the
   passphrase:

   ```
   $ fim info etc.fim
   $ fim diff last-month.fim etc.fim --pubkey signing.pub
   $ fim sign etc.fim --key signing.key
   ```

   This writes `etc.fim.sig`. The baseline itself is not changed.

4. Put the baseline, its signature and `signing.pub` where you scan, and write down the baseline ID:

   ```
   $ fim scan -b etc.fim --pubkey signing.pub --expect-id 4f1c9a2e-7b3d-4e8a-9c21-5d6e7f8a9b0c
   ```

An attacker who can replace `signing.pub` can sign with a key of their own. Keep it on read-only media, or
somewhere that only an administrator can write.

## Checksum files

`fim sign` also signs a checksum file, for example for files that you publish:

```
$ sha256sum *.tar.gz > SHA256SUMS
$ fim sign SHA256SUMS --key publishing.key
$ fim verify --checksum-file SHA256SUMS --pubkey publishing.pub
```

A signed checksum file may contain only bare file names, which `verify` looks for in the current directory. An
unsigned one can name any path. FIM refuses a link as the last part of a name, but like any program it follows a
link to a directory in the middle of one, such as `dir` in `dir/file`. On Windows, such a link can lead to a
network share, and Windows then sends the server your credentials. FIM refuses names that start with `\\` or `//`,
but it cannot see where a link in the middle leads before Windows has connected. Run `verify` on an unsigned
checksum file only where nobody else can create links, or sign it.

**Use each key for one purpose.** Sign checksum files with another key than baselines, so that a signature of one
kind can never stand for the other. The key of FIM's own releases signs only their `SHA256SUMS`, never a baseline.

## Old baselines

A signature does not expire. Every baseline that you have signed stays valid, so an attacker can put back an old
one that does not have a file you added since, or that still has the digest of a vulnerable version. `--pubkey`
alone does not notice that. Use one of these as well:

- `--expect-id <id>` accepts only this baseline. Best, because it leaves no choice.
- `--not-before <date>` accepts no baseline that was created earlier. The date is in UTC, such as `2026-12-01`
  or `2026-12-01T08:30:00Z`. Useful if the baseline is replaced regularly.

Without `--pubkey` they catch mistakes, but not attackers, who can simply edit the ID and the date.

## Scripts

`keygen` and `sign` read the passphrase from the terminal, and never from an argument, because other users can see
the arguments of a running program. For automation, use one of these:

| Option | Notes |
| --- | --- |
| `--passphrase-file <file>` | Only you may be able to read the file. One line end at the end is ignored |
| `--passphrase-env <name>` | The **name** of the variable, not the passphrase. Programs of the same user can often read it |
| `--no-passphrase` | For `keygen`: the private key is not encrypted, and whoever can read the file can sign |

Only signing needs a secret. Scans need the public key and no passphrase.

Check the exit code of a scan. 5 means that the signature is missing or wrong, and 4 that the baseline is
not the expected one; in both cases nothing was scanned. 3 means that the scan was not complete.

For `fim sign`, 5 means that the passphrase is wrong, and 3 that the key cannot be used for another reason.

## Permissions of secret files

FIM refuses a private key or passphrase file that others can read:

- **Linux and macOS**: the group and others must have no permissions. `chmod 600 signing.key`
- **Windows**: only you, the owner of the file, SYSTEM and Administrators may have read access.
  `icacls signing.key /inheritance:r /grant:r "%USERNAME%:F"`

It also refuses symbolic links, as for every file that it reads.

- A FAT or exFAT drive has no permissions. On Linux, mount it with `umask=077`. On Windows, use NTFS for the drive.
- On macOS, FIM also checks the access control list, which `ls -le` shows. Its entries may allow reading,
  writing, running, or changing the permissions or the owner, only to you. `chmod -N signing.key` removes the list.

On Linux and macOS, `fim keygen` gives the private key mode 600. The public key and signatures get mode 644, so that
other accounts can verify. Baselines list names and owners, so only you can read them. To let another account scan
or verify, give it access to the baseline yourself, for example with `chgrp` and `chmod 640`.

## Formats and algorithms

| What | How |
| --- | --- |
| Signature | Ed25519 over the exact bytes of the baseline or checksum file. The format is in section 6.5 of the [specification](SPEC.md) |
| Private key | PKCS#8 in PEM, encrypted with AES-256-CBC. The key comes from the passphrase through PBKDF2 with HMAC-SHA256 and 600,000 iterations |
| Public key | SubjectPublicKeyInfo in PEM |
| Fingerprint | SHA-256 of the public key in DER |

FIM refuses a baseline or checksum file larger than 1 GiB, and a signature, key or passphrase file larger than
64 KiB, before it reads them (exit code 4 for a baseline or checksum file).

FIM does not read a configuration file of OpenSSL, because such a file can load code into FIM. This also means
that FIM does not follow a system-wide setting for FIPS mode.

All of this is computed by OpenSSL 3, whose command-line tool can do the same things without FIM:

```
openssl pkey -pubin -in signing.pub -outform DER | sha256sum                     # the fingerprint
python3 -c 'import base64, json; print(json.load(open("etc.fim.sig"))["signature"])' | base64 -d > raw
openssl pkeyutl -verify -rawin -pubin -inkey signing.pub -in etc.fim -sigfile raw
```

FIM also accepts Ed25519 keys made by `openssl genpkey`. With an encrypted key from there, note that OpenSSL 3
uses only 2,048 iterations unless told otherwise.

## Releases of FIM

FIM's own release key is a secret of the environment `release` on GitHub, which only tags `vX.Y.Z` may use. That
environment must also require a reviewer (*Settings*, *Environments*, `release`, *Required reviewers*): then a
pushed tag alone cannot sign anything, and each signing job waits until the maintainer approves it.
[releasing.md](releasing.md) describes the setup.

## If a key is lost or stolen

FIM has no list of revoked keys. Make a new key pair, make new baselines of systems that you trust, sign them, and
replace the public key wherever you scan. Delete the old public key, so that nobody verifies with it again. A lost
private key or passphrase cannot be recovered; existing signatures can still be verified.
