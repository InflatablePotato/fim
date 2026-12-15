# Threat model

What FIM protects against, what it does not, and what that depends on. Section 2 of the
[specification](SPEC.md) is the short version. [security.md](security.md) explains how to use
signatures in practice.

## The one guarantee

FIM detects changes to files made by anyone who cannot **also** tamper with one of these:

- the baseline, unless you verify its signature with `--pubkey`
- the public key that you verify with
- the `fim` program, its OpenSSL library or the operating system that it runs on

Everything below follows from that.

## Attackers

| Attacker | What they can do | Result |
| --- | --- | --- |
| None: an update, a script, a mistake | Change files | Detected |
| A user or program without special rights | Change the files that their account can write | Detected, if the baseline is out of their reach or you pass `--pubkey` |
| Someone who can also write the baseline | Edit it so that a change disappears | Detected with `--pubkey`, if the private key and the public key are out of their reach. **Not detected without `--pubkey`** |
| The same | Delete the signature | Detected with `--pubkey`: a missing signature is an error. Without it, only `Signature: none` shows it |
| The same | Put back an older baseline with its valid signature | Detected with `--expect-id` or `--not-before`. Otherwise visible only to someone who compares the ID and date that FIM prints |
| Someone who can read the private key file | Try passphrases | Slowed down by 600,000 rounds of PBKDF2. A weak passphrase is still found |
| Root or an administrator on the running system | Replace `fim`, the public key, OpenSSL or the files that FIM is shown | **Not detectable on that system.** Scan from trusted media instead |
| A rootkit in the kernel | Lie to every program about files | Out of scope |

## What a result means

| Result | What you know |
| --- | --- |
| Exit 0 with `Signature: valid` | Every path that the baseline covers has the content and metadata that it had when the holder of the key signed this baseline. Read "Excluded by the baseline" and "No baseline digest", which say what it does not cover |
| Exit 0 with `Signature: none` or `not checked` | The same, if nobody has changed the baseline. FIM cannot know that |
| Exit 1 | The differences are real. FIM does not judge whether they are malicious |
| Exit 3 | Something was not checked. The summary says what |
| Exit 5 of `scan`, `diff`, `info` or `check-sig` | The signature does not vouch for this baseline. Nothing in the baseline was used, and nothing was scanned |

A signature says who approved a baseline, not that the system was clean at that time. A baseline of a system
that was already compromised records the compromise as normal.

## Untrusted input

Baselines, signatures, reports and checksum files can come from an attacker. FIM

- reads a baseline into memory once, verifies those bytes, and parses those same bytes. Exchanging the file
  in between has no effect
- verifies before it parses, so that with `--pubkey` an attacker without the private key cannot reach the
  baseline parser
- accepts only what it fully understands. Unknown and duplicate fields are errors
- refuses a baseline, checksum file or report larger than 1 GiB, and a signature or key larger than 64 KiB,
  before reading it, so that a huge or sparse file cannot use up the memory
- rejects paths that are absolute, contain `..` or a NUL byte, or would mean something else on Windows
- escapes control characters in names, so that a file name cannot write to your terminal
- reads a signed checksum file in the same way, and accepts in it only file names without a path
- ignores the configuration file of OpenSSL and the environment variables that name one, because it could load code
- fuzzes the four parsers in CI, with AddressSanitizer and UndefinedBehaviorSanitizer

The names and paths of the keys come from your command line only. Nothing in a baseline or a signature can
choose a key.

## What FIM does not see

- Alternate data streams of the scanned directory itself, which has no entry in the baseline.
- Any alternate data streams, if the baseline was made by a version before 0.5. FIM then says so and exits 3.
- Streams in `fim hash` and `fim verify`, which read only the main content.
- Access control lists, SELinux labels, and extended attributes other than Linux file capabilities.
- A change that was undone before the scan.
- A change made while the file is mapped into memory, if the timestamps do not show it.

## Where the program comes from

- Release programs have no paid code signature. [verify-download.md](verify-download.md) explains how to check one.
- `SHA256SUMS` of a release is signed by GitHub Actions, where the key is stored as a secret. The signature proves
  that the files come from this repository. It does not protect against someone who controls the repository or the
  GitHub account, because they can use the same key.
- A manipulated `fim` can claim that it is genuine. Check a new download with other programs.

## What has not been done

Nobody outside the project has reviewed the parsers or the signing code.
