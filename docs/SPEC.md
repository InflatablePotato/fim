# FIM — File Integrity Monitor: Revised Specification

Version 0.6 · Dec 14, 2026

FIM is an on-demand, cross-platform C17 command-line tool that records trusted file baselines and reports any change against them. Version 0.2 kept the v0.1 scope and fixed the gaps found in review; version 0.3 settled the details of baseline format v1 and of the exit codes of `scan`; version 0.4 settled `verify`, `diff`, `export`, renames, JSON output and reports; version 0.5 settled signatures, keys and alternate data streams; version 0.6 settles licensing, releases and signed checksum files.

| Field | Value |
| --- | --- |
| Document version | 0.6 |
| Status | Revised proposal |
| Application type | Command-line security utility |
| Primary language | C17 |
| Target platforms | Linux, Windows, macOS |

**Main changes from v0.1**

- Added a threat model (section 2) stating what FIM does and does not guarantee.
- Signed baselines now use a detached Ed25519 signature file, with rollback protection and key commands.
- Defined filename encoding, path normalisation and per-file error entries in a new baseline format (section 6).
- Added TOCTOU-safe hashing, safe traversal and extended security metadata.
- Defined exit-code precedence; a scan with errors never exits 0.
- Restructured the roadmap: cross-platform CI from Milestone 1, secure traversal and parsing in the milestones that build them.
- Cleaned up CLI vocabulary, clarified `verify` vs `scan`, and added checksum-file support.

## 1. Project overview

FIM (File Integrity Monitor) inspects, hashes, verifies and compares files and directories against trusted baselines. Its purpose is to surface unauthorised, unexpected or unexplained changes.

FIM runs only when the user invokes it. It requires no background service, daemon, internet connection, cloud account, central server or scheduler. The user decides when to run it, what to scan and what to verify.

### 1.1 Philosophy

FIM follows the tradition of focused command-line security tools such as Nmap: simple, reliable, and honest about its limits.

- Do one job exceptionally well.
- Stay lightweight and resource-efficient.
- Give results that are meaningful to non-experts and parseable by scripts.
- Behave consistently across operating systems, and document where platforms differ.
- Avoid unnecessary dependencies.
- Never modify, restore or delete the files it inspects.
- State clearly what it can and cannot detect.

**Core principle:** no background activity unless explicitly introduced later as an optional capability.

## 2. Threat model

FIM detects changes made by anyone who cannot also tamper with the baseline, the verification key or the FIM binary. Every security feature in this document serves that one guarantee.

### 2.1 Assets

- The monitored files and their metadata.
- The baseline file and its detached signature.
- The Ed25519 private signing key.
- The Ed25519 public verification key.
- The `fim` executable and its cryptographic library.

### 2.2 Attackers considered

| Attacker | Capability | FIM's position |
| --- | --- | --- |
| Accidental change | A user, update or script alters files | Detected |
| Unprivileged attacker | Writes files the account can reach | Detected if the baseline and key are out of reach |
| Attacker who edits the baseline | Rewrites the baseline to hide a change | Detected when signing is used and the private key is elsewhere |
| Attacker who replays an old baseline | Swaps in an older, validly signed baseline | Detectable: baseline ID and date are shown and can be pinned |
| Root or admin on the live host | Can replace `fim`, the public key or OpenSSL | Not detectable on that live system |
| Kernel-level rootkit | Can lie to every process about file contents | Out of scope |

### 2.3 What FIM guarantees

- A reported content change is real: the bytes differ from those hashed at baseline time.
- An unreadable file is never reported as deleted or unchanged.
- With `--pubkey`, a tampered signed baseline is rejected before anything in it is used.

### 2.4 What FIM does not guarantee

- FIM cannot defend itself on a host where the attacker has full control. Run it from trusted media for high assurance.
- FIM does not judge whether a change is malicious.
- Metadata FIM does not record (see section 15) can change without detection.

### 2.5 Recommended high-assurance deployment

1. Use a statically linked `fim` binary: a release that you have verified (section 14.1), or your own build.
2. Keep the private key offline, on a separate machine or hardware token.
3. Store the binary, baseline, signature and public key on read-only or removable media.
4. Scan from that media, or boot the host from trusted media and scan its disk.
5. Always pass `--pubkey`, and pin the expected baseline ID with `--expect-id` to block rollback.

## 3. Primary objectives

FIM has six primary objectives.

| Objective | Description |
| --- | --- |
| File hashing | Generate cryptographic digests of individual files |
| Integrity verification | Check files against recorded hashes or published checksums |
| Baseline creation | Record a trusted reference of files and their metadata |
| Change detection | Identify created, modified, deleted, metadata-changed and probably renamed files |
| Baseline management | Create, sign, inspect, export and compare baselines |
| Security reporting | Present findings in human-readable and machine-readable form |

### 3.1 Intended users

System administrators, IT and security professionals, developers, and everyday Linux, Windows and macOS users who want to confirm that important files have not changed. Basic use requires no security background; the threat model tells advanced users what the results do and do not prove.

## 4. Core functionality

FIM's six operations are hash, init, scan, verify, diff and info, all built on one streaming hashing engine and one filesystem layer.

### 4.1 Hashing engine

| Algorithm | Milestone | Purpose |
| --- | --- | --- |
| SHA-256 | 1 | Default; primary integrity verification |
| SHA-512 | 1 | Alternative strong digest |
| SHA3-256 | 4 | SHA-3 family support |
| BLAKE2b | Later | High-performance hashing |
| BLAKE3 | Later | High-performance hashing (official C implementation) |
| MD5 | Optional | Legacy compatibility only; always printed with a warning |

MD5 is never accepted for `init` or for signed baselines, and every MD5 result carries the line `WARNING: MD5 is not collision-resistant; do not rely on it for security`.

Capabilities:

- Hash one or more files, streaming in fixed-size chunks (64 KiB default).
- Recursively hash a directory, printing one digest per file in a stable, sorted order.
- Compare two files by digest.
- Verify a file against a user-supplied checksum or a checksum file.
- Print the algorithm with every digest, as `sha256:<hex>`.

FIM does not produce a single "directory hash" in v1. A tree digest (a hash over sorted path and digest pairs) is listed under future possibilities.

Example:

```
$ fim hash document.pdf
File:      document.pdf
Algorithm: SHA-256
Digest:    sha256:9f2c6b1e4d...
```

The digest shown is illustrative.

### 4.2 Baseline creation

A baseline is a signed-ready snapshot of files and their integrity data at one point in time. It is the core of FIM.

```
$ fim init /etc --output system-baseline.fim
Creating baseline...
Target:      /etc
Algorithm:   SHA-256
Exclusions:  none
Options:     none
fim: ssl/private/key.pem: permission denied
Files found: 312
Hashed:      311
Errors:      1
Skipped:     0 (placeholder 0, pseudo-filesystem 0)
Result:      PARTIAL baseline written to system-baseline.fim
Baseline ID: 4f1c9a2e-7b3d-4e8a-9c21-5d6e7f8a9b0c
```

Requirements:

- Baselines are created only by explicit user action.
- An existing file is never overwritten without `--force`.
- Output is written to a temporary file in the same directory, flushed, then atomically renamed into place. An interrupted run leaves no partial baseline.
- Each baseline records its format version, FIM version, algorithm, root path, platform, exclusions, unique ID and creation time.
- Every object that could not be read is recorded with `status: error`, its reason and all metadata that FIM could obtain without reading the content. Later scans compare that metadata.
- A file that FIM skips by design (a cloud placeholder or a file on a pseudo-filesystem) is recorded with `status: skipped` and its reason. Excluded paths are not recorded; only the patterns are.
- The header marks the scan as complete only when there were zero errors.
- `--output` is required. If it is inside the scanned directory, FIM excludes the baseline and its future signature (`<output>.sig`), so that later scans do not report them. Their exact paths are recorded in `options.exclude_files` and listed with the other exclusions. They are excluded **only while they are regular files**: a directory, a link, also one that is followed, or anything else at these paths is scanned normally, so nothing can be hidden there. The content of a regular file there is not checked. Where the output really is decides this, not how its path is written.
- The baseline lists sensitive paths, so on POSIX only its owner can read it. On Windows it inherits the permissions of its directory.
- Entries are sorted by normalised path for deterministic output and linear-time comparison.

### 4.3 Integrity scanning

`fim scan` compares the current filesystem against a baseline and classifies every path.

| Label | Status | Meaning |
| --- | --- | --- |
| `[OK]` | Unchanged | Content and recorded metadata match |
| `[MOD]` | Modified | Content hash, type of object, text of a link or an alternate data stream differs |
| `[META]` | Metadata changed | Content matches; permissions, owner, extended attributes, hard-link count, timestamps or the destination of a followed link differ |
| `[NEW]` | Created | Path not in the baseline; or, shown as "no baseline digest", a file that can be read now but was an error or skipped when the baseline was made, so its content was never verified |
| `[DEL]` | Deleted | Path in the baseline, confirmed absent; also one that was an error in the baseline |
| `[REN?]` | Probable rename | Deleted path and new path share a unique, non-empty hash; replaces their `[DEL]` and `[NEW]` |
| `[CHG]` | Changed during scan | File changed, or on Windows could have changed, while it was being hashed |
| `[ERR]` | Error | Could not be read now; cannot be compared |
| `[SKIP]` | Excluded or unverifiable | Excluded by a rule, an error in the baseline that still cannot be read, a cloud placeholder that is not downloaded, or a file on a pseudo-filesystem |

A path is `[DEL]` only if its absence is confirmed. If a parent directory cannot be read or is not entered, everything the baseline has below it is `[ERR]`. This also holds for entries that were an error or skipped when the baseline was made. If an entry that was an error is `[DEL]`, the recorded error is shown too, and the scan still exits 3, because nobody knows what the file contained.

For an entry that was an error, the metadata is compared, including the size. A field that could not be obtained on one side is not a difference. If the object still cannot be read, a difference makes it `[META]`, with the fields and the recorded error, instead of `[SKIP]`; the exit code is still 3. If it can be read now, it is `[NEW]`, "no baseline digest", with the fields that changed. If its type is different, it is `[MOD]`.

On Windows, a file or directory whose alternate data streams differ is `[MOD]`, also if its main content is the same. Each stream is named with what happened to it and its size: `[MOD]  setup.exe (stream added: payload.exe, 73728 bytes)`. If the main content differs too, `content` comes first. A probable rename lists such changes as well. Streams are compared only if both sides have the field `streams`. If only one has it, because the baseline was made by a version before 0.5 or on another platform, or because one filesystem has no streams, the summary says for how many entries they were not compared, and the scan exits 3.

The modification time, size and link count of a directory are recorded but not compared, because they change whenever something is added to it. The scanned root itself has no entry.

A scan uses the options recorded in the baseline: exclusions, links, mounts, placeholders and depth. Giving those options to `scan` is a usage error, except for additional exclusions (section 4.6).

Rename inference is only a hint. It applies only when exactly one deleted path and exactly one new path share a hash, and never to zero-length files. Unchanged files with the same hash do not matter. A probable rename is one line, `[REN?] old -> new`, followed by the metadata that differs, and is listed at the new path. It has its own count and is always a difference. A pair that differs only in letter case or Unicode normalisation is never shown as a rename (section 6.1).

To infer renames, a scan hashes a new file if its size is that of a non-empty regular file in the baseline; no other new file can match. If such a file keeps changing while it is hashed, it stays `[NEW]`, because it has no baseline digest to compare with. If it cannot be read, it is `[ERR]`.

A rename is known only when both paths have been seen, so the results are printed at the end, sorted by path. If the scan is interrupted, what was found so far is printed, without renames and without a summary.

```
$ fim scan --baseline system-baseline.fim
Baseline:    system-baseline.fim
ID:          b83d5f10-2c6e-4a97-8f04-1e9a7c3b6d52
Created:     2026-12-12T22:30:00Z
Signature:   valid (key a1b2c3d4)
Target:      /etc
Exclusions:  *.log
Options:     none

[NEW]  example.conf
[DEL]  old-config.conf
[MOD]  ssh/sshd_config

Unchanged 307 · Modified 1 · Metadata 0 · Renamed 0 · Created 1 · Deleted 1 · Errors 0 · Changing 0 · Skipped 0
Excluded by the baseline: 1
No baseline digest: 0 (error 0, placeholder 0, pseudo-filesystem 0)
Result: DIFFERENCES FOUND (exit 1)
```

Here one file matched `*.log`, an exclusion recorded in the baseline. Such paths are counted but not listed, and do not affect the exit code.

"No baseline digest" counts the baseline entries whose content was never hashed. It is always shown, by `scan` and by `info`, so that an incomplete baseline is visible even when the exit code is 0.

The target defaults to the root recorded in the baseline. A different target prints a warning and requires `--target`. So does a baseline made on another platform, of which only the fields that both platforms have are compared. On Windows a recorded root on a network share also requires `--target`, because a baseline is untrusted and connecting to a server can reveal the user's credentials.

FIM never modifies, restores or deletes scanned files. It is an inspection tool, not a remediation tool.

### 4.4 File verification

`fim verify` checks file content only, against an expected digest. It reports no new files and no metadata. That is the difference from `scan`.

```
fim verify installer.exe --hash sha256:EXPECTED_HEX
fim verify --checksum-file SHA256SUMS
fim verify --checksum-file SHA256SUMS --ignore-missing
fim verify --checksum-file SHA256SUMS --pubkey fim-release.pub
```

`--checksum-file` reads the GNU coreutils format (`<hex>  <filename>`, also the BSD `SHA256 (file) = <hex>` form) used by most software downloads.

| Result per file | Meaning | Exit code |
| --- | --- | --- |
| Verified | The digest matches | 0 |
| Hash mismatch | The digest differs | 1 |
| File missing | There is no such file | 3 |
| File inaccessible | It could not be read or kept changing, or is a placeholder, a file on a pseudo-filesystem or not a regular file | 3 |
| Invalid expected checksum | The line is malformed, or its checksum does not fit the algorithm | 4 |

Every line is checked, and the most serious code wins (section 7.3).

- `--hash` takes one file and needs the algorithm prefix. A malformed value is a usage error. Digits can be upper case.
- A line `<hex>  <filename>` does not name its algorithm: 64 digits mean SHA-256 and 128 mean SHA-512, unless `-a` is given. A BSD line whose algorithm is not that of `-a` is an invalid expected checksum.
- File names are relative to the current directory, as in coreutils. A line that starts with `\` has `\\`, `\n` and `\r` escaped in its name. Empty lines and lines that start with `#` are ignored.
- Absolute paths and `..` are allowed, because FIM only reads the files. On Windows, network and device paths are refused as invalid, because connecting to a server can reveal the user's credentials, and reading a device such as the console can wait for ever. A device path is also any path with a segment that Windows keeps for a device: `CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9` (also with a superscript ¹, ² or ³), `CONIN$` or `CONOUT$`, in any case, also with an extension or with dots or spaces after it, such as `nul.txt` or `dir\com1 .log`.
- Links are inaccessible unless `--follow-symlinks` is given.
- `--ignore-missing` leaves out files that do not exist. If that leaves nothing that could be checked, FIM exits 3.
- A checksum file without any line that can be used is an error (exit 4).
- With `--pubkey`, the checksum file must have a valid signature by that key in `<file>.sig`. The file is read once, the signature is verified over those bytes, and only then are the same bytes parsed. A signature that is missing, malformed, made with another key or does not match is exit code 5, and no file is checked. Without `--pubkey`, FIM warns if there is a signature that it did not check. `--pubkey` with `--hash` is a usage error.
- A **signed** checksum file is read strictly, both by `sign` and by `verify --pubkey`. Every line must have a known algorithm, a digest of the right length and a bare file name: not empty, not `.` or `..`, without `/`, `\`, `:` or NUL, and not a name that Windows keeps for a device (see above), on every platform. Empty lines, comments and escaped names are not allowed. If any line breaks these rules, the whole file is rejected with exit code 4 and no file is checked.

### 4.5 Baseline comparison

`fim diff old.fim new.fim` compares two baselines without touching the filesystem. Both must use the same algorithm; otherwise only metadata, including the size, and presence are compared, no renames are inferred and a warning is printed. With `--pubkey`, both must be signed with that key, and both signatures are verified before either baseline is parsed. `--expect-id` and `--not-before` describe one baseline, so `diff` does not accept them.

The labels, renames and exit codes are those of `scan`, with the new baseline in the place of the filesystem. In addition, `diff` exits 3 if the algorithms differ, or any option that affects which files or fields are compared: `exclude`, `exclude_files`, `exclude_icase`, `follow_symlinks`, `cross_mounts`, `include_offline`, `max_depth` or `xattr_names`. The summary names those that differ. The order of patterns does not matter, and `exclude_icase` matters only if there are patterns. A path that only one of the baselines can contain, because the other excludes it or did not enter its directory, is `[SKIP]`.

Typical uses: comparing server configurations, reviewing an install or update, and comparing backup snapshots.

### 4.6 Exclusion rules

```
fim init /home/user --exclude '*.log' --exclude 'cache/'
```

Exclusion patterns use gitignore-style semantics:

- `*` matches within one path segment; `**` matches across segments.
- A pattern without `/` matches at any depth; a leading `/` anchors it to the root.
- A trailing `/` matches directories only.
- `?` matches one character, `[a-z]` one from a set and `[!a-z]` one outside it, within a segment.
- `\` makes the next character literal.
- A `/` inside a pattern also anchors it to the root, as in gitignore.
- Re-inclusion with `!` is not supported. It and malformed patterns are usage errors, never silently ignored.
- Matching is case-sensitive by default; `--exclude-icase` ignores the case of ASCII letters.
- Hidden files are included unless excluded explicitly.

Exclusions are stored in the baseline and reapplied by every scan. `options.exclude_files` holds the two paths that `init` excludes by itself (section 4.2); these are exact paths, not patterns, and apply only to regular files. `scan --exclude` adds patterns for one scan. Paths excluded only at scan time are reported as `[SKIP]`, never `[DEL]`. If such a pattern matches any path, whether in the baseline or new, the scan exits 3, because its result is incomplete. The summary lists each of these patterns with the number of paths it hid, separately from the exclusions of the baseline. An excluded directory is not entered, so new files inside it are not counted. Every summary lists the active exclusions, because exclusions are where an attacker would hide a change.

### 4.7 Export

`fim export <baseline|report>` validates a baseline or a JSON report completely and writes it as text (default), JSON or CSV, to standard output or to `--output`. FIM recognises which one it is from its `format` field.

- JSON is the original file, byte for byte.
- CSV has one header line and one line per entry. Names are escaped as in text output: control characters and invalid bytes as `\xNN` and a backslash as `\\`. A `=`, `+`, `-` or `@` at the start of a field that contains a name is also written as `\xNN`, so that a spreadsheet does not run the name of a file as a formula.
  - The columns of a baseline are `path`, `type`, `status`, `error`, `reason`, `size`, `mtime_ns`, `mode`, `uid`, `gid`, `owner_sid`, `nlink`, `win_attrs`, `xattr` (`name=base64`), `link_target`, `hash` and `streams` (`name:size:hash`).
  - The columns of a report are `result`, `path` (the new one of a rename), `old_path`, `fields`, `old_type`, `new_type`, `error`, `baseline_error`, `reason` and `streams` (`name:change:old_size:new_size`).
  - The values are those of sections 6.3 and 6.6. Lists are separated by `;`, and a field that is absent is empty. A `;` in the name of a stream is written as `\x3B`; a `:` cannot occur there.
- A report whose counts, conditions, warnings or exit code do not agree with its entries is invalid.
- The output file has the permissions of a report (section 5.5), and is never the file that is being read.
- As text, each stream of a baseline has a line of its own below its entry.
- `export` does not verify signatures, and shows `not checked` for every baseline and report, whatever a report says about its signatures: anyone can edit that.

## 5. Security architecture

Security is designed in from Milestone 2, not added at the end. The parts below each serve the guarantee in section 2.

### 5.1 Signed baselines

An unsigned baseline can be edited to match a tampered file. Signing closes that gap when the private key is kept away from the monitored host.

Design:

- Ed25519 signatures through OpenSSL 3's EVP\_PKEY interface. No cryptography is implemented from scratch.
- The signature is **detached**: `system-baseline.fim.sig` signs the exact bytes of `system-baseline.fim`. No JSON canonicalisation is needed, and the baseline format does not change when signing arrives.
- The signature file records a format version, the algorithm (`ed25519`), the public-key fingerprint and the signature.
- `scan`, `diff` and `info` verify the signature before parsing the baseline. The file is read into memory once, and the bytes that were verified are the bytes that are parsed.
- A checksum file can be signed in the same way, for example for a release. The signature file has the same format. `verify --checksum-file` checks it with `--pubkey` (section 4.4).

**One rule: to verify, pass `--pubkey`.** A valid signature by that key is then required. If the signature file is missing, unreadable, malformed, made with another key or does not match, FIM stops with exit code 5 and shows no results. Without `--pubkey`, nothing is verified. If a signature file exists, FIM then warns that the signature was not checked, and continues.

**Rollback protection.** The baseline ID, creation time and root path sit inside the signed bytes. FIM always prints them. In `scan` and `info`, `--expect-id <id>` rejects any other baseline and `--not-before <date>` any older one, with exit code 4. The date is `YYYY-MM-DD`, which means midnight UTC, or `YYYY-MM-DDTHH:MM:SSZ`. Without `--pubkey` both can be used, but an attacker can edit an unsigned ID or date.

**Key management.**

| Command | Purpose |
| --- | --- |
| `fim keygen --out signing.key` | Create an Ed25519 key pair; the private key is encrypted with a passphrase by default |
| `fim sign <file> --key signing.key` | Write `<file>.sig` for a baseline or a checksum file |
| `fim check-sig baseline.fim --pubkey signing.pub` | Verify a signature on its own |

- Keys are stored as PEM: the private key as PKCS#8, encrypted with AES-256-CBC and a key derived by PBKDF2-HMAC-SHA256 with 600,000 iterations, and the public key as SubjectPublicKeyInfo.
- The public key is written next to the private one. `signing.key` gives `signing.pub`; any other name gets `.pub` added. `keygen` never replaces a file, because a lost private key cannot be recovered.
- The fingerprint of a key is the SHA-256 digest of its SubjectPublicKeyInfo in DER form. In a signature file it only explains which key was used; it proves nothing.
- `sign` signs only a valid baseline, of which it shows the ID, date, host and root, or a valid checksum file, of which it shows every digest and name. A file whose first character other than white space is `{` is read as a baseline, and any other as a checksum file. Anything invalid is exit code 4, and no signature is written.
- `check-sig` verifies the signature of either kind, and does not parse the signed file.
- **A key has one purpose.** The key that signs FIM's releases signs only their `SHA256SUMS`, never a baseline. Users who sign both baselines and checksum files should use a key for each, so that a signature of one kind can never stand for the other.
- The passphrase is read from the terminal without echo, from a file (`--passphrase-file`) or from an environment variable (`--passphrase-env`), and is never accepted as an argument. One line end at the end of the file is ignored. It has 1 to 1024 bytes of UTF-8 without NUL; anything else, or no terminal and neither option, is a usage error. `keygen --no-passphrase` writes an unencrypted key.
- FIM refuses to read a private key or a passphrase file whose permissions allow group or other access (POSIX), on macOS also through an access control list entry for anyone but the owner or the user that allows reading, writing, running, or changing the permissions or the owner, or that accounts other than the user, the owner of the file, SYSTEM and Administrators can read (Windows access control list). A filesystem without permissions is refused too.
- On POSIX, the private key has mode 600. The public key and the signature have mode 644, whatever the umask is, so that other accounts can verify; the baseline itself stays readable only by its owner (section 4.2). On Windows, only the user can read the private key, and the other files inherit the permissions of their directory.
- A wrong passphrase is exit code 5. An encrypted key that is damaged can look the same. A key that cannot be used for another reason, such as its permissions or its type, is exit code 3.

Hashing and signing are different operations: a hash identifies content; a signature proves who produced it and that it has not changed, provided the private key stays protected.

### 5.2 Safe traversal

- Symbolic links are recorded as links (with their target string) and never followed by default. `--follow-symlinks` changes this and is recorded in the baseline.
- POSIX traversal uses `openat`, `fstatat` and `O_NOFOLLOW` relative to an open directory handle, so a path swapped mid-scan cannot redirect FIM.
- Windows traversal opens each entry relative to its open parent directory with `NtCreateFile` and `FILE_OPEN_REPARSE_POINT`, the equivalent of `openat` with `O_NOFOLLOW`. The Win32 function `CreateFileW` accepts only paths, and `FILE_FLAG_OPEN_REPARSE_POINT` protects only the last part of a path, so a parent directory swapped for a junction mid-scan could redirect FIM. An open relative to a handle looks up no parent again.
- On Windows, symbolic links, junctions and other name-surrogate reparse points are recorded as links. Any other reparse point, such as a deduplicated file, is a per-file error, because its content cannot be read reliably.
- Cloud-storage files are ordinary files, but one whose content is not stored locally (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`, `FILE_ATTRIBUTE_RECALL_ON_OPEN`, or `FILE_ATTRIBUTE_OFFLINE` together with the reparse tag of a cloud file) is not read, because that would download it. `FILE_ATTRIBUTE_OFFLINE` alone does not count, because whoever can write to a file can set it (`attrib +O`) to hide a change: such a file is read like any other. FIM reports `[SKIP]` with "cloud placeholder, not downloaded". `--include-offline` reads such files anyway.
- On Linux, files on proc, sysfs, debugfs, tracefs, cgroup (v1 and v2), securityfs, configfs, bpf, pstore and efivarfs are not read: the kernel or the firmware provides their content, so a digest says nothing about files on a disk. **Reading some of them also has side effects**: for example, reading `trace_pipe` in tracefs removes the trace data that it returns, so FIM would change the system that it inspects. FIM therefore finds the filesystem with `fstatfs` on an `O_PATH` handle, before it opens the file, and checks again after opening. It reports `[SKIP]` with "pseudo-filesystem", even for a file that it could not have opened.
- When a link is followed, the target shown is the path of the open content handle (`/proc/self/fd`, `F_GETPATH`, `GetFinalPathNameByHandleW`), never the text of the link, so it always names the file that was hashed.
- Device files, sockets, FIFOs and other special objects are recorded by type and never opened for reading.
- FIM does not cross filesystem boundaries unless `--cross-mounts` is given.
- Paths read from a baseline are validated: no absolute paths, no `..` segments, no NUL bytes. A baseline is untrusted input.
- A baseline, checksum file or report is read into memory whole, so FIM refuses one larger than 1 GiB before reading it. This is a baseline error (exit code 4). Signatures, keys and passphrase files are limited to 64 KiB.

### 5.3 Hashing files that change (TOCTOU)

For every regular file FIM:

1. Opens the file once, without following links.
2. Reads size, modification time and file identity from the open handle (`fstat` / `GetFileInformationByHandle`).
3. Streams the content through the hash from that same handle.
4. Reads the metadata again from the handle.
5. Reports `[CHG]` instead of a digest if anything differs, or if the number of bytes read is not the size from step 2. The byte count is not checked if that size was 0, because some virtual filesystems always report 0.
6. Before reporting `[CHG]`, opens the file again and repeats steps 1 to 5 once.

On Windows, step 1 first opens the file with the share mode `FILE_SHARE_READ` only, so that no program can write to it while it is hashed. If another program already has it open for writing, this fails with `ERROR_SHARING_VIOLATION`. FIM then opens it with full sharing, hashes it, and reports `[CHG]` with "in use, may have changed", because Windows can delay updating the modification time until the writer closes the file.

Alternate data streams are opened and hashed in the same way, each through a handle that is opened relative to that of the file. FIM then lists the streams again. If the list or a stream changed meanwhile, it tries once more and then reports `[CHG]`. If a stream cannot be read, the whole entry is an error.

This affects other programs. **On Windows, while `hash`, `init` or `scan` is hashing a file, no other program can write to, rename or delete that file or the stream being read**: the attempt fails with a sharing violation. The file is released as soon as it has been hashed. Programs that do not retry, such as some services writing logs, can report errors, so exclude such files or run FIM when they are idle. On Linux and macOS FIM never blocks other programs.

FIM never checks a file by path and then opens it by path.

### 5.4 Metadata recorded

Content is always authoritative; metadata adds context. On Windows, the content of a file or directory includes its alternate data streams (section 6.3). Each platform records what it can, through one internal abstraction that marks unsupported fields as absent rather than faking them.

| Field | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Type (file, dir, link, special) | Yes | Yes | Yes |
| Size | Yes | Yes | Yes |
| Modification time (ns) | Yes | Yes | Yes (100 ns) |
| Mode / permission bits incl. setuid, setgid | Yes | Yes | No |
| Owner and group IDs | Yes | Yes | Owner SID |
| Hard-link count | Yes | Yes | Yes |
| File capabilities (`security.capability`) | Yes, regular files | No | No |
| Other extended attributes, SELinux label | Optional, later | Optional, later | No |
| ACLs | Later | Later | Later |
| Hidden / system / read-only attributes | No | No | Yes |

File capabilities are read with `fgetxattr` on the open handle that the content is read from, never by path, so they belong to the file that was hashed. Setting one while the file is hashed moves its change time, so it is noticed. If the attribute is not set (`ENODATA`), `xattr` is `{}`. If the filesystem has no extended attributes (`ENOTSUP`), `xattr` is absent. Any other failure makes the entry an error.

**Alternate data streams are content, not metadata**: they can hold programs. On Windows, FIM lists and hashes those of every regular file and directory that it can read, and a difference is `[MOD]`. `hash` and `verify` read only the main content. The scanned root has no entry, so its own streams are not recorded.

Modification times are recorded but never used to skip hashing. They are trivial to forge.

### 5.5 Reports and audit logging

On request (`--report <file>`), FIM writes a report containing: scan time, FIM version, host, target, baseline ID and signature status, algorithm, exclusions, counts, every non-OK entry and every error. Reports are always JSON, in the format of section 6.6; `fim export` turns them into text or CSV. `--format` affects only standard output. `scan` and `diff` can write reports. Nothing is logged unless a report is requested.

Reports may list sensitive paths. FIM creates report files with owner-only permissions, on Windows with an access control list of their own. An existing file is replaced only with `--force`, and the baseline that is being read never is. An interrupted scan writes no report.

## 6. Baseline format v1

Baselines are versioned UTF-8 JSON files with paths sorted, relative and encoded so that every legal filename on every platform can be stored. The format is final from Milestone 3; signing adds a separate file and changes nothing here.

### 6.1 Path rules

- Paths are relative to the recorded root and always use `/` as the separator.
- Entries are sorted by the bytes of their path, in strictly ascending order. For `path_b64` this is the decoded name, not the base64 text. On Windows it is the name as UTF-8, with an unpaired surrogate as the three bytes it would have.
- A path that is valid UTF-8 (Linux, macOS) or valid UTF-16 (Windows) is stored as `"path"`.
- Any other name (invalid UTF-8 bytes on Linux, unpaired surrogates on Windows) is stored as `"path_b64"`, the raw bytes in base64 (UTF-16LE on Windows), with `"path_display"` holding a lossy version for humans.
- FIM never normalises Unicode when storing. When comparing on macOS, or across platforms, it warns about paths that differ only in Unicode normalisation (NFC vs NFD) or only in letter case, or in both. In `diff`, "on macOS" means that one of the baselines was made there. They only ever add an explanation: the `[DEL]` and `[NEW]` results of such a pair are never merged or hidden.

### 6.2 Header fields

| Field | Type | Meaning |
| --- | --- | --- |
| `format` | string | Always `fim-baseline` |
| `version` | integer | Format version, `1` |
| `fim_version` | string | Version of FIM that wrote the file |
| `id` | string | Random UUID for this baseline; used for rollback checks |
| `created` | string | UTC time, RFC 3339 |
| `host` | string | Hostname at creation time |
| `platform` | string | `linux`, `windows` or `macos` |
| `root` | string | Absolute path of the scanned target |
| `algorithm` | string | `sha256`, `sha512` or `sha3-256` |
| `options` | object | Every setting that affects results; see below |
| `scan_complete` | boolean | `true` only when no entry has `status: error` |
| `counts` | object | Number of entries by type and by status; see below |

`options` always has these eight fields. `scan` reuses all of them except `xattr_names`.

| Field | Type | Meaning |
| --- | --- | --- |
| `exclude` | array of strings | Exclusion patterns given by the user |
| `exclude_files` | array of strings | Exact paths relative to the root, excluded only where they are regular files. `init` writes the baseline and its `.sig` here if they are inside the root; otherwise the list is empty. `exclude_icase` does not apply |
| `exclude_icase` | boolean | Patterns ignore the case of ASCII letters |
| `follow_symlinks` | boolean | Links were followed |
| `cross_mounts` | boolean | Other filesystems were entered |
| `include_offline` | boolean | Cloud placeholders were read |
| `max_depth` | integer or null | Depth limit, at least 1; `null` is unlimited |
| `xattr_names` | array of strings | Names of the extended attributes that FIM collected, in strictly ascending order of their bytes. Currently `["security.capability"]` on Linux and `[]` on Windows and macOS |

The root, the patterns and the paths in `exclude_files` must be valid Unicode; `init` refuses others.

The name of an extended attribute is not empty, has no NUL and has at most 255 bytes of UTF-8.

`scan` collects its own list of attributes and compares only the names that are in both lists. If the lists differ, the summary shows both, and the scan exits 3, because some attributes were not compared. This is the one option that `scan` does not take from the baseline.

`counts` has two objects. Both cover every entry, so the numbers in each add up to the number of entries. All fields are always present, also if they are 0.

| Field | Meaning |
| --- | --- |
| `types.regular`, `types.directory`, `types.symlink` | Entries of this type, whatever their status |
| `types.other` | Entries of any other type, including `unknown` |
| `status.ok`, `status.error` | Entries with this status |
| `status.skipped.cloud_placeholder`, `status.skipped.pseudo_filesystem` | Skipped entries with this reason |

A baseline whose `counts` or `scan_complete` does not match its entries is rejected (exit 4).

### 6.3 Entry fields

Every entry has `path` (or `path_b64`), `type` and `status`. Other fields appear only when the platform provides them.

- `type`: `regular`, `directory`, `symlink`, `fifo`, `socket`, `char_device`, `block_device` or `other`. An error entry can also have `unknown`, if the object could not be examined.
- `status`: `ok`, `error` or `skipped`.
- `error`, only in error entries: `EACCES`, `ENOENT`, `EBUSY`, `ELOOP`, `EMFILE`, `ENAMETOOLONG`, `EILSEQ` or `EIO`, with the same names on every platform; or `CHANGED`, `IN_USE`, `DIRECTORY_LOOP` or `UNSUPPORTED_REPARSE`. These entries also have every metadata field that FIM obtained without reading the content: `size`, `mtime_ns`, `mode`, `uid`, `gid`, `nlink`, `owner_sid` and `win_attrs`. They never have `hash`, `link_target`, `xattr` or `streams`. An entry of type `unknown` has no metadata.
- `reason`, only in skipped entries: `cloud_placeholder` or `pseudo_filesystem`. These entries can have `size` and `mtime_ns`, for information only, and never a hash.
- `hash`: algorithm-prefixed digest, e.g. `sha256:9f2c...`. Present exactly in `ok` entries of type `regular`.
- `size`, `mtime_ns`, `mode`, `uid`, `gid`, `owner_sid`, `nlink`. A time that does not fit in 64 bits is left out.
- `link_target` for symbolic links and reparse points, or `link_target_b64` if it is not valid Unicode. If the link was followed, the entry describes its destination, and this is the resolved path.
- `win_attrs` on Windows: those of `readonly`, `hidden` and `system` that are set, in this order.
- `xattr`, optional, only in `ok` entries: an object that maps the name of each extended attribute that is set to its raw value in base64, in strictly ascending order of the names. An empty value is `""`. Every name must be in `options.xattr_names`. FIM writes it for regular files.
- `streams`, optional, only on Windows: an array of the alternate data streams of a file or directory, sorted by name in strictly ascending order of its bytes. Allowed only in `ok` entries; if a stream cannot be read, the entry is an error. Each stream has exactly:
  - `name`: the name without the `:` before and the `:$DATA` after it, at most 255 UTF-16 units; or `name_b64` if it is not valid Unicode, like `path_b64`.
  - `size`: its size in bytes.
  - `hash`: its digest, with the algorithm of the baseline.

For both, an absent field means that FIM did not or could not look, and an empty `{}` or `[]` that it looked and found nothing. If only one side of a comparison has `xattr`, for example because the file is now on a filesystem without attributes, that is a difference, shown as `[META]`. If only one side has `streams`, they are not compared (section 4.3).

`streams` is written from version 0.5 of FIM.

```json
"xattr": { "security.capability": "AQAAAgAgAAAAAAAAAAAAAAAAAAA=" }

"streams": [
  { "name": "Zone.Identifier", "size": 26, "hash": "sha256:9f2c6b1e4d..." }
]
```

A reader rejects the baseline (exit 4) if it has an unknown field or value, a duplicate field or path, entries out of order, or counts that do not match the entries. Ignoring any of these could hide a change.

### 6.4 Example

```json
{
  "format": "fim-baseline",
  "version": 1,
  "fim_version": "0.3.0",
  "id": "4f1c9a2e-7b3d-4e8a-9c21-5d6e7f8a9b0c",
  "created": "2026-12-12T21:00:00Z",
  "host": "web-01",
  "platform": "linux",
  "root": "/etc",
  "algorithm": "sha256",
  "options": {
    "exclude": ["*.log"],
    "exclude_files": ["system-baseline.fim", "system-baseline.fim.sig"],
    "exclude_icase": false,
    "follow_symlinks": false,
    "cross_mounts": false,
    "include_offline": false,
    "max_depth": null,
    "xattr_names": ["security.capability"]
  },
  "scan_complete": false,
  "counts": {
    "types": { "regular": 4, "directory": 1, "symlink": 1, "other": 0 },
    "status": {
      "ok": 4,
      "error": 1,
      "skipped": { "cloud_placeholder": 0, "pseudo_filesystem": 1 }
    }
  },
  "files": [
    {
      "path": "alternatives",
      "type": "directory",
      "status": "ok",
      "size": 4096,
      "mtime_ns": 1797100000123456789,
      "mode": "0755",
      "uid": 0,
      "gid": 0,
      "nlink": 2
    },
    {
      "path": "hosts",
      "type": "regular",
      "status": "ok",
      "size": 221,
      "mtime_ns": 1797100000123456789,
      "mode": "0644",
      "uid": 0,
      "gid": 0,
      "nlink": 1,
      "xattr": {},
      "hash": "sha256:9f2c6b1e4d..."
    },
    {
      "path": "libexec/capture",
      "type": "regular",
      "status": "ok",
      "size": 35712,
      "mtime_ns": 1797100000123456789,
      "mode": "0755",
      "uid": 0,
      "gid": 0,
      "nlink": 1,
      "xattr": {
        "security.capability": "AQAAAgAgAAAAAAAAAAAAAAAAAAA="
      },
      "hash": "sha256:9f2c6b1e4d..."
    },
    {
      "path_b64": "bG9jYWx0aW1l/w==",
      "path_display": "localtime�",
      "type": "symlink",
      "status": "ok",
      "size": 27,
      "mtime_ns": 1797100000123456789,
      "mode": "0777",
      "uid": 0,
      "gid": 0,
      "nlink": 1,
      "link_target": "/usr/share/zoneinfo/Etc/UTC"
    },
    {
      "path": "shadow",
      "type": "regular",
      "status": "error",
      "error": "EACCES",
      "size": 1480,
      "mtime_ns": 1797100000123456789,
      "mode": "0640",
      "uid": 0,
      "gid": 42,
      "nlink": 1
    },
    {
      "path": "sysinfo",
      "type": "regular",
      "status": "skipped",
      "reason": "pseudo_filesystem",
      "size": 0,
      "mtime_ns": 1797100000123456789
    }
  ]
}
```

The digests are shortened. `libexec/capture` has the capability `cap_net_raw+ep`. `localtime` with a byte that is not valid UTF-8 shows how such a name is stored. `sysinfo` stands for a file from `/proc` that is bind-mounted into `/etc`.

### 6.5 Signature file

```json
{
  "format": "fim-signature",
  "version": 1,
  "algorithm": "ed25519",
  "key_fingerprint": "sha256:a1b2c3d4...",
  "signature": "<base64>"
}
```

All five fields are required and no other is allowed. `key_fingerprint` has 64 hexadecimal digits, and `signature` is the base64 of exactly 64 bytes. The signature covers the exact bytes of the signed file, a baseline or a checksum file. A compact binary format for very large baselines is a future option and will not be built before benchmarks show a need.

### 6.6 JSON output and reports

`scan` and `diff` write the same format to standard output (`--format json`) and to a report. Paths follow section 6.1: a field `path` can be `path_b64` with `path_display` instead, and likewise for the other fields that hold a path. Because a report can mix paths from two platforms, the base64 here always holds the bytes of the name in UTF-8, with an unpaired surrogate as the three bytes it would have, also on Windows.

| Field | Meaning |
| --- | --- |
| `format`, `version` | `fim-report`, `1` |
| `fim_version`, `command` | Version of FIM; `scan` or `diff` |
| `started`, `finished`, `host` | When and where the command ran |
| `platform` | Platform of the scanned system, or of the new baseline |
| `target` | Scanned directory; only for `scan` |
| `baseline`, `new_baseline` | `file`, `id`, `created`, `signature` (`valid`, `none` if there is no signature file, or `not_checked`), `key_fingerprint` only if it is valid, `platform`, `root`, `algorithm`, `options` as in the header, and `no_digest` with the numbers `error`, `cloud_placeholder` and `pseudo_filesystem`. `new_baseline` is only for `diff` |
| `scan_exclude`, `scan_exclude_icase` | Patterns given only to this scan, each with `pattern` and `hits`; only for `scan` |
| `scan_xattr_names` | Names of the extended attributes that this scan collected; only for `scan` |
| `includes_unchanged` | `true` on standard output, `false` in a report, which lists only entries that are not OK |
| `counts` | `unchanged`, `modified`, `metadata`, `renamed`, `created`, `deleted`, `errors`, `changing`, `skipped`, and `excluded` by the baseline |
| `conditions` | `differences` and `incomplete`, both boolean; `options_differ`, the names of options (or `algorithm`) that differ; `entries_with_streams`, the number of entries whose streams were not compared, because only one side has them |
| `warnings` | Objects with `kind`: `other_platform`, `other_target`, `different_algorithms`; or `similar_names` with `old_path`, `new_path` and `difference` (`case`, `normalization` or `both`) |
| `exit_code` | The exit code of the command |
| `entries` | One object per result, sorted by path |

Each entry has `result` (`ok`, `modified`, `metadata`, `new`, `deleted`, `renamed`, `changing`, `error` or `skipped`) and `path`. A rename has `old_path`, `new_path` and `"inferred": true` instead of `path`, so that a script can treat it as a deletion and a creation. The others appear only where they apply:

- `fields`: the names of the metadata that differs; `content`, `streams` or `link_target` for a modified object. `content` is only the main content, so `streams` without it means that only alternate data streams differ.
- `streams`: if `fields` has `streams`, the streams that differ, in the order of their names. Each has `name` (or `name_b64` with `name_display`), `change` (`added`, `removed` or `changed`), `old_size` unless it was added, and `new_size` unless it was removed.
- `old_type`, `new_type`: if the type differs.
- `error`: why it cannot be read now; `baseline_error`: why it could not be read for the baseline. Both use the names of section 6.3.
- `reason`: `cloud_placeholder`, `pseudo_filesystem`, `excluded_by_scan`, `excluded_by_baseline`, `directory_not_checked`, `not_covered` (by the options of one baseline, in `diff`), `no_baseline_digest` or `not_in_baseline`.

A reader rejects unknown fields and values, as for baselines.

`hash`, `verify` and `info` write smaller objects with `format` `fim-hash`, `fim-verify` and `fim-info`, also with `version` `1` and `fim_version`:

- `fim-hash`: `algorithm`, `exit_code`, and `entries` with `path`, `type`, `status` as in section 6.3, and `hash`, `link_target`, `error` or `reason`. A directory that was entered is not listed, unless it was reached through a link, which then has `link_target`.
- `fim-verify`: `checksum_file` or `null`, `counts`, `exit_code`, and `entries` with `path` (missing if the line is malformed), `result` (`verified`, `mismatch`, `missing`, `inaccessible` or `invalid`), `line` in the checksum file, `expected`, `actual` and `error`.
- `fim-info`: `baseline` as above, with `fim_version`, `host`, `scan_complete` and `counts` from its header.

In `fim-hash` and `fim-verify`, `error` can also be `IS_DIRECTORY`, `IS_SYMLINK`, `SPECIAL_FILE`, `CLOUD_PLACEHOLDER` or `PSEUDO_FILESYSTEM`, for something that the user named but that is not read as a file. These errors are not repeated on standard error.

If a command cannot do its work, for example because the baseline is invalid or it was interrupted, it writes no JSON.

## 7. Command-line interface

The executable is `fim`. Commands are verbs; options use long `--kebab-case` names with short forms for the common ones.

### 7.1 Commands

| Command | Description |
| --- | --- |
| `fim hash <files…>` | Print digests of files or directory contents |
| `fim init <dir>` | Create a baseline |
| `fim scan --baseline <file>` | Compare the filesystem with a baseline (content, metadata, new files) |
| `fim verify` | Check content against a digest or checksum file only |
| `fim diff <old> <new>` | Compare two baselines |
| `fim info <baseline>` | Show header, counts, exclusions and signature status |
| `fim export <baseline\|report>` | Convert to text, JSON or CSV |
| `fim keygen` / `fim sign` / `fim check-sig` | Key and signature management |
| `fim algorithms` | List supported algorithms |
| `fim --version`, `fim --help` | Version and help |

### 7.2 Common options

| Option | Purpose |
| --- | --- |
| `-a, --algorithm` | Hash algorithm (default `sha256`) |
| `-o, --output` | Output file |
| `-b, --baseline` | Baseline to use |
| `-e, --exclude` | Exclude pattern; repeatable |
| `--max-depth <n>` | Limit recursion depth (recursion is the default); 1 is only what the directory itself contains |
| `--target <dir>` | Scan this directory instead of the recorded root |
| `-f, --format` | `text` (default) or `json`, for `hash`, `scan`, `verify`, `diff`, `info` and `export`; `export` also has `csv` |
| `--report <file>` | Write an audit report in JSON, for `scan` and `diff` |
| `--hash <digest>` | Expected digest, for `verify` |
| `--checksum-file <file>` | File with expected digests, for `verify` |
| `--ignore-missing` | Leave out files of the checksum file that do not exist |
| `--force` | Allow overwriting an existing output file |
| `--follow-symlinks` | Follow symbolic links |
| `--cross-mounts` | Cross filesystem boundaries |
| `--include-offline` | Read cloud placeholders, which downloads them (Windows) |
| `--pubkey <file>` | Require a valid signature by this key, for `scan`, `diff`, `info`, `check-sig` and `verify --checksum-file` |
| `--expect-id <id>` | Accept only this baseline ID, for `scan` and `info` |
| `--not-before <date>` | Accept no older baseline, for `scan` and `info` |
| `--out <file>` | Where `keygen` writes the private key |
| `--key <file>` | Private key, for `sign` |
| `--passphrase-file <file>`, `--passphrase-env <name>` | Where to read the passphrase, for `keygen` and `sign` |
| `--no-passphrase` | Do not encrypt the private key, for `keygen` |
| `-q, --quiet` / `-v, --verbose` | Less or more output; see below |
| `--no-color` | Disable colour; also off when output is not a terminal or `NO_COLOR` is set and not empty |

The `-r/--recursive` flag from v0.1 is removed because recursion is the default.

`--quiet` leaves out the header, the counts, files that were verified and the progress display. It never hides results, active exclusions, "No baseline digest", the reasons why a scan is incomplete or the final result. `--verbose` also lists unchanged entries as `[OK]`. Giving both is a usage error, and neither changes JSON.

### 7.3 Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success: every path checked, no differences |
| 1 | Differences found |
| 2 | Invalid arguments or usage |
| 3 | Filesystem or I/O errors during the operation |
| 4 | Baseline, manifest or checksum-file error, or not the baseline that `--expect-id` or `--not-before` allows |
| 5 | Signature verification failure (only with `--pubkey`), or a wrong passphrase for the private key |

Precedence: usage errors (2) are reported before any work starts. After that, the most serious condition wins: **5 > 4 > 3 > 1 > 0**. A scan with any `[ERR]` or `[CHG]` entry exits 3, even if differences were also found, because some paths were not checked.

A scan exits 0 only if every path was compared successfully, apart from those that the baseline itself leaves out by design. In detail:

| Path | Result | Exit code |
| --- | --- | --- |
| Has a baseline digest, but is an error, a placeholder, on a pseudo-filesystem or changing now | `[ERR]`, `[SKIP]` or `[CHG]` | 3 |
| Was an error in the baseline and still cannot be read | `[SKIP]`, or `[META]` if its metadata differs | 3 |
| Only the baseline or only the scan has its `streams` | As above, and a line in the summary | 3 |
| Any, if `xattr_names` of the baseline and the scan differ | As above, and a line in the summary | 3 |
| Was an error in the baseline and is confirmed absent | `[DEL]` | 3 |
| In the baseline, absent, but its absence cannot be confirmed | `[ERR]` | 3 |
| Was skipped in the baseline and still is | `[SKIP]` | No effect |
| Was an error or skipped in the baseline and can be read now | `[NEW]`, "no baseline digest" | 1 |
| Matches an exclusion of the baseline | Counted only | No effect |
| Matches an exclusion given only to this scan | `[SKIP]` | 3 |

`diff` follows the same table, and section 4.5 adds to it. The codes of `verify` are in section 4.4. A probable rename counts as a difference.

With `--format json`, the full per-file result is written to standard output and the summary includes every condition that occurred, so scripts can see differences and errors together.

## 8. Technology stack

FIM is C17 built with CMake, using OpenSSL 3 for all cryptography and one vendored JSON library; nothing else is needed at runtime.

| Component | Choice | Notes |
| --- | --- | --- |
| Language | C17 | Avoid VLAs and `<threads.h>`, which MSVC does not fully support |
| Cryptography | OpenSSL 3.x (EVP) | SHA-2, SHA-3 and Ed25519 from one library |
| OpenSSL configuration | Never read | FIM ignores `openssl.cnf`, `OPENSSL_CONF` and `OPENSSL_MODULES`, because they can load code into the process |
| JSON | yyjson (vendored) | Fast, MIT-licensed, fuzzed upstream; cJSON is the fallback |
| Unicode | utf8proc (vendored) | Normalisation and case folding for warnings only |
| BLAKE3 (later) | Official BLAKE3 C implementation | Vendored when added |
| Build | CMake + CMakePresets | One build system; no separate Makefile |
| Tests | CTest | Unit and integration suites |
| Fuzzing | libFuzzer (Clang), AFL++ | Targets for baseline, signature and checksum-file parsers |
| Memory checks | ASan, UBSan, Valgrind | ASan and UBSan in every CI run; only ASan with MSVC, which has no UBSan |
| Static analysis | clang-tidy, compiler warnings as errors | `-Wall -Wextra -Wconversion`, `/W4` on MSVC |
| Formatting | clang-format | Enforced in CI |
| Compilers | GCC, Clang, MSVC | All three in CI from Milestone 1 |
| CI | GitHub Actions | Linux, Windows and macOS runners |

Python may be used for scripts, fixture generation and fuzz-corpus tooling. It is never a runtime dependency.

## 9. Cross-platform design

All application logic is platform-independent; only the filesystem layer has separate POSIX and Windows implementations, and both are built and tested from Milestone 1.

```
                CLI (src/cli)
                     |
                Core (src/core)
       compare, classify, exit codes
        |            |             |
   Crypto        Baseline      Verify & report
 (src/crypto)  (src/baseline)
        |            |             |
     Filesystem layer (src/fs/fs.h)   <- the only platform boundary
        |                          |
 fs_posix.c (Linux, macOS)    fs_win32.c (Windows)
```

Every layer above `fs.h` compiles unchanged on all three platforms; porting work is confined to the two backend files.

- **Windows paths** are UTF-16 internally and converted to the baseline encoding at the filesystem boundary. Paths given by the user are opened with the wide-character (`W`) APIs and a `\\?\` long-path prefix; everything inside a tree is opened by name relative to its parent handle with `NtCreateFile`. It is used because it is the Windows equivalent of `openat`: Win32 has no function that opens relative to a directory handle (see section 5.2). It also has no path-length limit.
- **Metadata** is returned in one internal structure where each field is either present or marked unsupported. FIM never invents a POSIX mode on Windows or a SID on Linux.
- **Case and Unicode differences** are handled at comparison time with warnings, not by rewriting stored paths.
- **macOS** shares the POSIX backend, with small additions for APFS normalisation behaviour and, later, extended attributes.

## 10. Performance and resource management

FIM must stay lightweight on directories of 500,000+ files: memory use grows with the number of entries, never with file sizes.

- Stream file content in fixed-size chunks; never load a whole file.
- Close every handle as soon as its file is done.
- Compare a scan with a baseline by merging two path-sorted lists, so comparison is linear and needs no hash table of the whole tree.
- Collect metadata from the already-open handle instead of extra path lookups.
- Show progress on standard error for long scans when attached to a terminal.
- On Ctrl-C, stop cleanly: write no partial baseline, and exit 3 for a scan.

### 10.1 Concurrency

Scanning is single-threaded. Milestone 6a measured large trees (`docs/benchmarks.md`): on an NVMe drive, several readers are up to ten times faster. Multithreaded hashing therefore gets a milestone of its own after v0.9.0. Its default number of threads must be conservative, because several readers can make a spinning disk slower than one. Output order stays sorted regardless of thread count.

## 11. Out of scope

FIM reports differences from a known state; it does not decide whether a change is malicious and is not an antivirus replacement.

| Excluded | Reason |
| --- | --- |
| Real-time monitoring | Conflicts with the on-demand model |
| Background services | Unnecessary resource use |
| Automatic remediation | Risk of unintended file changes |
| Antivirus scanning, malware removal | A different discipline |
| Cloud sync, web dashboard, central management | FIM is a standalone CLI |
| Automatic scheduling | Users can schedule FIM with cron or Task Scheduler themselves |
| Network scanning | Not FIM's purpose |
| Protection against a compromised live host | See the threat model |

## 12. Development roadmap

Six milestones, each ending in a working build on Linux, Windows and macOS. Security work sits in the milestone that builds each part, not in a hardening phase at the end.

1. **Milestone 1 — Foundation.** CMake project with presets; OpenSSL linked on all three platforms; CLI argument parsing; streaming SHA-256 and SHA-512; `fim hash` and `fim algorithms`; GitHub Actions building and smoke-testing on Linux (GCC, Clang), Windows (MSVC) and macOS (Clang) with ASan and UBSan.
   - Deliverable: a cross-platform file hashing tool.
2. **Milestone 2 — Filesystem layer.** Platform abstraction for traversal and metadata; safe traversal (`openat` + `O_NOFOLLOW`, reparse-point handling); special-file detection; TOCTOU-safe hashing with `[CHG]`; path encoding rules (UTF-8, UTF-16, base64 fallback); exclusion matching; error handling.
   - Deliverable: a safe recursive hashing tool.
3. **Milestone 3 — Baseline engine.** Baseline format v1 as specified in section 6; vendored JSON library; atomic writes and `--force`; per-file error entries; sorted merge comparison; `init`, `scan`, `info`; `--max-depth`; Linux file capabilities; retry a file once before reporting `[CHG]`; fuzz targets for the baseline parser running in CI.
   - Deliverable: a working integrity checker.
4. **Milestone 4 — Verification and reporting.** `verify` with `--hash` and `--checksum-file`; `diff`; `export`; JSON output; reports; exit-code precedence; rename inference; SHA3-256; warnings about paths that differ only in Unicode normalisation or letter case (section 6.1), using a small vendored library such as utf8proc (MIT) instead of hand-generated tables; progress display, `--quiet`, `--verbose` and `--no-color` (section 7.2).
   - Deliverable: a complete command-line utility.
5. **Milestone 5 — Signing and extended metadata.** `keygen`, `sign`, `check-sig`; signature checks in `scan`, `diff`, `info`; `--pubkey`, `--expect-id`, `--not-before`; Windows alternate data streams; threat-model and security documentation; an external review of the parsers and signing code if possible.
   - Deliverable: a security-hardened application.
6. **Milestone 6 — Release.**
   - **6a — Beta release.** License; static release builds; a release workflow with signed checksums and build provenance; `SECURITY.md`; benchmarks on large trees; full documentation. Deliverable: FIM v0.9.0, a beta.
   - **6b — Friendly mode.** To be specified before it starts.
   - **Multithreaded hashing.** After v0.9.0, in a milestone of its own (section 10.1).

FIM v1.0 follows later, once the beta has been used in practice. It has no date and is not part of Milestone 6.

## 13. Testing strategy

A false "changed" wastes time; a false "unchanged" is a security failure. Tests cover both, on all three platforms, on every commit.

### 13.1 Behaviour tests

| Scenario | Expected result |
| --- | --- |
| Unchanged file | `[OK]`, same digest |
| Content modified | `[MOD]` |
| New file | `[NEW]` |
| File deleted | `[DEL]` |
| Permissions changed | `[META]` |
| Linux file capability added, changed or removed | `[META]`, exit 1 |
| `xattr_names` of the baseline and the scan differ | Both lists in the summary, exit 3 |
| File renamed, unique content | `[REN?]`, exit 1 |
| File renamed and its permissions changed | `[REN?]` with the fields |
| File renamed so that only case or normalisation differs | `[DEL]` + `[NEW]`, and a warning on macOS or across platforms |
| `verify`: digest differs | Hash mismatch, exit 1 |
| `verify`: file does not exist | File missing, exit 3 |
| `verify`: malformed line and a mismatch | Both reported, exit 4 |
| `diff` of baselines with different algorithms or options | Names what differs, exit 3 |
| `--report` with the path of the baseline | Refused, exit 2, also with `--force` |
| Several empty files renamed | `[DEL]` + `[NEW]`, no rename inferred |
| Empty file | Valid digest (`sha256:e3b0c442...`) |
| File larger than 4 GiB | Correct streaming digest |
| File unreadable at baseline time and now | Error entry with its metadata; later scan shows `[SKIP]`, exit 3 |
| The same, and its owner, mode, size or time changed | `[META]` with the fields and the recorded error, exit 3 |
| File unreadable at baseline time, confirmed absent now | `[DEL]` with the recorded error, exit 3 |
| File unreadable at baseline time, its directory unreadable now | `[ERR]`, exit 3 |
| Baseline written inside the scanned directory | It and its `.sig` are excluded; next scan exits 0 |
| A directory or link where the excluded baseline or `.sig` belongs | `[NEW]`, also for what the directory contains |
| `counts` that do not match the entries | Baseline rejected, exit 4 |
| File unreadable or a placeholder at baseline time, readable now | `[NEW]`, "no baseline digest", exit 1 |
| Placeholder at baseline time and now | `[SKIP]`, exit 0 |
| Path matches a scan-time `--exclude` | `[SKIP]`, exit 3 |
| File unreadable at scan time | `[ERR]`, exit 3 |
| File written to during hashing | `[CHG]`, exit 3 |
| Baseline edited after signing, with `--pubkey` | Signature failure, exit 5, no results |
| Signature file edited, or made with another key, with `--pubkey` | Signature failure, exit 5 |
| No signature file, with `--pubkey` | Signature failure, exit 5 |
| Signature file present, without `--pubkey` | Warning; the exit code does not change |
| Older signed baseline with `--expect-id` or `--not-before` | Rejected, exit 4 |
| `verify --pubkey`: checksum file or signature edited, another key, or no `.sig` | Signature failure, exit 5, no file checked |
| `verify --pubkey`: validly signed, but one line has a path, `..`, an unknown algorithm or a digest of the wrong length | Whole file rejected, exit 4, no file checked |
| `sign` with such a checksum file | Rejected, exit 4, no signature written |
| `OPENSSL_CONF` names a file that loads a module | Ignored |
| Release binary | Full test suite passes; no unexpected dynamic dependency |
| Private key that other users can read | Refused, exit 3 |
| Wrong passphrase for the private key | Exit 5, no signature written |
| Modes of new files on POSIX | Private key and baseline 600, public key and signature 644 |
| Alternate data stream added, removed or changed (Windows) | `[MOD]` with its name and size, exit 1 |
| Malformed or truncated baseline | Baseline error, exit 4 |
| Baseline containing `../` or absolute paths | Rejected, exit 4 |
| Scan with `-a` different from the baseline's | Usage error, exit 2 |
| Ctrl-C during `init` | No baseline file left behind |
| Existing output without `--force` | Refused, exit 2 |

### 13.2 Filesystem edge cases

- Unicode names, NFC vs NFD pairs, names that are invalid UTF-8 (Linux) and unpaired surrogates (Windows).
- Spaces, newlines and leading dashes in names.
- Deep trees beyond `PATH_MAX` and Windows `MAX_PATH`.
- Symlink loops, links pointing outside the root, a directory swapped for a link during a scan.
- Case-only collisions on case-insensitive filesystems.
- Hard links, sparse files, FIFOs and device files.
- Windows junctions and alternate data streams.

### 13.3 Test infrastructure

- Run the suite as an unprivileged user; root bypasses permission checks and hides failures.
- Fuzz the baseline, report, signature and checksum-file parsers continuously, with a seed corpus in `tests/fuzz/`.
- Compare digests against known test vectors and against `sha256sum` output on generated files.

## 14. Distribution, licensing and repository

Release builds link OpenSSL statically so each platform gets one self-contained executable that can run from read-only media.

### 14.1 Release artifacts

| Platform | Artifact |
| --- | --- |
| Linux | Fully static `fim` with musl (x86-64, arm64), each in a `.tar.gz` |
| Windows | `fim.exe` (x64) with a static C runtime, in a `.zip`; imports only DLLs that are part of Windows |
| macOS | Universal `fim` (x86-64, arm64), in a `.tar.gz`; links only `libSystem`, which macOS does not offer as a static library |

Each archive also contains the license files and the man page. CI checks the dynamic dependencies of every binary and runs the full test suite on it. Later: Windows arm64, `.deb` and `.rpm`.

Binaries are not signed with a paid certificate, so Windows SmartScreen and macOS Gatekeeper warn about them. The README says so and explains how to verify a download.

Every release ships a `SHA256SUMS` file and its signature `SHA256SUMS.sig`, made by `fim sign` with a key used only for releases, so users can check FIM with FIM. The public key is in the repository and in every release. The guide also shows how to check without FIM, because a manipulated `fim` could vouch for itself. Once the repository is public, releases also have build provenance attestations from GitHub.

A version tag `vX.Y.Z` starts the release workflow. It must match the version in `CMakeLists.txt`. The workflow makes a draft, which a person publishes.

### 14.2 Licensing

FIM is licensed under Apache-2.0, like OpenSSL 3. `LICENSE` has the text, `NOTICE` the copyright, and `THIRD_PARTY_LICENSES` the licenses of everything that is in a release binary: OpenSSL, yyjson, utf8proc and, on Linux, musl. Every source file of FIM has an SPDX header; vendored files stay unchanged.

### 14.3 Repository layout

```
fim/
├── src/
│   ├── main.c
│   ├── cli/
│   ├── core/            # comparison, classification, exit codes
│   ├── crypto/          # hashing and signing wrappers over OpenSSL
│   ├── baseline/        # read/write format v1
│   ├── verification/
│   ├── reporting/
│   └── fs/
│       ├── fs.h         # platform-independent interface
│       ├── fs_posix.c   # Linux and macOS
│       └── fs_win32.c
├── include/
├── third_party/         # vendored yyjson and utf8proc, later BLAKE3
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── fuzz/
│   └── fixtures/
├── docs/
│   ├── architecture.md
│   ├── usage.md
│   ├── fim.1                # man page
│   ├── verify-download.md
│   ├── fim-release.pub      # public key of the releases
│   ├── releasing.md
│   ├── benchmarks.md
│   ├── baseline-format.md
│   ├── threat-model.md
│   └── security.md
├── scripts/
├── CMakeLists.txt
├── CMakePresets.json
├── LICENSE
├── NOTICE
├── THIRD_PARTY_LICENSES
├── README.md
├── SECURITY.md          # how to report vulnerabilities
├── CONTRIBUTING.md
└── .gitignore
```

## 15. Known limitations and future possibilities

### 15.1 Known limitations in v0.9

- FIM cannot protect itself on a host where the attacker has root or admin rights (section 2).
- Extended attributes other than Linux file capabilities, SELinux labels, ACLs and macOS quarantine flags are not recorded.
- On Windows, POSIX mode bits do not exist; ownership is recorded as a SID.
- Rename detection is inferred from hashes and can miss renames of duplicated content.
- Modification times have platform-dependent precision.
- On Windows, other programs cannot write to, rename or delete a file while FIM is hashing it (section 5.3).
- Alternate data streams of the scanned root are not recorded, and `hash` and `verify` ignore streams (section 5.4).
- FIM has no list of revoked keys.
- Release binaries have no paid code signature (section 14.1). Their release key is a secret of GitHub Actions, so whoever controls the repository can sign a release. The environment that holds it must require the maintainer's approval for each run (docs/releasing.md).
- A name in an unsigned checksum file can pass through a link to a directory, which FIM follows like any program; only a link as the last part of the name is refused. On Windows such a link can lead to a network share, which reveals the user's credentials to the server.

### 15.2 Future possibilities

None of these are built until the core tool is stable.

- BLAKE2b and BLAKE3.
- A tree digest for a whole directory.
- Compact binary baselines, if benchmarks justify them.
- Hardware-accelerated and multithreaded hashing.
- Recording xattrs, SELinux labels and ACLs on all platforms.
- Hardware-token signing keys (PKCS#11).
- JSON output tuned for SIEM ingestion.
- Optional, opt-in file reputation lookups (the only network feature, never on by default).

## 16. Technical decisions

All four open decisions from v0.1 are now resolved.

| Decision | Resolution | Reason |
| --- | --- | --- |
| Cryptographic library | OpenSSL 3 EVP only | Covers SHA-2, SHA-3 and Ed25519; a second library adds a dependency for no gain |
| OpenSSL linking | Static in release builds | One portable binary that can run from trusted media |
| Baseline storage | Versioned JSON now; binary only if benchmarks demand it | Readable, debuggable, easy to integrate |
| Default scanning | Recursive, with `--max-depth` | Matches what users expect from a baseline |
| Baseline signing | Milestone 5, detached signature | The baseline format needs no change when signing arrives |
| JSON parser | Vendored yyjson | Mature and fuzzed; avoids a hand-written parser of untrusted input |
| Filename encoding | UTF-8 with base64 fallback | Every legal filename can be stored |
| License | Apache-2.0 | Same as OpenSSL 3; has a patent grant |
| Code signing | None that costs money | Signed checksums and provenance attestations instead |

| Component | Decision |
| --- | --- |
| Language | C17 |
| Interface | CLI |
| Build system | CMake |
| Default hash | SHA-256 |
| Execution model | On demand, no background services |
| Platforms | Linux, Windows, macOS from Milestone 1 |
| Releases | v0.1.0 at Milestone 1, v0.3.0 at Milestone 3, v0.4.0 at Milestone 4, v0.5.0 at Milestone 5, v0.9.0 (beta) at Milestone 6a; v1.0 later |

## Conclusion

FIM will be a small, standalone, cross-platform tool that records trusted baselines and reports every change against them, while stating exactly what it can and cannot prove. Development starts with a streaming hashing engine that builds and runs on all three platforms, then a safe filesystem layer, then the baseline engine, verification and signing.

**Design philosophy:** lightweight, secure, predictable, portable, user-controlled.
