# FIM — File Integrity Monitor: Revised Specification

Version 0.3 · Dec 13, 2026

FIM is an on-demand, cross-platform C17 command-line tool that records trusted file baselines and reports any change against them. Version 0.2 kept the v0.1 scope and fixed the gaps found in review; version 0.3 settles the details of baseline format v1 and of the exit codes of `scan`.

| Field | Value |
| --- | --- |
| Document version | 0.3 |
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
- A tampered signed baseline is rejected before any comparison runs.

### 2.4 What FIM does not guarantee

- FIM cannot defend itself on a host where the attacker has full control. Run it from trusted media for high assurance.
- FIM does not judge whether a change is malicious.
- Metadata FIM does not record (see section 15) can change without detection.

### 2.5 Recommended high-assurance deployment

1. Build a statically linked `fim` binary.
2. Keep the private key offline, on a separate machine or hardware token.
3. Store the binary, baseline, signature and public key on read-only or removable media.
4. Scan from that media, or boot the host from trusted media and scan its disk.
5. Pin the expected baseline ID with `--expect-id` to block rollback.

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
| `[MOD]` | Modified | Content hash, type of object or text of a link differs |
| `[META]` | Metadata changed | Content matches; permissions, owner, extended attributes, hard-link count, timestamps or the destination of a followed link differ |
| `[NEW]` | Created | Path not in the baseline; or, shown as "no baseline digest", a file that can be read now but was an error or skipped when the baseline was made, so its content was never verified |
| `[DEL]` | Deleted | Path in the baseline, confirmed absent; also one that was an error in the baseline |
| `[REN?]` | Probable rename | Deleted path and new path share a unique, non-empty hash |
| `[CHG]` | Changed during scan | File changed, or on Windows could have changed, while it was being hashed |
| `[ERR]` | Error | Could not be read now; cannot be compared |
| `[SKIP]` | Excluded or unverifiable | Excluded by a rule, an error in the baseline that still cannot be read, a cloud placeholder that is not downloaded, or a file on a pseudo-filesystem |

A path is `[DEL]` only if its absence is confirmed. If a parent directory cannot be read or is not entered, everything the baseline has below it is `[ERR]`. This also holds for entries that were an error or skipped when the baseline was made. If an entry that was an error is `[DEL]`, the recorded error is shown too, and the scan still exits 3, because nobody knows what the file contained.

For an entry that was an error, the metadata is compared, including the size. A field that could not be obtained on one side is not a difference. If the object still cannot be read, a difference makes it `[META]`, with the fields and the recorded error, instead of `[SKIP]`; the exit code is still 3. If it can be read now, it is `[NEW]`, "no baseline digest", with the fields that changed. If its type is different, it is `[MOD]`.

The modification time, size and link count of a directory are recorded but not compared, because they change whenever something is added to it. The scanned root itself has no entry.

A scan uses the options recorded in the baseline: exclusions, links, mounts, placeholders and depth. Giving those options to `scan` is a usage error, except for additional exclusions (section 4.6).

Rename inference is only a hint. It applies only when exactly one deleted path and exactly one new path share a hash, and never to zero-length files.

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

Unchanged 307 · Modified 1 · Metadata 0 · Created 1 · Deleted 1 · Errors 0 · Changing 0 · Skipped 0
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
```

`--checksum-file` reads the GNU coreutils format (`<hex>  <filename>`, also the BSD `SHA256 (file) = <hex>` form) used by most software downloads.

Results per file: Verified, Hash mismatch, File missing, File inaccessible, Invalid expected checksum.

### 4.5 Baseline comparison

`fim diff old.fim new.fim` compares two baselines without touching the filesystem. Both must use the same algorithm; otherwise only metadata and presence are compared and a warning is printed. If both are signed, both signatures are verified first.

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

## 5. Security architecture

Security is designed in from Milestone 2, not added at the end. The parts below each serve the guarantee in section 2.

### 5.1 Signed baselines

An unsigned baseline can be edited to match a tampered file. Signing closes that gap when the private key is kept away from the monitored host.

Design:

- Ed25519 signatures through OpenSSL 3's EVP\_PKEY interface. No cryptography is implemented from scratch.
- The signature is **detached**: `system-baseline.fim.sig` signs the exact bytes of `system-baseline.fim`. No JSON canonicalisation is needed, and the baseline format does not change when signing arrives.
- The signature file records a format version, the algorithm (`ed25519`), the public-key fingerprint and the signature.
- `scan`, `diff` and `info` verify the signature before reading any entries. A bad signature stops with exit code 5.
- `--require-signature` makes an unsigned baseline an error; it is recommended for all scripted use.

**Rollback protection.** The baseline ID, creation time and root path sit inside the signed bytes. FIM always prints them, and `--expect-id <id>` or `--not-before <date>` rejects any other baseline.

**Key management.**

| Command | Purpose |
| --- | --- |
| `fim keygen --out signing.key` | Create an Ed25519 key pair; the private key is encrypted with a passphrase by default |
| `fim sign baseline.fim --key signing.key` | Write `baseline.fim.sig` |
| `fim check-sig baseline.fim --pubkey signing.pub` | Verify a signature on its own |

Keys are stored as PEM. FIM refuses to read a private key whose file permissions allow group or other access (POSIX), or that is readable by other users (Windows ACL check).

Hashing and signing are different operations: a hash identifies content; a signature proves who produced it and that it has not changed, provided the private key stays protected.

### 5.2 Safe traversal

- Symbolic links are recorded as links (with their target string) and never followed by default. `--follow-symlinks` changes this and is recorded in the baseline.
- POSIX traversal uses `openat`, `fstatat` and `O_NOFOLLOW` relative to an open directory handle, so a path swapped mid-scan cannot redirect FIM.
- Windows traversal opens each entry relative to its open parent directory with `NtCreateFile` and `FILE_OPEN_REPARSE_POINT`, the equivalent of `openat` with `O_NOFOLLOW`. The Win32 function `CreateFileW` accepts only paths, and `FILE_FLAG_OPEN_REPARSE_POINT` protects only the last part of a path, so a parent directory swapped for a junction mid-scan could redirect FIM. An open relative to a handle looks up no parent again.
- On Windows, symbolic links, junctions and other name-surrogate reparse points are recorded as links. Any other reparse point, such as a deduplicated file, is a per-file error, because its content cannot be read reliably.
- Cloud-storage files are ordinary files, but one whose content is not stored locally (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`, `FILE_ATTRIBUTE_RECALL_ON_OPEN` or `FILE_ATTRIBUTE_OFFLINE`) is not read, because that would download it. FIM reports `[SKIP]` with "cloud placeholder, not downloaded". `--include-offline` reads such files anyway.
- On Linux, files on proc, sysfs, debugfs, tracefs, cgroup (v1 and v2), securityfs, configfs, bpf, pstore and efivarfs are not read: the kernel or the firmware provides their content, so a digest says nothing about files on a disk. **Reading some of them also has side effects**: for example, reading `trace_pipe` in tracefs removes the trace data that it returns, so FIM would change the system that it inspects. FIM therefore finds the filesystem with `fstatfs` on an `O_PATH` handle, before it opens the file, and checks again after opening. It reports `[SKIP]` with "pseudo-filesystem", even for a file that it could not have opened.
- When a link is followed, the target shown is the path of the open content handle (`/proc/self/fd`, `F_GETPATH`, `GetFinalPathNameByHandleW`), never the text of the link, so it always names the file that was hashed.
- Device files, sockets, FIFOs and other special objects are recorded by type and never opened for reading.
- FIM does not cross filesystem boundaries unless `--cross-mounts` is given.
- Paths read from a baseline are validated: no absolute paths, no `..` segments, no NUL bytes. A baseline is untrusted input.

### 5.3 Hashing files that change (TOCTOU)

For every regular file FIM:

1. Opens the file once, without following links.
2. Reads size, modification time and file identity from the open handle (`fstat` / `GetFileInformationByHandle`).
3. Streams the content through the hash from that same handle.
4. Reads the metadata again from the handle.
5. Reports `[CHG]` instead of a digest if anything differs, or if the number of bytes read is not the size from step 2. The byte count is not checked if that size was 0, because some virtual filesystems always report 0.
6. Before reporting `[CHG]`, opens the file again and repeats steps 1 to 5 once.

On Windows, step 1 first opens the file with the share mode `FILE_SHARE_READ` only, so that no program can write to it while it is hashed. If another program already has it open for writing, this fails with `ERROR_SHARING_VIOLATION`. FIM then opens it with full sharing, hashes it, and reports `[CHG]` with "in use, may have changed", because Windows can delay updating the modification time until the writer closes the file.

This affects other programs. **On Windows, while `hash`, `init` or `scan` is hashing a file, no other program can write to, rename or delete that file**: the attempt fails with a sharing violation. The file is released as soon as it has been hashed. Programs that do not retry, such as some services writing logs, can report errors, so exclude such files or run FIM when they are idle. On Linux and macOS FIM never blocks other programs.

FIM never checks a file by path and then opens it by path.

### 5.4 Metadata recorded

Content is always authoritative; metadata adds context. Each platform records what it can, through one internal abstraction that marks unsupported fields as absent rather than faking them.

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
| Alternate data streams | No | No | Listed and hashed, Milestone 5 |

File capabilities are read with `fgetxattr` on the open handle that the content is read from, never by path, so they belong to the file that was hashed. Setting one while the file is hashed moves its change time, so it is noticed. If the attribute is not set (`ENODATA`), `xattr` is `{}`. If the filesystem has no extended attributes (`ENOTSUP`), `xattr` is absent. Any other failure makes the entry an error.

The format already defines the field for alternate data streams (section 6.3).

Modification times are recorded but never used to skip hashing. They are trivial to forge.

### 5.5 Reports and audit logging

On request (`--report <file>`), FIM writes a report containing: scan time, FIM version, host, target, baseline ID and signature status, algorithm, exclusions, counts, every non-OK entry and every error. Reports can be text or JSON. Nothing is logged unless a report is requested.

Reports may list sensitive paths. FIM creates report files with owner-only permissions.

## 6. Baseline format v1

Baselines are versioned UTF-8 JSON files with paths sorted, relative and encoded so that every legal filename on every platform can be stored. The format is final from Milestone 3; signing adds a separate file and changes nothing here.

### 6.1 Path rules

- Paths are relative to the recorded root and always use `/` as the separator.
- Entries are sorted by the bytes of their path, in strictly ascending order. For `path_b64` this is the decoded name, not the base64 text. On Windows it is the name as UTF-8, with an unpaired surrogate as the three bytes it would have.
- A path that is valid UTF-8 (Linux, macOS) or valid UTF-16 (Windows) is stored as `"path"`.
- Any other name (invalid UTF-8 bytes on Linux, unpaired surrogates on Windows) is stored as `"path_b64"`, the raw bytes in base64 (UTF-16LE on Windows), with `"path_display"` holding a lossy version for humans.
- FIM never normalises Unicode when storing. When comparing on macOS, or across platforms, it warns about paths that differ only in Unicode normalisation (NFC vs NFD) or only in letter case. These warnings arrive in Milestone 4. They only ever add an explanation: the `[DEL]` and `[NEW]` results of such a pair are never merged or hidden.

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

For both, an absent field means that FIM did not or could not look, and an empty `{}` or `[]` that it looked and found nothing. If only one side of a comparison has `xattr`, for example because the file is now on a filesystem without attributes, that is a difference, shown as `[META]`.

`streams` is written from Milestone 5. Until then FIM accepts and checks it, but does not write or compare it. A scan of a baseline that has it says for how many entries, and exits 3.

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

The signature covers the exact bytes of the baseline file. A compact binary format for very large baselines is a future option and will not be built before benchmarks show a need.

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
| `-f, --format` | `text` (default) or `json` |
| `--report <file>` | Write an audit report |
| `--force` | Allow overwriting an existing output file |
| `--follow-symlinks` | Follow symbolic links |
| `--cross-mounts` | Cross filesystem boundaries |
| `--include-offline` | Read cloud placeholders, which downloads them (Windows) |
| `--require-signature` | Treat an unsigned baseline as an error |
| `--pubkey <file>` | Public key for signature checks |
| `--expect-id <id>` | Accept only this baseline ID |
| `-q, --quiet` / `-v, --verbose` | Less or more output |
| `--no-color` | Disable colour; also off when output is not a terminal or `NO_COLOR` is set |

The `-r/--recursive` flag from v0.1 is removed because recursion is the default.

### 7.3 Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success: every path checked, no differences |
| 1 | Differences found |
| 2 | Invalid arguments or usage |
| 3 | Filesystem or I/O errors during the operation |
| 4 | Baseline, manifest or checksum-file error |
| 5 | Signature verification failure |

Precedence: usage errors (2) are reported before any work starts. After that, the most serious condition wins: **5 > 4 > 3 > 1 > 0**. A scan with any `[ERR]` or `[CHG]` entry exits 3, even if differences were also found, because some paths were not checked.

A scan exits 0 only if every path was compared successfully, apart from those that the baseline itself leaves out by design. In detail:

| Path | Result | Exit code |
| --- | --- | --- |
| Has a baseline digest, but is an error, a placeholder, on a pseudo-filesystem or changing now | `[ERR]`, `[SKIP]` or `[CHG]` | 3 |
| Was an error in the baseline and still cannot be read | `[SKIP]`, or `[META]` if its metadata differs | 3 |
| Has `streams`, which this version cannot compare | As above, and a line in the summary | 3 |
| Any, if `xattr_names` of the baseline and the scan differ | As above, and a line in the summary | 3 |
| Was an error in the baseline and is confirmed absent | `[DEL]` | 3 |
| In the baseline, absent, but its absence cannot be confirmed | `[ERR]` | 3 |
| Was skipped in the baseline and still is | `[SKIP]` | No effect |
| Was an error or skipped in the baseline and can be read now | `[NEW]`, "no baseline digest" | 1 |
| Matches an exclusion of the baseline | Counted only | No effect |
| Matches an exclusion given only to this scan | `[SKIP]` | 3 |

With `--format json`, the full per-file result is written to standard output and the summary includes every condition that occurred, so scripts can see differences and errors together.

## 8. Technology stack

FIM is C17 built with CMake, using OpenSSL 3 for all cryptography and one vendored JSON library; nothing else is needed at runtime.

| Component | Choice | Notes |
| --- | --- | --- |
| Language | C17 | Avoid VLAs and `<threads.h>`, which MSVC does not fully support |
| Cryptography | OpenSSL 3.x (EVP) | SHA-2, SHA-3 and Ed25519 from one library |
| JSON | yyjson (vendored) | Fast, MIT-licensed, fuzzed upstream; cJSON is the fallback |
| Unicode (Milestone 4) | Small vendored library such as utf8proc | Normalisation and case folding for warnings only |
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

Scanning is single-threaded until Milestone 6. Multithreaded hashing is added only after benchmarks on large trees show I/O is not already the bottleneck. Output order stays sorted regardless of thread count.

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
5. **Milestone 5 — Signing and extended metadata.** `keygen`, `sign`, `check-sig`; signature checks in `scan`, `diff`, `info`; `--require-signature`, `--expect-id`; Windows alternate data streams; threat-model and security documentation; an external review of the parsers and signing code if possible.
   - Deliverable: a security-hardened application.
6. **Milestone 6 — Release.** Static release builds; code signing for Windows and macOS; packaging; benchmarks on large trees and optional multithreaded hashing; full documentation.
   - Deliverable: FIM v1.0.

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
| File renamed, unique content | `[REN?]` |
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
| Baseline edited after signing | Signature failure, exit 5 |
| Older signed baseline with `--expect-id` | Rejected, exit 4 |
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
- Fuzz the baseline, signature and checksum-file parsers continuously, with a seed corpus in `tests/fuzz/`.
- Compare digests against known test vectors and against `sha256sum` output on generated files.

## 14. Distribution, licensing and repository

Release builds link OpenSSL statically so each platform gets one self-contained executable that can run from read-only media.

### 14.1 Release artifacts

| Platform | Artifact |
| --- | --- |
| Linux | Static `fim` (x86-64, arm64); optional .deb and .rpm |
| Windows | Code-signed `fim.exe` (x64, arm64) |
| macOS | Signed and notarised universal binary |

Every release ships a `SHA256SUMS` file and its signature, so users can check FIM with FIM.

### 14.2 Licensing

OpenSSL 3 is Apache-2.0, which is compatible with MIT, BSD, Apache-2.0 and GPLv3, but not GPLv2-only. FIM's own license is chosen from that compatible set before the first public commit.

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
├── third_party/         # vendored yyjson, later BLAKE3
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── fuzz/
│   └── fixtures/
├── docs/
│   ├── architecture.md
│   ├── usage.md
│   ├── baseline-format.md
│   ├── threat-model.md
│   └── security.md
├── scripts/
├── CMakeLists.txt
├── CMakePresets.json
├── LICENSE
├── README.md
├── SECURITY.md          # how to report vulnerabilities
├── CONTRIBUTING.md
└── .gitignore
```

## 15. Known limitations and future possibilities

### 15.1 Known limitations in v1.0

- FIM cannot protect itself on a host where the attacker has root or admin rights (section 2).
- Extended attributes other than Linux file capabilities, SELinux labels, ACLs and macOS quarantine flags are not recorded.
- On Windows, POSIX mode bits do not exist; ownership is recorded as a SID.
- Rename detection is inferred from hashes and can miss renames of duplicated content.
- Modification times have platform-dependent precision.
- On Windows, other programs cannot write to, rename or delete a file while FIM is hashing it (section 5.3).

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

| Component | Decision |
| --- | --- |
| Language | C17 |
| Interface | CLI |
| Build system | CMake |
| Default hash | SHA-256 |
| Execution model | On demand, no background services |
| Platforms | Linux, Windows, macOS from Milestone 1 |
| Initial release | v0.1.0 at Milestone 1, v0.3.0 at Milestone 3; v1.0 at Milestone 6 |

## Conclusion

FIM will be a small, standalone, cross-platform tool that records trusted baselines and reports every change against them, while stating exactly what it can and cannot prove. Development starts with a streaming hashing engine that builds and runs on all three platforms, then a safe filesystem layer, then the baseline engine, verification and signing.

**Design philosophy:** lightweight, secure, predictable, portable, user-controlled.
