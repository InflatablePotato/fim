# FIM: File Integrity Monitor

An on-demand command-line tool for Linux, Windows and macOS that hashes files, records baselines
and reports changes against them. FIM never modifies the files it
reads. The full design is in [docs/SPEC.md](docs/SPEC.md).

**Status:** Milestone 3 of 6. FIM can hash files, create baselines and scan for changes. Baselines
cannot be signed yet, so keep them where an attacker cannot change them.

## Usage

```
fim hash [options] [--] <path>...
fim init [options] -o <baseline> [--] <directory>
fim scan [options] -b <baseline>
fim info <baseline>
fim algorithms
fim --version
fim --help
```

### Hashing files

```
$ fim hash document.pdf
File:      document.pdf
Algorithm: SHA-256
Digest:    sha256:9f2c6b1e4d...
```

| Option | Meaning |
| --- | --- |
| `-a`, `--algorithm <name>` | `sha256` (default), `sha512` or `sha3-256` |
| `-e`, `--exclude <pattern>` | Skip matching paths inside directories; repeatable |
| `--exclude-icase` | Ignore the case of ASCII letters in patterns |
| `--follow-symlinks` | Follow symbolic links, and junctions on Windows |
| `--cross-mounts` | Enter directories on other filesystems |
| `--max-depth <n>` | Enter directories only to this depth; 1 is only what the directory itself contains |
| `--include-offline` | Read cloud placeholders, which downloads them (Windows) |

- Directories are hashed recursively, in the order of the bytes of each path. Hidden files are
  included.
- Links, devices, FIFOs, sockets and directories that are not entered have a `Type:` line instead of
  a digest. Nothing in a directory is left out silently, except what you exclude.
- A link or special file that you name directly is an error. Links in its parent directories are
  always followed.
- With `--follow-symlinks`, FIM shows `link -> target`, where the target is the real, absolute path
  of the file it opened, even if the link changes meanwhile.
- A file that changes while it is being hashed is hashed once more. If it changes again, it gets no
  digest and is reported as `[CHG]`. Changes to its permissions, name or number of hard links also
  count.
- On Linux, files on proc, sysfs, debugfs, tracefs, cgroup, securityfs, configfs, bpf, pstore and
  efivarfs are not read, because the kernel or firmware provides their content and reading some of
  them has side effects. They are reported as `[SKIP]`, "pseudo-filesystem".
- On Windows, a file whose content is only in cloud storage, such as OneDrive, is not downloaded. It
  is reported as `[SKIP]`. Inside a directory this does not affect the exit code.
- In names, control characters and bytes that are not valid UTF-8 are printed as `\xNN`, and a
  backslash as `\\`, so Windows paths show doubled backslashes.
- An error with one file does not stop the others.

### Windows: files are locked while they are hashed

While `fim hash`, `fim init` or `fim scan` is hashing a file on Windows, **no other program can write
to, rename or delete that file**. The attempt fails with a sharing violation. Each file is released as
soon as it has been hashed, but for a very large file that can take minutes.

Some programs do not try again and report an error instead. Exclude files that they write all the time,
such as logs and databases, or run FIM when they are idle.

The other way round, a file that a program already has open for writing is not locked. FIM reports it as
`[CHG]`, "in use, may have changed", because Windows can delay the timestamps that would show a change.

FIM never blocks other programs on Linux and macOS.

### Baselines

```
$ fim init /etc --output etc.fim --exclude '*.log'
$ fim scan --baseline etc.fim
...
[NEW]  example.conf
[DEL]  old-config.conf
[META] shadow (mode)
[MOD]  ssh/sshd_config

Unchanged 307 · Modified 1 · Metadata 1 · Created 1 · Deleted 1 · Errors 0 · Changing 0 · Skipped 0
Excluded by the baseline: 1
No baseline digest: 0 (error 0, placeholder 0, pseudo-filesystem 0)
Result: DIFFERENCES FOUND (exit 1)
```

`fim init` takes the same options as `fim hash`, `--output` (required) and `--force`, which replaces an
existing file. The baseline is written completely or not at all, even if you press Ctrl-C. If it is
inside the directory that it describes, `fim init` excludes it and its future signature
(`<baseline>.sig`), and lists both under "Exclusions". This applies only while they are regular files;
a directory or link in their place is scanned like everything else.

`fim scan` uses the options recorded in the baseline. It accepts these:

| Option | Meaning |
| --- | --- |
| `-b`, `--baseline <file>` | The baseline to compare with; required |
| `--target <dir>` | Scan this directory instead of the one in the baseline |
| `-e`, `--exclude <pattern>` | Skip more paths; if any path matches, the scan exits 3 |
| `--exclude-icase` | Ignore the case of ASCII letters in those patterns |
| `-a`, `--algorithm <name>` | Fail unless the baseline uses this algorithm |

| Label | Meaning |
| --- | --- |
| `[MOD]` | The content, the type or the text of a link is different |
| `[META]` | Only metadata is different; the fields are listed. Also for a file that could be read neither now nor when the baseline was made, and then the scan exits 3 |
| `[NEW]` | Not in the baseline. With "no baseline digest": the file can be read now, but could not be when the baseline was made, so its content has never been verified; metadata that changed is listed |
| `[DEL]` | In the baseline, and certainly gone. If it was an error in the baseline, that is shown too, and the scan exits 3 |
| `[CHG]` | Changed while being hashed, twice |
| `[ERR]` | Cannot be read now, or is inside a directory that cannot be |
| `[SKIP]` | Not compared: excluded by this scan, a cloud placeholder, on a pseudo-filesystem, or an error in the baseline that still cannot be read |

- On Linux, FIM also records file capabilities, such as `cap_net_raw+ep` on `ping`. A change is `[META]`.
  If the baseline and the scan did not collect the same attributes, the summary says so and the scan
  exits 3.
- "No baseline digest" counts the files that the baseline lists without knowing their content. Check it
  even if the exit code is 0. `fim info` shows it too.
- The baseline is a JSON file, described in section 6 of the [specification](docs/SPEC.md). It lists
  names and owners, so on Linux and macOS only you can read it.
- A baseline that FIM does not fully understand is rejected with exit code 4.
- A network path recorded in a baseline, or a baseline from another operating system, is used only with
  `--target`.

### Exclusion patterns

Patterns work as in `.gitignore`, relative to each directory you name:

| Pattern | Excludes |
| --- | --- |
| `*.log` | Files and directories with a matching name, at any depth |
| `cache/` | Directories called `cache`, at any depth |
| `/build` | `build` at the top level only |
| `src/*.o` | Object files directly in the top-level `src` |
| `src/**/*.o` | Object files anywhere below the top-level `src` |

`?`, `[a-z]`, `[!a-z]` and `\` escapes also work. Use `/` as the separator on every system. `!` is not
supported, and malformed patterns are rejected. Quote patterns so that the shell does not expand them.

### Exit codes

| Exit code | Meaning |
| --- | --- |
| 0 | `hash`, `init`: every file was hashed, apart from those reported as `[SKIP]`. `scan`: no differences |
| 1 | `scan` found differences |
| 2 | Invalid arguments, or the output file exists |
| 3 | Something could not be read, changed while being hashed or was not compared, or output failed. `scan` can have found differences as well |
| 4 | The baseline cannot be read or is not valid |

A scan exits 3 if a file with a baseline digest could not be compared, if an error in the baseline still
cannot be read or is gone, or if an `--exclude` given to the scan matched anything. What the baseline itself
excludes, and placeholders and pseudo-files that were already skipped when it was made, do not count.

### Current limitations

- Change detection relies on the timestamps of the operating system. A write that keeps the size the
  same can be missed if it falls in the same clock tick as the previous change or is made through a
  memory mapping.
- A file whose content is not as long as its reported size is always `[CHG]`, unless that size is 0.
- The scanned directory itself has no entry in the baseline, so a change to its own permissions is not
  reported. The modification times of directories are recorded but not compared.
- A filesystem boundary is recognised by its device number, so a bind mount of the same filesystem is
  entered. The boundary applies to directories: single files mounted from elsewhere are hashed.
- On macOS, reading a file that exists only in iCloud can make the system download it.
- On Windows, files stored through other reparse points, such as deduplicated files, are reported as
  errors.

## Building

You need CMake 3.21 or later, a C17 compiler and OpenSSL 3. The tests also need Python 3.8 or
later; FIM itself does not.

| Platform | OpenSSL |
| --- | --- |
| Linux | Install `libssl-dev` (Debian, Ubuntu) or `openssl-devel` (Fedora) |
| macOS | `brew install openssl@3`, then `export OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"` |
| Windows | Install [vcpkg](https://vcpkg.io) and set `CMAKE_TOOLCHAIN_FILE` to its `scripts/buildsystems/vcpkg.cmake`; OpenSSL is then built automatically |

```
cmake --preset debug
cmake --build --preset debug
ctest --preset debug --output-on-failure
```

The `debug` preset enables AddressSanitizer and UndefinedBehaviorSanitizer. MSVC has only the first,
and needs the "C++ AddressSanitizer" component of Visual Studio. Use `release` for an optimised build.

The baseline parser also has a libFuzzer target, which needs Clang:

```
cmake --preset fuzz
cmake --build --preset fuzz
mkdir -p build/corpus
build/fuzz/tests/fuzz_baseline -dict=tests/fuzz/baseline.dict build/corpus tests/fuzz/corpus/baseline
```

On Linux, two tests run `setcap` and `mount` through `sudo`. They are skipped unless you set
`FIM_TEST_SUDO=1` and `sudo` needs no password.

On Windows, the symbolic link tests need Developer Mode or an administrator account, and are
skipped otherwise.
