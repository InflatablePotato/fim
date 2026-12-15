# FIM: File Integrity Monitor

FIM tells you which files have changed. It records the files of a directory in a *baseline*, and later compares
the directory with it: what is new, deleted, renamed, or has other content, permissions or owners. It is one
program for the command line of Linux, Windows and macOS, and runs only when you start it.

> **FIM 0.9 is a beta.** It is tested on all three systems, but few people have used it, and nobody outside the
> project has reviewed its security. Commands and file formats can still change before 1.0. Do not let it be your
> only protection.

```
$ fim init /etc --output etc.fim
$ fim scan --baseline etc.fim
...
[NEW]  cron.d/updater
[MOD]  ssh/sshd_config

Unchanged 310 · Modified 1 · Metadata 0 · Renamed 0 · Created 1 · Deleted 0 · Errors 0 · Changing 0 · Skipped 0
Excluded by the baseline: 0
No baseline digest: 0 (error 0, placeholder 0, pseudo-filesystem 0)
Result: DIFFERENCES FOUND (exit 1)
```

## What it is for

- Finding out what an update, an installer or a person has changed on a system.
- Noticing unexpected changes to configuration, programs or archives.
- Checking downloads against a published digest or a `SHA256SUMS` file.
- Scripts: the exit codes are precise, and every result is also available as JSON.

## What it is not

- **Not an antivirus.** FIM says that a file has changed, not whether that is bad.
- **Not a monitor in the background.** It sees the state at the time of a scan. What was changed and changed back
  in between stays unseen. Run it from cron or the Task Scheduler if you want regular scans.
- **Not a backup.** It cannot restore anything, and never writes to the files that it reads.
- **Not a defence against someone who controls the computer.** An administrator or a rootkit can replace FIM or
  lie to it. For such cases, scan from trusted media. See the [threat model](docs/threat-model.md).

## Install

Download the archive for your system from [Releases](https://github.com/InflatablePotato/fim/releases):

| System | Archive |
| --- | --- |
| Linux on x86-64 or arm64, any distribution | `fim-<version>-linux-x86_64.tar.gz` or `-linux-arm64.tar.gz` |
| Windows on x64 | `fim-<version>-windows-x64.zip` |
| macOS 11 or later, Intel and Apple silicon | `fim-<version>-macos-universal.tar.gz` |

Each contains one program that needs nothing else installed. **[Verify the download](docs/verify-download.md)**,
unpack it, and put `fim` where you want it.

### Windows and macOS will warn you

Both systems warn about programs whose author has not paid for a certificate. FIM has none. The warning does not
mean that something was found in the program, and its absence would not mean that the program is safe. So verify the
download first, and only then allow it:

- **Windows** (SmartScreen) can say "Windows protected your PC". Choose *More info*, then *Run anyway*. Or run
  `Unblock-File fim.exe` in PowerShell before the first start.
- **macOS** (Gatekeeper) can say that Apple could not verify `fim`, and offer only to delete it or to stop. Choose
  *Done*, open *System Settings*, *Privacy & Security*, and choose *Open Anyway*. Or run
  `xattr -d com.apple.quarantine fim` in the Terminal.

Never do this with a program that you have not verified.

The key that signs the releases has this fingerprint:

```
sha256:047b33a11d65910855167ff9bd62f0466e6cdeae40523764584661c867bda7fc
```

## Quick start

**Record a directory** while you trust it. Keep the baseline somewhere else, best on another computer or drive:

```
fim init /etc --output etc.fim
```

**Look for changes** later. Exit code 0 means that there are none, 1 that there are, and 3 that something could not
be checked:

```
fim scan --baseline etc.fim
```

**Sign the baseline**, so that nobody can edit it to hide a change. Keep `signing.key` off the computer that you
check:

```
fim keygen --out signing.key
fim sign etc.fim --key signing.key
fim scan --baseline etc.fim --pubkey signing.pub
```

The signature counts only if you pass `--pubkey`.

**Check a download:**

```
fim verify disk.iso --hash sha256:9f2c6b1e4d...
fim verify --checksum-file SHA256SUMS --ignore-missing
```

## Limitations

- **Without `--pubkey`, a baseline is only as trustworthy as the place where you keep it.**
- A baseline of a system that was already compromised records the compromise as normal.
- Access control lists, SELinux labels and most extended attributes are not recorded. A change to them goes
  unnoticed.
- A write that keeps size and timestamps, for example through a memory mapping at the right moment, can be missed
  *while* a file is being hashed.
- Renames are guessed from equal content.
- On Windows, no other program can write to, rename or delete a file while FIM is hashing it.
- On macOS, reading a file that is only in iCloud can download it.
- The releases are signed by GitHub Actions. Whoever controls this repository could sign a manipulated one.

[Using FIM](docs/usage.md#limits-of-change-detection) and the [threat model](docs/threat-model.md) have the details.

## Documentation

| Document | Content |
| --- | --- |
| [Using FIM](docs/usage.md) | Every command, option, result and exit code. Also as a man page: `man ./fim.1` |
| [Verify your download](docs/verify-download.md) | How to check a release, with and without FIM |
| [Using signatures](docs/security.md) | Keys, old baselines, scripts |
| [Threat model](docs/threat-model.md) | What FIM protects against, and what not |
| [Specification](docs/SPEC.md) | The complete design and the file formats |
| [Reporting a vulnerability](SECURITY.md) | Please do this privately |

## Building from source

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
and needs the "C++ AddressSanitizer" component of Visual Studio. Use `release` for an optimised build. The
self-contained programs of a release are described in [docs/releasing.md](docs/releasing.md).

The parsers of baselines, checksum files, reports and signatures also have libFuzzer targets, which need Clang:

```
cmake --preset fuzz
cmake --build --preset fuzz
mkdir -p build/corpus
build/fuzz/tests/fuzz_baseline -dict=tests/fuzz/baseline.dict build/corpus tests/fuzz/corpus/baseline
```

The others are `fuzz_checksums`, `fuzz_reports` and `fuzz_signature`, with directories and dictionaries of the same names.

On Linux, two tests run `setcap` and `mount` through `sudo`. They are skipped unless you set
`FIM_TEST_SUDO=1` and `sudo` needs no password.

On Windows, the symbolic link tests need Developer Mode or an administrator account, and are
skipped otherwise.

## License

[Apache License 2.0](LICENSE). Release programs also contain OpenSSL, yyjson, utf8proc and, on Linux, musl. Their
licenses are in [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
