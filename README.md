# FIM: File Integrity Monitor

An on-demand command-line tool for Linux, Windows and macOS that hashes files and, in later
milestones, records baselines and reports changes against them. FIM never modifies the files it
reads. The full design is in [docs/SPEC.md](docs/SPEC.md).

**Status:** Milestone 2 of 6. FIM can hash files and directories; baselines and scanning are not
built yet.

## Usage

```
fim hash [options] [--] <path>...
fim algorithms
fim --version
fim --help
```

```
$ fim hash document.pdf
File:      document.pdf
Algorithm: SHA-256
Digest:    sha256:9f2c6b1e4d...
```

| Option | Meaning |
| --- | --- |
| `-a`, `--algorithm <name>` | `sha256` (default) or `sha512` |
| `-e`, `--exclude <pattern>` | Skip matching paths inside directories; repeatable |
| `--exclude-icase` | Ignore the case of ASCII letters in patterns |
| `--follow-symlinks` | Follow symbolic links, and junctions on Windows |
| `--cross-mounts` | Enter directories on other filesystems |

- Directories are hashed recursively, in the order of the bytes of each path. Hidden files are
  included.
- Links, devices, FIFOs, sockets and directories on other filesystems have a `Type:` line instead of
  a digest. Nothing in a directory is left out silently, except what you exclude.
- A link or special file that you name directly is an error. Links in its parent directories are
  always followed.
- With `--follow-symlinks`, FIM shows `link -> target`, where the target is the real, absolute path
  of the file it opened, even if the link changes meanwhile.
- A file that changes while it is being hashed gets no digest. It is reported as `[CHG]`. Changes to
  its permissions, name or number of hard links also count.
- In names, control characters and bytes that are not valid UTF-8 are printed as `\xNN`, and a
  backslash as `\\`, so Windows paths show doubled backslashes.
- An error with one file does not stop the others.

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

| Exit code | Meaning |
| --- | --- |
| 0 | Every file that was found was hashed |
| 2 | Invalid arguments |
| 3 | Something could not be read or changed while being hashed, or output failed |

### Current limitations

- Change detection relies on the timestamps of the operating system. A write that keeps the size the
  same can be missed if it falls in the same clock tick as the previous change, is made through a
  memory mapping, or, on Windows, comes from a program that still has the file open.
- A filesystem boundary is recognised by its device number, so a bind mount of the same filesystem is
  entered. The boundary applies to directories: single files mounted from elsewhere are hashed.
- Reading a file that exists only in cloud storage, such as OneDrive or iCloud, can make the system
  download it.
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

The `debug` preset enables AddressSanitizer and UndefinedBehaviorSanitizer, except with MSVC. Use
`release` for an optimised build.

On Windows, the symbolic link tests need Developer Mode or an administrator account, and are
skipped otherwise.
