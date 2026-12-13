# FIM: File Integrity Monitor

An on-demand command-line tool for Linux, Windows and macOS that hashes files and, in later
milestones, records baselines and reports changes against them. FIM never modifies the files it
reads. The full design is in [docs/SPEC.md](docs/SPEC.md).

**Status:** Milestone 1 of 6. FIM can hash files; baselines and scanning are not built yet.

## Usage

```
fim hash [-a sha256|sha512] [--follow-symlinks] [--] <file>...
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

- A symbolic link is refused unless `--follow-symlinks` is given. FIM then hashes the target and
  shows `link -> target`. Links in parent directories are always followed.
- In names, control characters and bytes that are not valid UTF-8 are printed as `\xNN`, and a
  backslash as `\\`, so Windows paths show doubled backslashes.
- An error with one file does not stop the others.

| Exit code | Meaning |
| --- | --- |
| 0 | Every file was hashed |
| 2 | Invalid arguments |
| 3 | At least one file could not be hashed, or output failed |

### Current limitations

- Directories are rejected. Recursive hashing arrives in Milestone 2.
- FIM does not yet detect a file that changes while it is being hashed. The digest may then match
  neither the old nor the new content. Detection arrives in Milestone 2.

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
