# FIM — File Integrity Monitor

On-demand, cross-platform C17 CLI that hashes files, records baselines and reports changes.
The full specification is `docs/SPEC.md`. It is the source of truth: read the relevant
section before starting any task, and do not add features or change formats it does not describe.
If the spec is ambiguous or seems wrong, stop and ask instead of guessing.

## Build and test

```
cmake --preset debug
cmake --build --preset debug
ctest --preset debug --output-on-failure
```

The `debug` preset enables AddressSanitizer and UndefinedBehaviorSanitizer (MSVC has only the first).
Every change must build with zero warnings and pass all tests before it is committed.

## Rules

- C17 only. No VLAs, no `<threads.h>` (MSVC compatibility).
- Warnings are errors: `-Wall -Wextra -Wpedantic -Wconversion -Werror` (GCC/Clang), `/W4 /WX` (MSVC).
- Never implement cryptography. All hashing and signing goes through OpenSSL 3 EVP in `src/crypto/`.
- Platform-specific code lives only in `src/fs/fs_posix.c` and `src/fs/fs_win32.c`.
  Nothing else may include `<windows.h>`, `<unistd.h>` or `<dirent.h>`.
- Files are read by streaming through an already-open handle. Never stat by path and then open by path.
- Never follow symlinks unless `--follow-symlinks` is set.
- FIM never modifies, restores or deletes the files it scans.
- Baselines are untrusted input: validate every field, reject `..`, absolute paths and NUL bytes.
- Every function that can fail returns an error code; no `exit()` outside `main.c`.
- Check every allocation and every return value. Free everything; ASan must be clean.
- Format with `clang-format` before committing.

## Workflow

- Work one milestone (spec section 12) at a time, on a branch named `milestone-N-short-name`.
- Write or update tests in `tests/` alongside each feature.
- Small commits with clear messages. Open a pull request per milestone; do not merge to `main` yourself.
- CI (GitHub Actions) must pass on Linux, Windows and macOS.
