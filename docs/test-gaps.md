# Known test gaps

Behaviour that FIM implements but that the test suite does not check on every platform.

| Gap | Platforms | Detail |
| --- | --- | --- |
| Failed writes to standard output | macOS, Windows | If output fails, for example because the disk is full, FIM must report it and exit 3. `test_output_write_error` checks this using `/dev/full`, which exists only on Linux, so the test is skipped elsewhere. |
| Object replaced between classifying and opening it | Windows | `test_race_stress` covers this instant on Linux and macOS. Windows cannot atomically replace a name that is open, so only the races at fixed points are tested there. |
| Deduplicated files | Windows | They must be reported as errors. CI has none. |
| Downloading a cloud placeholder | Windows | `--include-offline` must download and hash it. `test_cloud_placeholder` has no provider to deliver the content, so it checks only that FIM tries. |
| `FILE_ATTRIBUTE_RECALL_ON_OPEN`, and `FILE_ATTRIBUTE_OFFLINE` with a cloud reparse tag | Windows | Programs cannot set either on a test file. Placeholders are tested only as the Cloud Files API makes them, and those tests are skipped where it is not available. `test_offline_attribute_alone`, `_in_baseline` and `_at_scan` check that the offline attribute alone does not make a placeholder. If a followed link leads to a file with `RECALL_ON_OPEN`, FIM cannot recognise it. |
| A file that becomes a placeholder after a baseline, or stops being one | Windows | Only made-up entries in `unit.compare` check these, because the tests cannot turn a file into a placeholder or back. |
| Names that are not valid Unicode | macOS | The filesystem does not allow them. `unit.path` and `test_same_display_in_edited_report` check their encoding. |
| Pseudo-filesystems | Linux | `test_pseudo_filesystems` checks one file on each that is mounted, readable and not empty, and prints which. Ordinary users cannot read debugfs, tracefs and bpf, so CI also runs it as root. pstore and configfs are usually empty. |
| Failed write of a baseline | Windows | `test_failed_write_keeps_old_baseline` limits the size of files, which Windows cannot do. |
| Filesystems that cannot rename without replacing | Linux, macOS | FIM then uses a hard link, or fails if there are none. The tests run only on filesystems that can. |
| Placeholders and pseudo-files in a baseline | macOS | The system has neither. `unit.compare` checks every combination with made-up entries. |
| Fuzzing | Windows, macOS | The compilers there have no libFuzzer. `fuzz.replay_*` run the stored inputs on every platform. |
| Long fuzzing and the 5 GB file | All, on pull requests | Pull requests fuzz each parser for 10 seconds and skip `test_large_sparse_file` (`FIM_TEST_SKIP_LARGE`). Pushes to `main`, the nightly run, a run by hand and every release do both in full. Locally the test runs unless that variable is set. |
| Release builds | All | CI runs the full suite on them, but without AddressSanitizer. On pull requests the Intel half of the macOS program is tested under Rosetta on Apple silicon; a real Intel Mac tests it only for a release or a run by hand, and a release is not made if it fails. The warnings of SmartScreen and Gatekeeper about a download appear only on a real desktop, so nobody tests them automatically. |
| Release workflow | All | Pull requests rehearse building and signing with a temporary key. The tag check, the attestation and the draft release run only for a real tag. |
| Strict checksum files | macOS, Windows | `test_strict_checksums` needs the `openssl` tool to sign what FIM refuses to sign, so it runs only on Linux. `unit.checksum_file` checks the same lines everywhere. |
| Progress and colours | Windows | Python cannot create a console there, so `test_progress` and `test_color` run only on Linux and macOS. `test_no_escapes_in_pipe` runs everywhere. |
| Names that differ only in case or normalisation | Linux, Windows | Warnings need a baseline from another system. The tests change the platform in a baseline; only macOS tests one of its own. |
| Output of `sha256sum` | macOS, Windows | `test_verify_output_of_sha256sum` runs only on Linux. `unit.checksum_file` checks the same formats everywhere. |
| Errors while reading attributes | Linux | `ENODATA` and `ENOTSUP` are tested, the second only in CI. Nothing is known that makes `fgetxattr` fail in another way in a test. |
| Passphrase from the terminal | Windows | Python cannot create a console there, so `test_passphrase_from_terminal` and `test_interrupted_passphrase` run only on Linux and macOS. Nothing tests `CONIN$`. |
| Keys on a filesystem without permissions | All | FIM must refuse them. The tests change the permissions of files instead. |
| Access control lists of private keys | macOS | FIM does not check them, only the mode. |
| Interoperability with the `openssl` tool | macOS, Windows | `test_openssl_understands_fim` and the reverse run only on Linux. `unit.signature` checks the vectors of RFC 8032 everywhere. |
| Streams that change while they are hashed | Windows | `test_stream_open_for_writing` covers a writer that has the stream open. A list that changes between its two readings is not tested. |
