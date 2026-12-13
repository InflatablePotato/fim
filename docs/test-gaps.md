# Known test gaps

Behaviour that FIM implements but that the test suite does not check on every platform.

| Gap | Platforms | Detail |
| --- | --- | --- |
| Failed writes to standard output | macOS, Windows | If output fails, for example because the disk is full, FIM must report it and exit 3. `test_output_write_error` checks this using `/dev/full`, which exists only on Linux, so the test is skipped elsewhere. |
| Object replaced between classifying and opening it | Windows | `test_race_stress` covers this instant on Linux and macOS. Windows cannot atomically replace a name that is open, so only the races at fixed points are tested there. |
| Same-size write by a program that keeps the file open | Windows | The system may update the timestamps only when that program closes the file, so FIM can miss the change. |
| Deduplicated and cloud-storage files | Windows | Deduplicated files must be reported as errors, and OneDrive files hashed as ordinary files. CI has neither. |
| Names that are not valid Unicode | macOS | The filesystem does not allow them. |
