# Known test gaps

Behaviour that FIM implements but that the test suite does not check on every platform.

| Gap | Platforms | Detail |
| --- | --- | --- |
| Failed writes to standard output | macOS, Windows | If output fails, for example because the disk is full, FIM must report it and exit 3. `test_output_write_error` checks this using `/dev/full`, which exists only on Linux, so the test is skipped elsewhere. |
