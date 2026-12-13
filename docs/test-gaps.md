# Known test gaps

Behaviour that FIM implements but that the test suite does not check on every platform.

| Gap | Platforms | Detail |
| --- | --- | --- |
| Failed writes to standard output | macOS, Windows | If output fails, for example because the disk is full, FIM must report it and exit 3. `test_output_write_error` checks this using `/dev/full`, which exists only on Linux, so the test is skipped elsewhere. |
| Object replaced between classifying and opening it | Windows | `test_race_stress` covers this instant on Linux and macOS. Windows cannot atomically replace a name that is open, so only the races at fixed points are tested there. |
| Deduplicated files | Windows | They must be reported as errors. CI has none. |
| Downloading a cloud placeholder | Windows | `--include-offline` must download and hash it. `test_cloud_placeholder` has no provider to deliver the content, so it checks only that FIM tries. |
| `FILE_ATTRIBUTE_RECALL_ON_OPEN` | Windows | Programs cannot set it on a test file. The other two attributes are tested. If a followed link leads to such a file, FIM cannot recognise it. |
| Names that are not valid Unicode | macOS | The filesystem does not allow them. |
