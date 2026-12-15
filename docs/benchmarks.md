# Benchmarks

Measured on December 14, 2026 with FIM 0.9.0, before any work on speed. The question was whether hashing with
several threads is worth it. `scripts/benchmark.py` repeats all of this.

## Setup

| | |
| --- | --- |
| Computer | AMD Ryzen 9 7900X (12 cores, 24 threads, SHA instructions), 64 GB memory |
| Drive | Samsung 990 PRO, 2 TB, NVMe, ext4 |
| System | Linux 7.0 on x86-64 |
| Small files | 500,000 with 15.1 GB in 5,000 directories; half are smaller than 4 KiB, the largest has 16 MiB |
| Large files | 3 of 4.3 GB each |
| Algorithm | SHA-256 |

"In memory" means that the system has all files cached. "Not in memory" means that their content has to come from the
drive, while names and metadata are cached. Each time is the median of 3 runs (2 for the release program when not in
memory); runs differed by less than 3%, except for `info`, which takes about half a second.

**Not measured:** a system that was just started, where names and metadata come from the drive too (that needs root;
`--cold all` does it). Hard disks, network drives, Windows and macOS. Several readers can make a hard disk slower
instead of faster.

## The release program (static, musl)

| | In memory | Not in memory |
| --- | --- | --- |
| `hash`, 500,000 small files | 17.2 s | 44.4 s |
| `init`, 500,000 small files | 17.6 s | 45.1 s |
| `scan`, 500,000 small files, unchanged | 18.3 s | 45.7 s |
| `hash`, 3 large files | 5.6 s | 6.6 s |
| `scan`, 3 large files, unchanged | 5.5 s | 6.6 s |

- The baseline of the small files has 173 MB. Reading and checking it takes 0.7 s.
- `init` needs up to 584 MiB of memory and `scan` 645 MiB, which is about 1.3 KB for each file. `hash` needs less than
  14 MiB. The size of the files makes no difference.
- Large files are hashed at about 2.3 GB/s, which is the speed of one core.

## The same program with glibc

| | musl | glibc |
| --- | --- | --- |
| `hash`, small files, in memory | 17.2 s | 11.4 s |
| `hash`, small files, not in memory | 44.4 s | 37.1 s |
| `hash`, large files, in memory | 5.6 s | 5.6 s |

FIM allocated a buffer of 64 KiB for every file. The allocator of musl gives it back to the system each time, and
`strace` shows about two calls of `mmap` and `munmap` for every file. glibc keeps it.

## One buffer for all files

Since then, a command allocates the buffer once and uses it for every file. Before and after, with glibc, on the
same tree:

| | Before | After |
| --- | --- | --- |
| `hash`, small files, in memory | 11.7 s | 12.0 s |
| `init`, small files, in memory | 12.4 s | 12.2 s |
| `hash`, small files, not in memory | 37.8 s | 37.3 s |
| `hash`, large files, in memory | 5.7 s | 5.7 s |

- With glibc nothing changes, as expected: it never gave the buffer back. Differences are within the spread.
- Both programs print the same 500,003 digests, and `fim diff` between their baselines finds no difference.
- **musl not yet measured.** This computer cannot build it (no Docker), so the numbers follow from the release
  program that CI builds.

## What threads could gain

No threads were built. Instead, several processes of `fim hash` (the glibc program) divided the same files among
them. They share nothing, so this is about the best that threads could do.

| Processes | Small, in memory | | Small, not in memory | |
| --- | --- | --- | --- | --- |
| 1 | 11.4 s | 1.0× | 37.2 s | 1.0× |
| 2 | 6.0 s | 1.9× | 20.8 s | 1.8× |
| 4 | 3.0 s | 3.8× | 11.3 s | 3.3× |
| 8 | 1.6 s | 7.3× | 6.3 s | 5.9× |
| 16 | 0.9 s | 12.3× | 3.9 s | 9.5× |

| Processes | Large, in memory | | Large, not in memory | |
| --- | --- | --- | --- | --- |
| 1 | 5.6 s | 1.0× | 6.6 s | 1.0× |
| 3 | 1.9 s | 3.0× | 3.1 s | 2.1× |

- **In memory, one core is the limit.** It is busy all the time.
- **Not in memory, waiting is the limit, but not the drive.** One process is busy for only 46% of the time and
  otherwise waits for one small file after the other. An NVMe drive can answer many such requests at once.
