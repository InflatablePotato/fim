#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Measures fim on a large tree. Linux only, standard library only.

    benchmark.py create <directory>                     make the tree (about 15 + 12 GB)
    benchmark.py run <directory> <fim> [--cold ...]     time init, scan and hash
    benchmark.py parallel <directory> <fim> [--cold ...]  1 to 16 processes on parts of the tree

Normally all files are in memory before each measurement. With "--cold content", their content is
not, but names and metadata are. With "--cold all", nothing is. That needs root: the script runs
"sudo -n sh -c 'echo 3 > /proc/sys/vm/drop_caches'", so run "sudo -v" first in the same terminal.

"parallel" shows what threads could gain at most, without building any: the same files are divided
among several processes of fim hash, which share nothing.
"""

import argparse
import json
import math
import os
import random
import statistics
import subprocess
import sys
import tempfile
import time

FILES = 500_000
TOP = 64  # directories at the top, which "parallel" hands out
PER_DIRECTORY = 100
MEDIAN, SIGMA, LARGEST = 4096, 2.0, 16 << 20  # a log-normal distribution of sizes
BIG_FILES, BIG_SIZE = 3, 4 << 30
SEED = 1


def create(root):
    """Content is random, so that neither the filesystem nor the drive can compress it."""
    rng = random.Random(SEED)
    os.makedirs(root)
    pool = os.urandom(LARGEST + (1 << 20))
    total = 0
    for number in range(FILES):
        directory = number // PER_DIRECTORY
        path = os.path.join(root, "small", f"{directory % TOP:02}", f"{directory // TOP:03}")
        if number % PER_DIRECTORY == 0:
            os.makedirs(path, exist_ok=True)
        size = min(int(rng.lognormvariate(math.log(MEDIAN), SIGMA)), LARGEST)
        start = rng.randrange(1 << 20)
        with open(os.path.join(path, f"file{number:06}.dat"), "wb") as file:
            file.write(pool[start : start + size])
        total += size
    os.makedirs(os.path.join(root, "big"))
    for number in range(BIG_FILES):
        with open(os.path.join(root, "big", f"{number}.bin"), "wb") as file:
            for _ in range(BIG_SIZE // len(pool)):
                file.write(pool)
            file.write(pool[: BIG_SIZE % len(pool)])
            file.flush()
            os.fsync(file.fileno())
    os.sync()
    print(f"{FILES} files with {total / 1e9:.1f} GB, and {BIG_FILES} of {BIG_SIZE / 1e9:.1f} GB")


def drop_caches():
    os.sync()
    subprocess.run(
        ["sudo", "-n", "sh", "-c", "echo 3 > /proc/sys/vm/drop_caches"], check=True
    )


def drop_content(root):
    """Also reads no file. Root is not needed for files that are not waiting to be written."""
    for directory, _, files in os.walk(root):
        for name in files:
            descriptor = os.open(os.path.join(directory, name), os.O_RDONLY)
            os.posix_fadvise(descriptor, 0, 0, os.POSIX_FADV_DONTNEED)
            os.close(descriptor)


def measure(commands, cold=None, root=None):
    """
    Runs the commands at the same time. Returns seconds, CPU seconds and the peak memory, which
    cannot be less than that of this script, about 14 MiB.
    """
    if cold == "all":
        drop_caches()
    elif cold == "content":
        drop_content(root)
    before = time.monotonic()
    processes = [
        subprocess.Popen(c, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for c in commands
    ]
    cpu_user = cpu_system = peak = 0
    for process in processes:
        _, status, usage = os.wait4(process.pid, 0)
        process.returncode = os.waitstatus_to_exitcode(status)
        if process.returncode != 0:
            sys.exit(f"{process.args} exited with {process.returncode}")
        cpu_user += usage.ru_utime
        cpu_system += usage.ru_stime
        peak = max(peak, usage.ru_maxrss)  # KiB
    return time.monotonic() - before, cpu_user, cpu_system, peak / 1024


def report(name, commands, options):
    runs = [measure(commands, options.cold, options.directory) for _ in range(options.runs)]
    wall = statistics.median(r[0] for r in runs)
    user, system = (statistics.median(r[i] for r in runs) for i in (1, 2))
    result = {
        "name": name,
        "cold": options.cold or "nothing",
        "seconds": round(wall, 2),
        "spread": round(max(r[0] for r in runs) - min(r[0] for r in runs), 2),
        "user": round(user, 2),
        "system": round(system, 2),
        "cpu_percent": round(100 * (user + system) / wall),
        "peak_mib": round(max(r[3] for r in runs), 1),
    }
    print(json.dumps(result), flush=True)


def run(options):
    fim, root = os.path.abspath(options.fim), os.path.abspath(options.directory)
    if not options.cold:  # put everything in memory first
        measure([[fim, "hash", root]])
    with tempfile.TemporaryDirectory() as work:
        for part in ("small", "big"):
            target, baseline = os.path.join(root, part), os.path.join(work, part + ".fim")
            report(f"hash {part}", [[fim, "hash", target]], options)
            report(f"init {part}", [[fim, "init", target, "-o", baseline, "--force"]], options)
            report(f"scan {part}", [[fim, "scan", "-b", baseline]], options)
            print(f"  baseline: {os.path.getsize(baseline) / 1e6:.1f} MB", flush=True)
            report(f"info {part}", [[fim, "info", baseline]], options)


def parallel(options):
    fim, root = os.path.abspath(options.fim), os.path.abspath(options.directory)
    small = [os.path.join(root, "small", f"{i:02}") for i in range(TOP)]
    if not options.cold:
        measure([[fim, "hash", root]])
    for count in (1, 2, 4, 8, 16):
        commands = [[fim, "hash", *small[i::count]] for i in range(count)]
        report(f"hash small, {count} processes", commands, options)
    big = [os.path.join(root, "big", f"{i}.bin") for i in range(BIG_FILES)]
    for count in (1, BIG_FILES):
        commands = [[fim, "hash", *big[i::count]] for i in range(count)]
        report(f"hash big, {count} processes", commands, options)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("create", "run", "parallel"))
    parser.add_argument("directory")
    parser.add_argument("fim", nargs="?")
    parser.add_argument("--cold", choices=("content", "all"))
    parser.add_argument("--runs", type=int, default=3)
    options = parser.parse_args()
    if options.mode == "create":
        create(options.directory)
    elif options.fim is None:
        parser.error("no fim given")
    else:
        {"run": run, "parallel": parallel}[options.mode](options)


if __name__ == "__main__":
    main()
