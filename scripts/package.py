#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Packs a release program with its licenses and man page into one archive.

Usage: package.py <program> <platform> <output directory>

The platform ends up in the name: fim-0.9.0-linux-x86_64.tar.gz. Windows gets a .zip.
"""

import io
import pathlib
import re
import sys
import tarfile
import time
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCUMENTS = ["LICENSE", "NOTICE", "THIRD_PARTY_LICENSES", "docs/fim.1"]


def version():
    text = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
    return re.search(r"^project\(fim VERSION (\d+\.\d+\.\d+) ", text, re.MULTILINE)[1]


def main():
    program, platform, output = pathlib.Path(sys.argv[1]), sys.argv[2], pathlib.Path(sys.argv[3])
    folder = f"fim-{version()}-{platform}"
    files = [(program.name, program.read_bytes(), 0o755)]
    files += [(pathlib.Path(name).name, (ROOT / name).read_bytes(), 0o644) for name in DOCUMENTS]
    output.mkdir(parents=True, exist_ok=True)
    now = int(time.time())
    if platform.startswith("windows"):
        archive = output / f"{folder}.zip"
        with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED) as target:
            for name, data, _ in files:
                target.writestr(f"{folder}/{name}", data)
    else:
        archive = output / f"{folder}.tar.gz"
        with tarfile.open(archive, "x:gz", format=tarfile.USTAR_FORMAT) as target:
            for name, data, mode in files:
                # Names no account of the computer that built it.
                entry = tarfile.TarInfo(f"{folder}/{name}")
                entry.size, entry.mode, entry.mtime = len(data), mode, now
                target.addfile(entry, io.BytesIO(data))
    print(archive)


if __name__ == "__main__":
    main()
