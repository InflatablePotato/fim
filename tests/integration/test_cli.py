#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Integration tests for the fim command line. Standard library only.

    test_cli.py --list                               print the test names
    test_cli.py --fim PATH --probe PATH [NAME ...]   run some or all tests

Exits 77 if everything selected was skipped, which CTest reports as "Skipped".
"""

import argparse
import hashlib
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from baseline_cases import BaselineCases
from report_cases import ReportCases
from signing_cases import SigningCases

if os.name == "nt":
    import _winapi
    import ctypes
    import cloud_files
else:
    import resource

WINDOWS = os.name == "nt"
LINUX = sys.platform.startswith("linux")
MACOS = sys.platform == "darwin"
SKIPPED = 77
BUFFER_SIZE = 65536  # FIM_READ_CHUNK_SIZE in src/core/hash_file.h
LABELS = {"sha256": "SHA-256", "sha512": "SHA-512", "sha3-256": "SHA3-256"}

EMPTY = {
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "sha512": "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
    "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
    "sha3-256": "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
}

# FIPS 180 and 202 example messages: "abc", 448 bits, 896 bits.
NIST_VECTORS = [
    (
        b"abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
    ),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c335"
        "96fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445",
        "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376",
    ),
    (
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
        b"hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
        "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        "916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18",
    ),
]


def block(name, digest, algorithm="sha256"):
    """The exact output for one file."""
    return (
        f"File:      {name}\n"
        f"Algorithm: {LABELS[algorithm]}\n"
        f"Digest:    {algorithm}:{digest}\n"
    )


def type_block(name, kind):
    """The exact output for an object without a digest."""
    return f"File:      {name}\nType:      {kind}\n"


def shown(path):
    """A path as fim prints it."""
    return path.replace("\\", "\\\\")


def sha256(content):
    return hashlib.sha256(content).hexdigest()


NOT_FOLLOWED = "symbolic link (not followed)"
FOLLOWED = "symbolic link to a directory (followed)"
OTHER_FILESYSTEM = "directory on another filesystem (not entered)"


class Walk:
    """Steps through walk_probe. The walk is paused whenever control is in the test."""

    def __init__(self, test, mode):
        self.test = test
        self.process = subprocess.Popen(
            [test.probe, mode, "root"],
            cwd=test.dir,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
        )
        test.addCleanup(self.stop)

    def stop(self):
        self.process.kill()
        self.process.communicate()

    def pause_at(self, path):
        """Checks that path is the next object; it is now open but has not been read."""
        self.test.assertEqual(self.process.stdout.readline(), path + "\n")

    def resume(self):
        """Finishes the current object; returns [result, target]."""
        self.process.stdin.write("\n")
        self.process.stdin.flush()
        return self.process.stdout.readline().rstrip("\n").split("\t")

    def finish(self):
        """Checks that nothing is left and that the probe was successful."""
        stdout, stderr = self.process.communicate(timeout=30)
        self.test.assertEqual((stdout, stderr, self.process.returncode), ("", "", 0))


class CliTest(BaselineCases, ReportCases, SigningCases, unittest.TestCase):
    fim = None
    probe = None

    def setUp(self):
        # Resolved, because fim shows real paths: macOS links /tmp, Windows has short names.
        self.dir = os.path.realpath(tempfile.mkdtemp(prefix="fim-test-"))
        self.addCleanup(shutil.rmtree, self.dir)

    def path(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, content):
        with open(self.path(name), "xb") as file:
            file.write(content)
        return sha256(content)

    def make_sparse(self, name, size, start=b"", end=b"\0"):
        """Makes a file of size bytes that uses almost no disk space. On Windows, extending a file by
        truncating it writes all the zeros, so the file is extended by writing its end instead."""
        self.write(name, start)
        if WINDOWS:  # elsewhere, files are sparse by themselves
            self.run_tool("fsutil", "sparse", "setflag", self.path(name))
        with open(self.path(name), "r+b") as file:
            file.seek(size - len(end))
            file.write(end)
        self.assertEqual(os.path.getsize(self.path(name)), size)

    def mkdir(self, *names):
        for name in names:
            os.mkdir(self.path(name))

    def symlink(self, target, name, directory=False):
        try:
            os.symlink(target, self.path(name), target_is_directory=directory)
        except OSError as error:
            # 1314 is ERROR_PRIVILEGE_NOT_HELD: neither administrator nor Developer Mode.
            if WINDOWS and error.winerror == 1314:
                self.skipTest(f"cannot create symbolic links on this Windows account: {error}")
            raise

    def link_directory(self, target, name):
        """Links to a directory given by absolute path. A junction needs no privilege."""
        if WINDOWS:
            _winapi.CreateJunction(target, self.path(name))
        else:
            os.symlink(target, self.path(name))

    def remove_directory_link(self, name):
        if WINDOWS:
            os.rmdir(self.path(name))
        else:
            os.remove(self.path(name))

    def allow_reading(self, name):
        """Undoes deny_reading, unless the file has been deleted."""
        path = self.path(name)
        if not os.path.lexists(path):
            return
        if WINDOWS:
            self.run_tool("icacls", path, "/remove:d", os.environ["USERNAME"])
        else:
            os.chmod(path, 0o700)

    def deny_reading(self, name):
        path = self.path(name)
        # Registered first, so access is restored even if a later step fails.
        self.addCleanup(self.allow_reading, name)
        if WINDOWS:
            user = os.environ["USERNAME"]
            # RD is "read data" or "list directory". The broader R also denies rights icacls
            # needs to undo this.
            self.run_tool("icacls", path, "/deny", f"{user}:(RD)")
        elif os.geteuid() == 0:
            self.skipTest("root bypasses permission checks")
        else:
            os.chmod(path, 0)
        if WINDOWS and os.path.isdir(path):
            # Python lists directories with backup semantics, so an administrator's shell that
            # enables backup privilege, like the one in CI, can still list this one.
            return
        with self.assertRaises(PermissionError):  # the fixture itself must work
            os.listdir(path) if os.path.isdir(path) else open(path, "rb").close()

    def run_tool(self, *command):
        """Runs a system tool needed to build a fixture; failure fails the test."""
        result = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60
        )
        self.assertEqual(result.returncode, 0, f"{command}: {result.stdout!r}")

    def run_fim(self, *args, timeout=30, **options):
        """Runs fim in the temp directory; returns (exit code, stdout, stderr)."""
        result = subprocess.run(
            [self.fim, *args],
            cwd=self.dir,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            **options,
        )
        newline = os.linesep.encode()
        stdout, stderr = (
            stream.replace(newline, b"\n").decode("utf-8")  # output must always be valid UTF-8
            for stream in (result.stdout, result.stderr)
        )
        return result.returncode, stdout, stderr

    def check_ok(self, args, expected, timeout=30):
        code, stdout, stderr = self.run_fim(*args, timeout=timeout)
        self.assertEqual(stderr, "")
        self.assertEqual(stdout, expected)
        self.assertEqual(code, 0)

    def check_file_error(self, args, name, reason):
        """The only operand fails: one error line, no digest, exit 3."""
        code, stdout, stderr = self.run_fim(*args)
        self.assertRegex(stderr, rf"\Afim: {name}: {reason}[^\n]*\n\Z")
        self.assertEqual(stdout, "")
        self.assertEqual(code, 3)

    def check_tree(self, args, blocks, errors=(), **options):
        """Checks the blocks on stdout, the lines on stderr, and the exit code."""
        code, stdout, stderr = self.run_fim("hash", *args, **options)
        self.assertEqual(stdout, "\n".join(blocks))
        self.assertEqual(stderr, "".join(f"fim: {error}\n" for error in errors))
        self.assertEqual(code, 3 if errors else 0)

    # Symbolic links

    def test_symlink_refused(self):
        self.write("target.txt", b"content")
        self.symlink("target.txt", "link")
        self.check_file_error(["hash", "link"], "link", "is a symbolic link")

    def test_symlink_followed(self):
        digest = self.write("target.txt", b"content")
        self.symlink("target.txt", "link")
        self.check_ok(
            ["hash", "--follow-symlinks", "link"],
            block(f"link -> {shown(self.path('target.txt'))}", digest),
        )
        # The flag changes nothing for a file that is not a link.
        self.check_ok(["hash", "--follow-symlinks", "target.txt"], block("target.txt", digest))

    def test_symlink_dangling(self):
        self.symlink("nowhere", "link")
        self.check_file_error(["hash", "link"], "link", "is a symbolic link")
        self.check_file_error(["hash", "--follow-symlinks", "link"], "link", "not found")

    def test_symlink_chain(self):
        """The final file is shown, not the next link."""
        digest = self.write("target.txt", b"content")
        self.symlink("target.txt", "middle")
        self.symlink("middle", "link")
        self.check_ok(
            ["hash", "--follow-symlinks", "link"],
            block(f"link -> {shown(self.path('target.txt'))}", digest),
        )

    def test_symlink_to_deleted_lookalike(self):
        """Linux reports deleted files with this suffix, but here it is part of the name."""
        digest = self.write("x (deleted)", b"content")
        self.symlink("x (deleted)", "link")
        self.check_ok(
            ["hash", "--follow-symlinks", "link"],
            block(f"link -> {shown(self.path('x (deleted)'))}", digest),
        )

    def test_symlink_to_directory(self):
        self.mkdir("somedir")
        digest = self.write("somedir/file", b"content")
        self.link_directory(self.path("somedir"), "link")
        self.check_file_error(["hash", "link"], "link", "is a symbolic link")
        self.check_tree(
            ["--follow-symlinks", "link"],
            [
                type_block(f"link -> {shown(self.path('somedir'))}", FOLLOWED),
                block("link/file", digest),
            ],
        )

    def test_symlink_loop(self):
        self.symlink("b", "a")
        self.symlink("a", "b")
        self.check_file_error(
            ["hash", "--follow-symlinks", "a"], "a", "too many levels of symbolic links"
        )

    # Directories

    def test_empty_directory(self):
        self.mkdir("root")
        self.check_tree(["root"], [])

    def test_mixed_operands(self):
        good = self.write("good.txt", b"one")
        good2 = self.write("good2.txt", b"two")
        self.mkdir("somedir")
        inner = self.write("somedir/inner", b"three")
        self.check_tree(
            ["good.txt", "somedir", "missing.txt", "good2.txt"],
            [block("good.txt", good), block("somedir/inner", inner), block("good2.txt", good2)],
            ["missing.txt: not found"],
        )

    def test_tree_order(self):
        """Sorted by the bytes of the whole path, so "-" comes before "/"."""
        self.mkdir("root", "root/a", "root/a/empty", "root/a-d", "root/z")
        names = ["a-b", "a-d/file", "a/c", "a/d", "a0", "b", "z/last", "\u00e9"]
        for name in reversed(names):
            self.write("root/" + name, name.encode())
        self.check_tree(
            ["root"], [block(f"root/{name}", sha256(name.encode())) for name in names]
        )
        self.check_tree(["root/"], [block(f"root/{n}", sha256(n.encode())) for n in names])

    def test_hidden_files_and_hard_links(self):
        self.mkdir("root")
        digest = self.write("root/.hidden", b"content")
        os.link(self.path("root/.hidden"), self.path("root/hard"))
        self.check_tree(["root"], [block("root/.hidden", digest), block("root/hard", digest)])

    def test_tree_links_not_followed(self):
        self.mkdir("root", "outside")
        self.write("outside/secret", b"secret")
        digest = self.write("root/file", b"content")
        self.symlink("file", "root/inside")
        self.symlink("nowhere", "root/dangling")
        self.symlink("loop", "root/loop")
        self.link_directory(self.path("outside"), "root/out")
        self.check_tree(
            ["root"],
            [
                type_block("root/dangling -> nowhere", NOT_FOLLOWED),
                block("root/file", digest),
                type_block("root/inside -> file", NOT_FOLLOWED),
                type_block("root/loop -> loop", NOT_FOLLOWED),
                type_block(f"root/out -> {shown(self.path('outside'))}", NOT_FOLLOWED),
            ],
        )

    def test_tree_links_followed(self):
        self.mkdir("root", "outside")
        secret = self.write("outside/secret", b"secret")
        digest = self.write("root/file", b"content")
        self.symlink("file", "root/inside")
        self.symlink("nowhere", "root/dangling")
        self.symlink("loop", "root/loop")
        self.link_directory(self.path("outside"), "root/out")
        self.check_tree(
            ["--follow-symlinks", "root"],
            [
                block("root/file", digest),
                block(f"root/inside -> {shown(self.path('root' + os.sep + 'file'))}", digest),
                type_block(f"root/out -> {shown(self.path('outside'))}", FOLLOWED),
                block("root/out/secret", secret),
            ],
            [
                "root/dangling: not found",
                "root/loop: too many levels of symbolic links",
            ],
        )

    def test_link_to_ancestor(self):
        self.mkdir("root", "root/sub")
        digest = self.write("root/sub/file", b"content")
        self.link_directory(self.path("root"), "root/sub/up")
        self.check_tree(
            ["--follow-symlinks", "root"],
            [block("root/sub/file", digest)],
            ["root/sub/up: link leads back to a directory that contains it"],
        )

    def test_unreadable_entries(self):
        self.mkdir("root", "root/locked")
        self.write("root/locked/hidden", b"hidden")
        self.write("root/denied", b"denied")
        first = self.write("root/a", b"a")
        last = self.write("root/z", b"z")
        self.deny_reading("root/denied")
        self.deny_reading("root/locked")
        self.check_tree(
            ["root"],
            [block("root/a", first), block("root/z", last)],
            ["root/denied: permission denied", "root/locked: permission denied"],
        )
        self.check_tree(["root/locked"], [], ["root/locked: permission denied"])
        # An excluded directory is not even opened.
        self.check_tree(
            ["-e", "locked/", "--exclude=denied", "root"],
            [block("root/a", first), block("root/z", last)],
        )

    def make_deep_tree(self, depth):
        """Returns the relative path of a file inside depth directories with long names."""
        names = ["d" * 50] * depth
        self.mkdir("root")
        if WINDOWS:
            # shutil.rmtree needs the prefix too, so clean up before the normal cleanup runs.
            prefix = "\\\\?\\"
            self.addCleanup(shutil.rmtree, prefix + self.path("root"))
            directory = os.path.join(prefix + self.path("root"), *names)
            os.makedirs(directory)
            with open(os.path.join(directory, "file"), "xb") as file:
                file.write(b"deep")
        else:
            fd = os.open(self.path("root"), os.O_RDONLY)
            for name in names:
                os.mkdir(name, dir_fd=fd)
                child = os.open(name, os.O_RDONLY, dir_fd=fd)
                os.close(fd)
                fd = child
            with open(os.open("file", os.O_WRONLY | os.O_CREAT, dir_fd=fd), "wb") as file:
                file.write(b"deep")
            os.close(fd)
        return "/".join(["root", *names, "file"])

    def test_deep_tree(self):
        """Longer than PATH_MAX (4096 on Linux) and MAX_PATH (260 on Windows)."""
        name = self.make_deep_tree(100)
        self.assertGreater(len(name), 5000)
        self.check_tree(["root"], [block(name, sha256(b"deep"))])

    @unittest.skipIf(WINDOWS, "Windows has no small limit on open files")
    def test_open_file_limit(self):
        name = self.make_deep_tree(100)
        hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
        self.check_tree(
            ["root"],
            [block(name, sha256(b"deep"))],
            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (50, hard)),
        )
        # If the limit cannot be raised, the part that was not checked is reported.
        code, stdout, stderr = self.run_fim(
            "hash",
            "root",
            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (50, 50)),
        )
        self.assertRegex(stderr, r"\Afim: root/[d/]+: too many open files\n\Z")
        self.assertEqual((code, stdout), (3, ""))

    def test_max_depth(self):
        self.mkdir("root", "root/a", "root/a/b", "root/a/b/c")
        digest = self.write("root/a/b/c/deep", b"deep")
        top = self.write("root/z", b"z")
        not_entered = "directory at the maximum depth (not entered)"
        last = block("root/z", top)
        self.check_tree(["--max-depth", "1", "root"], [type_block("root/a", not_entered), last])
        self.check_tree(["--max-depth=2", "root"], [type_block("root/a/b", not_entered), last])
        for depth in ("4", "4294967295"):
            expected = [block("root/a/b/c/deep", digest), last]
            self.check_tree(["--max-depth", depth, "root"], expected)

    # Special files

    @unittest.skipIf(WINDOWS, "no FIFOs or socket files that Python can create on Windows")
    def test_special_files(self):
        self.mkdir("root")
        # With no permissions, opening it would fail: the type proves it was not opened.
        os.mkfifo(self.path("root/fifo"), 0)
        os.chmod(self.path("root/fifo"), 0)
        server = socket.socket(socket.AF_UNIX)
        self.addCleanup(server.close)
        server.bind(self.path("root/socket"))
        os.symlink("/dev/zero", self.path("root/zero"))
        special = [
            type_block("root/fifo", "FIFO (not read)"),
            type_block("root/socket", "socket (not read)"),
        ]
        self.check_tree(["root"], [*special, type_block("root/zero -> /dev/zero", NOT_FOLLOWED)])
        self.check_tree(
            ["--follow-symlinks", "root"],
            [*special, type_block("root/zero -> (path unavailable)", "character device (not read)")],
        )

    def test_device_operand(self):
        self.check_file_error(["hash", os.devnull], os.devnull, "is not a regular file")

    # Mounts

    def make_other_filesystem(self):
        """Returns a directory on another filesystem, and links or mounts it at root/mount."""
        if MACOS:
            image = self.path("image.dmg")
            self.run_tool("hdiutil", "create", "-size", "4m", "-fs", "HFS+", "-volname", "t", image)
            self.mkdir("root/mount")
            mount = self.path("root/mount")
            self.run_tool("hdiutil", "attach", "-nobrowse", "-mountpoint", mount, image)
            self.addCleanup(self.run_tool, "hdiutil", "detach", "-force", mount)
            return mount
        candidates = [f"{letter}:\\" for letter in "DEFGH"] if WINDOWS else ["/dev/shm"]
        for parent in candidates:
            try:
                if os.stat(parent).st_dev == os.stat(self.dir).st_dev:
                    continue
                other = tempfile.mkdtemp(prefix="fim-test-", dir=parent)
            except OSError:
                continue
            self.addCleanup(shutil.rmtree, other)
            self.link_directory(other, "root/mount")
            return other
        self.skipTest("no second writable filesystem")

    def test_mount_boundary(self):
        self.mkdir("root")
        other = self.make_other_filesystem()
        with open(os.path.join(other, "file"), "xb") as file:
            file.write(b"content")
        name = "root/mount" if MACOS else f"root/mount -> {shown(other)}"
        self.check_tree(["--follow-symlinks", "root"], [type_block(name, OTHER_FILESYSTEM)])

        _, stdout, _ = self.run_fim("hash", "--follow-symlinks", "--cross-mounts", "root")
        self.assertIn(block("root/mount/file", sha256(b"content")), stdout)
        self.assertNotIn(OTHER_FILESYSTEM, stdout)
        # The boundary is relative to the directory given, wherever that is.
        _, stdout, _ = self.run_fim("hash", other)
        self.assertIn(sha256(b"content"), stdout)

    # Exclusions

    def test_exclusions(self):
        self.mkdir("root", "root/cache", "root/src", "root/src/cache")
        for name in ("a.log", "cache/x", "keep", "src/B.LOG", "src/cache/x", "src/main.c"):
            self.write("root/" + name, name.encode())

        def check(args, names):
            blocks = [block(f"root/{name}", sha256(name.encode())) for name in names]
            self.check_tree([*args, "root"], blocks)

        check(
            ["--exclude", "*.log", "--exclude", "cache/"], ["keep", "src/B.LOG", "src/main.c"]
        )
        check(["-e", "*.log", "-e", "cache/", "--exclude-icase"], ["keep", "src/main.c"])
        check(["-e", "/cache", "-e", "*.[lL][oO][gG]"], ["keep", "src/cache/x", "src/main.c"])
        check(["-e", "src/**"], ["a.log", "cache/x", "keep"])
        # Patterns apply inside directories, not to what the user names.
        self.check_tree(["-e", "keep", "root/keep"], [block("root/keep", sha256(b"keep"))])

    # Changes during a walk

    def make_race_tree(self):
        """root/a/file, root/b and, outside the root, a decoy for root/a."""
        self.mkdir("root", "root/a", "outside")
        self.write("root/a/file", b"original")
        self.write("outside/file", b"decoy")
        self.write("root/b", b"b")

    def test_race_listed_directory_replaced_by_link(self):
        self.make_race_tree()
        walk = Walk(self, "nofollow")
        walk.pause_at("a")
        os.rename(self.path("root/a"), self.path("moved"))
        self.link_directory(self.path("outside"), "root/a")
        self.assertEqual(walk.resume(), ["-", "-"])
        walk.pause_at("a/file")  # still the directory that was opened
        self.assertEqual(walk.resume(), ["sha256:" + sha256(b"original"), "-"])
        walk.pause_at("b")
        self.assertEqual(walk.resume(), ["sha256:" + sha256(b"b"), "-"])
        walk.finish()

    def test_race_unopened_directory_replaced_by_link(self):
        self.make_race_tree()
        self.mkdir("root/z")
        self.write("root/z/file", b"original")
        walk = Walk(self, "nofollow")
        walk.pause_at("a")
        walk.resume()
        walk.pause_at("a/file")
        walk.resume()
        walk.pause_at("b")
        os.rename(self.path("root/z"), self.path("moved"))
        self.link_directory(self.path("outside"), "root/z")
        walk.resume()
        walk.pause_at("z")
        self.assertEqual(walk.resume(), ["changed while being hashed", "-"])
        walk.finish()

    def check_refused(self, change, *args):
        """On Windows nobody can write to or delete a file while fim has it open."""
        with self.assertRaises(PermissionError):
            change(*args)

    def check_changed(self, change):
        self.mkdir("root")
        self.write("root/file", b"x" * 100)
        time.sleep(0.05)  # longer than a tick of the clock that timestamps files
        walk = Walk(self, "nofollow")
        walk.pause_at("file")
        if WINDOWS:
            self.check_refused(change, self.path("root/file"))
            self.assertEqual(walk.resume(), ["sha256:" + sha256(b"x" * 100), "-"])
        else:
            change(self.path("root/file"))
            self.assertEqual(walk.resume(), ["changed while being hashed", "-"])
        walk.finish()

    def test_race_file_appended(self):
        def change(path):
            with open(path, "ab") as file:
                file.write(b"y")

        self.check_changed(change)

    def test_race_file_truncated(self):
        self.check_changed(lambda path: os.truncate(path, 10))

    @staticmethod
    def rewrite(path):
        with open(path, "r+b") as file:
            file.write(b"y" * 100)

    def test_race_file_rewritten_same_size(self):
        self.check_changed(self.rewrite)

    def test_race_modification_time_restored(self):
        def change(path):
            before = os.stat(path)
            self.rewrite(path)
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
            self.assertEqual(os.stat(path).st_mtime_ns, before.st_mtime_ns)

        self.check_changed(change)

    def make_link_race(self):
        self.mkdir("root")
        self.write("first", b"first")
        self.write("second", b"second")
        self.symlink(os.path.join("..", "first"), "root/link")
        walk = Walk(self, "follow")
        walk.pause_at("link")
        return walk

    def test_race_link_retargeted(self):
        """The shown path and the digest both belong to the file that was opened."""
        walk = self.make_link_race()
        os.remove(self.path("root/link"))
        self.symlink(os.path.join("..", "second"), "root/link")
        self.assertEqual(
            walk.resume(), ["sha256:" + sha256(b"first"), shown(self.path("first"))]
        )
        walk.finish()

    def test_race_link_target_deleted(self):
        walk = self.make_link_race()
        if WINDOWS:
            self.check_refused(os.remove, self.path("first"))
            self.assertEqual(
                walk.resume(), ["sha256:" + sha256(b"first"), shown(self.path("first"))]
            )
        else:
            os.remove(self.path("first"))
            self.assertEqual(walk.resume(), ["changed while being hashed", "-"])
        walk.finish()

    @unittest.skipIf(WINDOWS, "Windows cannot replace names atomically while they are open")
    def test_race_stress(self):
        """Names flip between files and links while fim runs; no link may ever be followed.

        This covers the instant between classifying a name and opening it, where walk_probe
        cannot pause. It can miss a defect, but it cannot fail without one.
        """
        self.mkdir("root", "spare")
        decoy = self.write("decoy", b"decoy")
        names = [f"root/{i}" for i in range(50)]
        for name in names:
            self.write(name, b"real")
        stop = threading.Event()

        def flip():
            while not stop.is_set():
                for name in names:
                    os.symlink("../decoy", self.path("spare/link"))
                    os.replace(self.path("spare/link"), self.path(name))
                    self.write("spare/file", b"real")
                    os.replace(self.path("spare/file"), self.path(name))

        thread = threading.Thread(target=flip)
        thread.start()
        try:
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                _, stdout, stderr = self.run_fim("hash", "root")
                self.assertNotIn(decoy, stdout)
                self.assertRegex(stderr, r"\A(fim: \[CHG\] root/\d+: [^\n]*\n)*\Z")
        finally:
            stop.set()
            thread.join()

    def test_file_open_for_writing(self):
        """Windows can delay the timestamps of a file until its writer closes it."""
        self.mkdir("root")
        self.write("root/busy", b"busy")
        other = self.write("root/other", b"other")
        busy = [] if WINDOWS else [block("root/busy", sha256(b"busy"))]
        errors = ["[CHG] root/busy: in use, may have changed"] if WINDOWS else []
        with open(self.path("root/busy"), "r+b"):
            self.check_tree(["root"], [*busy, block("root/other", other)], errors)
        with open(self.path("root/busy"), "rb"):  # a reader does not matter
            self.check_tree(["root/busy"], [block("root/busy", sha256(b"busy"))])

    def test_retry_after_change(self):
        """A file that changes once is hashed again, and the new content is what counts."""
        self.mkdir("root")
        self.write("root/file", b"old")
        # The writer comes first, because on Windows nobody can open it for writing after fim.
        with open(self.path("root/file"), "ab") as file:
            walk = Walk(self, "retry")
            walk.pause_at("file")
            file.write(b" and new")
        self.assertEqual(walk.resume(), ["sha256:" + sha256(b"old and new"), "-"])
        walk.finish()

    def test_retry_finds_other_object(self):
        self.mkdir("root")
        self.write("root/file", b"old")
        with open(self.path("root/file"), "ab") as file:
            walk = Walk(self, "retry")
            walk.pause_at("file")
            file.write(b" and new")
        os.remove(self.path("root/file"))
        self.mkdir("root/file")
        self.assertEqual(walk.resume(), ["changed while being hashed", "-"])
        walk.finish()

    # Pseudo-filesystems

    @unittest.skipUnless(LINUX, "only Linux has these filesystems")
    def test_pseudo_filesystems(self):
        self.mkdir("root")
        names = ["/proc/version", "/sys/kernel/uevent_seqnum"]
        # Which of the others exist depends on the system, and some are open only to root.
        kinds = {"cgroup", "cgroup2", "debugfs", "tracefs", "securityfs", "configfs", "bpf"}
        kinds |= {"pstore", "efivarfs"}
        found = set()
        with open("/proc/mounts", encoding="utf-8") as file:
            mounts = [line.split()[1:3] for line in file]
        for directory, kind in mounts:
            if kind not in kinds or kind in found or not os.access(directory, os.R_OK | os.X_OK):
                continue
            paths = (os.path.join(directory, name) for name in sorted(os.listdir(directory)))
            files = (p for p in paths if os.path.isfile(p) and not os.path.islink(p))
            name = next(files, None)
            if name is not None:
                found.add(kind)
                names.append(name)
        print("checked proc, sysfs,", ", ".join(sorted(found)), file=sys.stderr)
        # The type of filesystem decides, even if the file itself cannot be opened.
        if not os.access("/proc/1/environ", os.R_OK):
            names.append("/proc/1/environ")
        for name in names:
            with self.subTest(name=name):
                self.check_tree([name], [], [f"[SKIP] {name}: pseudo-filesystem"])
        # Inside a directory this is not an error. A link is judged by what it leads to.
        os.symlink("/proc/version", self.path("root/link"))
        other = self.write("root/other", b"other")
        code, stdout, stderr = self.run_fim("hash", "--follow-symlinks", "root")
        self.assertEqual(stderr, "fim: [SKIP] root/link: pseudo-filesystem\n")
        self.assertEqual((code, stdout), (0, block("root/other", other)))

    # Cloud placeholders

    @unittest.skipUnless(WINDOWS, "only Windows marks files as offline")
    def test_offline_file(self):
        self.mkdir("root")
        digest = self.write("root/a", b"a")
        other = self.write("root/b", b"b")
        set_attributes = ctypes.windll.kernel32.SetFileAttributesW
        offline = 0x1000  # FILE_ATTRIBUTE_OFFLINE
        self.assertTrue(set_attributes(ctypes.c_wchar_p(self.path("root/a")), offline))
        message = "cloud placeholder, not downloaded"
        code, stdout, stderr = self.run_fim("hash", "root")
        self.assertEqual(stderr, f"fim: [SKIP] root/a: {message}\n")
        self.assertEqual((code, stdout), (0, block("root/b", other)))
        self.check_tree(["root/a"], [], [f"[SKIP] root/a: {message}"])
        self.check_tree(
            ["--include-offline", "root"], [block("root/a", digest), block("root/b", other)]
        )

    @unittest.skipUnless(WINDOWS, "needs the Windows Cloud Files API")
    def test_cloud_placeholder(self):
        """A real placeholder, as OneDrive makes them, but with no provider to fetch it."""
        self.mkdir("root")
        local = self.write("root/local", b"local")
        try:
            self.addCleanup(cloud_files.unregister, self.path("root"))
            cloud_files.register(self.path("root"))
            cloud_files.create_placeholder(self.path("root"), "remote", 1000)
        except OSError as error:
            self.skipTest(f"cannot create cloud placeholders here: {error}")
        self.assertEqual(os.path.getsize(self.path("root/remote")), 1000)
        code, stdout, stderr = self.run_fim("hash", "root")
        self.assertEqual(
            stderr, "fim: [SKIP] root/remote: cloud placeholder, not downloaded\n"
        )
        self.assertEqual((code, stdout), (0, block("root/local", local)))
        # The flag makes fim read it, which fails because nothing can deliver the content.
        code, stdout, stderr = self.run_fim("hash", "--include-offline", "root/remote")
        self.assertRegex(stderr, r"\Afim: root/remote: [^\n]+\n\Z")
        self.assertEqual((code, stdout), (3, ""))

    def test_change_during_hash(self):
        """The real program, with a file that grows until it has finished."""
        self.mkdir("root")
        self.write("root/big", b"")
        if WINDOWS:
            self.run_tool("fsutil", "sparse", "setflag", self.path("root/big"))
        size = 500_000_000
        os.truncate(self.path("root/big"), size)
        other = self.write("root/other", b"other")
        # Opened first, because on Windows nobody can open it for writing once fim has.
        with open(self.path("root/big"), "ab") as file:
            process = subprocess.Popen(
                [self.fim, "hash", "root"],
                cwd=self.dir,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                encoding="utf-8",
            )
            self.addCleanup(process.communicate)
            self.addCleanup(process.kill)
            while process.poll() is None:
                if size < 600_000_000:  # at most this much, in case fim reads slowly
                    size += file.write(b"more")
                    file.flush()
                time.sleep(0.001)
        stdout, stderr = process.communicate(timeout=60)
        reason = "(changed while being hashed|in use, may have changed)" if WINDOWS else (
            "changed while being hashed"
        )
        self.assertRegex(stderr, rf"\Afim: \[CHG\] root/big: {reason}\n\Z")
        self.assertEqual(stdout, block("root/other", other))
        self.assertEqual(process.returncode, 3)

    # Odd names

    def check_name(self, name, shown_name):
        digest = self.write(name, b"content")
        self.check_ok(["hash", "--", name], block(shown_name, digest))
        self.mkdir("root")
        os.rename(self.path(name), self.path(os.path.join("root", name)))
        self.check_tree(["root"], [block(f"root/{shown_name}", digest)])

    def test_name_with_spaces(self):
        self.check_name("a file  name", "a file  name")

    def test_name_with_leading_dash(self):
        self.check_name("-rf", "-rf")

    def test_name_with_unicode(self):
        self.check_name("café-日本-\U0001f600", "café-日本-\U0001f600")

    @unittest.skipIf(WINDOWS, "Windows does not allow newlines in names")
    def test_name_with_newline(self):
        self.check_name("a\nDigest:    sha256:00", "a\\x0ADigest:    sha256:00")

    @unittest.skipIf(WINDOWS, "Windows does not allow tabs in names")
    def test_name_with_tab(self):
        self.check_name("a\tb", "a\\x09b")

    @unittest.skipUnless(LINUX, "only Linux filesystems accept names that are not UTF-8")
    def test_name_with_invalid_utf8(self):
        self.check_name(os.fsdecode(b"bad\xff\xc3name"), "bad\\xFF\\xC3name")

    @unittest.skipUnless(WINDOWS, "unpaired surrogates exist only in Windows names")
    def test_name_with_unpaired_surrogate(self):
        self.check_name("bad\ud800name", "bad\\xED\\xA0\\x80name")

    @unittest.skipIf(MACOS, "one file on macOS, which ignores normalization in names")
    def test_names_differing_in_normalization(self):
        self.mkdir("root")
        names = ["cafe\u0301", "caf\u00e9"]
        for name in names:
            self.write("root/" + name, name.encode())
        self.check_tree(["root"], [block(f"root/{n}", sha256(n.encode())) for n in names])

    # Content

    def check_content(self, content, digests):
        self.write("file", content)
        for algorithm, digest in digests.items():
            with self.subTest(algorithm=algorithm):
                self.check_ok(["hash", "-a", algorithm, "file"], block("file", digest, algorithm))
        os.remove(self.path("file"))

    def test_empty_file(self):
        self.check_content(b"", EMPTY)

    def test_nist_vectors(self):
        for message, *digests in NIST_VECTORS:
            with self.subTest(bits=8 * len(message)):
                self.check_content(message, dict(zip(LABELS, digests)))

    def reference_digest(self, algorithm, name):
        """An independent digest: coreutils on Linux, if it has the algorithm, or hashlib."""
        if LINUX and algorithm != "sha3-256":
            output = subprocess.check_output([f"{algorithm}sum", self.path(name)], timeout=300)
            return output.split()[0].decode("ascii")
        digest = hashlib.new(algorithm.replace("-", "_"))
        with open(self.path(name), "rb") as file:
            while chunk := file.read(1 << 20):
                digest.update(chunk)
        return digest.hexdigest()

    def check_against_reference(self, name, timeout=30, algorithms=tuple(LABELS)):
        for algorithm in algorithms:
            with self.subTest(name=name, algorithm=algorithm):
                expected = block(name, self.reference_digest(algorithm, name), algorithm)
                self.check_ok(["hash", "-a", algorithm, name], expected, timeout=timeout)

    def test_buffer_boundaries(self):
        for size in (1, BUFFER_SIZE, BUFFER_SIZE + 1):
            name = f"size-{size}"
            self.write(name, (bytes(range(251)) * (size // 251 + 1))[:size])
            self.check_against_reference(name)

    @unittest.skipIf(os.environ.get("FIM_TEST_SKIP_LARGE"), "FIM_TEST_SKIP_LARGE is set")
    def test_large_sparse_file(self):
        # The end is lost if a 32-bit size or offset truncates the file.
        self.make_sparse("large", 5_000_000_000, start=b"start", end=b"end")
        # Sizes do not depend on the algorithm, so the slowest one is left out.
        self.check_against_reference("large", timeout=300, algorithms=("sha256", "sha512"))

    # Errors

    def test_missing_file(self):
        self.check_file_error(["hash", "missing.txt"], "missing.txt", "not found")

    def test_permission_denied(self):
        self.write("secret", b"content")
        self.deny_reading("secret")
        self.check_file_error(["hash", "secret"], "secret", "permission denied")

    @unittest.skipIf(WINDOWS, "no FIFOs in the Windows filesystem")
    def test_fifo_does_not_block(self):
        os.mkfifo(self.path("fifo"))
        self.check_file_error(["hash", "fifo"], "fifo", "is not a regular file")

    @unittest.skipUnless(os.path.exists("/dev/full"), "needs /dev/full")
    def test_output_write_error(self):
        self.write("file", b"content")
        for args in (["hash", "file"], ["algorithms"], ["--version"], ["--help"]):
            with self.subTest(args=args), open("/dev/full", "wb") as full:
                result = subprocess.run(
                    [self.fim, *args], cwd=self.dir, stdout=full, stderr=subprocess.PIPE, timeout=30
                )
                self.assertEqual(result.stderr, b"fim: standard output: I/O error\n")
                self.assertEqual(result.returncode, 3)

    def test_bad_usage(self):
        self.write("file", b"content")
        cases = {
            "unknown option: --frobnicate": ["hash", "--frobnicate", "file"],
            "unknown algorithm: md5": ["hash", "-a", "md5", "file"],
            "invalid exclusion pattern: !keep": ["hash", "-e", "!keep", "file"],
            "invalid depth (must be a number from 1): 0": ["hash", "--max-depth", "0", "file"],
            "no files given": ["hash"],
            "no command given": [],
        }
        for message, args in cases.items():
            with self.subTest(args=args):
                code, stdout, stderr = self.run_fim(*args)
                self.assertEqual(stderr, f"fim: {message}\nRun 'fim --help' for usage.\n")
                self.assertEqual(stdout, "")
                self.assertEqual(code, 2)

    # Other commands

    def test_algorithms(self):
        self.check_ok(
            ["algorithms"],
            "sha256    SHA-256 (default)\nsha512    SHA-512\nsha3-256  SHA3-256\n",
        )

    def test_version_and_help(self):
        code, stdout, stderr = self.run_fim("--version")
        self.assertRegex(stdout, r"\Afim \d+\.\d+\.\d+\n\Z")
        self.assertEqual((code, stderr), (0, ""))
        code, stdout, stderr = self.run_fim("--help")
        self.assertTrue(stdout.startswith("Usage:\n"))
        self.assertEqual((code, stderr), (0, ""))

    def test_every_option_is_documented(self):
        _, text, _ = self.run_fim("--help")
        names = set(re.findall(r"--[a-z][a-z-]*", text))
        self.assertGreater(len(names), 25)
        docs = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "docs")
        for file, prefix in (("usage.md", "--"), ("fim.1", "(?:Fl|,) -")):
            with open(os.path.join(docs, file), encoding="utf-8") as document:
                content = document.read()
            missing = [n for n in names if not re.search(prefix + n[2:] + r"(?![a-z-])", content)]
            self.assertEqual(missing, [], file)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--fim")
    parser.add_argument("--probe")
    parser.add_argument("names", nargs="*")
    options = parser.parse_args()

    names = unittest.defaultTestLoader.getTestCaseNames(CliTest)
    if options.list:
        print("\n".join(names))
        return 0
    if options.fim is None or options.probe is None:
        parser.error("--fim and --probe are required")
    CliTest.fim = os.path.abspath(options.fim)
    CliTest.probe = os.path.abspath(options.probe)

    suite = unittest.TestSuite(CliTest(name) for name in options.names or names)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        return 1
    return SKIPPED if len(result.skipped) == result.testsRun else 0


if __name__ == "__main__":
    sys.exit(main())
