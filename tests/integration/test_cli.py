#!/usr/bin/env python3
"""Integration tests for the fim command line. Standard library only.

    test_cli.py --list                  print the test names
    test_cli.py --fim PATH [NAME ...]   run some or all tests

Exits 77 if everything selected was skipped, which CTest reports as "Skipped".
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

WINDOWS = os.name == "nt"
LINUX = sys.platform.startswith("linux")
SKIPPED = 77
BUFFER_SIZE = 65536  # FIM_READ_CHUNK_SIZE in src/core/hash_file.h
LABELS = {"sha256": "SHA-256", "sha512": "SHA-512"}

EMPTY = {
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "sha512": "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
    "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
}

# FIPS 180 example messages: "abc", 448 bits, 896 bits.
NIST_VECTORS = [
    (
        b"abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    ),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c335"
        "96fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445",
    ),
    (
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
        b"hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
        "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
    ),
]


def block(name, digest, algorithm="sha256"):
    """The exact output for one file."""
    return (
        f"File:      {name}\n"
        f"Algorithm: {LABELS[algorithm]}\n"
        f"Digest:    {algorithm}:{digest}\n"
    )


class CliTest(unittest.TestCase):
    fim = None

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="fim-test-")
        self.addCleanup(shutil.rmtree, self.dir)

    def path(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, content):
        with open(self.path(name), "xb") as file:
            file.write(content)
        return hashlib.sha256(content).hexdigest()

    def symlink(self, target, name, directory=False):
        try:
            os.symlink(target, self.path(name), target_is_directory=directory)
        except OSError as error:
            # 1314 is ERROR_PRIVILEGE_NOT_HELD: neither administrator nor Developer Mode.
            if WINDOWS and error.winerror == 1314:
                self.skipTest(f"cannot create symbolic links on this Windows account: {error}")
            raise

    def run_tool(self, *command):
        """Runs a system tool needed to build a fixture; failure fails the test."""
        result = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60
        )
        self.assertEqual(result.returncode, 0, f"{command}: {result.stdout!r}")

    def run_fim(self, *args, timeout=30):
        """Runs fim in the temp directory; returns (exit code, stdout, stderr)."""
        result = subprocess.run(
            [self.fim, *args],
            cwd=self.dir,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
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

    # Symbolic links

    def test_symlink_refused(self):
        self.write("target.txt", b"content")
        self.symlink("target.txt", "link")
        self.check_file_error(["hash", "link"], "link", "is a symbolic link")

    def test_symlink_followed(self):
        digest = self.write("target.txt", b"content")
        self.symlink("target.txt", "link")
        self.check_ok(
            ["hash", "--follow-symlinks", "link"], block("link -> target.txt", digest)
        )
        # The flag changes nothing for a file that is not a link.
        self.check_ok(["hash", "--follow-symlinks", "target.txt"], block("target.txt", digest))

    def test_symlink_dangling(self):
        self.symlink("nowhere", "link")
        self.check_file_error(["hash", "link"], "link", "is a symbolic link")
        self.check_file_error(["hash", "--follow-symlinks", "link"], "link", "not found")

    def test_symlink_to_directory(self):
        os.mkdir(self.path("somedir"))
        self.symlink("somedir", "link", directory=True)
        self.check_file_error(["hash", "--follow-symlinks", "link"], "link", "is a directory")

    def test_symlink_loop(self):
        self.symlink("b", "a")
        self.symlink("a", "b")
        self.check_file_error(
            ["hash", "--follow-symlinks", "a"], "a", "too many levels of symbolic links"
        )

    # Directories and mixed operands

    def test_directory(self):
        os.mkdir(self.path("somedir"))
        self.check_file_error(["hash", "somedir"], "somedir", "is a directory")

    def test_mixed_operands(self):
        good = self.write("good.txt", b"one")
        good2 = self.write("good2.txt", b"two")
        os.mkdir(self.path("somedir"))
        code, stdout, stderr = self.run_fim(
            "hash", "good.txt", "somedir", "missing.txt", "good2.txt"
        )
        self.assertEqual(stdout, block("good.txt", good) + "\n" + block("good2.txt", good2))
        self.assertEqual(stderr, "fim: somedir: is a directory\nfim: missing.txt: not found\n")
        self.assertEqual(code, 3)

    # Odd names

    def check_name(self, name, shown):
        digest = self.write(name, b"content")
        self.check_ok(["hash", "--", name], block(shown, digest))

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
        for message, sha256, sha512 in NIST_VECTORS:
            with self.subTest(bits=8 * len(message)):
                self.check_content(message, {"sha256": sha256, "sha512": sha512})

    def reference_digest(self, algorithm, name):
        """An independent digest: coreutils on Linux, hashlib elsewhere."""
        if LINUX:
            output = subprocess.check_output([f"{algorithm}sum", self.path(name)], timeout=300)
            return output.split()[0].decode("ascii")
        digest = hashlib.new(algorithm)
        with open(self.path(name), "rb") as file:
            while chunk := file.read(1 << 20):
                digest.update(chunk)
        return digest.hexdigest()

    def check_against_reference(self, name, timeout=30):
        for algorithm in LABELS:
            with self.subTest(name=name, algorithm=algorithm):
                expected = block(name, self.reference_digest(algorithm, name), algorithm)
                self.check_ok(["hash", "-a", algorithm, name], expected, timeout=timeout)

    def test_buffer_boundaries(self):
        for size in (1, BUFFER_SIZE, BUFFER_SIZE + 1):
            name = f"size-{size}"
            self.write(name, (bytes(range(251)) * (size // 251 + 1))[:size])
            self.check_against_reference(name)

    def test_large_sparse_file(self):
        self.write("large", b"start")
        if WINDOWS:  # elsewhere, extending a file makes it sparse automatically
            self.run_tool("fsutil", "sparse", "setflag", self.path("large"))
        with open(self.path("large"), "r+b") as file:
            file.truncate(5_000_000_000)
            file.seek(-3, os.SEEK_END)
            file.write(b"end")  # lost if a 32-bit size or offset truncates the file
        self.assertEqual(os.path.getsize(self.path("large")), 5_000_000_000)
        self.check_against_reference("large", timeout=300)

    # Errors

    def test_missing_file(self):
        self.check_file_error(["hash", "missing.txt"], "missing.txt", "not found")

    def test_permission_denied(self):
        self.write("secret", b"content")
        secret = self.path("secret")
        if WINDOWS:
            user = os.environ["USERNAME"]
            # Registered first, so access is restored even if a later step fails.
            self.addCleanup(self.run_tool, "icacls", secret, "/remove:d", user)
            # RD is "read data". The broader R also denies rights icacls needs to undo this.
            self.run_tool("icacls", secret, "/deny", f"{user}:(RD)")
        elif os.geteuid() == 0:
            self.skipTest("root bypasses permission checks")
        else:
            os.chmod(secret, 0)
        with self.assertRaises(PermissionError):  # the fixture itself must work
            open(secret, "rb").close()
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
        self.check_ok(["algorithms"], "sha256  SHA-256 (default)\nsha512  SHA-512\n")

    def test_version_and_help(self):
        code, stdout, stderr = self.run_fim("--version")
        self.assertRegex(stdout, r"\Afim \d+\.\d+\.\d+\n\Z")
        self.assertEqual((code, stderr), (0, ""))
        code, stdout, stderr = self.run_fim("--help")
        self.assertTrue(stdout.startswith("Usage:\n"))
        self.assertEqual((code, stderr), (0, ""))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--fim")
    parser.add_argument("names", nargs="*")
    options = parser.parse_args()

    names = unittest.defaultTestLoader.getTestCaseNames(CliTest)
    if options.list:
        print("\n".join(names))
        return 0
    if options.fim is None:
        parser.error("--fim is required")
    CliTest.fim = os.path.abspath(options.fim)

    suite = unittest.TestSuite(CliTest(name) for name in options.names or names)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        return 1
    return SKIPPED if len(result.skipped) == result.testsRun else 0


if __name__ == "__main__":
    sys.exit(main())
