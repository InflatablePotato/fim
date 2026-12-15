# SPDX-License-Identifier: Apache-2.0
"""Tests of init, scan and info. CliTest in test_cli.py inherits them, with its helpers."""

import base64
import errno
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import unittest

if os.name == "nt":
    import ctypes
    import cloud_files
else:
    import resource

WINDOWS = os.name == "nt"
LINUX = sys.platform.startswith("linux")
MACOS = sys.platform == "darwin"
PLATFORM = "windows" if WINDOWS else "macos" if MACOS else "linux"
XATTR_NAMES = ["security.capability"] if LINUX else []
NO_DIGEST = "No baseline digest: {} (error {}, placeholder {}, pseudo-filesystem {})\n"


def sha256(content):
    return "sha256:" + hashlib.sha256(content).hexdigest()


class BaselineCases:
    def init(self, *args, code=0, errors=(), root="root"):
        """Runs "fim init <root> -o base.fim"; returns standard output."""
        actual, stdout, stderr = self.run_fim("init", root, "-o", "base.fim", *args)
        self.assertEqual(stderr, "".join(f"fim: {error}\n" for error in errors))
        self.assertEqual(actual, code)
        return stdout

    def scan(self, results, code, *args, errors=(), baseline="base.fim", **options):
        """Runs "fim scan" and checks its result lines and exit code; returns standard output."""
        actual, stdout, stderr = self.run_fim("scan", "-b", baseline, *args, **options)
        self.assertEqual(stderr, "".join(f"fim: {error}\n" for error in errors))
        lines = re.findall(r"^\[.*$", stdout, re.MULTILINE)
        self.assertEqual(lines, list(results))
        self.assertEqual(actual, code)
        result = {0: "NO DIFFERENCES", 1: "DIFFERENCES FOUND", 3: "INCOMPLETE, "}[code]
        self.assertRegex(stdout, rf"\nResult: {result}.* \(exit {code}\)\n\Z")
        self.assertIn("\nNo baseline digest: ", stdout)
        return stdout

    @staticmethod
    def not_checked(baseline):
        return f"{baseline}.sig: warning: the signature was not checked (use --pubkey)"

    def load(self, name="base.fim"):
        with open(self.path(name), encoding="utf-8") as file:
            return json.load(file)

    def entries(self):
        return {entry["path"]: entry for entry in self.load()["files"]}

    def save(self, baseline, name="edited.fim"):
        with open(self.path(name), "w", encoding="utf-8") as file:
            json.dump(baseline, file)

    def rewrite_file(self, name, content):
        with open(self.path(name), "wb") as file:
            file.write(content)

    def make_tree(self):
        self.mkdir("root", "root/dir", "root/empty")
        self.write("root/dir/file", b"content")
        self.write("root/.hidden", b"")
        self.write("root/dir-x", b"x")

    def files_here(self):
        return sorted(os.listdir(self.dir))

    # Recording and comparing

    def test_init_and_scan_unchanged(self):
        self.make_tree()
        stdout = self.init()
        baseline = self.load()
        self.assertEqual(
            stdout,
            "Creating baseline...\n"
            f"Target:      {self.path('root')}\n".replace("\\", "\\\\")
            + "Algorithm:   SHA-256\n"
            "Exclusions:  none\n"
            "Options:     none\n"
            "Files found: 3\n"
            "Hashed:      3\n"
            "Errors:      0\n"
            "Skipped:     0 (placeholder 0, pseudo-filesystem 0)\n"
            "Result:      complete baseline written to base.fim\n"
            f"Baseline ID: {baseline['id']}\n",
        )
        self.assertEqual(self.files_here(), ["base.fim", "root"])  # no temporary file
        self.assertEqual(baseline["root"], self.path("root"))
        self.assertEqual(baseline["platform"], PLATFORM)
        _, version, _ = self.run_fim("--version")
        self.assertIn(baseline["fim_version"], version)
        self.assertIs(baseline["scan_complete"], True)
        self.assertEqual(
            baseline["counts"],
            {
                "types": {"regular": 3, "directory": 2, "symlink": 0, "other": 0},
                "status": {
                    "ok": 5,
                    "error": 0,
                    "skipped": {"cloud_placeholder": 0, "pseudo_filesystem": 0},
                },
            },
        )
        paths = [entry["path"] for entry in baseline["files"]]
        self.assertEqual(paths, [".hidden", "dir", "dir-x", "dir/file", "empty"])

        stdout = self.scan([], 0)
        self.assertIn("Unchanged 5 \N{MIDDLE DOT} Modified 0 ", stdout)
        self.assertIn(NO_DIGEST.format(0, 0, 0, 0), stdout)
        self.assertIn(f"ID:          {baseline['id']}\n", stdout)

    def check_metadata(self, entry, name):
        info = os.stat(self.path(name))
        self.assertEqual(entry["mtime_ns"], info.st_mtime_ns)
        self.assertEqual(entry["nlink"], info.st_nlink)
        self.assertIn("size", entry)
        if WINDOWS:
            self.assertRegex(entry["owner_sid"], r"\AS-1-[0-9-]+\Z")
            self.assertEqual(entry["win_attrs"], [])
            self.assertNotIn("mode", entry)
        else:
            self.assertEqual(entry["mode"], f"{info.st_mode & 0o7777:04o}")
            self.assertEqual((entry["uid"], entry["gid"]), (info.st_uid, info.st_gid))
            self.assertNotIn("owner_sid", entry)

    def test_recorded_metadata(self):
        self.make_tree()
        os.utime(self.path("root/dir-x"), ns=(10**18, 10**18 + 123456700))
        self.init()
        for path, entry in self.entries().items():
            self.check_metadata(entry, "root/" + path)
        entry = self.entries()["dir/file"]
        self.assertEqual((entry["hash"], entry["size"]), (sha256(b"content"), 7))
        # Looked for and not set. The field is absent where FIM does not look.
        self.assertEqual(entry.get("xattr"), {} if LINUX else None)
        self.assertNotIn("xattr", self.entries()["dir"])

    def test_differences(self):
        self.make_tree()
        for name in ("modified", "deleted", "touched", "replaced"):
            self.write(f"root/{name}", name.encode())
        self.init()
        before = os.stat(self.path("root/modified"))
        self.rewrite_file("root/modified", b"MODIFIED")
        os.utime(self.path("root/modified"), ns=(before.st_atime_ns, before.st_mtime_ns))
        os.remove(self.path("root/deleted"))
        os.utime(self.path("root/touched"), ns=(10**18, 10**18))
        os.remove(self.path("root/replaced"))
        self.mkdir("root/replaced")
        self.write("root/dir/new", b"new")
        shutil.rmtree(self.path("root/empty"))
        stdout = self.scan(
            [
                "[DEL]  deleted",
                "[NEW]  dir/new",
                "[DEL]  empty",
                "[MOD]  modified",
                "[MOD]  replaced (type: regular -> directory)",
                "[META] touched (mtime)",
            ],
            1,
        )
        dot = " \N{MIDDLE DOT} "
        counts = ["Unchanged 4", "Modified 2", "Metadata 1", "Renamed 0"]
        counts += ["Created 1", "Deleted 2"]
        counts += ["Errors 0", "Changing 0", "Skipped 0"]
        self.assertIn("\n" + dot.join(counts) + "\n", stdout)

    def test_permissions_changed(self):
        self.make_tree()
        self.init()
        os.chmod(self.path("root/dir-x"), 0o444)  # on Windows this sets the read-only attribute
        self.addCleanup(os.chmod, self.path("root/dir-x"), 0o600)
        self.scan([f"[META] dir-x ({'win_attrs' if WINDOWS else 'mode'})"], 1)

    def test_hard_link_added(self):
        self.make_tree()
        self.init()
        os.link(self.path("root/dir-x"), self.path("another"))
        self.scan(["[META] dir-x (nlink)"], 1)

    def test_links_in_baseline(self):
        self.mkdir("root", "one", "two")
        self.link_directory(self.path("one"), "root/link")
        self.init()
        self.assertEqual(self.entries()["link"]["type"], "symlink")
        self.assertEqual(self.entries()["link"]["link_target"], self.path("one"))
        self.scan([], 0)
        self.remove_directory_link("root/link")
        self.link_directory(self.path("two"), "root/link")
        self.scan(["[MOD]  link (link_target)"], 1)

    def test_sha512_and_wrong_algorithm(self):
        self.make_tree()
        self.init("-a", "sha512")
        self.assertRegex(self.entries()["dir-x"]["hash"], r"\Asha512:[0-9a-f]{128}\Z")
        self.scan([], 0)
        self.scan([], 0, "-a", "sha512")
        code, stdout, stderr = self.run_fim("scan", "-b", "base.fim", "-a", "sha256")
        self.assertEqual(stderr, "fim: base.fim: the baseline uses another algorithm\n")
        self.assertEqual((code, stdout), (2, ""))

    def test_sha3_256(self):
        self.make_tree()
        self.init("-a", "sha3-256")
        self.assertEqual(self.load()["algorithm"], "sha3-256")
        digest = hashlib.sha3_256(b"x").hexdigest()
        self.assertEqual(self.entries()["dir-x"]["hash"], "sha3-256:" + digest)
        self.scan([], 0)
        self.rewrite_file("root/dir-x", b"y")
        self.scan(["[MOD]  dir-x"], 1)

    # Options recorded in the baseline

    def check_options(self, *args, **expected):
        """The options are recorded, and a scan without any uses them: it finds no difference."""
        options = {
            "exclude": [],
            "exclude_files": [],
            "exclude_icase": False,
            "follow_symlinks": False,
            "cross_mounts": False,
            "include_offline": False,
            "max_depth": None,
            "xattr_names": XATTR_NAMES,
        }
        options.update(expected)
        self.init(*args, "--force")
        self.assertEqual(self.load()["options"], options)
        return self.scan([], 0)

    def test_options_exclude(self):
        self.make_tree()
        self.write("root/A.LOG", b"log")
        self.assertIn("Excluded by the baseline: 0\n", self.check_options("-e", "*.log", exclude=["*.log"]))
        self.assertIn("A.LOG", self.entries())
        arguments = ["-e", "*.log", "--exclude-icase", "-e", "/dir/"]
        self.check_options(*arguments, exclude=["*.log", "/dir/"], exclude_icase=True)
        self.assertEqual(sorted(self.entries()), [".hidden", "dir-x", "empty"])
        # What the baseline excludes can change without any effect, but is counted.
        self.rewrite_file("root/A.LOG", b"changed")
        self.write("root/b.log", b"new")
        os.remove(self.path("root/dir/file"))
        stdout = self.scan([], 0)
        self.assertIn("Exclusions:  *.log, /dir/ (ignoring case)\n", stdout)
        self.assertIn("\nExcluded by the baseline: 3\n", stdout)

    def test_options_exclude_type_changed(self):
        self.make_tree()
        self.write("root/cache", b"a file")
        self.check_options("-e", "cache/", exclude=["cache/"])
        os.remove(self.path("root/cache"))
        self.mkdir("root/cache")
        self.scan(["[MOD]  cache (type: regular -> directory)"], 1)

    def test_options_follow_symlinks(self):
        self.mkdir("root", "target", "other")
        self.write("target/file", b"content")
        self.write("other/file", b"content")
        self.link_directory(self.path("target"), "root/link")
        self.check_options("--follow-symlinks", follow_symlinks=True)
        self.assertEqual(self.entries()["link"]["type"], "directory")
        self.assertEqual(self.entries()["link"]["link_target"], self.path("target"))
        self.assertEqual(self.entries()["link/file"]["hash"], sha256(b"content"))
        self.rewrite_file("target/file", b"changed")
        self.scan(["[MOD]  link/file"], 1)
        self.rewrite_file("target/file", b"content")
        os.utime(self.path("target/file"), ns=(10**18, 10**18))
        os.utime(self.path("other/file"), ns=(10**18, 10**18))
        self.init("--follow-symlinks", "--force")
        self.remove_directory_link("root/link")
        self.link_directory(self.path("other"), "root/link")
        self.scan(["[META] link (link_target)"], 1)

    def test_options_cross_mounts(self):
        self.mkdir("root")
        other = self.make_other_filesystem()
        with open(os.path.join(other, "file"), "xb") as file:
            file.write(b"content")
        follow = [] if MACOS else ["--follow-symlinks"]  # macOS has a real mount
        followed = bool(follow)
        self.check_options(*follow, follow_symlinks=followed)
        self.assertNotIn("mount/file", self.entries())
        self.check_options(*follow, "--cross-mounts", follow_symlinks=followed, cross_mounts=True)
        self.assertEqual(self.entries()["mount/file"]["hash"], sha256(b"content"))

    def test_options_max_depth(self):
        self.mkdir("root", "root/a", "root/a/b")
        self.write("root/a/b/deep", b"deep")
        self.check_options("--max-depth", "2", max_depth=2)
        self.assertEqual(sorted(self.entries()), ["a", "a/b"])
        self.rewrite_file("root/a/b/deep", b"changed")  # below the limit, so not seen
        self.scan([], 0)
        self.check_options("--max-depth", "3", max_depth=3)
        self.assertIn("a/b/deep", self.entries())

    def test_options_include_offline(self):
        self.make_tree()
        if WINDOWS:
            self.set_offline("root/dir-x")
        self.check_options("--include-offline", include_offline=True)
        self.assertEqual(self.entries()["dir-x"]["hash"], sha256(b"x"))

    def test_options_refused_by_scan(self):
        self.make_tree()
        self.init()
        for option in ("--follow-symlinks", "--cross-mounts", "--include-offline", "--max-depth=1"):
            code, stdout, stderr = self.run_fim("scan", "-b", "base.fim", option)
            self.assertIn(f"option is taken from the baseline: {option}\n", stderr)
            self.assertEqual((code, stdout), (2, ""))

    # Files without a baseline digest, and files that cannot be compared now

    def test_error_entry(self):
        self.make_tree()
        self.write("root/denied", b"denied")
        self.deny_reading("root/denied")
        stdout = self.init(code=3, errors=["denied: permission denied"])
        self.assertIn("Result:      PARTIAL baseline written to base.fim\n", stdout)
        self.assertIs(self.load()["scan_complete"], False)
        entry = self.entries()["denied"]
        self.check_metadata(entry, "root/denied")
        self.assertEqual((entry["type"], entry["size"]), ("regular", 6))
        self.assertEqual((entry["status"], entry["error"]), ("error", "EACCES"))
        self.assertNotIn("hash", entry)
        self.assertNotIn("xattr", entry)
        self.assertEqual(self.load()["counts"]["types"]["regular"], 4)
        self.assertEqual(self.load()["counts"]["status"]["error"], 1)
        _, stdout, _ = self.run_fim("info", "base.fim")
        self.assertIn(NO_DIGEST.format(1, 1, 0, 0), stdout)
        self.assertIn("Complete:    no (PARTIAL baseline)\n", stdout)

        skipped = ["[SKIP] denied (error in the baseline: permission denied)"]
        stdout = self.scan(skipped, 3)
        self.assertIn(NO_DIGEST.format(1, 1, 0, 0), stdout)
        self.allow_reading("root/denied")  # on POSIX this changes the mode
        changed = "" if WINDOWS else "; changed: mode"
        self.scan([f"[NEW]  denied (no baseline digest{changed})"], 1)
        os.remove(self.path("root/denied"))
        deleted = ["[DEL]  denied (error in the baseline: permission denied)"]
        stdout = self.scan(deleted, 3)  # certainly gone, but nobody knows what it was
        self.assertIn("\nResult: INCOMPLETE, DIFFERENCES FOUND (exit 3)\n", stdout)

    def test_error_entry_with_changed_metadata(self):
        """What can be seen without reading the file is compared, although its content cannot be."""
        self.make_tree()
        self.write("root/denied", b"denied")
        self.deny_reading("root/denied")
        self.init(code=3, errors=["denied: permission denied"])
        because = "error in the baseline: permission denied"
        self.scan([f"[SKIP] denied ({because})"], 3)
        if WINDOWS:
            self.run_tool("attrib", "+h", self.path("root/denied"))
            self.scan([f"[META] denied (win_attrs; {because})"], 3)
        else:
            os.chmod(self.path("root/denied"), 0o200)
            stdout = self.scan([f"[META] denied (mode; {because})"], 3)
            self.assertIn("\nResult: INCOMPLETE, DIFFERENCES FOUND (exit 3)\n", stdout)
        os.utime(self.path("root/denied"), ns=(10**18, 10**18))
        field = "mtime, win_attrs" if WINDOWS else "mtime, mode"
        self.scan([f"[META] denied ({field}; {because})"], 3)

    def test_error_entry_of_directory(self):
        self.make_tree()
        self.deny_reading("root/empty")
        self.init(code=3, errors=["empty: permission denied"])
        entry = self.entries()["empty"]
        self.check_metadata(entry, "root/empty")
        self.assertEqual((entry["type"], entry["status"]), ("directory", "error"))
        self.scan(["[SKIP] empty (error in the baseline: permission denied)"], 3)

    def test_error_entry_in_unreadable_directory(self):
        """Nobody can tell whether the file still exists."""
        self.make_tree()
        self.deny_reading("root/dir/file")
        self.init(code=3, errors=["dir/file: permission denied"])
        os.remove(self.path("root/dir/file"))
        self.deny_reading("root/dir")
        inside = "inside a directory that was not checked"
        self.scan(["[ERR]  dir (permission denied)", f"[ERR]  dir/file ({inside})"], 3)

    def test_unreadable_at_scan(self):
        self.make_tree()
        self.write("root/denied", b"denied")
        self.init()
        self.deny_reading("root/denied")
        self.scan(["[ERR]  denied (permission denied)"], 3)

    def test_unreadable_directory_at_scan(self):
        """What is inside is not reported as deleted, although it was not found."""
        self.make_tree()
        self.init()
        self.deny_reading("root/dir")
        inside = "inside a directory that was not checked"
        self.scan(["[ERR]  dir (permission denied)", f"[ERR]  dir/file ({inside})"], 3)

    def test_new_unreadable_file(self):
        self.make_tree()
        self.init()
        self.write("root/denied", b"denied")
        self.deny_reading("root/denied")
        self.scan(["[ERR]  denied (not in the baseline; permission denied)"], 3)

    def test_root_missing_at_scan(self):
        self.make_tree()
        self.init()
        shutil.rmtree(self.path("root"))
        code, stdout, stderr = self.run_fim("scan", "-b", "base.fim")
        self.assertRegex(stderr, r"\Afim: [^\n]*root: not found\n\Z")
        self.assertEqual((code, stdout), (3, ""))

    def set_offline(self, name, offline=True):
        attribute = 0x1000 if offline else 0x80  # FILE_ATTRIBUTE_OFFLINE or _NORMAL
        path = ctypes.c_wchar_p(self.path(name))
        self.assertTrue(ctypes.windll.kernel32.SetFileAttributesW(path, attribute))

    @unittest.skipUnless(WINDOWS, "only Windows marks files as offline")
    def test_placeholder_in_baseline(self):
        self.make_tree()
        self.set_offline("root/dir-x")
        message = "cloud placeholder, not downloaded"
        self.init(errors=[f"[SKIP] dir-x: {message}"])
        entry = self.entries()["dir-x"]
        self.assertEqual((entry["status"], entry["reason"]), ("skipped", "cloud_placeholder"))
        self.assertNotIn("hash", entry)
        info = os.stat(self.path("root/dir-x"))
        self.assertEqual((entry["size"], entry["mtime_ns"]), (1, info.st_mtime_ns))
        self.assertIs(self.load()["scan_complete"], True)
        _, stdout, _ = self.run_fim("info", "base.fim")
        self.assertIn(NO_DIGEST.format(1, 0, 1, 0), stdout)

        stdout = self.scan([f"[SKIP] dir-x ({message})"], 0)
        self.assertIn(NO_DIGEST.format(1, 0, 1, 0), stdout)
        self.set_offline("root/dir-x", False)
        self.scan(["[NEW]  dir-x (no baseline digest)"], 1)
        os.remove(self.path("root/dir-x"))
        self.scan(["[DEL]  dir-x"], 1)

    @unittest.skipUnless(WINDOWS, "only Windows marks files as offline")
    def test_placeholder_at_scan(self):
        self.make_tree()
        self.init()
        self.set_offline("root/dir-x")
        self.scan(["[SKIP] dir-x (cloud placeholder, not downloaded)"], 3)

    @unittest.skipUnless(WINDOWS, "needs the Windows Cloud Files API")
    def test_real_placeholder_in_baseline(self):
        self.make_tree()
        try:
            self.addCleanup(cloud_files.unregister, self.path("root"))
            cloud_files.register(self.path("root"))
            cloud_files.create_placeholder(self.path("root"), "remote", 1000)
        except OSError as error:
            self.skipTest(f"cannot create cloud placeholders here: {error}")
        message = "cloud placeholder, not downloaded"
        self.init(errors=[f"[SKIP] remote: {message}"])
        entry = self.entries()["remote"]
        self.assertEqual((entry["reason"], entry["size"]), ("cloud_placeholder", 1000))
        self.scan([f"[SKIP] remote ({message})"], 0)

    @unittest.skipUnless(LINUX, "only Linux has these filesystems")
    def test_pseudo_file_in_baseline(self):
        self.make_tree()
        os.symlink("/proc/version", self.path("root/link"))
        self.init("--follow-symlinks", errors=["[SKIP] link: pseudo-filesystem"])
        entry = self.entries()["link"]
        self.assertEqual((entry["status"], entry["reason"]), ("skipped", "pseudo_filesystem"))
        self.assertIs(self.load()["scan_complete"], True)
        stdout = self.scan(["[SKIP] link (pseudo-filesystem)"], 0)
        self.assertIn(NO_DIGEST.format(1, 0, 0, 1), stdout)
        os.remove(self.path("root/link"))
        self.scan(["[DEL]  link"], 1)
        self.write("root/link", b"an ordinary file")
        self.scan(["[NEW]  link (no baseline digest)"], 1)

        self.init("--follow-symlinks", "--force")
        os.remove(self.path("root/link"))
        os.symlink("/proc/version", self.path("root/link"))
        self.scan(["[SKIP] link (pseudo-filesystem)"], 3)

    def test_changing_during_scan(self):
        """A file that another program keeps writing to, so that the retry also fails."""
        self.make_tree()
        self.write("root/big", b"")
        self.init()
        if WINDOWS:
            # An open writer is enough, because Windows can delay the timestamps.
            with open(self.path("root/big"), "r+b"):
                self.scan(["[CHG]  big (in use, may have changed)"], 3)
            return
        size = 500_000_000
        os.truncate(self.path("root/big"), size)
        process = self.start_fim("scan", "-b", "base.fim")
        with open(self.path("root/big"), "ab") as file:
            while process.poll() is None:
                if size < 600_000_000:
                    size += file.write(b"more")
                    file.flush()
                time.sleep(0.001)
        stdout, stderr = process.communicate()
        self.assertIn("[CHG]  big (changed while being hashed)\n", stdout)
        self.assertEqual((process.returncode, stderr), (3, ""))

    # Exclusions given to the scan

    def test_scan_exclude(self):
        self.make_tree()
        self.write("root/gone.tmp", b"gone")
        self.init()
        os.remove(self.path("root/gone.tmp"))
        self.write("root/new.tmp", b"new")
        self.write("root/dir/inside", b"new, but nobody looks")
        self.rewrite_file("root/dir/file", b"changed, but nobody looks")
        hidden = "(excluded by this scan)"
        stdout = self.scan(
            [f"[SKIP] {name} {hidden}" for name in ("dir", "dir/file", "gone.tmp", "new.tmp")],
            3,
            "-e",
            "*.TMP",
            "-e",
            "dir/",
            "-e",
            "unused",
            "--exclude-icase",
        )
        self.assertIn(
            "\nExcluded by the baseline: 0\n"
            "Excluded by this scan: 2 by *.TMP\n"
            "Excluded by this scan: 2 by dir/\n"
            "Excluded by this scan: 0 by unused\n"
            "(New files inside excluded directories are not counted.)\n",
            stdout,
        )

    def test_scan_exclude_only_new_file(self):
        self.make_tree()
        self.init()
        stdout = self.scan([], 0, "-e", "*.tmp")  # hides nothing
        self.assertIn("\nExcluded by this scan: 0 by *.tmp\n", stdout)
        self.write("root/new.tmp", b"new")
        self.scan(["[SKIP] new.tmp (excluded by this scan)"], 3, "-e", "*.tmp")

    # Writing the baseline file

    def test_existing_output(self):
        self.make_tree()
        self.write("base.fim", b"precious")
        message = "base.fim: already exists (use --force to replace it)"
        self.assertEqual(self.init(code=2, errors=[message]), "")
        with open(self.path("base.fim"), "rb") as file:
            self.assertEqual(file.read(), b"precious")
        self.init("--force")
        self.scan([], 0)
        if not WINDOWS:
            self.assertEqual(os.stat(self.path("base.fim")).st_mode & 0o7777, 0o600)
        self.assertEqual(self.files_here(), ["base.fim", "root"])

    def start_fim(self, *args, **options):
        process = subprocess.Popen(
            [self.fim, *args],
            cwd=self.dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            **options,
        )
        self.addCleanup(process.communicate)
        self.addCleanup(process.kill)
        return process

    def start_long_init(self, *args, size=2_000_000_000, **options):
        """Starts an init that takes a while, and returns once it has begun to hash."""
        self.make_tree()
        self.make_sparse("root/big", size)
        process = self.start_fim("init", "root", "-o", "base.fim", *args, **options)
        for line in process.stdout:
            if line.startswith("Options:"):
                break
        return process

    def test_output_appears_during_init(self):
        process = self.start_long_init()
        self.write("base.fim", b"precious")
        stdout, stderr = process.communicate(timeout=300)
        self.assertEqual(stderr, "fim: base.fim: already exists (use --force to replace it)\n")
        self.assertEqual((process.returncode, stdout), (2, ""))
        with open(self.path("base.fim"), "rb") as file:
            self.assertEqual(file.read(), b"precious")
        self.assertEqual(self.files_here(), ["base.fim", "root"])

    def check_interrupted(self, number, **options):
        # Windows can deliver the event seconds late. This file takes much longer than that, so init
        # can finish only if the event is lost, which is an error.
        process = self.start_long_init(size=40_000_000_000, **options)
        process.send_signal(number)
        stdout, stderr = process.communicate(timeout=60)
        self.assertEqual((process.returncode, stdout, stderr), (3, "", "fim: interrupted\n"))
        self.assertEqual(self.files_here(), ["root"])

    def interrupt_init_after(self, delay, *args):
        """Starts init, sends Ctrl-C (Ctrl-Break on Windows) delay seconds after it has begun, and
        returns its exit code and standard error."""
        options = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS else {}
        process = self.start_fim("init", "root", "-o", "base.fim", *args, **options)
        process.stdout.readline()  # "Creating baseline...": from here on, Ctrl-C is caught
        time.sleep(delay)
        try:
            process.send_signal(signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGINT)
        except OSError:
            pass  # it has ended already
        _, stderr = process.communicate(timeout=120)
        return process.returncode, stderr

    def check_interrupt_at_any_moment(self, *args):
        """Whenever Ctrl-C comes, the target is a complete baseline, or what it was before: never a
        part of one, and no temporary file remains. Timing decides only which of the two."""
        files = 2000
        self.mkdir("root")
        for number in range(files):
            self.write(f"root/{number:04}", b"x" * (number % 97))
        start = time.monotonic()
        self.init()
        duration = time.monotonic() - start
        if not args:
            os.remove(self.path("base.fim"))
        for step in range(12):  # from the start to beyond the end
            with self.subTest(step=step):
                before = None
                if args:
                    with open(self.path("base.fim"), "rb") as file:
                        before = file.read()
                code, stderr = self.interrupt_init_after(duration * step / 10, *args)
                if code == 0:
                    self.assertEqual(stderr, "")
                    info = self.run_json("info", "base.fim", code=None)["baseline"]
                    self.assertTrue(info["scan_complete"])
                    self.assertEqual(info["counts"]["types"]["regular"], files)
                    if not args:
                        os.remove(self.path("base.fim"))
                else:
                    self.assertEqual((code, stderr), (3, "fim: interrupted\n"))
                    if args:
                        with open(self.path("base.fim"), "rb") as file:
                            self.assertEqual(file.read(), before)
                self.assertEqual(self.files_here(), ["base.fim", "root"] if args else ["root"])

    def test_interrupt_at_any_moment(self):
        self.check_interrupt_at_any_moment()

    def test_interrupted_replacement(self):
        self.check_interrupt_at_any_moment("--force")

    def test_interrupted_init(self):
        if WINDOWS:
            group = subprocess.CREATE_NEW_PROCESS_GROUP  # so that only fim gets the event
            self.check_interrupted(signal.CTRL_BREAK_EVENT, creationflags=group)
        else:
            self.check_interrupted(signal.SIGINT)

    @unittest.skipIf(WINDOWS, "Windows cannot limit the size of files")
    def test_failed_write_keeps_old_baseline(self):
        self.make_tree()
        self.init()
        with open(self.path("base.fim"), "rb") as file:
            before = file.read()

        def limit():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (1000, 1000))

        code, _, stderr = self.run_fim(
            "init", "root", "-o", "base.fim", "--force", preexec_fn=limit, restore_signals=False
        )
        self.assertEqual((code, stderr), (3, "fim: base.fim: I/O error\n"))
        with open(self.path("base.fim"), "rb") as file:
            self.assertEqual(file.read(), before)
        self.assertEqual(self.files_here(), ["base.fim", "root"])

    def test_output_errors(self):
        self.make_tree()
        cases = {
            "missing/base.fim": (3, "not found"),
            "root": (3, "is a directory"),
        }
        for output, (expected, message) in cases.items():
            with self.subTest(output=output):
                code, stdout, stderr = self.run_fim("init", "root", "--force", "-o", output)
                self.assertEqual(stderr, f"fim: {output}: {message}\n")
                self.assertEqual((code, stdout), (expected, ""))
        # The directory is missing: the output must not be left behind.
        code, _, stderr = self.run_fim("init", "no-such-dir", "-o", "base.fim")
        self.assertEqual((code, stderr), (3, "fim: no-such-dir: not found\n"))
        code, _, stderr = self.run_fim("init", "root/dir-x", "-o", "base.fim")
        self.assertEqual((code, stderr), (3, "fim: root/dir-x: is not a directory\n"))
        self.assertEqual(self.files_here(), ["root"])

    def check_output_inside(self, output, *args, files, patterns=()):
        """The baseline and its signature are excluded, so that a scan does not report them."""
        code, stdout, stderr = self.run_fim("init", "root", "-o", output, *args)
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(self.load(output)["options"]["exclude"], list(patterns))
        self.assertEqual(self.load(output)["options"]["exclude_files"], files)
        shown = ", ".join([*patterns, *(f"{name} (only as a regular file)" for name in files)])
        self.assertIn(f"Exclusions:  {shown}\n", stdout)
        self.assertNotIn(".fim", "".join(entry["path"] for entry in self.load(output)["files"]))
        stdout = self.scan([], 0, baseline=output)
        self.assertIn("\nExcluded by the baseline: 1\n", stdout)
        self.write(output + ".sig", b"signature")
        stdout = self.scan([], 0, baseline=output, errors=[self.not_checked(output)])
        self.assertIn("\nExcluded by the baseline: 2\n", stdout)
        os.remove(self.path(output + ".sig"))

    def test_output_inside_root(self):
        self.make_tree()
        own = ["base.fim", "base.fim.sig"]
        self.check_output_inside("root/base.fim", files=own)
        self.check_output_inside("root/base.fim", "--force", files=own)
        os.remove(self.path("root/base.fim"))
        own = ["dir/base.fim", "dir/base.fim.sig"]
        self.check_output_inside("root/dir/base.fim", "-e", "*.log", files=own, patterns=["*.log"])
        # Only these exact paths are excluded.
        self.write("root/base.fim", b"another file")
        self.write("root/dir/base.fim.txt", b"another file")
        new = ["[NEW]  base.fim", "[NEW]  dir/base.fim.txt"]
        self.scan(new, 1, baseline="root/dir/base.fim")

    def test_output_inside_root_is_found_by_location(self):
        """What counts is where the file really is, not how its path is written."""
        self.make_tree()
        self.link_directory(self.path("root/dir"), "link")
        own = ["dir/base.fim", "dir/base.fim.sig"]
        self.check_output_inside("link/base.fim", files=own)
        os.remove(self.path("root/dir/base.fim"))
        self.check_output_inside("root/empty/../dir/base.fim", files=own)

    def test_only_regular_files_are_excluded_as_output(self):
        """Nobody can hide anything else where the baseline or its signature belongs."""
        self.make_tree()
        self.init()  # a copy elsewhere, so that the one inside can be replaced
        code, _, stderr = self.run_fim("init", "root", "-o", "root/base.fim")
        self.assertEqual((code, stderr), (0, ""))
        os.replace(self.path("root/base.fim"), self.path("base.fim"))
        self.scan([], 0)
        self.mkdir("root/base.fim", "root/base.fim.sig")
        self.write("root/base.fim/payload", b"hidden?")
        self.scan(["[NEW]  base.fim", "[NEW]  base.fim.sig", "[NEW]  base.fim/payload"], 1)

        shutil.rmtree(self.path("root/base.fim"))
        os.rmdir(self.path("root/base.fim.sig"))
        self.mkdir("elsewhere")
        self.link_directory(self.path("elsewhere"), "root/base.fim.sig")
        self.scan(["[NEW]  base.fim.sig"], 1)

    def test_link_to_file_is_not_excluded_as_output(self):
        self.make_tree()
        code, _, _ = self.run_fim("init", "root", "-o", "root/base.fim", "--follow-symlinks")
        self.assertEqual(code, 0)
        os.replace(self.path("root/base.fim"), self.path("base.fim"))
        self.symlink(self.path("root/dir-x"), "root/base.fim")
        self.scan(["[NEW]  base.fim"], 1)

    def test_unreadable_file_is_excluded_as_output(self):
        self.make_tree()
        self.check_output_inside("root/base.fim", files=["base.fim", "base.fim.sig"])
        self.write("root/base.fim.sig", b"signature")
        self.deny_reading("root/base.fim.sig")
        errors = [self.not_checked("root/base.fim")]
        self.scan([], 0, baseline="root/base.fim", errors=errors)

    def test_signature_replaces_directory(self):
        self.make_tree()
        self.mkdir("root/base.fim.sig")
        code, _, stderr = self.run_fim("init", "root", "-o", "root/base.fim")
        self.assertEqual((code, stderr), (0, ""))
        self.scan([], 0, baseline="root/base.fim")
        os.rmdir(self.path("root/base.fim.sig"))
        self.write("root/base.fim.sig", b"signature")
        changed = "[MOD]  base.fim.sig (type: directory -> regular)"
        errors = [self.not_checked("root/base.fim")]
        self.scan([changed], 1, baseline="root/base.fim", errors=errors)

    def test_output_replaces_link(self):
        """The link is gone when init has finished, so it must not be in the baseline."""
        self.make_tree()
        for arguments in ([], ["--follow-symlinks"]):
            with self.subTest(arguments=arguments):
                self.symlink(self.path("root/dir-x"), "root/base.fim")
                arguments = ["-o", "root/base.fim", "--force", *arguments]
                code, _, stderr = self.run_fim("init", "root", *arguments)
                self.assertEqual((code, stderr), (0, ""))
                self.assertNotIn("base.fim", [e["path"] for e in self.load("root/base.fim")["files"]])
                self.scan([], 0, baseline="root/base.fim")
                os.remove(self.path("root/base.fim"))

    def test_output_inside_root_replaces_other_case(self):
        """Where case does not matter, the file keeps its old name, which must be excluded."""
        self.make_tree()
        self.write("root/BASE.fim", b"old")
        ignores_case = os.path.exists(self.path("root/base.fim"))
        code, _, stderr = self.run_fim("init", "root", "-o", "root/base.fim", "--force")
        self.assertEqual((code, stderr), (0, ""))
        baseline = self.load("root/base.fim")
        names = [entry["path"] for entry in baseline["files"]]
        self.assertEqual("BASE.fim" in names, not ignores_case)
        own = "BASE.fim" if ignores_case else "base.fim"
        self.assertEqual(baseline["options"]["exclude_files"], [own, f"{own}.sig"])
        self.assertIn(own, os.listdir(self.path("root")))
        self.scan([], 0, baseline="root/base.fim")

    def test_output_inside_root_with_pattern_characters(self):
        self.make_tree()
        self.mkdir("root/[x]")
        own = ["[x]/b[1].fim", "[x]/b[1].fim.sig"]
        self.check_output_inside("root/[x]/b[1].fim", files=own)
        self.write("root/[x]/b1.fim", b"another file")
        self.scan(["[NEW]  [x]/b1.fim"], 1, baseline="root/[x]/b[1].fim")

    def test_output_next_to_root(self):
        """"root-x" starts like "root", but is not inside it."""
        self.make_tree()
        self.mkdir("root-x")
        code, _, stderr = self.run_fim("init", "root", "-o", "root-x/base.fim")
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(self.load("root-x/base.fim")["options"]["exclude_files"], [])

    @unittest.skipIf(WINDOWS, "a backslash separates names on Windows")
    def test_output_next_to_root_with_backslash(self):
        self.make_tree()
        self.mkdir("root\\x")
        code, _, stderr = self.run_fim("init", "root", "-o", "root\\x/base.fim")
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(self.load("root\\x/base.fim")["options"]["exclude_files"], [])

    @unittest.skipUnless(LINUX, "only Linux filesystems accept names that are not UTF-8")
    def test_output_inside_root_with_invalid_utf8(self):
        self.make_tree()
        code, _, stderr = self.run_fim("init", "root", "-o", "root/b\udcff.fim")
        self.assertIn("must have a path that is valid Unicode\n", stderr)
        self.assertEqual(code, 3)
        self.assertEqual(sorted(os.listdir(self.path("root"))), [".hidden", "dir", "dir-x", "empty"])

    # Untrusted baselines

    def check_bad_baseline(self, name, message):
        for command in (["scan", "-b", name], ["info", name]):
            code, stdout, stderr = self.run_fim(*command)
            self.assertEqual(stderr, f"fim: {name}: {message}\n")
            self.assertEqual((code, stdout), (4, ""))

    def test_bad_baselines(self):
        self.make_tree()
        self.init()
        self.check_bad_baseline("missing.fim", "not found")
        self.check_bad_baseline("root", "is a directory")
        self.write("empty.fim", b"")
        self.check_bad_baseline("empty.fim", "invalid baseline: the file is empty")
        with open(self.path("base.fim"), "rb") as file:
            content = file.read()
        self.write("truncated.fim", content[:-10])
        message = "invalid baseline: not valid JSON, or incomplete"
        self.check_bad_baseline("truncated.fim", message)

        for path in ("../outside", "/etc/passwd", "dir/../dir-x"):
            baseline = self.load()
            baseline["files"][0]["path"] = path
            self.save(baseline)
            self.check_bad_baseline("edited.fim", "invalid baseline: entry 1: invalid path")
        message = 'invalid baseline: "counts" does not match the entries'
        baseline = self.load()
        del baseline["files"][2]
        self.save(baseline)
        self.check_bad_baseline("edited.fim", message)
        baseline = self.load()
        baseline["counts"]["types"]["other"] = 1
        self.save(baseline)
        self.check_bad_baseline("edited.fim", message)

    # Extended attributes

    def test_other_xattr_names(self):
        """Only names that both lists have are compared, so a scan is incomplete."""
        self.make_tree()
        self.init()
        baseline = self.load()
        baseline["options"]["xattr_names"] = sorted([*XATTR_NAMES, "user.note"])
        self.save(baseline)
        here = ", ".join(XATTR_NAMES)
        stdout = self.scan([], 3, baseline="edited.fim")
        self.assertIn(
            f"\nExtended attributes differ: baseline {here + ', ' if here else ''}user.note; "
            f"this scan {here or 'none'}. Only names in both were compared.\n",
            stdout,
        )
        entry = next(entry for entry in baseline["files"] if entry["path"] == "dir-x")
        entry["xattr"] = {"user.note": "AA=="}  # not in both, so not a difference
        self.save(baseline)
        self.scan([], 3, baseline="edited.fim")
        if LINUX:
            entry["xattr"] = {"security.capability": "AA=="}
            self.save(baseline)
            self.scan(["[META] dir-x (security.capability)"], 3, baseline="edited.fim")
            baseline["options"]["xattr_names"] = []
            for entry in baseline["files"]:
                entry.pop("xattr", None)
            self.save(baseline)
            stdout = self.scan([], 3, baseline="edited.fim")
            self.assertIn("\nExtended attributes differ: baseline none; this scan ", stdout)

    def sudo(self, *command):
        self.run_tool("sudo", "-n", *command)

    def require_sudo(self):
        if not LINUX or os.environ.get("FIM_TEST_SUDO") != "1":
            self.skipTest("needs Linux, and FIM_TEST_SUDO=1 to allow the use of sudo")

    def test_capabilities(self):
        self.require_sudo()
        self.make_tree()
        self.write("root/tool", b"program")
        self.sudo("setcap", "cap_net_raw+ep", self.path("root/tool"))
        self.init()
        value = base64.b64encode(os.getxattr(self.path("root/tool"), "security.capability"))
        self.assertEqual(self.load()["options"]["xattr_names"], ["security.capability"])
        self.assertEqual(self.entries()["tool"]["xattr"], {"security.capability": value.decode()})
        self.assertEqual(self.entries()["dir-x"]["xattr"], {})
        self.scan([], 0)
        changed = ["[META] tool (security.capability)"]
        self.sudo("setcap", "cap_net_admin+ep", self.path("root/tool"))
        self.scan(changed, 1)
        self.sudo("setcap", "-r", self.path("root/tool"))
        self.scan(changed, 1)
        self.sudo("setcap", "cap_net_raw+ep", self.path("root/tool"))
        self.scan([], 0)
        self.sudo("setcap", "cap_net_raw+ep", self.path("root/dir-x"))  # had none
        self.scan(["[META] dir-x (security.capability)"], 1)

    def test_filesystem_without_xattrs(self):
        self.require_sudo()
        self.make_tree()
        self.mkdir("root/mount")
        mount = self.path("root/mount")
        self.sudo("mount", "-t", "ramfs", "ramfs", mount)
        self.addCleanup(self.sudo, "umount", mount)
        self.sudo("chown", str(os.getuid()), mount)
        self.write("root/mount/file", b"content")
        with self.assertRaises(OSError) as raised:  # the fixture itself must work
            os.getxattr(self.path("root/mount/file"), "security.capability")
        self.assertEqual(raised.exception.errno, errno.ENOTSUP)
        self.init("--cross-mounts")
        self.assertEqual(self.entries()["mount/file"]["hash"], sha256(b"content"))
        self.assertNotIn("xattr", self.entries()["mount/file"])
        self.scan([], 0)

    # Alternate data streams

    @unittest.skipUnless(WINDOWS, "only Windows has streams")
    def test_streams(self):
        self.make_tree()
        self.write("root/dir-x:removed", b"gone")
        self.write("root/dir-x:same", b"same")
        self.write("root/dir:changed", b"12")
        self.write("root/empty:vide", b"")
        self.init()
        entries = self.entries()

        def stream(name, data):
            return {"name": name, "size": len(data), "hash": sha256(data)}

        self.assertEqual(
            entries["dir-x"]["streams"], [stream("removed", b"gone"), stream("same", b"same")]
        )
        self.assertEqual(entries["dir"]["streams"], [stream("changed", b"12")])
        self.assertEqual(entries["empty"]["streams"], [stream("vide", b"")])
        self.assertEqual(entries["dir/file"]["streams"], [])
        self.scan([], 0)

        os.remove(self.path("root/dir-x:removed"))
        self.rewrite_file("root/dir:changed", b"21")
        self.write("root/dir/file:payload.exe", b"MZ" * 50)
        self.write("root/empty:new", b"new")
        results = [
            "[MOD]  dir (stream changed: changed, 2 -> 2 bytes)",
            "[MOD]  dir-x (stream removed: removed, 4 bytes)",
            "[MOD]  dir/file (stream added: payload.exe, 100 bytes)",
            "[MOD]  empty (stream added: new, 3 bytes)",
        ]
        self.scan(results, 1)
        _, stdout, _ = self.run_fim("scan", "-b", "base.fim", "-f", "json")
        self.assertEqual(
            [entry for entry in json.loads(stdout)["entries"] if entry["path"] == "dir/file"],
            [
                {
                    "result": "modified",
                    "path": "dir/file",
                    "fields": ["streams"],
                    "streams": [{"name": "payload.exe", "change": "added", "new_size": 100}],
                }
            ],
        )
        with open(self.path("root/dir/file"), "r+b") as file:  # "wb" would remove the streams
            file.write(b"other")
        results[2] = "[MOD]  dir/file (content; stream added: payload.exe, 100 bytes)"
        self.scan(results, 1)

    @unittest.skipUnless(WINDOWS, "only Windows has streams")
    def test_stream_names(self):
        self.make_tree()
        for name in ("a;b", "caf\u00e9", "=x", "\ud800"):
            self.write(f"root/dir-x:{name}", b"x")
        self.init()
        streams = self.entries()["dir-x"]["streams"]
        self.assertEqual([s.get("name") for s in streams], ["=x", "a;b", "caf\u00e9", None])
        self.assertEqual(base64.b64decode(streams[3]["name_b64"]), b"\x00\xd8")
        self.scan([], 0)

    @unittest.skipUnless(WINDOWS, "only Windows has streams")
    def test_stream_open_for_writing(self):
        """The times can lag behind, as for the main content."""
        self.make_tree()
        self.write("root/dir-x:busy", b"busy")
        self.init()
        with open(self.path("root/dir-x:busy"), "r+b"):
            self.scan(["[CHG]  dir-x (in use, may have changed)"], 3)
        self.scan([], 0)

    @unittest.skipUnless(WINDOWS, "only Windows has streams")
    def test_locked_stream(self):
        self.make_tree()
        self.write("root/dir-x:locked", b"locked")
        self.init()
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        generic_read, open_existing = 0x80000000, 3
        name = self.path("root/dir-x:locked")
        handle = kernel32.CreateFileW(name, generic_read, 0, None, open_existing, 0, None)
        self.assertNotIn(handle, (None, ctypes.c_void_p(-1).value), ctypes.get_last_error())
        try:
            code, stdout, _ = self.run_fim("scan", "-b", "base.fim")
        finally:
            kernel32.CloseHandle(handle)
        self.assertRegex(stdout, r"(?m)^\[(ERR|CHG)\]  dir-x \(.*in use")
        self.assertEqual(code, 3)
        self.scan([], 0)

    @unittest.skipUnless(WINDOWS, "only Windows compresses files like this")
    def test_system_compressed_file(self):
        """Windows keeps the compressed content in a stream of its own, and hides it."""
        self.mkdir("root")
        data = b"compress me " * 20000
        self.write("root/file.exe", data)
        result = subprocess.run(
            ["compact", "/c", "/exe:xpress4k", self.path("root/file.exe")], capture_output=True
        )
        if result.returncode != 0:
            self.skipTest("this system cannot compress files like this")
        self.init()
        entry = self.entries()["file.exe"]
        self.assertEqual((entry["status"], entry.get("hash")), ("ok", sha256(data)))
        self.scan([], 0)

    @unittest.skipUnless(WINDOWS, "only Windows has streams")
    def test_baseline_without_streams(self):
        """As made by a version before 0.5. What is not compared must not look like a success."""
        self.make_tree()
        self.init()
        baseline = self.load()
        for entry in baseline["files"]:
            del entry["streams"]
        self.save(baseline)
        stdout = self.scan([], 3, baseline="edited.fim")
        self.assertIn("\nStreams not compared: 5 entries (only one side has recorded them)\n", stdout)

    def test_unknown_field(self):
        self.make_tree()
        self.init()
        baseline = self.load()
        baseline["files"][2]["acl"] = {}
        self.save(baseline)
        self.check_bad_baseline("edited.fim", "invalid baseline: entry 3: unknown field")

    def test_baseline_is_link(self):
        self.make_tree()
        self.init()
        self.symlink("base.fim", "link.fim")
        self.check_bad_baseline("link.fim", "is not a regular file")

    # Targets

    def test_other_target(self):
        self.make_tree()
        self.init()
        shutil.copytree(self.path("root"), self.path("copy"))  # keeps times
        self.rewrite_file("copy/dir-x", b"y")
        warning = "warning: the baseline was made for another directory: " + self.path("root")
        stdout = self.scan(
            ["[MOD]  dir-x"], 1, "--target", "copy", errors=[warning.replace("\\", "\\\\")]
        )
        self.assertIn("Target:      " + self.path("copy").replace("\\", "\\\\"), stdout)
        self.scan([], 0, "--target", "root")  # the same directory: no warning

    def test_baseline_of_other_platform(self):
        self.make_tree()
        self.init()
        baseline = self.load()
        if WINDOWS:
            baseline.update(platform="linux", root="/srv")
            extra = {"mode": "0644", "uid": 0, "gid": 0}
            remove = ("owner_sid", "win_attrs", "streams")
        else:
            baseline.update(platform="windows", root="C:\\srv")
            extra = {"owner_sid": "S-1-5-18", "win_attrs": ["hidden"]}
            remove = ("mode", "uid", "gid", "xattr")
            baseline["options"]["xattr_names"] = []
        for entry in baseline["files"]:
            for name in remove:
                entry.pop(name, None)
            entry.update(extra)
        self.save(baseline)
        code, stdout, stderr = self.run_fim("scan", "-b", "edited.fim")
        message = "the baseline was made on another platform (use --target)"
        self.assertEqual(stderr, f"fim: edited.fim: {message}\n")
        self.assertEqual((code, stdout), (2, ""))
        code, stdout, stderr = self.run_fim("scan", "-b", "edited.fim", "--target", "root")
        self.assertIn("only fields that both have are compared\n", stderr)
        self.assertNotIn("\n[", stdout)
        # Only Linux collects attributes, and only Windows streams.
        self.assertEqual(code, 0 if MACOS else 3, stdout)

    @unittest.skipUnless(WINDOWS, "only Windows opens network paths like files")
    def test_network_root_needs_target(self):
        self.make_tree()
        self.init()
        baseline = self.load()
        baseline["root"] = "\\\\server.invalid\\share"
        self.save(baseline)
        code, stdout, stderr = self.run_fim("scan", "-b", "edited.fim")
        message = "the recorded root is on a network or a device (use --target)"
        self.assertEqual(stderr, f"fim: edited.fim: {message}\n")
        self.assertEqual((code, stdout), (2, ""))

    # Names

    def check_baseline_name(self, name, shown_name, encoded=None):
        self.mkdir("root")
        self.write(os.path.join("root", name), b"content")
        self.init()
        entry = self.load()["files"][0]
        if encoded is None:
            self.assertEqual(entry["path"], name)
        else:
            self.assertNotIn("path", entry)
            self.assertEqual((entry["path_b64"], entry["path_display"]), encoded)
        self.scan([], 0)
        self.rewrite_file(os.path.join("root", name), b"changed")
        self.scan([f"[MOD]  {shown_name}"], 1)

    def test_baseline_name_with_unicode(self):
        self.check_baseline_name("na\u00efve \U0001f600", "na\u00efve \U0001f600")

    @unittest.skipIf(WINDOWS, "Windows does not allow newlines in names")
    def test_baseline_name_with_newline(self):
        self.check_baseline_name("a\n[OK] b", "a\\x0A[OK] b")

    @unittest.skipUnless(LINUX, "only Linux filesystems accept names that are not UTF-8")
    def test_baseline_name_with_invalid_utf8(self):
        encoded = ("cmVwb3J0/w==", "report\ufffd")
        self.check_baseline_name("report\udcff", "report\\xFF", encoded)

    @unittest.skipUnless(WINDOWS, "unpaired surrogates exist only in Windows names")
    def test_baseline_name_with_unpaired_surrogate(self):
        self.check_baseline_name("a\ud800", "a\\xED\\xA0\\x80", ("YQAA2A==", "a\ufffd"))

    # info

    def test_info(self):
        self.make_tree()
        self.init("-e", "*.log", "--max-depth", "5", "--follow-symlinks")
        baseline = self.load()
        shown = {key: str(value).replace("\\", "\\\\") for key, value in baseline.items()}
        self.check_ok(
            ["info", "base.fim"],
            "Baseline:    base.fim\n"
            f"ID:          {shown['id']}\n"
            f"Created:     {shown['created']}\n"
            "Signature:   none\n"
            f"FIM version: {shown['fim_version']}\n"
            f"Host:        {shown['host']}\n"
            f"Platform:    {PLATFORM}\n"
            f"Root:        {shown['root']}\n"
            "Algorithm:   SHA-256\n"
            "Exclusions:  *.log\n"
            "Options:     follow-symlinks, max-depth 5\n"
            "Complete:    yes\n"
            "Entries:     5 (regular 3, directory 2)\n" + NO_DIGEST.format(0, 0, 0, 0),
        )
