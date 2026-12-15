# SPDX-License-Identifier: Apache-2.0
"""Tests of renames, JSON output, reports, verify, diff and export. CliTest in test_cli.py inherits
them, with its helpers and those of baseline_cases.py."""

import base64
import csv
import json
import os
import re
import shutil
import stat
import subprocess
import unittest

if os.name != "nt":
    import pty

from baseline_cases import LINUX, MACOS, NO_DIGEST, PLATFORM, WINDOWS, XATTR_NAMES, sha256

LABELS = {
    "ok": "[OK]",
    "modified": "[MOD]",
    "metadata": "[META]",
    "renamed": "[REN?]",
    "new": "[NEW]",
    "deleted": "[DEL]",
    "changing": "[CHG]",
    "error": "[ERR]",
    "skipped": "[SKIP]",
}
COUNT_NAMES = {
    "ok": "unchanged",
    "new": "created",
    "error": "errors",
}


class ReportCases:
    def rename(self, old, new):
        os.rename(self.path(old), self.path(new))

    def run_json(self, *args, code=0, errors=""):
        """Runs fim with "--format json" and returns the document. code is None if it is 0 and the
        document does not have it."""
        actual, stdout, stderr = self.run_fim(*args, "--format", "json")
        self.assertEqual(stderr, errors)
        self.assertEqual(actual, code or 0, stdout)
        document = json.loads(stdout)
        self.assertEqual(document["version"], 1)
        self.assertEqual(document.get("exit_code"), code)
        return document

    def check_report(self, document):
        """Checks what must be true of every report."""
        self.assertEqual(document["format"], "fim-report")
        entries = document["entries"]
        for result in LABELS:
            count = document["counts"][COUNT_NAMES.get(result, result)]
            found = sum(entry["result"] == result for entry in entries)
            if result != "ok" or document["includes_unchanged"]:
                self.assertEqual(found, count, result)
            else:
                self.assertEqual(found, 0)
        conditions = document["conditions"]
        expected = 3 if conditions["incomplete"] else int(conditions["differences"])
        self.assertEqual(document["exit_code"], expected)

    # Renames

    def test_rename(self):
        self.make_tree()
        self.init()
        self.rename("root/dir/file", "root/a new name")
        stdout = self.scan(["[REN?] dir/file -> a new name"], 1)
        self.assertIn(" Renamed 1 \N{MIDDLE DOT} Created 0 \N{MIDDLE DOT} Deleted 0 ", stdout)
        document = self.run_json("scan", "-b", "base.fim", code=1)
        self.check_report(document)
        (entry,) = [entry for entry in document["entries"] if entry["result"] != "ok"]
        self.assertEqual(
            entry,
            {
                "result": "renamed",
                "old_path": "dir/file",
                "new_path": "a new name",
                "inferred": True,
            },
        )

    def test_rename_with_other_permissions(self):
        self.make_tree()
        self.init()
        self.rename("root/dir-x", "root/y")
        os.chmod(self.path("root/y"), 0o444)
        self.addCleanup(os.chmod, self.path("root/y"), 0o600)
        self.scan([f"[REN?] dir-x -> y ({'win_attrs' if WINDOWS else 'mode'})"], 1)

    def test_rename_not_inferred(self):
        """Empty files, two candidates, and two names of one file."""
        self.make_tree()
        for name in ("empty1", "empty2"):
            self.write(f"root/{name}", b"")
        self.write("root/twin1", b"twin")
        self.write("root/twin2", b"twin")
        self.write("root/single", b"single")
        self.init()
        self.rename("root/empty1", "root/new-empty1")
        self.rename("root/empty2", "root/new-empty2")
        self.rename("root/twin1", "root/new-twin1")
        self.rename("root/twin2", "root/new-twin2")
        self.rename("root/single", "root/new-single1")
        os.link(self.path("root/new-single1"), self.path("root/new-single2"))
        deleted = ["empty1", "empty2", "single", "twin1", "twin2"]
        created = ["empty1", "empty2", "single1", "single2", "twin1", "twin2"]
        lines = [f"[DEL]  {name}" for name in deleted] + [f"[NEW]  new-{name}" for name in created]
        self.scan(sorted(lines, key=lambda line: line.split()[1]), 1)

    def test_rename_and_error(self):
        self.make_tree()
        self.write("root/denied", b"denied")
        self.init()
        self.rename("root/dir-x", "root/y")
        self.deny_reading("root/denied")
        self.scan(["[ERR]  denied (permission denied)", "[REN?] dir-x -> y"], 3)

    def test_new_file_that_cannot_be_hashed(self):
        """It is certainly new, so the scan is complete."""
        self.make_tree()
        self.init()
        self.write("root/log", b"y")  # as long as dir-x, so it could have been renamed
        if WINDOWS:
            with open(self.path("root/log"), "r+b"):
                self.scan(["[NEW]  log"], 1)
        else:
            self.scan(["[NEW]  log"], 1)  # unit.compare has the case that it changes

    def edit_platform(self):
        """Pretends that base.fim is from another platform; returns the arguments for a scan."""
        if MACOS:
            return "base.fim", [], []
        baseline = self.load()
        for entry in baseline["files"]:
            for name in ("owner_sid", "win_attrs", "streams"):
                entry.pop(name, None)
            if WINDOWS:
                entry.update({"mode": "0644", "uid": 0, "gid": 0})
        baseline.update(platform="macos", root="/srv")
        baseline["options"]["xattr_names"] = XATTR_NAMES
        self.save(baseline)
        warnings = [
            "warning: the baseline was made on another platform; only fields that both have are "
            "compared",
            "warning: the baseline was made for another directory: /srv",
        ]
        return "edited.fim", ["--target", "root"], warnings

    def check_similar(self, old, new, difference, text):
        self.mkdir("root")
        self.write(f"root/{old}", b"content")
        self.init()
        os.remove(self.path(f"root/{old}"))
        self.write(f"root/{new}", b"content")
        results = sorted([f"[DEL]  {old}", f"[NEW]  {new}"], key=lambda line: line[7:].encode())
        if not MACOS:
            self.scan(results, 1)  # on the same platform only these lines, but also no rename
        baseline, args, warnings = self.edit_platform()
        warning = f"warning: deleted {old} and new {new} differ only in {text}"
        self.scan(results, 1, *args, baseline=baseline, errors=[*warnings, warning])
        errors = "".join(f"fim: {line}\n" for line in [*warnings, warning])
        document = self.run_json("scan", "-b", baseline, *args, code=1, errors=errors)
        self.check_report(document)
        self.assertEqual(
            document["warnings"][-1],
            {
                "kind": "similar_names",
                "old_path": old,
                "new_path": new,
                "difference": difference,
            },
        )

    def test_similar_names_case(self):
        self.check_similar("README", "readme", "case", "letter case")

    def test_similar_names_normalization(self):
        self.check_similar(
            "caf\u00e9", "cafe\u0301", "normalization", "Unicode normalisation"
        )

    # JSON output and reports of scans

    def make_differences(self):
        """One entry for most results. Returns the exit code of a scan."""
        self.make_tree()
        for name in ("deleted", "denied", "modified", "old name", "replaced", "touched"):
            self.write(f"root/{name}", name.encode())
        self.init()
        os.remove(self.path("root/deleted"))
        self.deny_reading("root/denied")
        self.rewrite_file("root/modified", b"other")
        self.write("root/new", b"brand new")
        self.rename("root/old name", "root/renamed")
        os.remove(self.path("root/replaced"))
        self.mkdir("root/replaced")
        self.write("root/skipped.tmp", b"skipped")
        os.utime(self.path("root/touched"), ns=(10**18, 10**18))
        return 3

    EXPECTED = [
        {"result": "deleted", "path": "deleted"},
        {"result": "error", "path": "denied", "error": "EACCES"},
        {"result": "modified", "path": "modified", "fields": ["content"]},
        {"result": "new", "path": "new"},
        {"result": "renamed", "old_path": "old name", "new_path": "renamed", "inferred": True},
        {"result": "modified", "path": "replaced", "old_type": "regular", "new_type": "directory"},
        {"result": "skipped", "path": "skipped.tmp", "reason": "excluded_by_scan"},
        {"result": "metadata", "path": "touched", "fields": ["mtime"]},
    ]

    def test_scan_json(self):
        code = self.make_differences()
        document = self.run_json("scan", "-b", "base.fim", "-e", "*.tmp", code=code)
        self.check_report(document)
        baseline = self.load()
        _, version, _ = self.run_fim("--version")
        self.assertEqual("fim " + document["fim_version"] + "\n", version)
        self.assertEqual(document["command"], "scan")
        self.assertEqual(document["platform"], PLATFORM)
        self.assertEqual(document["host"], baseline["host"])
        self.assertEqual(document["target"], self.path("root"))
        self.assertLessEqual(baseline["created"], document["started"])
        self.assertLessEqual(document["started"], document["finished"])
        source = {name: baseline[name] for name in ("id", "created", "platform", "root")}
        source.update(
            file="base.fim",
            signature="none",
            algorithm="sha256",
            options=baseline["options"],
            no_digest={"error": 0, "cloud_placeholder": 0, "pseudo_filesystem": 0},
        )
        self.assertEqual(document["baseline"], source)
        self.assertNotIn("new_baseline", document)
        self.assertEqual(document["scan_exclude"], [{"pattern": "*.tmp", "hits": 1}])
        self.assertIs(document["scan_exclude_icase"], False)
        self.assertEqual(document["scan_xattr_names"], XATTR_NAMES)
        self.assertEqual(document["warnings"], [])
        self.assertIs(document["includes_unchanged"], True)
        self.assertEqual(
            document["conditions"],
            {
                "differences": True,
                "incomplete": True,
                "options_differ": [],
                "entries_with_streams": 0,
            },
        )
        differences = [entry for entry in document["entries"] if entry["result"] != "ok"]
        self.assertEqual(differences, self.EXPECTED)
        unchanged = [entry["path"] for entry in document["entries"] if entry["result"] == "ok"]
        self.assertEqual(unchanged, [".hidden", "dir", "dir-x", "dir/file", "empty"])

    def test_scan_json_unchanged(self):
        self.make_tree()
        self.init()
        document = self.run_json("scan", "-b", "base.fim")
        self.check_report(document)
        self.assertEqual({entry["result"] for entry in document["entries"]}, {"ok"})

    def check_private(self, name):
        """Checks that only the owner can read a file."""
        if not WINDOWS:
            self.assertEqual(stat.S_IMODE(os.stat(self.path(name)).st_mode), 0o600)
            return
        output = subprocess.check_output(["icacls", self.path(name)], timeout=60).decode("oem")
        entries = re.findall(r"^.*:\([^\r\n]*\)", output, re.MULTILINE)
        self.assertEqual(len(entries), 1, output)
        self.assertIn(os.environ["USERNAME"].lower(), entries[0].lower())
        self.assertNotIn("(I)", entries[0])  # inherited

    def test_report(self):
        code = self.make_differences()
        args = ["scan", "-b", "base.fim", "-e", "*.tmp"]
        actual, stdout, stderr = self.run_fim(*args, "--report", "report.json")
        self.assertEqual((actual, stderr), (code, ""))
        self.assertIn("\n[REN?] old name -> renamed\n", stdout)  # standard output is still text
        report = self.load("report.json")
        self.check_report(report)
        self.assertEqual(report["entries"], self.EXPECTED)
        self.assertIs(report["includes_unchanged"], False)
        self.check_private("report.json")
        self.assertEqual(self.files_here(), ["base.fim", "report.json", "root"])

        # The same scan on standard output, which also has the unchanged entries.
        document = self.run_json(*args, "--report", "second.json", code=code)
        self.assertEqual(self.load("second.json")["entries"], self.EXPECTED)
        for name in ("started", "finished", "entries", "includes_unchanged"):
            del document[name], report[name]
        self.assertEqual(document, report)

    def test_report_existing_file(self):
        self.make_tree()
        self.init()
        self.write("report.json", b"precious")
        args = ["scan", "-b", "base.fim", "--report", "report.json"]
        code, stdout, stderr = self.run_fim(*args)
        message = "already exists (use --force to replace it)"
        self.assertEqual((code, stdout, stderr), (2, "", f"fim: report.json: {message}\n"))
        with open(self.path("report.json"), "rb") as file:
            self.assertEqual(file.read(), b"precious")
        code, _, stderr = self.run_fim(*args, "--force")
        self.assertEqual((code, stderr), (0, ""))
        self.check_report(self.load("report.json"))
        self.check_private("report.json")

    def test_report_never_replaces_the_baseline(self):
        self.make_tree()
        self.init()
        with open(self.path("base.fim"), "rb") as file:
            before = file.read()
        other = os.path.join("root", "..", "base.fim")
        for name in ("base.fim", other):
            with self.subTest(name=name):
                code, stdout, stderr = self.run_fim(
                    "scan", "-b", "base.fim", "--report", name, "--force"
                )
                message = "the report would replace a file that is being read"
                shown = name.replace("\\", "\\\\")
                self.assertEqual((code, stdout, stderr), (2, "", f"fim: {shown}: {message}\n"))
        with open(self.path("base.fim"), "rb") as file:
            self.assertEqual(file.read(), before)

    def test_report_in_missing_directory(self):
        self.make_tree()
        self.init()
        code, stdout, stderr = self.run_fim(
            "scan", "-b", "base.fim", "--report", "missing/report.json"
        )
        self.assertEqual((code, stdout), (3, ""))
        self.assertEqual(stderr, "fim: missing/report.json: not found\n")

    def test_no_json_without_result(self):
        self.make_tree()
        self.write("bad.fim", b"{")
        code, stdout, stderr = self.run_fim("scan", "-b", "bad.fim", "-f", "json")
        self.assertEqual((code, stdout), (4, ""))
        self.assertIn("invalid baseline", stderr)

    def check_name_in_json(self, name, encoded, display):
        self.mkdir("root")
        self.write(os.path.join("root", "plain"), b"content")
        self.init()
        self.rename("root/plain", os.path.join("root", name))
        document = self.run_json("scan", "-b", "base.fim", code=1)
        self.assertEqual(
            document["entries"],
            [
                {
                    "result": "renamed",
                    "old_path": "plain",
                    "new_path_b64": base64.b64encode(encoded).decode("ascii"),
                    "new_path_display": display,
                    "inferred": True,
                }
            ],
        )

    @unittest.skipUnless(LINUX, "only Linux filesystems accept names that are not UTF-8")
    def test_json_name_with_invalid_utf8(self):
        self.check_name_in_json("report\udcff", b"report\xff", "report\ufffd")

    @unittest.skipUnless(WINDOWS, "unpaired surrogates exist only in Windows names")
    def test_json_name_with_unpaired_surrogate(self):
        self.check_name_in_json("a\ud800", b"a\xed\xa0\x80", "a" + 3 * "\ufffd")  # one for each byte

    def check_same_display(self, report, encoded, display):
        """Both names are in the report, and every form of it tells them apart."""
        entries = self.load(report)["entries"]
        self.assertEqual([entry["path_display"] for entry in entries], [display, display])
        self.assertEqual([base64.b64decode(entry["path_b64"]) for entry in entries], encoded)
        rows = self.export_csv(report)
        self.assertEqual([self.unescape(row["path"]) for row in rows], encoded)
        text = self.export_bytes(report).decode("utf-8")
        self.assertNotIn("\ufffd", text)
        lines = [line for line in text.splitlines() if line.startswith("[NEW]")]
        self.assertEqual([self.unescape(line[7:]) for line in lines], encoded)

    def check_two_names(self, names, encoded, display):
        self.mkdir("root")
        self.init()
        for name in names:
            self.write(os.path.join("root", name), b"")
        args = ["scan", "-b", "base.fim"]
        document = self.run_json(*args, "--report", "report.json", code=1)
        self.assertEqual(document["entries"], self.load("report.json")["entries"])
        self.check_same_display("report.json", encoded, display)

    @unittest.skipUnless(LINUX, "only Linux filesystems accept names that are not UTF-8")
    def test_same_display_with_invalid_utf8(self):
        self.check_two_names(
            ["report\udcfe", "report\udcff"], [b"report\xfe", b"report\xff"], "report\ufffd"
        )

    @unittest.skipUnless(WINDOWS, "unpaired surrogates exist only in Windows names")
    def test_same_display_with_unpaired_surrogate(self):
        self.check_two_names(
            ["a\ud800", "a\ud801"], [b"a\xed\xa0\x80", b"a\xed\xa0\x81"], "a" + 3 * "\ufffd"
        )

    def test_same_display_in_edited_report(self):
        """Also where the filesystem does not allow such names."""
        self.mkdir("root")
        self.init()
        for name in ("a", "b"):
            self.write(os.path.join("root", name), b"")
        self.run_json("scan", "-b", "base.fim", "--report", "report.json", code=1)
        report = self.load("report.json")
        encoded = [b"report\xfe", b"report\xff"]

        def save(names, display):
            report["entries"] = [
                {
                    "result": "new",
                    "path_b64": base64.b64encode(name).decode("ascii"),
                    "path_display": display,
                }
                for name in names
            ]
            self.save(report)

        save(encoded, "report\ufffd")
        self.check_same_display("edited.fim", encoded, "report\ufffd")
        for names, display in (
            (encoded, "rep0rt\ufffd"),  # looks like another file
            (encoded[:1] * 2, "report\ufffd"),  # the same file twice
            ([b"report", b"report\xff"], "report"),  # valid Unicode must be text
        ):
            with self.subTest(names=names, display=display):
                save(names, display)
                code, stdout, stderr = self.run_fim("export", "edited.fim")
                self.assertEqual((code, stdout), (4, ""))
                self.assertIn("invalid report", stderr)

    # verify

    def verify(self, results, code, *args, checksums=None, errors=""):
        """Runs "fim verify"; results has the lines before the summary."""
        if checksums is not None:
            self.rewrite_file("SUMS", checksums.encode("utf-8", "surrogateescape"))
            args = ("--checksum-file", "SUMS", *args)
        actual, stdout, stderr = self.run_fim("verify", *args)
        self.assertEqual(stderr, errors)
        lines = stdout.splitlines()
        self.assertEqual(lines[: len(results)], list(results), stdout)
        self.assertEqual(actual, code)
        self.assertRegex(lines[-1], rf"\AResult: .* \(exit {code}\)\Z")
        self.assertLessEqual(len(lines) - len(results), 4)
        return stdout

    def test_verify_hash(self):
        self.write("file", b"content")
        digest = sha256(b"content")
        stdout = self.verify(["file: Verified"], 0, "file", "--hash", digest)
        self.assertEqual(stdout, "file: Verified\nResult: ALL VERIFIED (exit 0)\n")
        self.verify(["file: Verified"], 0, "file", "--hash", "sha256:" + digest[7:].upper())
        self.write("other", b"CONTENT")
        self.verify(
            [
                "other: Hash mismatch",
                f"  Expected: {digest}",
                f"  Actual:   {sha256(b'CONTENT')}",
            ],
            1,
            "other",
            "--hash",
            digest,
        )
        self.verify(["missing: File missing"], 3, "missing", "--hash", digest)
        self.mkdir("dir")
        self.verify(["dir: File inaccessible (is a directory)"], 3, "dir", "--hash", digest)
        self.write("denied", b"content")
        self.deny_reading("denied")
        line = "denied: File inaccessible (permission denied)"
        self.verify([line], 3, "denied", "--hash", digest)

    def test_verify_usage(self):
        self.write("file", b"content")
        digest = sha256(b"content")
        cases = {
            "give either --hash or --checksum-file": ["file"],
            "invalid digest (must be like sha256:<hex>): " + digest[7:]: [
                "file", "--hash", digest[7:],
            ],
            "the digest is for another algorithm: " + digest: [
                "file", "--hash", digest, "-a", "sha512",
            ],
            "no file given": ["--hash", digest],
            "unexpected argument: file": ["--checksum-file", "SUMS", "file"],
            "--ignore-missing needs --checksum-file": ["file", "--hash", digest, "--ignore-missing"],
        }
        for message, args in cases.items():
            with self.subTest(args=args):
                code, stdout, stderr = self.run_fim("verify", *args)
                self.assertEqual(stderr, f"fim: {message}\nRun 'fim --help' for usage.\n")
                self.assertEqual((code, stdout), (2, ""))

    def test_verify_checksum_file(self):
        self.mkdir("dir")
        self.write("dir/one file", b"one")
        self.write("two", b"two")
        self.write("three", b"three")
        one, two, three = (sha256(name)[7:] for name in (b"one", b"two", b"three"))
        stdout = self.verify(
            ["dir/one file: Verified", "two: Verified", "three: Verified"],
            0,
            checksums=f"# comment\r\n\r\n{one}  dir/one file\r\n{two.upper()} *two\r\n"
            f"SHA256 (three) = {three}\r\n",
        )
        dot = " \N{MIDDLE DOT} "
        counts = ["Verified 3", "Mismatch 0", "Missing 0", "Inaccessible 0", "Invalid 0"]
        self.assertTrue(
            stdout.endswith(f"\n\n{dot.join(counts)}\nResult: ALL VERIFIED (exit 0)\n"), stdout
        )

    def test_verify_precedence(self):
        """Every line is checked, and the most serious result decides."""
        self.write("good", b"good")
        self.write("bad", b"bad")
        good = f"{sha256(b'good')[7:]}  good\n"
        bad = f"{sha256(b'good')[7:]}  bad\n"
        missing = f"{sha256(b'good')[7:]}  missing\n"
        mismatch = [
            "bad: Hash mismatch",
            f"  Expected: {sha256(b'good')}",
            f"  Actual:   {sha256(b'bad')}",
        ]
        self.verify([*mismatch, "good: Verified"], 1, checksums=bad + good)
        lines = ["missing: File missing", *mismatch]
        stdout = self.verify(lines, 3, checksums=missing + bad)
        self.assertIn("Result: INCOMPLETE, MISMATCH FOUND (exit 3)", stdout)
        self.verify(
            ["SUMS: Invalid expected checksum (line 1, malformed)", *lines, "good: Verified"],
            4,
            checksums="junk\n" + missing + bad + good,
        )
        self.verify(
            ["good: Invalid expected checksum (line 1)"], 4, checksums="SHA256 (good) = abcd\n"
        )

    def test_verify_ignore_missing(self):
        self.write("good", b"good")
        digest = sha256(b"good")[7:]
        both = f"{digest}  missing\n{digest}  good\n"
        stdout = self.verify(["good: Verified"], 0, "--ignore-missing", checksums=both)
        self.assertIn("\nIgnored, because they are missing: 1\n", stdout)
        self.verify(
            [],
            3,
            "--ignore-missing",
            checksums=f"{digest}  missing\n",
            errors="fim: SUMS: no file was verified\n",
        )

    def test_verify_algorithms(self):
        self.write("file", b"content")
        for algorithm in ("sha256", "sha512", "sha3-256"):
            _, stdout, _ = self.run_fim("hash", "-a", algorithm, "file")
            digest = stdout.rstrip("\n").rpartition(":")[2]
            with self.subTest(algorithm=algorithm):
                line = f"{digest}  file\n"
                self.verify(["file: Verified"], 0, "-a", algorithm, checksums=line)
                tagged = f"{algorithm.upper()} (file) = {digest}\n"
                self.verify(["file: Verified"], 0, checksums=tagged)
                if algorithm == "sha512":
                    self.verify(["file: Verified"], 0, checksums=line)
        self.verify(
            ["file: Invalid expected checksum (line 1)"], 4, "-a", "sha256", checksums=tagged
        )

    def test_verify_bad_checksum_files(self):
        self.write("empty", b"# only a comment\n")
        self.mkdir("dir")
        cases = {
            "missing": "not found",
            "empty": "contains no checksums",
            "dir": "is a directory",
        }
        for name, message in cases.items():
            with self.subTest(name=name):
                code, stdout, stderr = self.run_fim("verify", "--checksum-file", name)
                self.assertEqual((code, stdout, stderr), (4, "", f"fim: {name}: {message}\n"))

    def test_input_size_limit(self):
        """A baseline, checksum file or report larger than 1 GiB is refused before it is read."""
        path = self.path("big")
        with open(path, "xb"):
            pass
        if WINDOWS:  # so that the file takes no space; it works without, only slower
            subprocess.run(["fsutil", "sparse", "setflag", path], capture_output=True, check=False)
        with open(path, "r+b") as file:
            file.truncate((1 << 30) + 1)
        message = "fim: big: larger than 1 GiB, the most that FIM reads\n"
        for args in (
            ["info", "big"],
            ["scan", "-b", "big"],
            ["diff", "big", "big"],
            ["export", "big"],
            ["verify", "--checksum-file", "big"],
            ["sign", "big", "--key", "missing.key"],
        ):
            with self.subTest(args=args):
                code, stdout, stderr = self.run_fim(*args)
                self.assertEqual((code, stdout, stderr), (4, "", message))

    def test_verify_paths(self):
        """Names are relative to the current directory, and can lead anywhere on this computer."""
        self.mkdir("sub")
        self.write("file", b"content")
        digest = sha256(b"content")[7:]
        absolute = self.path("file")
        names = ["file", "sub/../file", absolute]
        text = "".join(f"{digest}  {name}\n" for name in names)
        self.write("sub/SUMS", text.encode())
        shown = [f"{name}: Verified".replace("\\", "\\\\") for name in names]
        self.verify(shown, 0, "--checksum-file", "sub/SUMS")

    @unittest.skipUnless(WINDOWS, "only Windows opens network paths like files")
    def test_verify_network_path(self):
        digest = sha256(b"content")[7:]
        for name in ("\\\\server.invalid\\share\\x", "//server.invalid/share/x", "\\\\.\\NUL"):
            with self.subTest(name=name):
                shown = name.replace("\\", "\\\\")
                line = f"{shown}: Invalid expected checksum (line 1, network or device path)"
                self.verify([line], 4, checksums=f"{digest}  {name}\n")

    @unittest.skipUnless(WINDOWS, "only Windows opens a device for a name such as CON")
    def test_verify_device_names(self):
        """Reading CON or CONIN$ would wait for the keyboard, so these never get opened."""
        self.mkdir("dir")
        digest = sha256(b"content")[7:]
        names = ["CON", "nul.txt", "Aux..", "com1 .log", "CONIN$", "conout$", "lpt¹",
                 "dir\\PRN", "dir/lpt9.txt", "C:con"]
        lines = [
            f"{name.replace(chr(92), chr(92) * 2)}: Invalid expected checksum "
            f"(line {number}, network or device path)"
            for number, name in enumerate(names, 1)
        ]
        self.verify(lines, 4, checksums="".join(f"{digest}  {name}\n" for name in names))

    def test_verify_link(self):
        self.write("file", b"content")
        self.symlink("file", "link")
        line = f"{sha256(b'content')[7:]}  link\n"
        reason = "is a symbolic link (use --follow-symlinks to follow it)"
        self.verify([f"link: File inaccessible ({reason})"], 3, checksums=line)
        self.verify(["link: Verified"], 0, "--follow-symlinks", checksums=line)

    @unittest.skipUnless(LINUX, "needs sha256sum")
    def test_verify_output_of_sha256sum(self):
        names = ["plain", "two words", "new\nline", "back\\slash", "b) = (c", "report\udcff"]
        for name in names:
            self.write(name, name.encode("utf-8", "surrogateescape"))
        shown = ["plain", "two words", "new\\x0Aline", "back\\\\slash", "b) = (c", "report\\xFF"]
        for options in ([], ["--binary"], ["--tag"]):
            with self.subTest(options=options):
                output = subprocess.check_output(
                    ["sha256sum", *options, "--", *names], cwd=self.dir, timeout=60
                )
                self.verify(
                    [f"{name}: Verified" for name in shown],
                    0,
                    checksums=output.decode("utf-8", "surrogateescape"),
                )

    def test_verify_json(self):
        self.write("good", b"good")
        self.write("bad", b"bad")
        good, bad = sha256(b"good"), sha256(b"bad")
        self.write("SUMS", f"{good[7:]}  good\n{good[7:]}  bad\n{bad[7:]}  gone\njunk\n".encode())
        document = self.run_json("verify", "--checksum-file", "SUMS", code=4)
        self.assertEqual(document["format"], "fim-verify")
        self.assertEqual(document["checksum_file"], "SUMS")
        counts = {"verified": 1, "mismatch": 1, "missing": 1, "inaccessible": 0, "invalid": 1}
        self.assertEqual(document["counts"], {**counts, "ignored": 0})
        self.assertEqual(
            document["entries"],
            [
                {"result": "verified", "path": "good", "line": 1, "expected": good, "actual": good},
                {"result": "mismatch", "path": "bad", "line": 2, "expected": good, "actual": bad},
                {
                    "result": "missing",
                    "path": "gone",
                    "line": 3,
                    "expected": bad,
                    "error": "ENOENT",
                },
                {"result": "invalid", "line": 4},
            ],
        )
        document = self.run_json("verify", "good", "--hash", good)
        self.assertIsNone(document["checksum_file"])
        self.assertEqual(
            document["entries"],
            [{"result": "verified", "path": "good", "expected": good, "actual": good}],
        )

    # diff

    def diff(self, results, code, *args, old="old.fim", new="new.fim", errors=()):
        """Runs "fim diff" and checks its result lines; returns standard output."""
        actual, stdout, stderr = self.run_fim("diff", old, new, *args)
        self.assertEqual(stderr, "".join(f"fim: {error}\n" for error in errors))
        self.assertEqual(re.findall(r"^\[.*$", stdout, re.MULTILINE), list(results))
        self.assertEqual(actual, code, stdout)
        return stdout

    def record(self, name, *args, code=0):
        """Makes a baseline outside the root, so that "exclude_files" is always empty."""
        actual, _, stderr = self.run_fim("init", "root", "-o", name, *args)
        self.assertEqual(actual, code, stderr)

    def test_diff(self):
        """Classifies as a scan does, and never looks at the files."""
        self.make_tree()
        for name in ("deleted", "modified", "old name", "replaced", "touched"):
            self.write(f"root/{name}", name.encode())
        self.record("old.fim")
        os.remove(self.path("root/deleted"))
        self.rewrite_file("root/modified", b"other")
        self.write("root/new", b"brand new")
        self.rename("root/old name", "root/renamed")
        os.remove(self.path("root/replaced"))
        self.mkdir("root/replaced")
        os.utime(self.path("root/touched"), ns=(10**18, 10**18))
        self.record("new.fim")
        shutil.rmtree(self.path("root"))
        expected = [
            "[DEL]  deleted",
            "[MOD]  modified",
            "[NEW]  new",
            "[REN?] old name -> renamed",
            "[MOD]  replaced (type: regular -> directory)",
            "[META] touched (mtime)",
        ]
        stdout = self.diff(expected, 1)
        old, new = self.load("old.fim"), self.load("new.fim")
        self.assertTrue(stdout.startswith(f"Old:         old.fim\nID:          {old['id']}\n"))
        self.assertIn(f"\nNew:         new.fim\nID:          {new['id']}\n", stdout)
        self.assertIn("\nResult: DIFFERENCES FOUND (exit 1)\n", stdout)
        self.diff([], 0, new="old.fim")

        document = self.run_json("diff", "old.fim", "new.fim", "--report", "r.json", code=1)
        self.check_report(document)
        self.assertEqual(document["command"], "diff")
        self.assertNotIn("target", document)
        self.assertEqual(document["baseline"]["id"], old["id"])
        self.assertEqual(document["new_baseline"]["id"], new["id"])
        report = self.load("r.json")
        self.check_report(report)
        changed = [entry for entry in document["entries"] if entry["result"] != "ok"]
        self.assertEqual(report["entries"], changed)
        self.assertEqual(len(changed), len(expected))

    def test_diff_options(self):
        """Every option that differs is named, and the comparison is never complete."""
        self.make_tree()
        self.record("old.fim")
        cases = {
            ("-e", "*.none"): ("exclude", "none -> *.none"),
            ("--follow-symlinks",): ("follow_symlinks", "no -> yes"),
            ("--cross-mounts",): ("cross_mounts", "no -> yes"),
            ("--include-offline",): ("include_offline", "no -> yes"),
            ("--max-depth", "9"): ("max_depth", "none -> 9"),
        }
        for options, (name, values) in cases.items():
            with self.subTest(name=name):
                self.record("new.fim", "--force", *options)
                stdout = self.diff([], 3)
                self.assertEqual(re.findall("Option differs: (.*)", stdout), [f"{name}: {values}"])
                self.assertIn("\nResult: INCOMPLETE, NO DIFFERENCES (exit 3)\n", stdout)
                document = self.run_json("diff", "old.fim", "new.fim", code=3)
                self.assertEqual(document["conditions"]["options_differ"], [name])

    def test_diff_patterns_are_a_set(self):
        self.make_tree()
        self.record("old.fim", "-e", "a", "-e", "b")
        self.record("new.fim", "-e", "b", "-e", "a", "-e", "b")
        self.diff([], 0)
        self.record("icase.fim", "-e", "a", "-e", "b", "--exclude-icase")
        self.assertIn("exclude_icase: no -> yes\n", self.diff([], 3, new="icase.fim"))
        self.record("plain.fim")
        self.record("unused.fim", "--exclude-icase")  # without patterns it has no effect
        self.diff([], 0, old="plain.fim", new="unused.fim")

    def test_diff_attributes_and_excluded_files(self):
        """These differ between platforms, or if a baseline is inside the scanned directory."""
        self.make_tree()
        self.record("old.fim")
        self.record("root/new.fim")
        stdout = self.diff([], 3, new="root/new.fim")
        self.assertIn("Option differs: exclude_files: none -> new.fim, new.fim.sig\n", stdout)
        baseline = self.load("old.fim")
        baseline["options"]["xattr_names"] = ["user.other"]
        for entry in baseline["files"]:
            entry.pop("xattr", None)
        self.save(baseline)
        stdout = self.diff([], 3, new="edited.fim")
        before = ", ".join(XATTR_NAMES) or "none"
        self.assertIn(f"Option differs: xattr_names: {before} -> user.other\n", stdout)

    def test_diff_not_covered(self):
        """What one baseline cannot contain is neither deleted nor new."""
        self.make_tree()
        self.write("root/dir/a.tmp", b"tmp")
        self.record("old.fim")
        for options, skipped in (
            (("-e", "*.tmp"), ["dir/a.tmp"]),
            (("-e", "dir/*"), ["dir/a.tmp", "dir/file"]),
            (("--max-depth", "1"), ["dir/a.tmp", "dir/file"]),
        ):
            with self.subTest(options=options):
                self.record("new.fim", "--force", *options)
                lines = [f"[SKIP] {name} (outside the options of one baseline)" for name in skipped]
                self.diff(lines, 3)
                self.diff(lines, 3, old="new.fim", new="old.fim")

    def test_diff_link_not_entered(self):
        self.mkdir("root", "other")
        self.write("other/file", b"content")
        self.link_directory(self.path("other"), "root/link")
        self.record("old.fim")
        self.record("new.fim", "--follow-symlinks")
        skipped = "[SKIP] link/file (outside the options of one baseline)"
        self.diff(["[MOD]  link (type: symlink -> directory)", skipped], 3)
        lines = ["[MOD]  link (type: directory -> symlink)", skipped]
        self.diff(lines, 3, old="new.fim", new="old.fim")

    def test_diff_mount_not_entered(self):
        """An empty directory may be one that was not entered, but not one with a file in it."""
        self.make_tree()
        self.record("old.fim")
        self.write("root/empty/file", b"new content")
        self.write("root/dir/other", b"other content")
        self.record("new.fim", "--cross-mounts")
        skipped = "[SKIP] empty/file (outside the options of one baseline)"
        self.diff(["[NEW]  dir/other", skipped], 3)
        self.diff(["[DEL]  dir/other", skipped], 3, old="new.fim", new="old.fim")

    def test_diff_algorithms(self):
        self.make_tree()
        self.record("old.fim")
        self.rewrite_file("root/dir-x", b"longer")
        self.rename("root/dir/file", "root/moved")
        os.utime(self.path("root/dir-x"), ns=(10**18, 10**18))
        self.record("new.fim", "-a", "sha512")
        warning = "warning: the baselines use different algorithms; only metadata and presence "
        stdout = self.diff(
            ["[META] dir-x (size, mtime)", "[DEL]  dir/file", "[NEW]  moved"],
            3,
            errors=[warning + "are compared"],
        )
        self.assertIn("Option differs: algorithm: SHA-256 -> SHA-512\n", stdout)

    def test_diff_partial_baselines(self):
        self.make_tree()
        self.write("root/denied", b"content")
        self.record("complete.fim")
        self.deny_reading("root/denied")
        self.record("partial.fim", code=3)
        self.diff(
            ["[ERR]  denied (permission denied)"], 3, old="complete.fim", new="partial.fim"
        )
        changed = "" if WINDOWS else "; changed: mode"
        line = f"[NEW]  denied (no baseline digest{changed})"
        self.diff([line], 1, old="partial.fim", new="complete.fim")
        line = "[SKIP] denied (error in the baseline: permission denied)"
        self.diff([line], 3, old="partial.fim", new="partial.fim")

    def test_diff_platforms(self):
        self.make_tree()
        self.init()
        baseline, _, _ = self.edit_platform()
        if not MACOS:
            stdout = self.diff(
                [],
                3 if WINDOWS else 0,  # only one of them has streams
                old="base.fim",
                new=baseline,
                errors=[
                    "warning: the baselines were made on different platforms; only fields that "
                    "both have are compared"
                ],
            )
            if not WINDOWS:
                self.assertIn("Result: NO DIFFERENCES (exit 0)", stdout)

    def make_windows_baseline(self):
        """Makes a baseline on any platform look like one from Windows, without streams."""
        self.make_tree()
        self.init()
        baseline = self.load()
        baseline.update(platform="windows", root="C:\\root")
        baseline["options"]["xattr_names"] = []
        for entry in baseline["files"]:
            for name in ("mode", "uid", "gid", "xattr", "streams"):
                entry.pop(name, None)
        return baseline

    def test_diff_streams(self):
        baseline = self.make_windows_baseline()
        entry = next(entry for entry in baseline["files"] if entry["path"] == "dir-x")
        entry["streams"] = []
        self.save(baseline, "old.fim")
        x = {"name": "x", "size": 1, "hash": sha256(b"x")}
        yy = {"name": "y;y", "size": 2, "hash": sha256(b"yy")}
        entry["streams"] = [x, yy]
        self.save(baseline, "new.fim")
        self.diff(["[MOD]  dir-x (stream added: x, 1 bytes; stream added: y;y, 2 bytes)"], 1)
        self.diff(
            ["[MOD]  dir-x (stream removed: x, 1 bytes; stream removed: y;y, 2 bytes)"],
            1,
            old="new.fim",
            new="old.fim",
        )
        entry["streams"] = [dict(x, size=3, hash=sha256(b"xxx"))]
        self.save(baseline, "old.fim")
        document = self.run_json("diff", "old.fim", "new.fim", "--report", "report.json", code=1)
        self.assertEqual(
            [entry for entry in document["entries"] if entry["result"] != "ok"],
            [
                {
                    "result": "modified",
                    "path": "dir-x",
                    "fields": ["streams"],
                    "streams": [
                        {"name": "x", "change": "changed", "old_size": 3, "new_size": 1},
                        {"name": "y;y", "change": "added", "new_size": 2},
                    ],
                }
            ],
        )
        row = next(row for row in self.export_csv("report.json") if row["path"] == "dir-x")
        self.assertEqual(row["streams"], "x:changed:3:1;y\\x3By:added::2")
        text = self.export_bytes("report.json").decode()
        self.assertIn("stream changed: x, 3 -> 1 bytes; stream added: y;y, 2 bytes)", text)

        del entry["streams"]
        self.save(baseline, "old.fim")
        for old, new in (("old.fim", "new.fim"), ("new.fim", "old.fim")):
            stdout = self.diff([], 3, old=old, new=new)
            self.assertIn("Streams not compared: 1 entries (only one side", stdout)

    def test_edited_stream_changes(self):
        baseline = self.make_windows_baseline()
        entry = baseline["files"][0]
        entry["streams"] = []
        self.save(baseline, "old.fim")
        entry["streams"] = [{"name": "x", "size": 1, "hash": sha256(b"x")}]
        self.save(baseline, "new.fim")
        report = self.run_json("diff", "old.fim", "new.fim", code=1)
        good = report["entries"][0]["streams"][0]
        edits = {
            "no list": lambda e: e.pop("streams"),
            "empty list": lambda e: e.update(streams=[]),
            "no field": lambda e: e.update(fields=["content"]),
            "twice": lambda e: e.update(streams=[good, good]),
            "old size": lambda e: e.update(streams=[dict(good, old_size=1)]),
            "no size": lambda e: e.update(streams=[{"name": "x", "change": "added"}]),
            "kind": lambda e: e.update(streams=[dict(good, change="other")]),
            "name": lambda e: e.update(streams=[dict(good, name="a:b")]),
            "result": lambda e: e.update(result="metadata"),
        }
        for name, edit in edits.items():
            with self.subTest(name):
                edited = json.loads(json.dumps(report))
                edit(edited["entries"][0])
                self.rewrite_file("edited.json", json.dumps(edited).encode())
                code, stdout, stderr = self.run_fim("export", "edited.json")
                self.assertEqual((code, stdout), (4, ""))
                self.assertIn("edited.json: invalid report", stderr)

    def test_diff_errors(self):
        self.make_tree()
        self.record("old.fim")
        self.write("bad.fim", b"{")
        for args in (("old.fim", "bad.fim"), ("bad.fim", "old.fim")):
            code, stdout, stderr = self.run_fim("diff", *args)
            self.assertEqual((code, stdout), (4, ""))
            self.assertIn("bad.fim: invalid baseline", stderr)
        for name in ("old.fim", "new.fim"):
            self.record("new.fim", "--force")
            code, stdout, stderr = self.run_fim(
                "diff", "old.fim", "new.fim", "--report", name, "--force"
            )
            message = "the report would replace a file that is being read"
            self.assertEqual((code, stdout, stderr), (2, "", f"fim: {name}: {message}\n"))

    # export

    def export_bytes(self, *args, code=0, errors=b""):
        """Runs "fim export" and returns standard output exactly as it was written."""
        result = subprocess.run(
            [self.fim, "export", *args], cwd=self.dir, capture_output=True, timeout=30
        )
        self.assertEqual(result.stderr.replace(b"\r\n", b"\n"), errors)
        self.assertEqual(result.returncode, code)
        return result.stdout

    def export_csv(self, *args, **options):
        text = self.export_bytes(*args, "-f", "csv", **options).decode("utf-8")
        self.assertNotIn("\r", text)
        return list(csv.DictReader(text.splitlines()))

    @staticmethod
    def unescape(text):
        """Undoes the escapes of names, which must lose nothing."""
        return re.sub(
            rb"\\(?:\\|x([0-9A-F]{2}))",
            lambda match: bytes([int(match[1], 16)]) if match[1] else b"\\",
            text.encode(),
        )

    def test_export_baseline(self):
        self.make_tree()
        self.init()
        with open(self.path("base.fim"), "rb") as file:
            original = file.read()
        self.assertEqual(self.export_bytes("base.fim", "-f", "json"), original)

        text = self.export_bytes("base.fim").decode("utf-8")
        _, info, _ = self.run_fim("info", "base.fim")
        info = info.replace("Signature:   none", "Signature:   not checked")  # not looked for
        self.assertTrue(text.startswith(info + "\n"), text)
        self.assertEqual(
            text[len(info) + 1 :].splitlines(),
            [
                f"regular      .hidden ({sha256(b'')})",
                "directory    dir",
                f"regular      dir-x ({sha256(b'x')})",
                f"regular      dir/file ({sha256(b'content')})",
                "directory    empty",
            ],
        )

        rows = self.export_csv("base.fim")
        entries = self.entries()
        self.assertEqual([row["path"] for row in rows], list(entries))
        for row in rows:
            entry = entries[row["path"]]
            for name in ("type", "status", "hash", "mode", "owner_sid"):
                self.assertEqual(row[name], entry.get(name, ""))
            for name in ("size", "mtime_ns", "uid", "gid", "nlink"):
                self.assertEqual(row[name], str(entry.get(name, "")))
            self.assertEqual(row["win_attrs"], ";".join(entry.get("win_attrs", [])))

    def test_export_names(self):
        """Names cannot break a line or a cell, or become a formula, and nothing is lost."""
        self.mkdir("root")
        names = ["+1", "-1", "@x", "a=b", "=1+1", "a, b", "plain", "caf\u00e9"]
        if not WINDOWS:
            names += ["=HYPERLINK(\"x\")", 'a "quoted" name', "new\nline", "back\\slash", "\t=x"]
        if LINUX:
            names.append("report\udcff")
        for name in names:
            self.write(os.path.join("root", name), b"")
        self.init()
        rows = self.export_csv("base.fim")
        found = sorted(self.unescape(row["path"]) for row in rows)
        self.assertEqual(found, sorted(os.fsencode(name) for name in names))
        for row in rows:
            self.assertEqual(len(row), 17)
            self.assertNotIn(None, row)
            self.assertNotIn(row["path"][0], "=+-@\t")
        self.assertIn("\\x3D1+1", [row["path"] for row in rows])

    def test_export_report(self):
        code = self.make_differences()
        args = ["scan", "-b", "base.fim", "-e", "*.tmp", "--report", "report.json"]
        actual, stdout, _ = self.run_fim(*args)
        self.assertEqual(actual, code)
        with open(self.path("report.json"), "rb") as file:
            self.assertEqual(self.export_bytes("report.json", "-f", "json"), file.read())

        text = self.export_bytes("report.json").decode("utf-8")
        report = self.load("report.json")
        self.assertTrue(text.startswith("Report of:   fim scan\nStarted:     "), text)
        self.assertIn(f"\nHost:        {report['host']}\n", text)
        stdout = stdout.replace("Signature:   none", "Signature:   not checked")  # not looked for
        self.assertTrue(text.endswith("\n\n" + stdout), text)  # as if it had just been printed

        rows = self.export_csv("report.json")
        self.assertEqual(len(rows), len(self.EXPECTED))
        for row, entry in zip(rows, self.EXPECTED):
            expected = {name: "" for name in row}
            expected.update({k: v for k, v in entry.items() if k in row})
            expected["path"] = entry.get("path", entry.get("new_path"))
            expected["fields"] = ";".join(entry.get("fields", []))
            self.assertEqual(row, expected)

    def test_export_every_kind_of_report(self):
        """FIM accepts each report that it writes, also from standard output."""
        self.make_tree()
        self.record("old.fim")
        self.rename("root/dir-x", "root/y")
        self.record("new.fim", "-a", "sha512", "-e", "dir/", "--max-depth", "3")
        self.record("same.fim")
        for args in (
            ["scan", "-b", "old.fim"],
            ["scan", "-b", "same.fim"],
            ["diff", "old.fim", "new.fim"],
            ["diff", "new.fim", "old.fim"],
            ["diff", "old.fim", "same.fim"],
        ):
            with self.subTest(args=args):
                _, stdout, _ = self.run_fim(*args, "-f", "json")
                self.rewrite_file("out.json", stdout.encode("utf-8"))
                self.assertEqual(self.export_bytes("out.json", "-f", "json").decode(), stdout)
                kind = f"Report of:   fim {args[0]}\n"
                self.assertTrue(self.export_bytes("out.json").decode("utf-8").startswith(kind))
                entries = json.loads(stdout)["entries"]
                self.assertEqual(len(self.export_csv("out.json")), len(entries))

    def test_export_output_file(self):
        self.make_tree()
        self.init()
        expected = self.export_bytes("base.fim", "-f", "csv")
        self.assertEqual(self.export_bytes("base.fim", "-f", "csv", "-o", "out.csv"), b"")
        with open(self.path("out.csv"), "rb") as file:
            self.assertEqual(file.read(), expected)
        self.check_private("out.csv")
        message = b"fim: out.csv: already exists (use --force to replace it)\n"
        self.export_bytes("base.fim", "-o", "out.csv", code=2, errors=message)
        self.export_bytes("base.fim", "-o", "out.csv", "--force")
        message = b"fim: base.fim: the output would replace the file that is being read\n"
        self.export_bytes("base.fim", "-o", "base.fim", "--force", code=2, errors=message)
        self.load()

    def test_export_streams(self):
        baseline = self.make_windows_baseline()
        digest = sha256(b"x")
        baseline["files"][0]["streams"] = [
            {"name": "=x", "size": 1, "hash": digest},
            {"name": "y;y", "size": 1, "hash": digest},
        ]
        self.save(baseline)
        text = self.export_bytes("edited.fim").decode()
        self.assertIn(f"\n  stream     =x (1 bytes, {digest})\n", text)
        self.assertIn(f"\n  stream     y;y (1 bytes, {digest})\n", text)
        rows = self.export_csv("edited.fim")
        self.assertEqual(rows[0]["streams"], f"\\x3Dx:1:{digest};y\\x3By:1:{digest}")
        self.assertEqual(rows[1]["streams"], "")
        self.assertIn(b"streams", self.export_bytes("edited.fim", "-f", "json"))

    def test_export_invalid(self):
        self.make_tree()
        self.init()
        self.write("junk", b"{")
        self.write("other", b'{"format": "fim-hash", "version": 1}')
        baseline = self.load()
        baseline["files"][1]["path"] = "../dir"
        self.save(baseline)
        cases = {
            "junk": "invalid baseline: not valid JSON, or incomplete",
            "other": "invalid baseline: not a FIM baseline",
            "edited.fim": "invalid baseline: entry 2: invalid path",
            "missing": "not found",
        }
        for name, message in cases.items():
            for form in ("text", "json", "csv"):
                with self.subTest(name=name, form=form):
                    error = f"fim: {name}: {message}\n".encode()
                    output = self.export_bytes(name, "-f", form, code=4, errors=error)
                    self.assertEqual(output, b"")

    def test_export_edited_report(self):
        """A report cannot claim something that its entries do not show."""
        self.make_differences()
        self.run_fim("scan", "-b", "base.fim", "-e", "*.tmp", "--report", "report.json")

        def entry(report, result):
            return next(e for e in report["entries"] if e["result"] == result)

        edits = {
            "counts": lambda r: r["counts"].update(deleted=0),
            "entry removed": lambda r: r["entries"].pop(0),
            "order": lambda r: r["entries"].reverse(),
            "duplicate": lambda r: r["entries"].insert(0, r["entries"][0]),
            "exit code": lambda r: r.update(exit_code=0),
            "differences": lambda r: r["conditions"].update(differences=False),
            "incomplete": lambda r: r["conditions"].update(incomplete=False),
            "all conditions": lambda r: (
                r["conditions"].update(differences=False, incomplete=False),
                r.update(exit_code=0),
            ),
            "hidden as ok": lambda r: entry(r, "deleted").update(result="ok"),
            "traversal": lambda r: r["entries"][0].update(path="../x"),
            "absolute": lambda r: r["entries"][0].update(path="/x"),
            "nul": lambda r: r["entries"][0].update(path="a\0b"),
            "old path": lambda r: entry(r, "renamed").update(old_path="../x"),
            "not inferred": lambda r: entry(r, "renamed").update(inferred=False),
            "rename without old path": lambda r: entry(r, "renamed").pop("old_path"),
            "inferred elsewhere": lambda r: r["entries"][0].update(inferred=True),
            "unknown field": lambda r: r.update(extra=1),
            "unknown entry field": lambda r: r["entries"][0].update(extra=1),
            "unknown result": lambda r: r["entries"][0].update(result="fine"),
            "unknown metadata": lambda r: entry(r, "metadata").update(fields=["x"]),
            "no metadata": lambda r: entry(r, "metadata").pop("fields"),
            "unknown error": lambda r: entry(r, "error").update(error="EFOO"),
            "no error": lambda r: entry(r, "error").pop("error"),
            "unknown reason": lambda r: entry(r, "skipped").update(reason="x"),
            "no reason": lambda r: entry(r, "skipped").pop("reason"),
            "signature": lambda r: r["baseline"].update(signature="valid"),
            "id": lambda r: r["baseline"].update(id="x"),
            "time": lambda r: r.update(started="yesterday"),
            "platform": lambda r: r.update(platform="windows" if not WINDOWS else "linux"),
            "target": lambda r: r.pop("target"),
            "hidden target warning": lambda r: r.update(target="/elsewhere"),
            "command": lambda r: r.update(command="diff"),
            "new baseline": lambda r: r.update(new_baseline=r["baseline"]),
            "pattern": lambda r: r["scan_exclude"][0].update(pattern="!x"),
            "option": lambda r: r["conditions"].update(options_differ=["exclude"]),
            "warning": lambda r: r["warnings"].append({"kind": "x"}),
            "version": lambda r: r.update(version=2),
        }
        for name, edit in edits.items():
            with self.subTest(name=name):
                report = self.load("report.json")
                edit(report)
                self.save(report, "edited.json")
                code, stdout, stderr = self.run_fim("export", "edited.json")
                self.assertEqual((code, stdout), (4, ""))
                self.assertIn("fim: edited.json: invalid report: ", stderr)
        self.export_bytes("report.json")  # what the edits started from is valid

    def test_export_forged_signature(self):
        """A report's claim of a valid signature is never repeated: export verifies nothing."""
        corpus = os.path.join(os.path.dirname(__file__), "..", "fuzz", "corpus", "reports")
        fingerprint = "sha256:" + "ab" * 32
        for name in ("scan.json", "diff.json"):
            with self.subTest(name=name):
                with open(os.path.join(corpus, name), encoding="utf-8") as file:
                    report = json.load(file)
                sides = ["baseline"] if report["command"] == "scan" else ["baseline", "new_baseline"]
                for side in sides:
                    report[side].update(signature="valid", key_fingerprint=fingerprint)
                self.save(report, "forged.json")
                text = self.export_bytes("forged.json").decode("utf-8")
                self.assertEqual(text.count("Signature:   not checked\n"), len(sides), text)
                self.assertNotIn("valid (key", text)
                with open(self.path("forged.json"), "rb") as file:  # JSON stays the original
                    self.assertEqual(self.export_bytes("forged.json", "-f", "json"), file.read())

    # JSON of hash and info

    def test_hash_json(self):
        self.mkdir("dir", "dir/sub")
        self.write("dir/one", b"one")
        self.write("dir/sub/two", b"two")
        self.write("dir/denied", b"denied")
        self.deny_reading("dir/denied")
        document = self.run_json("hash", "dir", "dir/one", "missing", code=3)
        self.assertEqual((document["format"], document["algorithm"]), ("fim-hash", "sha256"))
        one = {"path": "dir/one", "type": "regular", "status": "ok", "hash": sha256(b"one")}
        self.assertEqual(
            document["entries"],
            [
                {"path": "dir/denied", "type": "regular", "status": "error", "error": "EACCES"},
                one,
                {**one, "path": "dir/sub/two", "hash": sha256(b"two")},
                one,
                {"path": "missing", "type": "unknown", "status": "error", "error": "ENOENT"},
            ],
        )
        document = self.run_json("hash", "-a", "sha3-256", "dir/one")
        self.assertEqual(document["algorithm"], "sha3-256")
        self.assertTrue(document["entries"][0]["hash"].startswith("sha3-256:"))

    def test_hash_json_link(self):
        self.write("file", b"content")
        self.symlink("file", "link")
        document = self.run_json("hash", "link", code=3)
        error = {"path": "link", "type": "symlink", "status": "error", "error": "IS_SYMLINK"}
        self.assertEqual(document["entries"], [error])
        document = self.run_json("hash", "--follow-symlinks", "link")
        (entry,) = document["entries"]
        self.assertEqual(entry["hash"], sha256(b"content"))
        self.assertEqual(entry["link_target"], self.path("file"))

    def test_verify_json_directory(self):
        self.mkdir("dir")
        document = self.run_json("verify", "dir", "--hash", sha256(b""), code=3)
        (entry,) = document["entries"]
        self.assertEqual((entry["result"], entry["error"]), ("inaccessible", "IS_DIRECTORY"))

    def test_info_json(self):
        self.make_tree()
        self.init("-e", "*.tmp")
        baseline = self.load()
        document = self.run_json("info", "base.fim", code=None)
        self.assertEqual(document["format"], "fim-info")
        expected = {
            name: baseline[name]
            for name in (
                "id", "created", "platform", "root", "algorithm", "options", "fim_version",
                "host", "scan_complete", "counts",
            )
        }
        expected.update(
            file="base.fim",
            signature="none",
            no_digest={"error": 0, "cloud_placeholder": 0, "pseudo_filesystem": 0},
        )
        self.assertEqual(document["baseline"], expected)

    # Less, more and coloured output

    def test_scan_quiet(self):
        self.make_differences()
        args = ["scan", "-b", "base.fim", "-e", "*.tmp"]
        _, normal, _ = self.run_fim(*args)
        code, stdout, stderr = self.run_fim(*args, "--quiet")
        self.assertEqual((code, stderr), (3, ""))
        results = normal[normal.index("[") :].split("\n\n")[0]
        self.assertEqual(
            stdout,
            results + "\n\n"
            "Excluded by this scan: 1 by *.tmp\n"
            "(New files inside excluded directories are not counted.)\n"
            + NO_DIGEST.format(0, 0, 0, 0)
            + "Result: INCOMPLETE, DIFFERENCES FOUND (exit 3)\n",
        )

    def test_scan_quiet_shows_exclusions(self):
        """Exclusions are where a change could be hidden, so even a quiet scan names them."""
        self.make_tree()
        self.write("root/a.tmp", b"")
        self.init("-e", "*.tmp")
        code, stdout, _ = self.run_fim("scan", "-b", "base.fim", "-q")
        self.assertEqual(code, 0)
        self.assertEqual(
            stdout,
            "Exclusions:  *.tmp\nExcluded by the baseline: 1\n" + NO_DIGEST.format(0, 0, 0, 0)
            + "Result: NO DIFFERENCES (exit 0)\n",
        )

    def test_scan_and_diff_verbose(self):
        self.make_tree()
        self.init()
        self.rewrite_file("root/dir-x", b"y")
        lines = ["[OK]   .hidden", "[OK]   dir", "[MOD]  dir-x", "[OK]   dir/file", "[OK]   empty"]
        self.scan(lines, 1, "--verbose", "--report", "report.json")
        report = self.load("report.json")
        self.check_report(report)
        self.assertEqual(len(report["entries"]), 1)  # only the text has more
        lines[2] = "[OK]   dir-x"
        self.diff(lines, 0, "-v", old="base.fim", new="base.fim")

    def test_json_ignores_verbosity(self):
        self.make_tree()
        self.init()
        outputs = []
        for option in ([], ["--quiet"], ["--verbose"]):
            document = self.run_json("diff", "base.fim", "base.fim", *option)
            del document["started"], document["finished"]
            outputs.append(document)
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(outputs[0], outputs[2])

    def test_init_quiet(self):
        self.make_tree()
        stdout = self.init("-q", "-e", "*.tmp")
        self.assertEqual(
            stdout,
            "Exclusions:  *.tmp\nResult:      complete baseline written to base.fim\n"
            f"Baseline ID: {self.load()['id']}\n",
        )

    def test_verify_quiet(self):
        self.write("good", b"good")
        digest = sha256(b"good")[7:]
        self.verify([], 0, "-q", checksums=f"{digest}  good\n")
        lines = ["gone: File missing", "Result: INCOMPLETE, NO MISMATCH (exit 3)"]
        self.verify(lines, 3, "-q", checksums=f"{digest}  good\n{digest}  gone\n")

    def run_in_terminal(self, *args, stream="stdout", **environment):
        """Runs fim with one stream connected to a terminal; returns what that received."""
        env = {k: v for k, v in os.environ.items() if k != "NO_COLOR"}
        env.update({"TERM": "xterm", **environment})
        controller, terminal = pty.openpty()
        streams = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, stream: terminal}
        with subprocess.Popen([self.fim, *args], cwd=self.dir, env=env, **streams) as process:
            os.close(terminal)
            received = b""
            while True:
                try:
                    chunk = os.read(controller, 65536)
                except OSError:  # Linux reports the end this way
                    break
                if not chunk:
                    break
                received += chunk
            process.wait(timeout=60)
        os.close(controller)
        return received.replace(b"\r\n", b"\n").decode("utf-8")

    @unittest.skipIf(WINDOWS, "Python cannot create a terminal")
    def test_color(self):
        self.make_tree()
        self.init()
        self.rewrite_file("root/dir-x", b"y")
        scan = ["scan", "-b", "base.fim"]
        colored = self.run_in_terminal(*scan)
        self.assertIn("\n\x1b[31m[MOD]\x1b[0m  dir-x\n", colored)
        _, plain, _ = self.run_fim(*scan)
        self.assertEqual(re.sub("\x1b\\[[0-9;]*m", "", colored), plain)
        self.assertEqual(self.run_in_terminal(*scan, "--no-color"), plain)
        self.assertEqual(self.run_in_terminal(*scan, NO_COLOR="1"), plain)
        self.assertEqual(self.run_in_terminal(*scan, NO_COLOR=""), colored)
        self.assertEqual(self.run_in_terminal(*scan, TERM="dumb"), plain)
        self.write("SUMS", f"{sha256(b'y')[7:]}  root/dir-x\n".encode())
        verify = ["verify", "--checksum-file", "SUMS"]
        self.assertIn("root/dir-x: \x1b[32mVerified\x1b[0m\n", self.run_in_terminal(*verify))

    def test_no_escapes_in_pipe(self):
        self.make_differences()
        environment = {k: v for k, v in os.environ.items() if k != "NO_COLOR"}
        _, stdout, stderr = self.run_fim("scan", "-b", "base.fim", env=environment)
        self.assertNotIn("\x1b", stdout + stderr)
        self.assertNotIn("Scanning...", stdout + stderr)

    @unittest.skipIf(WINDOWS, "Python cannot create a terminal")
    def test_progress(self):
        """A scan that takes more than a second shows a line, and then removes it."""
        self.mkdir("root")
        with open(self.path("root/large"), "wb") as file:
            file.truncate(8 * 10**9)  # sparse, so it takes no space
        init = ["init", "root", "-o", "base.fim", "--force"]
        received = self.run_in_terminal(*init, stream="stderr")
        lines = re.findall(r"Scanning\.\.\. 1 files, [0-9.]+ [KMG]?B", received)
        self.assertGreater(len(lines), 0, received)
        self.assertRegex(received, r"\r +\r\Z")
        self.assertEqual(self.run_in_terminal(*init, "--quiet", stream="stderr"), "")
