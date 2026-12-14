"""Tests of renames, JSON output, reports, verify, diff and export. CliTest in test_cli.py inherits
them, with its helpers and those of baseline_cases.py."""

import base64
import json
import os
import re
import stat
import subprocess
import unittest

from baseline_cases import LINUX, MACOS, PLATFORM, WINDOWS, XATTR_NAMES, sha256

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
        """Runs fim with "--format json" and returns the document."""
        actual, stdout, stderr = self.run_fim(*args, "--format", "json")
        self.assertEqual(stderr, errors)
        self.assertEqual(actual, code, stdout)
        document = json.loads(stdout)
        self.assertEqual(document["version"], 1)
        self.assertEqual(document["exit_code"], code)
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
            for name in ("owner_sid", "win_attrs"):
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
            signature="not_checked",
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
        self.check_name_in_json("a\ud800", b"a\xed\xa0\x80", "a\ufffd")
