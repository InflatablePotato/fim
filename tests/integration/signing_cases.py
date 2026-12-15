# SPDX-License-Identifier: Apache-2.0
"""Tests of keygen, sign, check-sig and of signature checks in the other commands. CliTest in
test_cli.py inherits them, with its helpers and those of baseline_cases.py."""

import base64
import json
import os
import re
import select
import shutil
import stat
import subprocess
import sys
import time
import unittest

if os.name != "nt":
    import pty
    import pwd

from baseline_cases import LINUX, MACOS, WINDOWS

PASSPHRASE = "correct horse é"
NO_SIGNATURE = "there is no signature, and --pubkey requires one"
CHANGED = (
    "invalid signature: the file or its signature is not what was signed with this key"
)

# Runs fim on a terminal of its own and reports what happened as JSON. The terminal would be taken
# away together with fim if fim itself were the first process on it.
ON_TERMINAL = """
import fcntl, json, signal, subprocess, sys, termios
signal.signal(signal.SIGINT, lambda *_: None)
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
before = termios.tcgetattr(0)
result = subprocess.run(sys.argv[1:], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE)
print(json.dumps({"code": result.returncode, "stdout": result.stdout.decode(),
                  "stderr": result.stderr.decode(),
                  "restored": termios.tcgetattr(0) == before}))
"""


class SigningCases:
    def keygen(self, name="signing.key", *args):
        """Makes a key pair, without a passphrase unless args say something else."""
        code, stdout, stderr = self.run_fim("keygen", "--out", name, *(args or ["--no-passphrase"]))
        self.assertEqual((code, stderr), (0, ""))
        return re.search(r"^Fingerprint: (sha256:[0-9a-f]{64})$", stdout, re.MULTILINE)[1]

    def sign(self, baseline="base.fim", *args, key="signing.key"):
        code, stdout, stderr = self.run_fim("sign", baseline, "--key", key, *args)
        self.assertEqual((code, stderr), (0, ""))
        return stdout

    def make_signed(self):
        """Makes a tree, a key and a signed baseline. Returns the fingerprint of the key."""
        self.make_tree()
        self.init()
        fingerprint = self.keygen()
        self.sign()
        return fingerprint

    def write_secret(self, name, content):
        """Writes a file that only its owner can read. On Windows it inherits that here."""
        self.write(name, content)
        if not WINDOWS:
            os.chmod(self.path(name), 0o600)

    def read(self, name):
        with open(self.path(name), "rb") as file:
            return file.read()

    def check_not_trusted(self, message, code=5, subject="base.fim.sig", pubkey="signing.pub"):
        """Checks every command that verifies. None may print any result."""
        shutil.copyfile(self.path("base.fim"), self.path("other.fim"))
        if os.path.isfile(self.path("base.fim.sig")):
            shutil.copyfile(self.path("base.fim.sig"), self.path("other.fim.sig"))
        for args in (
            ["check-sig", "base.fim"],
            ["info", "base.fim"],
            ["info", "base.fim", "-f", "json"],
            ["scan", "-b", "base.fim"],
            ["scan", "-b", "base.fim", "-f", "json", "--report", "report.json"],
            ["diff", "base.fim", "other.fim"],
        ):
            with self.subTest(args=args):
                actual, stdout, stderr = self.run_fim(*args, "--pubkey", pubkey)
                self.assertEqual((actual, stdout), (code, ""))
                self.assertEqual(stderr, f"fim: {subject}: {message}\n")
        self.assertFalse(os.path.exists(self.path("report.json")))

    # keygen

    def test_keygen(self):
        self.write_secret("pass", PASSPHRASE.encode() + b"\n")
        code, stdout, stderr = self.run_fim(
            "keygen", "--out", "signing.key", "--passphrase-file", "pass"
        )
        self.assertEqual((code, stderr), (0, ""))
        fingerprint = re.fullmatch(
            "Private key: signing.key\nEncrypted:   yes\nPublic key:  signing.pub\n"
            "Fingerprint: (sha256:[0-9a-f]{64})\n",
            stdout,
        )
        self.assertIsNotNone(fingerprint, stdout)
        self.assertTrue(self.read("signing.key").startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY"))
        self.assertTrue(self.read("signing.pub").startswith(b"-----BEGIN PUBLIC KEY-----"))
        if not WINDOWS:
            mode = os.stat(self.path("signing.key")).st_mode
            self.assertEqual(stat.S_IMODE(mode), 0o600)
        # AES-256-CBC, and PBKDF2 with HMAC-SHA256 and 600000 iterations.
        der = base64.b64decode(b"".join(self.read("signing.key").split(b"\n")[1:-2]))
        for part in ("0203" "0927c0", "2a864886f70d0209", "60864801650304012a"):
            self.assertIn(bytes.fromhex(part), der)

        self.keygen("other")  # no ".key" to replace
        self.assertTrue(os.path.exists(self.path("other.pub")))
        self.assertTrue(self.read("other").startswith(b"-----BEGIN PRIVATE KEY-----"))

    @unittest.skipIf(WINDOWS, "Windows has no mode bits")
    def test_modes(self):
        """Others can verify but not sign, whatever the umask of the user is."""
        self.make_tree()
        for umask in (0o077, 0o022, 0o000):
            with self.subTest(umask=oct(umask)):
                previous = os.umask(umask)
                try:
                    self.init("--force")
                    self.keygen(f"{umask}.key")
                    self.sign("base.fim", "--force", key=f"{umask}.key")
                finally:
                    os.umask(previous)
                modes = {
                    name: stat.S_IMODE(os.stat(self.path(name)).st_mode)
                    for name in (f"{umask}.key", f"{umask}.pub", "base.fim", "base.fim.sig")
                }
                self.assertEqual(list(modes.values()), [0o600, 0o644, 0o600, 0o644], modes)

    def test_keygen_never_replaces(self):
        self.mkdir("sub")
        for name in ("a.key", "b.pub"):
            self.write(name, b"precious")
            key = name[0] + ".key"
            code, stdout, stderr = self.run_fim("keygen", "--out", key, "--no-passphrase")
            message = f"fim: {name}: already exists, and keygen never replaces a file\n"
            self.assertEqual((code, stdout, stderr), (2, "", message))
            self.assertEqual(self.read(name), b"precious")
        self.assertEqual(self.files_here(), ["a.key", "b.pub", "sub"])

    # Passphrases

    def test_passphrase_sources(self):
        self.make_tree()
        self.init()
        self.write_secret("lf", PASSPHRASE.encode() + b"\n")
        self.write_secret("crlf", PASSPHRASE.encode() + b"\r\n")
        self.write_secret("none", PASSPHRASE.encode())
        self.write_secret("two", PASSPHRASE.encode() + b"\n\n")
        env = dict(os.environ, FIM_TEST_PASSPHRASE=PASSPHRASE, FIM_TEST_WRONG="x")
        code, _, stderr = self.run_fim(
            "keygen", "--out", "signing.key", "--passphrase-env", "FIM_TEST_PASSPHRASE", env=env
        )
        self.assertEqual((code, stderr), (0, ""))
        for name in ("lf", "crlf", "none"):
            self.sign("base.fim", "--passphrase-file", name, "--force")
        sign = ["sign", "base.fim", "--key", "signing.key", "--force"]
        self.assertEqual(self.run_fim(*sign, "--passphrase-env", "FIM_TEST_PASSPHRASE", env=env)[0], 0)
        signature = self.read("base.fim.sig")
        wrong = "fim: signing.key: wrong passphrase\n"
        code, _, stderr = self.run_fim(*sign, "--passphrase-env", "FIM_TEST_WRONG", env=env)
        self.assertEqual((code, stderr), (5, wrong))
        code, _, stderr = self.run_fim(*sign, "--passphrase-file", "two")
        self.assertEqual((code, stderr), (5, wrong))
        self.assertEqual(self.read("base.fim.sig"), signature)

    def test_invalid_passphrases(self):
        cases = {
            b"": "the passphrase is empty",
            b"\r\n": "the passphrase is empty",
            b"a\0b": "the passphrase contains a NUL byte",
            b"a" * 1025: "the passphrase is longer than 1024 bytes",
            b"\xff": "the passphrase is not valid UTF-8",
        }
        for number, (content, message) in enumerate(cases.items()):
            name = f"pass{number}"
            self.write_secret(name, content)
            args = ["keygen", "--out", "a.key", "--passphrase-file", name]
            self.assertEqual(self.run_fim(*args), (2, "", f"fim: {name}: {message}\n"))
        args = ["keygen", "--out", "a.key"]
        self.assertEqual(
            self.run_fim(*args, "--passphrase-env", "FIM_TEST_UNSET"),
            (2, "", "fim: FIM_TEST_UNSET: this environment variable is not set\n"),
        )
        self.assertEqual(
            self.run_fim(*args, "--passphrase-file", "missing"),
            (3, "", "fim: missing: not found\n"),
        )
        self.assertFalse(os.path.exists(self.path("a.key")))
        self.write_secret("longest", b"a" * 1024)
        self.keygen("a.key", "--passphrase-file", "longest")

    @unittest.skipIf(WINDOWS, "a process without a terminal needs setsid")
    def test_no_terminal(self):
        code, stdout, stderr = self.run_fim("keygen", "--out", "a.key", start_new_session=True)
        message = (
            "no terminal to ask for the passphrase (use --passphrase-file or --passphrase-env)"
        )
        self.assertEqual((code, stdout, stderr), (2, "", f"fim: {message}\n"))
        self.assertEqual(self.files_here(), [])

    def on_terminal(self, args, answers):
        """Runs fim with a terminal, and types each answer when its prompt has appeared."""
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        process = subprocess.Popen(
            [sys.executable, "-c", ON_TERMINAL, self.fim, *args],
            cwd=self.dir,
            stdin=slave,
            stdout=subprocess.PIPE,
            start_new_session=True,
        )
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.kill)
        shown = b""
        for prompt, answer in answers:
            deadline = time.monotonic() + 30
            while not shown.endswith(prompt):
                ready = select.select([master], [], [], deadline - time.monotonic())[0]
                self.assertTrue(ready, shown)
                shown += os.read(master, 4096)
            os.write(master, answer)
        # macOS lets no process exit before what it wrote to its terminal has been read.
        deadline = time.monotonic() + 60
        ended = False
        while not ended:
            self.assertLess(time.monotonic(), deadline, shown)
            ended = process.poll() is not None  # before the last look at the terminal
            while select.select([master], [], [], 0.05)[0]:
                data = os.read(master, 4096)
                if not data:
                    break
                shown += data
        os.close(slave)
        return json.loads(process.stdout.read()), shown

    @unittest.skipIf(WINDOWS, "needs a pseudo-terminal")
    def test_passphrase_from_terminal(self):
        self.make_tree()
        self.init()
        secret = PASSPHRASE.encode()
        first, second = b"Passphrase for a.key: ", b"Repeat the passphrase for a.key: "
        keygen = ["keygen", "--out", "a.key"]

        result, shown = self.on_terminal(keygen, [(first, secret + b"\n"), (second, b"typo\n")])
        self.assertEqual(
            (result["code"], result["stdout"], result["stderr"]),
            (2, "", "fim: the passphrases are not the same\n"),
        )
        self.assertTrue(result["restored"])
        self.assertFalse(os.path.exists(self.path("a.key")))

        result, shown = self.on_terminal(
            keygen, [(first, secret + b"\n"), (second, secret + b"\n")]
        )
        self.assertEqual((result["code"], result["stderr"]), (0, ""))
        self.assertTrue(result["restored"])
        self.assertNotIn(b"horse", shown)
        self.assertNotIn("horse", result["stdout"])

        # Asked once, after what will be signed has been shown.
        result, shown = self.on_terminal(
            ["sign", "base.fim", "--key", "a.key"], [(first, secret + b"\n")]
        )
        self.assertEqual((result["code"], result["stderr"]), (0, ""))
        self.assertIn(self.load()["id"], result["stdout"])
        self.assertNotIn(b"horse", shown)
        self.assertEqual(self.run_fim("check-sig", "base.fim", "--pubkey", "a.pub")[0], 0)

    @unittest.skipIf(WINDOWS, "needs a pseudo-terminal")
    def test_interrupted_passphrase(self):
        """Ctrl-C must not leave a terminal that shows nothing."""
        result, _ = self.on_terminal(
            ["keygen", "--out", "a.key"], [(b"Passphrase for a.key: ", b"half\x03")]
        )
        self.assertEqual((result["code"], result["stderr"]), (3, "fim: interrupted\n"))
        self.assertTrue(result["restored"])
        self.assertEqual(self.files_here(), [])

    # Who can read a secret

    EXPOSED = "other users can read this secret (restrict the permissions of the file)"

    def test_exposed_secrets(self):
        self.make_tree()
        self.init()
        self.keygen()
        self.write_secret("pass", b"secret\n")
        sign = ["sign", "base.fim", "--key", "signing.key"]
        keygen = ["keygen", "--out", "a.key", "--passphrase-file", "pass"]
        for name, args in (("signing.key", sign), ("pass", keygen)):
            for mode in (0o640, 0o604, 0o644, 0o620, 0o602, 0o610):
                with self.subTest(name=name, mode=oct(mode)):
                    if WINDOWS:
                        self.run_tool("icacls", self.path(name), "/grant", "*S-1-1-0:(R)")
                    else:
                        os.chmod(self.path(name), mode)
                    code, _, stderr = self.run_fim(*args)
                    self.assertEqual((code, stderr), (3, f"fim: {name}: {self.EXPOSED}\n"))
        self.assertFalse(os.path.exists(self.path("base.fim.sig")))
        self.assertFalse(os.path.exists(self.path("a.key")))
        if WINDOWS:
            self.run_tool("icacls", self.path("signing.key"), "/remove", "*S-1-1-0")
        else:
            os.chmod(self.path("signing.key"), 0o400)
        self.sign()

    @unittest.skipUnless(WINDOWS, "only Windows has these accounts")
    def test_administrators_can_read_secrets(self):
        self.make_tree()
        self.init()
        self.keygen()
        for sid in ("*S-1-5-18", "*S-1-5-32-544"):
            self.run_tool("icacls", self.path("signing.key"), "/grant", f"{sid}:(F)")
        self.sign()
        self.run_tool("icacls", self.path("signing.key"), "/grant", "*S-1-5-32-545:(WDAC)")
        code, _, stderr = self.run_fim("sign", "base.fim", "--key", "signing.key", "--force")
        self.assertEqual((code, stderr), (3, f"fim: signing.key: {self.EXPOSED}\n"))

    @unittest.skipUnless(MACOS, "only macOS has chmod +a")
    def test_access_control_list_of_secrets(self):
        """The mode does not tell everything on macOS: an ACL can let others read the key."""
        self.make_tree()
        self.init()
        self.keygen()
        path = self.path("signing.key")
        me = pwd.getpwuid(os.getuid()).pw_name
        for rule in ("everyone allow read", "staff allow read", "everyone allow write",
                     "everyone allow writesecurity", "everyone allow chown"):
            with self.subTest(rule=rule):
                self.run_tool("chmod", "+a", rule, path)
                code, _, stderr = self.run_fim("sign", "base.fim", "--key", "signing.key")
                self.assertEqual((code, stderr), (3, f"fim: signing.key: {self.EXPOSED}\n"))
                self.run_tool("chmod", "-N", path)  # removes the whole list
        # Not "deny read": macOS puts deny entries first, so that would keep the owner out as well.
        self.run_tool("chmod", "+a", "everyone deny write", path)
        self.run_tool("chmod", "+a", "everyone allow readattr", path)
        self.run_tool("chmod", "+a", f"user:{me} allow read", path)
        self.sign()

    # sign

    def test_sign(self):
        self.make_tree()
        self.init()
        fingerprint = self.keygen()
        before = self.read("base.fim")
        baseline = self.load()
        root = baseline["root"].replace("\\", "\\\\")
        self.assertEqual(
            self.sign(),
            f"Baseline:    base.fim\nID:          {baseline['id']}\n"
            f"Created:     {baseline['created']}\nHost:        {baseline['host']}\n"
            f"Root:        {root}\nComplete:    yes\n"
            f"Key:         {fingerprint}\nSignature:   base.fim.sig\n",
        )
        self.assertEqual(self.read("base.fim"), before)
        signature = self.load("base.fim.sig")
        self.assertEqual(len(base64.b64decode(signature.pop("signature"))), 64)
        self.assertEqual(
            signature,
            {
                "format": "fim-signature",
                "version": 1,
                "algorithm": "ed25519",
                "key_fingerprint": fingerprint,
            },
        )
        code, stdout, stderr = self.run_fim("check-sig", "base.fim", "--pubkey", "signing.pub")
        expected = f"File:        base.fim\nSignature:   valid\nKey:         {fingerprint}\n"
        self.assertEqual((code, stdout, stderr), (0, expected, ""))

        code, stdout, stderr = self.run_fim("sign", "base.fim", "--key", "signing.key")
        message = "fim: base.fim.sig: already exists (use --force to replace it)\n"
        self.assertEqual((code, stdout, stderr), (2, "", message))
        self.sign("base.fim", "--force")

    def test_sign_partial_baseline(self):
        self.make_tree()
        self.write("root/denied", b"denied")
        self.deny_reading("root/denied")
        self.assertEqual(self.run_fim("init", "root", "-o", "base.fim")[0], 3)
        self.keygen()
        self.assertIn("\nComplete:    no (PARTIAL baseline)\n", self.sign())

    def test_sign_refuses(self):
        self.make_tree()
        self.init()
        self.keygen()
        self.write("bad.fim", b"{")
        self.write("empty", b"")
        args = ["--key", "signing.key"]
        code, stdout, stderr = self.run_fim("sign", "bad.fim", *args)
        self.assertEqual((code, stdout), (4, ""))
        self.assertIn("bad.fim: invalid baseline", stderr)
        self.assertEqual(
            self.run_fim("sign", "missing", *args), (4, "", "fim: missing: not found\n")
        )
        kind = "not a valid Ed25519 key of this kind in PEM form"
        if not WINDOWS:
            os.chmod(self.path("empty"), 0o600)
            os.chmod(self.path("signing.pub"), 0o600)  # or its mode would be the reason
        for key, message in (("signing.pub", kind), ("empty", kind), ("missing", "not found")):
            code, _, stderr = self.run_fim("sign", "base.fim", "--key", key)
            self.assertEqual((code, stderr), (3, f"fim: {key}: {message}\n"))
        self.assertFalse(os.path.exists(self.path("base.fim.sig")))

        os.replace(self.path("signing.key"), self.path("base.fim.sig"))
        code, _, stderr = self.run_fim("sign", "base.fim", "--key", "base.fim.sig", "--force")
        message = "the signature would replace the private key"
        self.assertEqual((code, stderr), (2, f"fim: base.fim.sig: {message}\n"))
        self.assertTrue(self.read("base.fim.sig").startswith(b"-----BEGIN PRIVATE KEY"))

    # Verification

    def test_valid_signature(self):
        fingerprint = self.make_signed()
        valid = f"\nSignature:   valid (key {fingerprint[7:15]})\n"
        key = ["--pubkey", "signing.pub"]
        self.assertIn(valid, self.scan([], 0, *key))
        code, stdout, stderr = self.run_fim("info", "base.fim", *key)
        self.assertEqual((code, stderr), (0, ""))
        self.assertIn(valid, stdout)

        info = self.run_json("info", "base.fim", *key, code=None)["baseline"]
        self.assertEqual((info["signature"], info["key_fingerprint"]), ("valid", fingerprint))
        report = self.run_json("scan", "-b", "base.fim", *key, "--report", "report.json")
        self.assertEqual(report["baseline"]["signature"], "valid")
        self.assertEqual(report["baseline"]["key_fingerprint"], fingerprint)
        text = self.export_bytes("report.json").decode("utf-8")  # verifies nothing
        self.assertIn("\nSignature:   not checked\n", text)
        self.assertNotIn(valid, text)

        self.write("root/new", b"new")
        self.scan(["[NEW]  new"], 1, *key)
        self.record("new.fim")
        self.sign("new.fim")
        _, stdout, _ = self.run_fim("diff", "base.fim", "new.fim", *key)
        self.assertEqual(stdout.count(valid), 2)

    def test_edited_report_signature(self):
        self.make_signed()
        report = self.run_json("scan", "-b", "base.fim", "--pubkey", "signing.pub")
        fingerprint = report["baseline"]["key_fingerprint"]
        for signature, key in (
            ("valid", None),
            ("valid", "sha256:0"),
            ("none", fingerprint),
            ("not_checked", fingerprint),
            ("other", None),
        ):
            with self.subTest(signature=signature, key=key):
                report["baseline"].update(signature=signature, key_fingerprint=key)
                if key is None:
                    del report["baseline"]["key_fingerprint"]
                self.rewrite_file("edited.json", json.dumps(report).encode())
                self.assertEqual(self.run_fim("export", "edited.json")[0], 4)

    def test_tampered_baseline(self):
        self.make_signed()
        original = self.read("base.fim")
        host = original.index(b'"host": "') + len(b'"host": "')
        digest = original.index(b'"hash": "sha256:') + len(b'"hash": "sha256:')
        positions = {
            "still valid": (host, b"#"),
            "a digest": (digest, b"0" if original[digest : digest + 1] != b"0" else b"1"),
            "not JSON": (0, b"["),  # exit 5 and not 4, so it was not parsed first
            "last byte": (len(original) - 1, b" "),
        }
        for name, (position, byte) in positions.items():
            with self.subTest(name):
                data = original[:position] + byte + original[position + 1 :]
                self.assertNotEqual(data, original)
                self.rewrite_file("base.fim", data)
                self.check_not_trusted(CHANGED, subject="base.fim")
        for name, data in (("longer", original + b"\n"), ("shorter", original[:-1])):
            with self.subTest(name):
                self.rewrite_file("base.fim", data)
                self.check_not_trusted(CHANGED, subject="base.fim")
        self.rewrite_file("base.fim", original)
        self.scan([], 0, "--pubkey", "signing.pub")

    def test_tampered_signature(self):
        self.make_signed()
        good = self.load("base.fim.sig")
        raw = bytearray(base64.b64decode(good["signature"]))
        for position in (0, 31, 32, 63):
            with self.subTest(position=position):
                raw[position] ^= 1
                edited = dict(good, signature=base64.b64encode(raw).decode())
                self.rewrite_file("base.fim.sig", json.dumps(edited).encode())
                raw[position] ^= 1
                self.check_not_trusted(CHANGED, subject="base.fim")
        text = json.dumps(good).encode()
        cases = {
            "truncated": (text[:-20], "invalid signature: not valid JSON, or incomplete"),
            "empty": (b"", "invalid signature: the file is empty"),
            "too large": (text + b" " * 65536, "too large"),
            "algorithm": (
                json.dumps(dict(good, algorithm="none")).encode(),
                'invalid signature: unknown or missing "algorithm"',
            ),
            "field": (json.dumps(dict(good, x=1)).encode(), "invalid signature: unknown field"),
            "short": (
                json.dumps(dict(good, signature="AAAA")).encode(),
                'invalid signature: invalid or missing "signature"',
            ),
        }
        for name, (content, message) in cases.items():
            with self.subTest(name):
                self.rewrite_file("base.fim.sig", content)
                self.check_not_trusted(message)

    def test_wrong_key(self):
        signer = self.make_signed()
        other = self.keygen("other.key")
        message = f"signed with another key ({signer[7:15]}, not {other[7:15]})"
        self.check_not_trusted(message, pubkey="other.pub")
        # The fingerprint is only a hint. Editing it does not help an attacker.
        edited = dict(self.load("base.fim.sig"), key_fingerprint=other)
        self.rewrite_file("base.fim.sig", json.dumps(edited).encode())
        self.check_not_trusted(CHANGED, subject="base.fim", pubkey="other.pub")

    def test_missing_signature(self):
        self.make_signed()
        os.remove(self.path("base.fim.sig"))
        self.check_not_trusted(NO_SIGNATURE)
        self.assertIn("\nSignature:   none\n", self.scan([], 0))
        report = self.run_json("scan", "-b", "base.fim")
        self.assertEqual(report["baseline"]["signature"], "none")
        self.assertNotIn("key_fingerprint", report["baseline"])
        self.mkdir("base.fim.sig")
        self.check_not_trusted("is a directory")

    def test_signature_is_link(self):
        self.make_signed()
        os.replace(self.path("base.fim.sig"), self.path("elsewhere"))
        self.symlink("elsewhere", "base.fim.sig")
        self.check_not_trusted("is not a regular file")

    def test_signature_not_checked(self):
        """Only a warning, which does not change the exit code."""
        self.make_signed()
        self.rewrite_file("base.fim.sig", b"not even a signature")
        errors = [self.not_checked("base.fim")]
        self.assertIn("\nSignature:   not checked\n", self.scan([], 0, errors=errors))
        self.write("root/new", b"new")
        self.scan(["[NEW]  new"], 1, errors=errors)
        warning = f"fim: {errors[0]}\n"
        report = self.run_json("scan", "-b", "base.fim", code=1, errors=warning)
        self.assertEqual(report["baseline"]["signature"], "not_checked")
        code, stdout, stderr = self.run_fim("info", "base.fim")
        self.assertEqual((code, stderr), (0, warning))
        self.assertIn("\nSignature:   not checked\n", stdout)

    def test_invalid_public_key(self):
        """Exit 3: this says nothing about the signature."""
        self.make_signed()
        kind = "not a valid Ed25519 key of this kind in PEM form"
        self.write("junk", b"junk")
        for name, message in (("signing.key", kind), ("junk", kind), ("missing", "not found")):
            self.check_not_trusted(message, code=3, subject=name, pubkey=name)

    def test_diff_signatures(self):
        """Both must be valid, and neither is parsed before."""
        self.make_signed()
        self.record("new.fim")
        key = ["--pubkey", "signing.pub"]
        self.rewrite_file("base.fim", b"{")  # would be exit 4
        for args in (["new.fim", "base.fim"], ["base.fim", "new.fim"]):
            code, stdout, stderr = self.run_fim("diff", *args, *key)
            first = args[0]
            message = f"{first}.sig: {NO_SIGNATURE}" if first == "new.fim" else f"{first}: {CHANGED}"
            self.assertEqual((code, stdout, stderr), (5, "", f"fim: {message}\n"))
        self.sign("new.fim")
        code, stdout, stderr = self.run_fim("diff", "new.fim", "base.fim", *key)
        self.assertEqual((code, stdout, stderr), (5, "", f"fim: base.fim: {CHANGED}\n"))

    def test_report_does_not_replace_signature_or_key(self):
        self.make_signed()
        for name in ("base.fim.sig", "signing.pub"):
            before = self.read(name)
            code, stdout, stderr = self.run_fim(
                "scan", "-b", "base.fim", "--pubkey", "signing.pub", "--report", name, "--force"
            )
            message = "the report would replace a file that is being read"
            self.assertEqual((code, stdout, stderr), (2, "", f"fim: {name}: {message}\n"))
            self.assertEqual(self.read(name), before)

    def test_rollback(self):
        """An old baseline has a valid signature. Only its ID or date can reveal it."""
        self.make_signed()
        old = self.load()
        for name in ("base.fim", "base.fim.sig"):
            shutil.copyfile(self.path(name), self.path(f"kept-{name}"))
        self.write("root/malware", b"malware")
        time.sleep(1.1)  # the creation times must differ
        self.init("--force")
        self.sign("base.fim", "--force")
        new = self.load()
        key = ["--pubkey", "signing.pub"]
        expected = ["--expect-id", new["id"]]
        recent = ["--not-before", new["created"]]
        self.scan([], 0, *key, *expected, *recent)

        for name in ("base.fim", "base.fim.sig"):
            os.replace(self.path(f"kept-{name}"), self.path(name))
        stdout = self.scan(["[NEW]  malware"], 1, *key)
        self.assertIn("\nSignature:   valid ", stdout)
        wrong_id = f"fim: base.fim: not the expected baseline: its ID is {old['id']}\n"
        too_old = f"fim: base.fim: older than allowed: it was created {old['created']}\n"
        for extra, message in ((expected, wrong_id), (recent, too_old)):
            for command in (["scan", "-b", "base.fim"], ["info", "base.fim"]):
                for pubkey in (key, []):
                    with self.subTest(command=command, extra=extra, pubkey=pubkey):
                        warning = "" if pubkey else f"fim: {self.not_checked('base.fim')}\n"
                        self.assertEqual(
                            self.run_fim(*command, *extra, *pubkey), (4, "", warning + message)
                        )
        self.scan(["[NEW]  malware"], 1, *key, "--not-before", old["created"])
        self.scan(["[NEW]  malware"], 1, *key, "--not-before", old["created"][:10])
        # The signature comes first.
        self.rewrite_file("base.fim", self.read("base.fim") + b" ")
        self.assertEqual(self.run_fim("info", "base.fim", *key, *expected)[0], 5)

    # Checksum files

    def make_checksums(self):
        """Makes two files, a key and a signed checksum file. Returns the key's fingerprint."""
        lines = [f"{self.write(name, name.encode())}  {name}\n" for name in ("one", "two")]
        self.write("SUMS", "".join(lines).encode())
        fingerprint = self.keygen()
        self.sign("SUMS")
        return fingerprint

    VERIFY = ["verify", "--checksum-file", "SUMS"]
    KEY = ["--pubkey", "signing.pub"]

    def check_sums_refused(self, code, message, *args, subject="SUMS"):
        """No file may be mentioned, so nothing in the checksum file was used."""
        for options in ([], ["-f", "json"], ["--quiet"], ["--ignore-missing"]):
            result = self.run_fim(*self.VERIFY, *(args or self.KEY), *options)
            self.assertEqual(result, (code, "", f"fim: {subject}: {message}\n"))

    def test_signed_checksums(self):
        fingerprint = self.make_checksums()
        os.remove(self.path("SUMS.sig"))
        digests = [line.split()[0].decode() for line in self.read("SUMS").splitlines()]
        self.assertEqual(
            self.sign("SUMS"),
            f"Checksums:   SUMS\n  sha256:{digests[0]}  one\n  sha256:{digests[1]}  two\n"
            f"Key:         {fingerprint}\nSignature:   SUMS.sig\n",
        )
        code, stdout, stderr = self.run_fim("check-sig", "SUMS", *self.KEY)
        expected = f"File:        SUMS\nSignature:   valid\nKey:         {fingerprint}\n"
        self.assertEqual((code, stdout, stderr), (0, expected, ""))

        code, stdout, stderr = self.run_fim(*self.VERIFY, *self.KEY)
        self.assertEqual((code, stderr), (0, ""))
        valid = f"Signature:   valid (key {fingerprint[7:15]})\n\n"
        self.assertTrue(stdout.startswith(valid + "one: Verified\ntwo: Verified\n"), stdout)
        code, stdout, _ = self.run_fim(*self.VERIFY, *self.KEY, "--quiet")
        self.assertEqual((code, stdout), (0, "Result: ALL VERIFIED (exit 0)\n"))

        # A valid signature does not hide a file that differs or is missing.
        self.rewrite_file("one", b"changed")
        self.assertEqual(self.run_fim(*self.VERIFY, *self.KEY)[0], 1)
        os.remove(self.path("one"))
        self.assertEqual(self.run_fim(*self.VERIFY, *self.KEY)[0], 3)
        self.assertEqual(self.run_fim(*self.VERIFY, *self.KEY, "--ignore-missing")[0], 0)

    def test_checksums_without_pubkey(self):
        self.make_checksums()
        code, stdout, stderr = self.run_fim(*self.VERIFY)
        warning = "fim: SUMS.sig: warning: the signature was not checked (use --pubkey)\n"
        self.assertEqual((code, stderr), (0, warning))
        self.assertNotIn("Signature:", stdout)
        os.remove(self.path("SUMS.sig"))
        self.assertEqual(self.run_fim(*self.VERIFY)[::2], (0, ""))

    def test_tampered_checksums(self):
        self.make_checksums()
        original = self.read("SUMS")
        signature = self.read("SUMS.sig")
        # Exit 5 also for what the parser would refuse, so it was verified before it was parsed.
        for data in (original[:-1], original + b"junk\n", b"junk\n", b"", b"{}"):
            with self.subTest(data=data[-8:]):
                self.rewrite_file("SUMS", data)
                self.check_sums_refused(5, CHANGED)
        self.rewrite_file("SUMS", original)

        self.keygen("other.key")
        other = self.run_fim(*self.VERIFY, "--pubkey", "other.pub")
        self.assertEqual((other[0], other[1]), (5, ""))
        self.assertIn("SUMS.sig: signed with another key", other[2])
        self.rewrite_file("SUMS.sig", signature[:-5])
        code, stdout, stderr = self.run_fim(*self.VERIFY, *self.KEY)
        self.assertEqual((code, stdout), (5, ""))
        self.assertIn("SUMS.sig: invalid signature", stderr)
        os.remove(self.path("SUMS.sig"))
        self.check_sums_refused(5, NO_SIGNATURE, subject="SUMS.sig")

        # Neither kind can stand for the other.
        self.make_tree()
        self.init()
        self.sign()
        shutil.copyfile(self.path("base.fim.sig"), self.path("SUMS.sig"))
        self.check_sums_refused(5, CHANGED)

    @unittest.skipUnless(LINUX, "makes signatures that fim refuses to make, with openssl")
    def test_strict_checksums(self):
        """The holder of the key signed the file, but a line in it is not allowed."""
        fingerprint = self.make_checksums()
        good = self.read("SUMS")
        digest = good[:64]
        rule = (
            "line 3 is not allowed in a signed checksum file (it needs a known algorithm, a "
            "digest and a file name without a path)"
        )
        self.mkdir("dir")
        self.write("dir/file", b"one")
        bad = [digest + b"  " + name for name in (b"dir/file", b"..", b"../one", b"C:one", b"a\0b")]
        bad += [digest[:-1] + b"  one", b"MD5 (one) = " + b"0" * 32, b"", b"# comment"]
        bad += [digest + b"  " + os.fsencode(self.path("one")), b"\\" + digest + b"  a\\\\b"]
        for line in bad:
            with self.subTest(line=line):
                self.rewrite_file("SUMS", good + line + b"\n")
                os.remove(self.path("SUMS.sig"))
                code, stdout, stderr = self.run_fim("sign", "SUMS", "--key", "signing.key")
                self.assertEqual((code, stdout, stderr), (4, "", f"fim: SUMS: {rule}\n"))
                self.assertFalse(os.path.exists(self.path("SUMS.sig")))

                sign = ["pkeyutl", "-sign", "-rawin", "-inkey", "signing.key", "-in", "SUMS"]
                document = {
                    "format": "fim-signature",
                    "version": 1,
                    "algorithm": "ed25519",
                    "key_fingerprint": fingerprint,
                    "signature": base64.b64encode(self.openssl(*sign)).decode(),
                }
                self.write("SUMS.sig", json.dumps(document).encode())
                self.assertEqual(self.run_fim("check-sig", "SUMS", *self.KEY)[0], 0)
                self.check_sums_refused(4, rule)

    def test_sign_empty_checksums(self):
        self.keygen()
        self.write("SUMS", b"")
        result = self.run_fim("sign", "SUMS", "--key", "signing.key")
        self.assertEqual(result, (4, "", "fim: SUMS: contains no checksums\n"))

    # The configuration of OpenSSL

    def test_openssl_configuration_is_ignored(self):
        """This one leaves OpenSSL without any algorithm. Others can load a library."""
        self.write(
            "openssl.cnf",
            b"openssl_conf = init\n[init]\nproviders = list\n[list]\nnull = empty\n"
            b"[empty]\nactivate = 1\n",
        )
        digest = self.write("file", b"content")
        env = dict(os.environ, OPENSSL_CONF=self.path("openssl.cnf"), OPENSSL_MODULES=self.dir)
        code, stdout, stderr = self.run_fim("hash", "file", env=env)
        self.assertEqual((code, stderr), (0, ""))
        self.assertIn(f"sha256:{digest}", stdout)
        self.assertEqual(self.run_fim("keygen", "--out", "a.key", "--no-passphrase", env=env)[0], 0)

    # Other programs

    def openssl(self, *args):
        return subprocess.run(
            ["openssl", *args], cwd=self.dir, capture_output=True, timeout=60, check=True
        ).stdout

    @unittest.skipUnless(LINUX, "other systems may have an old openssl")
    def test_openssl_understands_fim(self):
        self.write_secret("pass", b"secret")
        self.make_tree()
        self.init()
        fingerprint = self.keygen("signing.key", "--passphrase-file", "pass")
        self.sign("base.fim", "--passphrase-file", "pass")
        self.write("raw", base64.b64decode(self.load("base.fim.sig")["signature"]))
        verify = ["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "signing.pub"]
        output = self.openssl(*verify, "-in", "base.fim", "-sigfile", "raw")
        self.assertIn(b"Signature Verified Successfully", output)
        public = self.openssl("pkey", "-in", "signing.key", "-passin", "file:pass", "-pubout")
        self.assertEqual(public, self.read("signing.pub"))
        self.write("der", self.openssl("pkey", "-pubin", "-in", "signing.pub", "-outform", "DER"))
        digest = self.openssl("dgst", "-sha256", "-r", "der").split()[0].decode()
        self.assertEqual(fingerprint, f"sha256:{digest}")

    @unittest.skipUnless(LINUX, "other systems may have an old openssl")
    def test_fim_understands_openssl(self):
        self.write_secret("pass", b"secret")
        self.make_tree()
        self.init()
        cipher = ["-aes-256-cbc", "-pass", "file:pass"]
        self.openssl("genpkey", "-algorithm", "ED25519", *cipher, "-out", "signing.key")
        os.chmod(self.path("signing.key"), 0o600)
        self.openssl(
            "pkey", "-in", "signing.key", "-passin", "file:pass", "-pubout", "-out", "signing.pub"
        )
        self.sign("base.fim", "--passphrase-file", "pass")
        self.scan([], 0, "--pubkey", "signing.pub")

        self.openssl("genpkey", "-algorithm", "RSA", "-out", "rsa.key")
        os.chmod(self.path("rsa.key"), 0o600)
        code, _, stderr = self.run_fim("sign", "base.fim", "--key", "rsa.key", "--force")
        message = "not a valid Ed25519 key of this kind in PEM form"
        self.assertEqual((code, stderr), (3, f"fim: rsa.key: {message}\n"))
