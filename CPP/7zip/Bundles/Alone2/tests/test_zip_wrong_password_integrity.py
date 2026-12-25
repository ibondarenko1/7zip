"""Integration regression for encrypted ZIP extraction into existing files.

Run with: SEVEN_ZIP=./_o/7zz python3 -m unittest discover -s tests -v
"""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path


SEVEN_ZIP = Path(os.environ.get("SEVEN_ZIP", Path(__file__).resolve().parents[1] / "_o/7zz")).resolve()
ORIGINAL = b"ORIGINAL-CONTENT"
REPLACEMENT = b"archive contents\n"


def run(*args):
    return subprocess.run(
        [str(SEVEN_ZIP), *map(str, args)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=30,
        check=False,
    )


class WrongPasswordIntegrityTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        source = self.root / "a.txt"
        source.write_bytes(REPLACEMENT)
        self.archives = {}
        for mode in ("ZipCrypto", "AES256"):
            archive = self.root / (mode + ".zip")
            result = run("a", "-bd", "-tzip", "-mem=" + mode, "-psecret", archive, source)
            self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
            self.archives[mode] = archive

    def extract(self, archive, dest, password, overwrite="-aoa"):
        return run("x", "-bd", overwrite, "-p" + password, "-o" + str(dest), archive)

    def test_wrong_password_keeps_existing_files_for_all_overwrite_modes(self):
        for mode, archive in self.archives.items():
            for overwrite in ("-aoa", "-aot", "-aou"):
                with self.subTest(encryption=mode, overwrite=overwrite):
                    dest = self.root / (mode + overwrite)
                    dest.mkdir()
                    target = dest / "a.txt"
                    target.write_bytes(ORIGINAL)
                    os.chmod(target, 0o600)
                    os.utime(target, (946684800, 946684800))
                    before = target.stat()
                    result = self.extract(archive, dest, "wrong", overwrite)
                    self.assertNotEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
                    self.assertEqual(target.read_bytes(), ORIGINAL)
                    self.assertEqual(target.stat().st_mtime_ns, before.st_mtime_ns)
                    if os.name == "posix":
                        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(sorted(p.name for p in dest.iterdir()), ["a.txt"])

    def test_wrong_password_creates_no_file_in_empty_destination(self):
        for mode, archive in self.archives.items():
            for overwrite in ("-aoa", "-aos"):
                with self.subTest(encryption=mode, overwrite=overwrite):
                    dest = self.root / (mode + overwrite + "-empty")
                    dest.mkdir()
                    result = self.extract(archive, dest, "wrong", overwrite)
                    self.assertNotEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
                    self.assertEqual(list(dest.iterdir()), [])

    def test_skip_existing_does_not_require_password(self):
        for mode, archive in self.archives.items():
            with self.subTest(encryption=mode):
                dest = self.root / (mode + "-skip")
                dest.mkdir()
                target = dest / "a.txt"
                target.write_bytes(ORIGINAL)
                result = self.extract(archive, dest, "wrong", "-aos")
                self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
                self.assertEqual(target.read_bytes(), ORIGINAL)

    def interactive_extract(self, archive, dest, answer, password="wrong"):
        return subprocess.run(
            [str(SEVEN_ZIP), "x", "-bd", "-p" + password, "-o" + str(dest), str(archive)],
            input=answer.encode() + b"\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=30,
            check=False,
        )

    def test_interactive_overwrite_decisions(self):
        for mode, archive in self.archives.items():
            for answer in ("n", "s", "y", "a", "u", "q"):
                with self.subTest(encryption=mode, answer=answer):
                    dest = self.root / (mode + "-interactive-" + answer)
                    dest.mkdir()
                    target = dest / "a.txt"
                    target.write_bytes(ORIGINAL)
                    result = self.interactive_extract(archive, dest, answer)
                    expected_exit = 0 if answer in ("n", "s") else None
                    if expected_exit is not None:
                        self.assertEqual(result.returncode, expected_exit, result.stdout.decode(errors="replace"))
                    else:
                        self.assertNotEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
                    self.assertEqual(target.read_bytes(), ORIGINAL)
                    self.assertEqual(sorted(p.name for p in dest.iterdir()), ["a.txt"])
            with self.subTest(encryption=mode, answer="yes-correct"):
                dest = self.root / (mode + "-interactive-correct")
                dest.mkdir()
                target = dest / "a.txt"
                target.write_bytes(ORIGINAL)
                result = self.interactive_extract(archive, dest, "y", "secret")
                self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
                self.assertEqual(target.read_bytes(), REPLACEMENT)
                self.assertEqual(result.stdout.count(b"? (Y)es"), 1)
            with self.subTest(encryption=mode, answer="automatic-yes"):
                dest = self.root / (mode + "-automatic-yes")
                dest.mkdir()
                target = dest / "a.txt"
                target.write_bytes(ORIGINAL)
                result = run("x", "-bd", "-y", "-pwrong", "-o" + str(dest), archive)
                self.assertNotEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
                self.assertEqual(target.read_bytes(), ORIGINAL)

    def test_correct_password_still_overwrites(self):
        for mode, archive in self.archives.items():
            with self.subTest(encryption=mode):
                dest = self.root / (mode + "-correct")
                dest.mkdir()
                (dest / "a.txt").write_bytes(ORIGINAL)
                result = self.extract(archive, dest, "secret")
                self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
                self.assertEqual((dest / "a.txt").read_bytes(), REPLACEMENT)

    def test_missing_password_keeps_existing_file(self):
        for mode, archive in self.archives.items():
            with self.subTest(encryption=mode):
                dest = self.root / (mode + "-missing")
                dest.mkdir()
                (dest / "a.txt").write_bytes(ORIGINAL)
                result = run("x", "-bd", "-y", "-aoa", "-o" + str(dest), archive)
                self.assertNotEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
                self.assertEqual((dest / "a.txt").read_bytes(), ORIGINAL)

    def test_plain_zip_and_test_mode_unchanged(self):
        source = self.root / "a.txt"
        archive = self.root / "plain.zip"
        result = run("a", "-bd", "-tzip", archive, source)
        self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
        dest = self.root / "plain-dest"
        dest.mkdir()
        (dest / "a.txt").write_bytes(ORIGINAL)
        result = run("x", "-bd", "-y", "-aoa", "-o" + str(dest), archive)
        self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
        self.assertEqual((dest / "a.txt").read_bytes(), REPLACEMENT)
        for mode, encrypted in self.archives.items():
            with self.subTest(encryption=mode):
                result = run("t", "-bd", "-psecret", encrypted)
                self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))


if __name__ == "__main__":
    unittest.main()
