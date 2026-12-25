"""Regression for encrypted ZIP data failure after an accepted header."""

import os
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path


SEVEN_ZIP = Path(os.environ.get("SEVEN_ZIP", "./_o/7zz")).resolve()


def crc_table():
    table = []
    for n in range(256):
        value = n
        for _ in range(8):
            value = (value >> 1) ^ (0xEDB88320 if value & 1 else 0)
        table.append(value)
    return table


CRC_TABLE = crc_table()


def decrypt_header(data, password):
    keys = [0x12345678, 0x23456789, 0x34567890]

    def update(byte):
        keys[0] = CRC_TABLE[(keys[0] ^ byte) & 255] ^ (keys[0] >> 8)
        keys[1] = ((keys[1] + (keys[0] & 255)) * 0x8088405 + 1) & 0xFFFFFFFF
        keys[2] = CRC_TABLE[(keys[2] ^ (keys[1] >> 24)) & 255] ^ (keys[2] >> 8)

    for byte in password:
        update(byte)
    output = bytearray()
    for byte in data:
        key = keys[2] | 2
        plain = byte ^ (((key * (key ^ 1)) >> 8) & 255)
        output.append(plain)
        update(plain)
    return bytes(output)


def data_offset(archive):
    with zipfile.ZipFile(archive) as zf:
        info = zf.infolist()[0]
    data = archive.read_bytes()
    offset = info.header_offset
    assert data[offset:offset + 4] == b"PK\x03\x04"
    return offset + 30 + int.from_bytes(data[offset + 26:offset + 28], "little") + int.from_bytes(
        data[offset + 28:offset + 30], "little"
    )


def run(*args):
    return subprocess.run(
        [str(SEVEN_ZIP), *map(str, args)],
        input=b"",
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=20,
        check=False,
    )


class LateFailureTest(unittest.TestCase):
    def test_large_aes_trailer_reports_failure_without_crashing_or_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "data.txt"
            source.write_bytes(b"A" * 65536)
            archive = root / "protected.zip"
            result = run("a", "-bd", "-tzip", "-mm=Deflate", "-mem=AES256", "-psecret", archive, source)
            self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))

            data = bytearray(archive.read_bytes())
            with zipfile.ZipFile(archive) as zf:
                info = zf.infolist()[0]
            central = data.find(b"PK\x01\x02")
            self.assertEqual(central, data_offset(archive) + info.compress_size)
            # Insert over 4 MiB of trailing ciphertext before the WinZip AES MAC.
            # The decompressor stops at the end of the deflate stream, then
            # SkipStreamData consumes the trailer and reports progress.
            trailer = b"\0" * (5 * 1024 * 1024)
            data[central - 10:central - 10] = trailer
            packed_size = info.compress_size + len(trailer)
            struct.pack_into("<I", data, info.header_offset + 18, packed_size)
            struct.pack_into("<I", data, central + len(trailer) + 20, packed_size)
            eocd = data.rfind(b"PK\x05\x06")
            struct.pack_into("<I", data, eocd + 16, central + len(trailer))
            archive.write_bytes(data)

            dest = root / "dest"
            dest.mkdir()
            target = dest / source.name
            target.write_bytes(b"ORIGINAL-CONTENT")
            result = run("x", "-bd", "-y", "-aoa", "-psecret", "-o" + str(dest), archive)
            self.assertEqual(result.returncode, 2, result.stdout.decode(errors="replace"))
            self.assertEqual(target.read_bytes(), b"ORIGINAL-CONTENT")

    def test_wrong_zipcrypto_password_with_matching_verifier_preserves_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "data.txt"
            source.write_bytes(b"archive contents\n")
            archive = root / "protected.zip"
            result = run("a", "-bd", "-tzip", "-mem=ZipCrypto", "-psecret", archive, source)
            self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
            dest = root / "dest"
            dest.mkdir()
            target = dest / source.name
            original = b"ORIGINAL-CONTENT"

            header = archive.read_bytes()[data_offset(archive):][:12]
            expected = decrypt_header(header, b"secret")[-1]
            candidate = next(
                (f"wrong-{n}" for n in range(10000)
                 if decrypt_header(header, f"wrong-{n}".encode())[-1] == expected),
                None,
            )
            self.assertIsNotNone(candidate)
            target.write_bytes(original)
            os.chmod(target, 0o600)
            os.utime(target, (946684800, 946684800))
            before = target.stat()
            result = run("x", "-bd", "-y", "-aoa", "-p" + candidate, "-o" + str(dest), archive)
            self.assertNotEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
            self.assertEqual(target.read_bytes(), original)
            self.assertEqual(target.stat().st_mtime_ns, before.st_mtime_ns)
            if os.name == "posix":
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_corrupt_aes_data_preserves_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "data.txt"
            source.write_bytes(b"archive contents\n")
            archive = root / "protected.zip"
            result = run("a", "-bd", "-tzip", "-mem=AES256", "-psecret", archive, source)
            self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
            data = bytearray(archive.read_bytes())
            # AES-256 has a 16-byte salt and a two-byte password verifier.
            data[data_offset(archive) + 18 + 2] ^= 0x01
            archive.write_bytes(data)
            dest = root / "dest"
            dest.mkdir()
            target = dest / source.name
            original = b"ORIGINAL-CONTENT"
            target.write_bytes(original)
            os.chmod(target, 0o600)
            os.utime(target, (946684800, 946684800))
            before = target.stat()
            result = run("x", "-bd", "-y", "-aoa", "-psecret", "-o" + str(dest), archive)
            self.assertNotEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
            self.assertEqual(target.read_bytes(), original)
            self.assertEqual(target.stat().st_mtime_ns, before.st_mtime_ns)
            if os.name == "posix":
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_prompt_for_password_once_before_two_pass_decode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "data.txt"
            source.write_bytes(b"archive contents\n")
            archive = root / "protected.zip"
            result = run("a", "-bd", "-tzip", "-mem=AES256", "-psecret", archive, source)
            self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
            dest = root / "dest"
            dest.mkdir()
            result = subprocess.run(
                [str(SEVEN_ZIP), "x", "-bd", "-y", "-o" + str(dest), str(archive)],
                input=b"secret\n",
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=20,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
            self.assertEqual(result.stdout.count(b"Enter password:"), 1)
            self.assertEqual((dest / source.name).read_bytes(), source.read_bytes())

    def test_multiple_encrypted_entries_are_reopened_for_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = root / "first.txt"
            second = root / "second.txt"
            first.write_bytes(b"one\n")
            second.write_bytes(b"two\n")
            archive = root / "protected.zip"
            result = run("a", "-bd", "-tzip", "-mem=AES256", "-psecret", archive, first, second)
            self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
            dest = root / "dest"
            dest.mkdir()
            result = run("x", "-bd", "-y", "-psecret", "-o" + str(dest), archive)
            self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
            self.assertEqual((dest / first.name).read_bytes(), first.read_bytes())
            self.assertEqual((dest / second.name).read_bytes(), second.read_bytes())


if __name__ == "__main__":
    unittest.main()
