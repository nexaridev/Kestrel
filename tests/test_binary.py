import contextlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path
from kestrel.cli import main
from kestrel.core.analysis import analyze, RenderTask
from kestrel.core.models import Kind, ModuleEntry
from kestrel.core.decompiler import ExternalDecompiler


def build_pe(managed=True, pe64=False):
    data = bytearray(0x600)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    optional_size = 240 if pe64 else 224
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664 if pe64 else 0x14c, 1, 0, 0, 0, optional_size, 0x2002)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x20b if pe64 else 0x10b)
    struct.pack_into("<I", data, optional + 60, 0x200)
    directory_offset = 112 if pe64 else 96
    struct.pack_into("<I", data, optional + directory_offset - 4, 16)
    section = optional + optional_size
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x400, 0x2000, 0x400, 0x200)
    if managed:
        struct.pack_into("<II", data, optional + directory_offset + 14 * 8, 0x2000, 72)
        struct.pack_into("<IHHIIII", data, 0x200, 72, 2, 5, 0x2080, 96, 1, 0)
        metadata = bytearray(96)
        metadata[:4] = b"BSJB"
        struct.pack_into("<I", metadata, 12, 12)
        metadata[16:28] = b"v4.0.30319\0\0"
        struct.pack_into("<HH", metadata, 28, 0, 1)
        struct.pack_into("<II", metadata, 32, 64, 8)
        metadata[40:49] = b"#Strings\0"
        metadata[64:72] = b"Demo\0X\0\0"
        data[0x280:0x2e0] = metadata
    return bytes(data)


class BinaryTests(unittest.TestCase):
    def inspect(self, data):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.dll"
            path.write_bytes(data)
            return analyze(str(path))

    def test_managed_pe32_and_pe64(self):
        for pe64 in (False, True):
            with self.subTest(pe64=pe64):
                result = self.inspect(build_pe(pe64=pe64))
                self.assertIsNone(result.error)
                self.assertEqual(result.format, ".NET managed PE")
                self.assertEqual(result.python_version, "Not applicable")
                self.assertEqual(result.properties["Metadata runtime signature"], "v4.0.30319")
                entry = next(e for e in result.entries if e.name == "#Strings")
                self.assertEqual(entry.payload, b"Demo\0X\0\0")

    def test_native_pe_is_not_reported_as_python(self):
        result = self.inspect(build_pe(managed=False))
        self.assertIsNone(result.error)
        self.assertEqual(result.format, "Windows PE (native inspection)")
        self.assertEqual(result.properties["Architecture"], "x86")

    def test_truncated_metadata_preserves_sections(self):
        data = bytearray(build_pe())
        struct.pack_into("<I", data, 0x280 + 32, 5000)
        result = self.inspect(data)
        self.assertIsNone(result.error)
        self.assertTrue(any("outside" in w for w in result.warnings))
        self.assertTrue(any(e.kind is Kind.NATIVE for e in result.entries))

    def test_truncated_header_has_clear_error(self):
        result = self.inspect(b"MZ" + bytes(10))
        self.assertIn("Truncated", result.error)

    def test_cli_hex_never_modifies_input(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.bin"
            original = b"abcdef"
            path.write_bytes(original)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(["hex", str(path), "--offset", "0x2", "--length", "2"])
            self.assertEqual(status, 0)
            self.assertEqual(json.loads(output.getvalue())["hex"], b"cd".hex())
            self.assertEqual(path.read_bytes(), original)

    def test_native_strings_view_reads_strings(self):
        entry = ModuleEntry(".text", Kind.NATIVE, "pe", payload=b"hello world\0")
        text, _ = RenderTask(entry, "strings", ExternalDecompiler())._render()
        self.assertIn("hello world", text)

    def test_metadata_streams_share_the_total_read_budget(self):
        from unittest.mock import patch
        with patch("kestrel.core.binary.MAX_TOTAL", 1536):
            result = self.inspect(build_pe())
        self.assertIsNone(result.error)
        self.assertFalse(any(e.name == "#Strings" for e in result.entries))
        self.assertTrue(any("total read limit" in warning for warning in result.warnings))
