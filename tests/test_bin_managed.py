import io
import struct
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch
from kestrel.core.analysis import analyze
from kestrel.core.managed import decompile


def png():
    def chunk(kind,data):
        return struct.pack("!I",len(data))+kind+data+struct.pack("!I",zlib.crc32(kind+data)&0xffffffff)
    return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack("!IIBBBBB",1,1,8,2,0,0,0))+chunk(b"IDAT",zlib.compress(b"\0\xff\0\0"))+chunk(b"IEND",b"")


class BinTests(unittest.TestCase):
    def test_embedded_images_and_zip_members(self):
        archive=io.BytesIO()
        with zipfile.ZipFile(archive,"w") as package:
            package.writestr("notes.txt","harmless text")
        original=b"BINARY PREFIX"+png()+b"gap"+archive.getvalue()
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"sample.bin"
            path.write_bytes(original)
            result=analyze(str(path))
            self.assertIsNone(result.error)
            self.assertEqual(result.format,"Binary signature inspection")
            self.assertTrue(any(e.content_type=="image" for e in result.entries))
            self.assertTrue(any(e.name.endswith("notes.txt") and e.payload==b"harmless text" for e in result.entries))
            self.assertEqual(path.read_bytes(),original)

    def test_truncated_png_is_a_warning(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"sample.bin"
            path.write_bytes(b"abc"+png()[:-8])
            result=analyze(str(path))
            self.assertIsNone(result.error)
            self.assertTrue(result.warnings)
            self.assertFalse(any(e.content_type=="image" for e in result.entries))

    def test_missing_managed_backend_is_explicit(self):
        with patch("kestrel.core.managed.backend", return_value=None):
            text,warnings=decompile("sample.dll")
        self.assertIn("unavailable",text)
        self.assertTrue(warnings)
