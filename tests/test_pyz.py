import marshal
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from kestrel.core import pyz
from kestrel.core.analysis import analyze
from test_container import build_archive


class PyzTests(unittest.TestCase):
    def test_real_layout_recovers_good_entries_and_reports_bad_entries(self):
        blob = zlib.compress(b"module payload")
        body = blob + b"broken"
        toc = [("sample", (0, 12, len(blob))),
               ("broken", (0, 12 + len(blob), 6)),
               ("namespace", (3, 0, 0)),
               ("invalid", (0, -1, 10))]
        data = b"PYZ\0ABCD" + struct.pack("!i", 12 + len(body))
        data += body + marshal.dumps(toc)
        warnings = []
        entries = pyz.parse(data, warnings)
        self.assertEqual([e.name for e in entries], ["sample"])
        self.assertEqual(entries[0].payload, b"module payload")
        self.assertEqual(entries[0].pyc_magic, b"ABCD")
        self.assertEqual(len(warnings), 2)
        self.assertIn("broken", warnings[0])
        self.assertIn("outside", warnings[1])

    def test_invalid_toc_offset_is_explained(self):
        with self.assertRaisesRegex(ValueError, "offset"):
            pyz.parse(b"PYZ\0ABCD" + struct.pack("!i", -1))

    def test_dictionary_toc_and_resources(self):
        blob = zlib.compress(b"resource")
        data = b"PYZ\0ABCD" + struct.pack("!i", 12 + len(blob))
        data += blob + marshal.dumps({"asset": (2, 12, len(blob))})
        entry, = pyz.parse(data)
        self.assertEqual(entry.kind.value, "resource")
        self.assertEqual(entry.payload, b"resource")

    def test_load_warnings_reach_analysis(self):
        data = build_archive([("PYZ.pyz", "z", b"damaged", False)])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.exe"
            path.write_bytes(data)
            result = analyze(str(path))
        self.assertIsNone(result.error)
        self.assertTrue(any("PYZ.pyz" in w for w in result.warnings))
