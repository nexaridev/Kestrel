import importlib.util
import marshal
import tempfile
import unittest
import zipfile
from pathlib import Path

from kestrel.core.analysis import analyze, RenderTask
from kestrel.core.models import Kind
from kestrel.core.decompiler import ExternalDecompiler


class PackageTests(unittest.TestCase):
    def test_zip_formats_preserve_original_source_without_execution(self):
        for suffix in (".pyz", ".pex", ".whl", ".egg", ".zip"):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / ("sample" + suffix)
                source = "raise RuntimeError('must never execute')\n"
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr("__main__.py", source)
                    archive.writestr("data.txt", "hello")
                result = analyze(str(path))
                self.assertIsNone(result.error)
                entry = next(e for e in result.entries if e.kind == Kind.ENTRYPOINT)
                text, warnings = RenderTask(entry, "approx", ExternalDecompiler())._render()
                self.assertEqual(text, source)
                self.assertIn("Original", warnings[0])
                self.assertEqual(len(result.entries), 2)

    def test_reads_standalone_pyc(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.pyc"
            payload = marshal.dumps(compile("x = 1", "sample.py", "exec"))
            path.write_bytes(importlib.util.MAGIC_NUMBER + bytes(12) + payload)
            result = analyze(str(path))
            self.assertIsNone(result.error)
            self.assertEqual(result.entries[0].payload, payload)
            self.assertEqual(result.entries[0].pyc_magic, importlib.util.MAGIC_NUMBER)

    def test_bad_source_does_not_hide_other_members(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("bad.py", b"# coding: invalid-encoding\n")
                archive.writestr("good.py", "x = 1")
            result = analyze(str(path))
            self.assertEqual([e.name for e in result.entries], ["good.py"])
            self.assertTrue(any("bad.py" in w for w in result.warnings))

    def test_invalid_zip_has_clear_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.pex"
            path.write_bytes(b"broken")
            self.assertIn("not a readable", analyze(str(path)).error)
