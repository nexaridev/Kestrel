from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from kestrel.core.analysis import analyze, concise_decompiler_warnings
from kestrel.core.models import Kind, ModuleEntry


class AnalysisTests(unittest.TestCase):
    def test_decompiler_warnings_are_collapsed_for_third_party_fallback(self) -> None:
        entry = ModuleEntry("pyimod02_importers", Kind.THIRD_PARTY, "pyz")
        warnings = [
            "stderr: Warning: Stack history is not empty!",
            "pycdc output is incomplete; reconstructed branches may be missing.",
            "Invalid pycdc syntax could not be isolated to a source scope.",
        ]

        result = concise_decompiler_warnings(entry, warnings)

        self.assertEqual(len(result), 1)
        self.assertIn("library module", result[0])

    def test_pyinstaller_bootstrap_and_runtime_hooks_are_not_entrypoints(self) -> None:
        entries = [
            ModuleEntry("fortest", Kind.USER_MODULE, "archive", typecode="s"),
            ModuleEntry("pyiboot01_bootstrap", Kind.USER_MODULE, "archive", typecode="s"),
            ModuleEntry("pyi_rth_inspect", Kind.USER_MODULE, "archive", typecode="s"),
            ModuleEntry("pyimod02_importers", Kind.USER_MODULE, "archive", typecode="m"),
            ModuleEntry("pyimod03_ctypes", Kind.USER_MODULE, "archive", typecode="m"),
        ]
        archive = SimpleNamespace(
            pyver=312,
            warnings=[],
            load=lambda: entries,
            close=lambda: None,
        )

        with patch('kestrel.core.analysis.inspect_lua', return_value=None), patch("kestrel.core.analysis.inspect_image", return_value=None), patch("kestrel.core.analysis.read_package", return_value=None), patch("kestrel.core.analysis.CArchive", return_value=archive):
            result = analyze("example.exe")

        kinds = {entry.name: entry.kind for entry in result.entries}
        self.assertEqual(kinds["fortest"], Kind.ENTRYPOINT)
        self.assertEqual(kinds["pyiboot01_bootstrap"], Kind.THIRD_PARTY)
        self.assertEqual(kinds["pyi_rth_inspect"], Kind.THIRD_PARTY)
        self.assertEqual(kinds["pyimod02_importers"], Kind.THIRD_PARTY)
        self.assertEqual(kinds["pyimod03_ctypes"], Kind.THIRD_PARTY)
        self.assertEqual(result.warnings, [])


if __name__ == "__main__":
    unittest.main()
