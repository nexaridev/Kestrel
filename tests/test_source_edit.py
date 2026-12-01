from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QFileDialog

from kestrel.core.models import Kind, ModuleEntry, Status
from kestrel.ui.main_window import MainWindow


class SourceEditingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_save_as_python_never_overwrites_selected_executable_path(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            original = Path(temporary) / "application.exe"
            original.write_bytes(b"keep this executable unchanged")
            window = MainWindow()
            entry = ModuleEntry("application", Kind.ENTRYPOINT, "archive")
            key = window._entry_key(entry)
            window.current = entry
            window.editable_entries.add(key)
            window.cache[(*key, "approx")] = ("", [])
            window._set_editor_text("print('edited')", editable=True)
            window.view.setPlainText("print('edited')")

            with patch.object(QFileDialog, "getSaveFileName", return_value=(str(original), "")):
                self.assertTrue(window.save_python(save_as=True))

            saved_source = original.with_suffix(".py")
            self.assertEqual(original.read_bytes(), b"keep this executable unchanged")
            self.assertEqual(saved_source.read_text(encoding="utf-8"), "print('edited')")
            window.close()

    def test_incomplete_decompilation_is_read_only_and_marked_partial(self) -> None:
        window = MainWindow()
        entry = ModuleEntry("application", Kind.ENTRYPOINT, "archive")
        window.current = entry

        window._rendered(
            entry,
            "approx",
            "def run():\n    return None\n# WARNING: Decompyle incomplete",
            ["pycdc reported incomplete output; reconstructed branches may be missing."],
        )

        self.assertEqual(entry.status, Status.PARTIAL)
        self.assertNotIn(window._entry_key(entry), window.editable_entries)
        self.assertTrue(window.view.isReadOnly())
        self.assertFalse(window.save_action.isEnabled())
        window.close()


if __name__ == "__main__":
    unittest.main()
