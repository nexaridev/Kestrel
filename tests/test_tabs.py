import os
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import unittest
from PySide6.QtWidgets import QApplication
from kestrel.core.models import ModuleEntry, Kind
from kestrel.ui.main_window import MainWindow


class TabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_tabs_preserve_edits_modes_and_close_without_discarding(self):
        window = MainWindow()
        a = ModuleEntry("first.py", Kind.USER_MODULE, "zip", source="x = 1", code=compile('x = 1', 'first.py', 'exec'))
        b = ModuleEntry("second.py", Kind.USER_MODULE, "zip", source="y = 2", code=compile('y = 2', 'second.py', 'exec'))
        window.entries = [a, b]
        window.tree.set_entries(window.entries)
        for entry in (a, b):
            key = window._entry_key(entry)
            window.editable_entries.add(key)
            window.cache[(*key, "approx")] = (entry.source, [])
            window.cache[(*key, "bytecode")] = ("bytecode listing", [])
        window.show_module(a)
        window.view.setPlainText("x = 42")
        window.mode.setCurrentText("Bytecode")
        window.show_module(b)
        window.mode.setCurrentText("Approx. Python")
        window.show_module(a)
        self.assertEqual(window.module_tabs.count(), 2)
        self.assertEqual(window.mode.currentText(), "Bytecode")
        window.mode.setCurrentText("Approx. Python")
        self.assertEqual(window.view.toPlainText(), "x = 42")
        window.module_tabs.setCurrentIndex(1)
        self.assertIs(window.current, b)
        window._close_tab(0)
        self.assertIn(window._entry_key(a), window.unsaved_sources)
        window.show_module(a)
        self.assertEqual(window.view.toPlainText(), "x = 42")
        window._close_tab(window.module_tabs.currentIndex())
        window._close_tab(0)
        self.assertIsNone(window.current)
        self.assertFalse(window.save_action.isEnabled())
        window.close()

    def test_hex_view_is_read_only(self):
        window = MainWindow()
        entry = ModuleEntry("sample", Kind.USER_MODULE, "archive", payload=b"ABCD")
        key = window._entry_key(entry)
        window.cache[(*key, "approx")] = ("x = 1", [])
        window.cache[(*key, "hex")] = ("00000000  41 42 43 44", ["Read-only bytes"])
        window.editable_entries.add(key)
        window.show_module(entry)
        window.mode.setCurrentText("Hex / Bytes")
        self.assertTrue(window.view.isReadOnly())
        self.assertFalse(window.build_action.isEnabled())
        window.close()

    def test_flow_hides_generic_notice_and_preserves_errors(self):
        window = MainWindow()
        entry = ModuleEntry('sample', Kind.USER_MODULE, 'archive', code=compile('x = 1', 'sample', 'exec'))
        window.cache[(*window._entry_key(entry), 'approx')] = ('fallback', ['Recovery warning'])
        window.show_module(entry)
        self.assertFalse(window.mode_note.isHidden())
        window.mode.setCurrentText('Flow graph')
        self.assertTrue(window.mode_note.isHidden())
        self.assertIn('blocks', window.flow_view.note.text())
        window.mode.setCurrentText('Approx. Python')
        self.assertFalse(window.mode_note.isHidden())
        self.assertEqual(window.mode_note.text(), 'Recovery warning')
        window._render_err(entry, 'approx', 'Render failed')
        self.assertFalse(window.mode_note.isHidden())
        self.assertEqual(window.mode_note.text(), 'Render failed')
        window._rendered(entry, 'approx', 'x = 1', [])
        self.assertTrue(window.mode_note.isHidden())
        self.assertEqual(window.windowTitle(), 'Kestrel - Recovery Workbench')
        self.assertFalse(window.windowIcon().isNull())
        window.close()

    def test_modes_follow_entry_capabilities_and_restore_tabs(self):
        from kestrel.ui.main_window import available_modes
        image = ModuleEntry('a.png', Kind.RESOURCE, 'image', content_type='image')
        metadata = ModuleEntry('Image metadata.json', Kind.RESOURCE, 'image', content_type='metadata')
        native = ModuleEntry('a.dll', Kind.NATIVE, 'pe')
        managed = ModuleEntry('Recovered C# / CIL', Kind.RESOURCE, 'dotnet-code')
        python = ModuleEntry('a.py', Kind.USER_MODULE, 'zip', source='x = 1', code=compile('x = 1', 'a.py', 'exec'))
        self.assertEqual(available_modes(image), ['Hex / Bytes', 'Strings / Imports', 'Image preview'])
        self.assertEqual(available_modes(metadata), ['Hex / Bytes', 'Strings / Imports', 'Metadata'])
        self.assertEqual(available_modes(native), ['Hex / Bytes', 'Strings / Imports'])
        self.assertEqual(available_modes(managed), ['Hex / Bytes', 'Strings / Imports', 'C# source', 'CIL instructions'])
        window = MainWindow()
        window.cache[(*window._entry_key(python), 'approx')] = ('x = 1', [])
        window.cache[(*window._entry_key(python), 'bytecode')] = ('bytecode', [])
        window.show_module(python)
        window.mode.setCurrentText('Bytecode')
        window.show_module(image)
        self.assertEqual(window.mode.currentText(), 'Image preview')
        self.assertEqual(window.mode.count(), 3)
        window.show_module(python)
        self.assertEqual(window.mode.currentText(), 'Bytecode')
        self.assertNotEqual(window.mode.findText('Flow graph'), -1)
        self.assertEqual(window.mode.findText('Image preview'), -1)
        window.close()

    def test_resource_hex_fallback_is_never_labeled_decompiled(self):
        from kestrel.core.models import Status
        window = MainWindow()
        entry = ModuleEntry("#Strings", Kind.RESOURCE, "dotnet-metadata", payload=b"text", status=Status.EXTRACTED)
        window.current = entry
        window._rendered(entry, "approx", "00000000  74 65 78 74", ["Read-only resource"])
        self.assertEqual(entry.status, Status.EXTRACTED)
        self.assertFalse(window.save_action.isEnabled())
        window.close()
