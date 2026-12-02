import os
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from kestrel.core.source_edits import editable_values, change_values
from kestrel.core.build import prepare_quick_build


class SourceEditTests(unittest.TestCase):
    def test_literals_change_without_losing_comments_or_unicode(self):
        source = '# retained comment\nname = "\u041f\u0440\u0438\u0432\u0456\u0442"; count = 10\nclass Config:\n enabled: bool = True\n'
        values = editable_values(source)
        self.assertEqual([v.name for v in values], ['name', 'count', 'enabled'])
        edits = {(v.start, v.end): '25' for v in values if v.name == 'count'}
        updated = change_values(source, edits)
        self.assertIn('# retained comment', updated)
        self.assertIn('count = 25', updated)
        self.assertIn('"\u041f\u0440\u0438\u0432\u0456\u0442"', updated)

    def test_calls_are_not_editable_or_evaluated_as_literals(self):
        source = 'value = compute()\ncount = 10\n'
        values = editable_values(source)
        self.assertEqual([v.name for v in values], ['count'])
        value = values[0]
        with self.assertRaises(ValueError):
            change_values(source, {(value.start, value.end): '__import__("os").getcwd()'})
        with self.assertRaises(ValueError):
            change_values(source, {(0, 1): '20'})

    def test_snapshot_uses_current_edits_and_preserves_existing_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / 'edited.exe'
            source, output = prepare_quick_build('value = 25\nprint(value)', destination)
            self.assertIn('value = 25', source.read_text(encoding='utf-8'))
            self.assertEqual(source.parent.parent, output)
            self.assertFalse(destination.exists())
            destination.write_bytes(b'original')
            with self.assertRaises(FileExistsError):
                prepare_quick_build('value = 30', destination)
            self.assertEqual(destination.read_bytes(), b'original')
            with self.assertRaises(SyntaxError):
                prepare_quick_build('def broken(:', root / 'invalid.exe')


class QuickBuildUITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from PySide6.QtWidgets import QApplication
        cls.app = QApplication.instance() or QApplication([])

    def test_quick_build_needs_only_output_picker_and_snapshots_unsaved_edits(self):
        from kestrel.ui.main_window import MainWindow
        from kestrel.core.models import ModuleEntry, Kind
        window = MainWindow()
        entry = ModuleEntry('demo', Kind.ENTRYPOINT, 'archive', source='x=10\nprint(x)')
        key = window._entry_key(entry)
        window.cache[(*key, 'approx')] = (entry.source, [])
        window.editable_entries.add(key)
        window.show_module(entry)
        window.view.setPlainText('x=25\nprint(x)')
        self.assertIn(key, window.unsaved_sources)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'edited.exe'
            with patch('kestrel.ui.main_window.QFileDialog.getSaveFileName', return_value=(str(target), '')) as picker, patch.object(window, '_start_build') as start:
                window.build_edited_exe()
            picker.assert_called_once()
            source = start.call_args.args[0]
            self.assertIn('x=25', source.read_text(encoding='utf-8'))
            self.assertEqual(start.call_args.args[-1], target)
            self.assertFalse(target.exists())
        window.close()

    def test_successful_build_exports_separate_copy(self):
        from kestrel.ui.main_window import MainWindow
        window = MainWindow()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            staged = root / 'staged'
            staged.mkdir()
            source = staged / 'sample.py'
            source.write_text('print(25)', encoding='utf-8')
            executable = staged / ('sample.exe' if os.name == 'nt' else 'sample')
            executable.write_bytes(b'fixed-build-fixture')
            target = root / 'exported.exe'
            window.active_build_source = source
            window.active_build_directory = staged
            window.active_build_name = 'sample'
            window.active_export_target = target
            window._build_finished(0, None)
            self.assertEqual(target.read_bytes(), b'fixed-build-fixture')
            self.assertTrue(executable.exists())
            self.assertTrue((staged / 'build.log').is_file())
        window.close()
