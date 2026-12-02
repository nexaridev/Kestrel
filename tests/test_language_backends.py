import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from kestrel.core.language_backends import (format_kind, inspect_language, rename_identifiers,
    analyze_native, analyze_jvm, report_entries)
from kestrel.core.analysis import analyze
from kestrel.core.flow import control_flow
from kestrel.core.project import fingerprint, save, load


class LanguageBackendTests(unittest.TestCase):
    def test_backend_diagnostics_keep_the_log_tail(self):
        import sys
        from kestrel.core.language_backends import run_tool
        with tempfile.TemporaryDirectory() as temp:
            command = [sys.executable, '-c', "import sys;sys.stdout.write('A'*20000);print('TAIL_DIAGNOSTIC');sys.exit(1)"]
            with self.assertRaisesRegex(ValueError, 'TAIL_DIAGNOSTIC'):
                run_tool(command, 10, temp)

    def test_backend_timeout_is_clear_and_terminates_its_own_process(self):
        import sys
        from kestrel.core.language_backends import run_tool
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, 'analysis time limit'):
                run_tool([sys.executable, '-c', 'import time;time.sleep(30)'], 0.15, temp)

    def test_recognition_separates_jvm_and_fat_macho(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / 'input.bin'
            for data, kind in [(b'\xca\xfe\xba\xbe\0\0\0\x3d', 'JVM class'),
                               (b'\xca\xfe\xba\xbe\0\0\0\2', 'Mach-O'),
                               (b'\x7fELF\2\1\1\0', 'ELF')]:
                p.write_bytes(data)
                self.assertEqual(format_kind(p), kind)
                result = analyze(str(p))
                self.assertIsNone(result.error)
                self.assertEqual(result.format, kind)

    def test_names_skip_comments_strings_and_substrings(self):
        source = 'local_10 = local_100; // local_10\nputs("local_10"); /* local_10 */'
        result = rename_identifiers(source, {'local_10': 'buffer_length'})
        self.assertEqual(result, 'buffer_length = local_100; // local_10\nputs("local_10"); /* local_10 */')
        with self.assertRaises(ValueError):
            rename_identifiers(source, {'local_10': 'invalid name'})

    def test_reports_keep_provenance_cfg_and_analysis_only_names(self):
        from kestrel.ui.main_window import available_modes
        report = {'input': 'fixture.exe', 'sha256': 'abc', 'backend': 'Ghidra', 'limits': 'guessed',
            'functions': [{'name': 'estimate', 'address': '140001000', 'source': 'return local_10;',
                'blocks': [{'address': '140001000', 'instructions': ['MOV EAX, 10'],
                            'edges': [{'target': '140001010', 'kind': 'FALL_THROUGH'}]},
                           {'address': '140001010', 'instructions': ['RET'], 'edges': []}]}]}
        source, cfg = report_entries(report, {'140001000': {'local_10': 'quantity'}})
        self.assertEqual(source.source, 'return quantity;')
        self.assertIn('C pseudocode', available_modes(source))
        self.assertNotIn('Approx. Python', available_modes(source))
        self.assertEqual(control_flow(cfg.code)['edges'][0]['target'], 1)
        self.assertEqual(available_modes(cfg), ['Flow graph'])
        self.assertEqual(source.provenance['sha256'], 'abc')
        self.assertEqual(report['functions'][0]['source'], 'return local_10;')

    def test_backend_failures_do_not_execute_or_modify_input(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / 'input.exe'; p.write_bytes(b'MZ' + b'\0' * 100)
            before = fingerprint(p)
            with patch('kestrel.core.language_backends.backend', return_value=None):
                with self.assertRaisesRegex(ValueError, 'Install Ghidra'):
                    analyze_native(p)
            self.assertEqual(fingerprint(p), before)
            with self.assertRaises(ValueError):
                analyze_jvm(p)

    def test_native_project_rename_is_hash_bound(self):
        from kestrel.cli import main
        from contextlib import redirect_stdout
        import io
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); binary = root / 'input.exe'; binary.write_bytes(b'MZfixture')
            original = root / 'analysis.json'; changed = root / 'renamed.json'
            save(original, binary, {'language_reports': [{'backend': 'Ghidra', 'sha256': fingerprint(binary), 'input': str(binary), 'limits': 'guessed', 'functions': [{'address': '1000', 'name': 'fixture', 'source': 'return local_10;'}]}]})
            with redirect_stdout(io.StringIO()):
                result = main(['rename-native', str(original), '--function', '1000', '--old', 'local_10',
                               '--new', 'buffer_length', '--output', str(changed)])
            self.assertEqual(result, 0)
            state = load(changed)['state']
            self.assertEqual(state['identifier_aliases']['1000']['local_10'], 'buffer_length')
            self.assertEqual(binary.read_bytes(), b'MZfixture')
            binary.write_bytes(b'changed')
            with self.assertRaises(ValueError):
                load(changed)

    def test_jar_members_are_inspected_without_extraction(self):
        import zipfile
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'fixture.jar'
            with zipfile.ZipFile(path, 'w') as archive:
                archive.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\n')
                archive.writestr('../outside.txt', 'Resource bytes')
            result = inspect_language(path)
            self.assertEqual(len(result[1]), 3)
            self.assertFalse((Path(temp).parent / 'outside.txt').exists())
