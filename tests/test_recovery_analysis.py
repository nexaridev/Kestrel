from pathlib import Path
import marshal
import tempfile
import unittest

from kestrel.core import pyc
from kestrel.core.recovery_analysis import analyze_project_imports


class RecoveryAnalysisTests(unittest.TestCase):
    def test_project_context_follows_local_dependencies_without_execution(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/'helper.py').write_text('import second\nraise RuntimeError("must not execute")\n', encoding='utf-8')
            other = compile('VALUE=42\n', 'second.py', 'exec')
            (root/'second.pyc').write_bytes(pyc.LOCAL_MAGIC + b'\0' * 12 + marshal.dumps(other))
            target = compile('import helper\nimport external_missing\n', 'target.py', 'exec')
            report = analyze_project_imports(target, root)
            files = {r['module']: r for r in report['files']}
            self.assertEqual(files['helper']['resolution'], 'local candidate')
            self.assertEqual(files['second']['resolution'], 'local candidate')
            self.assertEqual(files['external_missing']['resolution'], 'unresolved')
            self.assertFalse(report['executed'])
            self.assertFalse(report['truncated'])

    def test_relative_import_and_limits_are_explicit(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/'helper.py').write_text('VALUE=1',encoding='utf-8')
            target = compile('from . import helper\nimport other\n', 'target.py', 'exec')
            report = analyze_project_imports(target, root)
            self.assertIn('Relative', report['files'][0]['reason'])
            self.assertTrue(analyze_project_imports(target, root, max_files=1)['truncated'])
            target = compile('import helper', 'target.py', 'exec')
            self.assertTrue(analyze_project_imports(target, root, max_bytes=1)['truncated'])

    def test_incompatible_pyc_is_not_recovered(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/'helper.pyc').write_bytes(b'bad!' + b'\0' * 12)
            report = analyze_project_imports(compile('import helper','target.py','exec'),root)
            self.assertIn('incompatible', report['files'][0]['reason'])
            self.assertEqual(report['files'][0]['resolution'],'unresolved')
