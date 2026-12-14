import importlib.util
import json
import marshal
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class StandaloneBytecodeTests(unittest.TestCase):
    def run_tool(self, source, *args):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        code = compile(source, 'fixture.py', 'exec', dont_inherit=True)
        self.input = self.root / 'fixture.pyc'
        self.input.write_bytes(importlib.util.MAGIC_NUMBER + bytes(12) + marshal.dumps(code))
        return self.invoke(self.input, *args)

    def invoke(self, *args):
        return subprocess.run([sys.executable, '-m', 'kestrel.bc_to_code', *map(str, args)],
                              capture_output=True, encoding='utf-8', timeout=30)

    def test_verified_python_and_unicode_on_stdout(self):
        result = self.run_tool("message='Привіт'\nprint(message)\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Привіт', result.stdout)
        self.assertIn('Verified scopes: 1/1', result.stdout)
        self.assertEqual(result.stderr, '')
        compile(result.stdout, 'recovered', 'exec')

    def test_partial_status_and_no_input_execution(self):
        result = self.run_tool("async def stream():\n yield 1\nraise RuntimeError('must not run')\n", '--json')
        self.assertEqual(result.returncode, 2, result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report['complete'])
        self.assertFalse(report['executed'])
        self.assertIn('stream', report['problems'])
        self.assertIn('Partial recovery:', result.stderr)

    def test_wrong_magic_rejected_before_unmarshaling(self):
        self.run_tool('x=1')
        self.input.write_bytes(bytes.fromhex('a70d0d0a') + bytes(12) + b'not marshal')
        result = self.invoke(self.input)
        self.assertEqual(result.returncode, 1)
        self.assertIn('this build requires', result.stderr)
        self.assertEqual(result.stdout, '')

    def test_output_file_is_utf8_and_existing_file_is_preserved(self):
        self.run_tool("name='Київ'")
        output = self.root / 'recovered.py'
        result = self.invoke(self.input, '-o', output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertIn('Київ', output.read_text(encoding='utf-8'))
        original = self.input.read_bytes()
        result = self.invoke(self.input, '-o', self.input)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.input.read_bytes(), original)

    def test_raw_marshal_and_invalid_payloads(self):
        self.run_tool('x=10')
        raw = self.root / 'code.marshal'
        raw.write_bytes(self.input.read_bytes()[16:])
        result = self.invoke(raw, '--marshal', '--json')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)['complete'])
        for data in (b'', marshal.dumps(42), raw.read_bytes() + b'junk'):
            raw.write_bytes(data)
            result = self.invoke(raw, '--marshal')
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, '')
