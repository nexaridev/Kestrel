import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from kestrel.core import project
from kestrel.core.managed import decompile


class ProjectUnicodeTests(unittest.TestCase):
    def test_project_roundtrip_and_input_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            binary=root/'input.bin'
            binary.write_bytes(b'original')
            path=root/'state.kestrel.json'
            state={'annotations':[{'container':'archive','name':'demo','alias':'Привіт','comment':'Коментар'}]}
            project.save(path,binary,state)
            self.assertEqual(project.load(path)['state'],state)
            binary.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'hash'):
                project.load(path)

    def test_managed_reads_utf8_files_instead_of_console_text(self):
        expected='Привіт Україно! Привет мир! 日本語'
        def run(arguments,**kwargs):
            destination=Path(arguments[arguments.index('--outputdir')+1])
            destination.mkdir()
            extension='.il' if '--ilcode' in arguments else '.cs'
            (destination/('sample'+extension)).write_text(expected,encoding='utf-8')
            kwargs['stdout'].write(b'corrupted console text')
            return subprocess.CompletedProcess(arguments,0)
        with patch('kestrel.core.managed.backend',return_value='ilspycmd.exe'), patch('kestrel.core.managed.subprocess.run',side_effect=run):
            for il in (False,True):
                text,warnings=decompile('sample.dll',il)
                self.assertEqual(text,expected)
