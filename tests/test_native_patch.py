from pathlib import Path
import struct
import tempfile
import unittest

from test_binary import build_pe
from kestrel.core.native_patch import plan, apply, literal_change
from kestrel.core.project import fingerprint


def fixture(root, pe64=False, duplicate=False):
    path = Path(root) / 'fixture.exe'
    data = bytearray(build_pe(managed=False, pe64=pe64))
    if pe64:
        struct.pack_into('<Q', data, 0x98 + 24, 0x140000000)
    else:
        struct.pack_into('<I', data, 0x98 + 28, 0x400000)
    section = 0x98 + (240 if pe64 else 224)
    struct.pack_into('<I', data, section + 36, 0x60000020)
    data[0x200:0x204] = b'\x6b\xc1\x0a\xc3'  # imul eax,ecx,10; ret
    if duplicate:
        data[0x204:0x208] = b'\x6b\xc1\x0a\xc3'
    path.write_bytes(data)
    address = (0x140000000 if pe64 else 0x400000) + 0x2000
    report = {'backend': 'Ghidra', 'input': str(path), 'sha256': fingerprint(path), 'functions': [
        {'address': f'{address:x}', 'name': 'estimate', 'source': 'int estimate(int quantity) { return quantity * 10; }',
         'blocks': [{'instructions': [f'{address:x} IMUL EAX, ECX, 10', *([f'{address+4:x} IMUL EAX, ECX, 10'] if duplicate else [])]}]}]}
    return path, report, f'{address:x}'


class NativePatchTests(unittest.TestCase):
    def test_x86_and_x64_change_only_immediate_and_checksum(self):
        for pe64 in (False, True):
            with self.subTest(pe64=pe64), tempfile.TemporaryDirectory() as temp:
                path, report, address = fixture(temp, pe64)
                original = path.read_bytes()
                patch = plan(path, report, address, report['functions'][0]['source'].replace('* 10', '* 12'))
                self.assertEqual(patch['patch']['file_offset'], 0x202)
                self.assertEqual(patch['patch']['after'], '0c')
                target = Path(temp) / 'patched.exe'
                apply(patch, target)
                self.assertEqual(path.read_bytes(), original)
                changed = target.read_bytes()
                differences = {i for i, (a, b) in enumerate(zip(original, changed)) if a != b}
                self.assertLessEqual(differences, {0x202, *range(0x98+64, 0x98+68)})
                with self.assertRaises(ValueError):
                    apply(patch, target)

    def test_refuses_ambiguous_changed_input_and_sign_extended_overflow(self):
        with tempfile.TemporaryDirectory() as temp:
            path, report, address = fixture(temp, duplicate=True)
            edited = report['functions'][0]['source'].replace('* 10', '* 12')
            with self.assertRaisesRegex(ValueError, 'found 2'):
                plan(path, report, address, edited)
            path, report, address = fixture(temp)
            with self.assertRaisesRegex(ValueError, 'found 0'):
                plan(path, report, address, edited.replace('* 12', '* 200'))
            patch = plan(path, report, address, edited)
            path.write_bytes(path.read_bytes() + b'changed')
            with self.assertRaisesRegex(ValueError, 'changed'):
                apply(patch, Path(temp) / 'patched.exe')

    def test_refuses_structural_or_string_edits(self):
        for original, edited in [('return x * 10;', 'return x + 10;'),
                                 ('puts("10"); return 10;', 'puts("12"); return 10;'),
                                 ('return 10;', 'return 12 + 1;')]:
            with self.subTest(original=original), self.assertRaises(ValueError):
                literal_change(original, edited)
        self.assertEqual(literal_change('return -1;', 'return -2;'), (-1, -2))
