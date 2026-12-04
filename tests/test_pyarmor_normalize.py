import hashlib
import json
from pathlib import Path
import importlib.util
import struct
import unittest
from kestrel.core.normalize.pyarmor import parse_envelope, normalize, inspect_candidates, EnvelopeError
from kestrel.core.obfuscation import inspect_obfuscation

def synthetic(protection=0):
    data=bytearray(68)
    data[:8]=b'PY000000'
    data[9:11]=bytes((3,12))
    data[12:16]=bytes.fromhex('cb0d0d0a')
    data[20]=protection
    struct.pack_into('<II',data,28,52,16)
    return bytes(data)

class PyArmorInspectionTests(unittest.TestCase):
    def test_committed_fixture_hashes(self):
        root=Path(__file__).parent/'fixtures/pyarmor-matrix'
        manifest=json.loads((root/'manifest.json').read_text(encoding='utf-8'))
        self.assertEqual(len(manifest['cases']),30)
        self.assertTrue(all(case['validation_status'] in ('PASS','FAIL') for case in manifest['cases']))
        for item in manifest['files']:
            data=(root/item['path']).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(),item['sha256'])
        self.assertEqual((root/'synthetic-bytecode-envelope.bin').read_bytes(),synthetic())

    def test_header_is_unverified_not_pyc(self):
        data=synthetic()
        header=parse_envelope(data)
        self.assertEqual(header.python_version,'3.12')
        result=normalize(data)
        self.assertTrue(result['partial'])
        self.assertIsNone(result['pyc'])
        self.assertIsNone(result['still_encrypted_functions'])
        self.assertIn('runtime binary',result['unsupported_reason'])

    def test_type_nine_routes_native(self):
        result=normalize(synthetic(9))
        self.assertEqual(result['route'],'native')
        self.assertIn('BCC/JIT',result['unsupported_reason'])
        self.assertIsNone(result['pyc'])

    def test_unknown_version_fails_closed(self):
        data=bytearray(synthetic());data[10]=99
        self.assertIn('version',normalize(data)['unsupported_reason'])

    def test_invalid_ranges(self):
        for offset,size in ((0,16),(52,0),(70,1),(52,17),(0xffffffff,0xffffffff)):
            data=bytearray(synthetic());struct.pack_into('<II',data,28,offset,size)
            with self.assertRaises(EnvelopeError):parse_envelope(data)

    def test_truncation(self):
        for length in range(52):
            with self.assertRaises(EnvelopeError):parse_envelope(synthetic()[:length])

    def test_literal_wrapper_registration(self):
        source=('__pyarmor__(__name__, __file__, '+repr(synthetic())+')\nraise RuntimeError("not executed")').encode()
        report=inspect_obfuscation(source)
        self.assertEqual(len(report['pyarmor']),1)
        self.assertFalse(report['pyarmor'][0]['input_executed'])
        self.assertEqual(inspect_candidates(b'__pyarmor__(x, y, build_payload())'),[])

    def test_raw_registration(self):
        self.assertEqual(inspect_obfuscation(synthetic())['pyarmor'][0]['format'],'pyarmor')
