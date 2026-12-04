"""Real, locally generated trial fixtures. No protected module/runtime is executed."""
import ast
import hashlib
import json
import marshal
from pathlib import Path
import struct
import unittest
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from kestrel.core.normalize.pyarmor import normalize_file,normalize,decrypt_gcm_stream,_apply_edits,_filename_edit
from kestrel.core.normalize.pyarmor_runtime import extract_key,_extract
from kestrel.core.normalize.marshal_reader import Reader,MarshalError
from scripts.validate_pyarmor_matrix import verify_expected_body

ROOT=Path(__file__).parent/'fixtures/pyarmor-matrix'

def material(version='8.4.0',mode='default'):
    folder=ROOT/version/mode
    payload=next(n.value for n in ast.walk(ast.parse((folder/'fixture_source.py').read_bytes())) if isinstance(n,ast.Constant) and isinstance(n.value,bytes))
    return payload,next(folder.rglob('*.pyd')).read_bytes()

def mutate_plaintext(transform):
    # Explicit synthetic mutation of a real fixture, solely for failure tests.
    payload,runtime=material();key,_=extract_key(runtime,'000000')
    offset,size=struct.unpack_from('<II',payload,28);iv=payload[36:40]+payload[44:52]
    plaintext=decrypt_gcm_stream(key,iv,payload[offset:offset+size])
    changed=transform(bytearray(plaintext))
    ciphertext=Cipher(algorithms.AES(key),modes.GCM(iv)).encryptor().update(bytes(changed))
    return payload[:offset]+ciphertext+payload[offset+size:],runtime

class PyArmorDecryptionTests(unittest.TestCase):
    def test_real_bytecode_cases_match_expected_body(self):
        source=(ROOT/'fixture_source.py').read_text(encoding='utf-8')
        for version in ('8.4.0','9.3.0'):
            for mode in ('default','restrict','outer'):
                with self.subTest(version=version,mode=mode):
                    result=normalize_file(ROOT/version/mode/'fixture_source.py')[0]
                    self.assertFalse(result['partial'],result.get('unsupported_reason'))
                    self.assertTrue(result['validation_dword_matches'])
                    self.assertTrue(verify_expected_body(source,result)['verified'])
                    code=marshal.loads(result['pyc'][16:])
                    self.assertEqual(code.co_filename,'fixture_source')
                    self.assertEqual(len(result['functions']),5)
                    self.assertTrue(all(f['status']=='decrypted' for f in result['functions']))
                    self.assertEqual(result['still_encrypted_functions'],[])

    def test_native_jit_is_not_bytecode(self):
        for version in ('8.4.0','9.3.0'):
            result=normalize_file(ROOT/version/'jit/fixture_source.py')[0]
            self.assertTrue(result['validation_dword_matches'])
            self.assertEqual(result['route'],'native')
            self.assertTrue(result['partial'])
            self.assertIsNone(result['pyc'])
            self.assertIn('JIT',result['unsupported_reason'])

    def test_corrupt_runtime_key_is_not_a_marshal_error(self):
        payload,runtime=material();_,evidence=extract_key(runtime,'000000')
        altered=bytearray(runtime);altered[evidence['xor_blob_offset']]^=1
        result=normalize(payload,bytes(altered))
        self.assertEqual(result['error_kind'],'wrong_key')
        self.assertFalse(result['validation_dword_matches'])
        self.assertIsNone(result['pyc'])

    def test_runtime_cache_is_content_addressed(self):
        _,runtime=material();before=_extract.cache_info()
        key,first=extract_key(runtime,'000000');key2,second=extract_key(bytes(runtime),'000000')
        self.assertEqual(key,key2)
        self.assertEqual(first['runtime_sha256'],hashlib.sha256(runtime).hexdigest())
        self.assertGreater(_extract.cache_info().hits,before.hits)

    def test_outer_requires_matching_key_identity(self):
        payload,runtime=material(mode='outer')
        self.assertIn('.rkey',normalize(payload,runtime)['unsupported_reason'])
        rkey=bytearray((ROOT/'8.4.0/outer/pyarmor.rkey').read_bytes())
        rkey[12]=ord('X')
        result=normalize(payload,runtime,bytes(rkey))
        self.assertEqual(result['error_kind'],'wrong_key')
        rkey=bytearray((ROOT/'8.4.0/outer/pyarmor.rkey').read_bytes());rkey[80]^=1
        self.assertEqual(normalize(payload,runtime,bytes(rkey))['error_kind'],'wrong_key')

    def test_invalid_function_remains_explicitly_partial(self):
        def mutation(plain):
            reader=Reader(bytes(plain[32:]),'3.12',pyarmor=True);reader.parse()
            node=next(c for c in reader.codes if c.fields['qualname'].value=='Counter.__init__')
            constants=node.fields['consts'].value
            index=next(i for i,c in enumerate(constants) if isinstance(c.value,str) and c.value.startswith('__pyarmor_enter_'))
            plain[32+constants[index+1].payload_start+11]=250
            return plain
        payload,runtime=mutate_plaintext(mutation)
        result=normalize(payload,runtime)
        self.assertTrue(result['partial'])
        self.assertEqual(result['still_encrypted_functions'],['Counter.__init__'])
        self.assertIsNone(result['pyc'])
        self.assertTrue(result['validation_dword_matches'])

    def test_plaintext_function_segment_copied_without_decryption(self):
        payload,runtime=material();complete=normalize(payload,runtime)
        decoded=bytes.fromhex(next(c for c in complete['functions'] if c['function']=='Counter.__init__')['segment_hex'])
        def mutation(plain):
            reader=Reader(bytes(plain[32:]),'3.12',pyarmor=True);reader.parse()
            node=next(c for c in reader.codes if c.fields['qualname'].value=='Counter.__init__')
            constants=node.fields['consts'].value
            index=next(i for i,c in enumerate(constants) if isinstance(c.value,str) and c.value.startswith('__pyarmor_enter_'))
            meta=constants[index+1];start=meta.value[11]
            pos=32+node.fields['code'].payload_start+start
            plain[pos:pos+len(decoded)]=decoded
            plain[32+meta.payload_start+8]&=~7
            return plain
        synthetic,runtime=mutate_plaintext(mutation)
        result=normalize(synthetic,runtime)
        self.assertFalse(result['partial'],result.get('unsupported_reason'))
        self.assertEqual(next(c for c in result['functions'] if c['function']=='Counter.__init__')['status'],'plaintext')

    def test_reader_dialect_and_unknown_version(self):
        data=marshal.dumps(compile('def f(): return 1','<frozen sample>','exec'))
        reader=Reader(data,'3.12');reader.parse()
        filename=reader.codes[0].fields['filename']
        edit=_filename_edit(filename,data)
        self.assertEqual(edit[2][0],data[filename.start])
        cleaned=_apply_edits(data,[edit])
        self.assertEqual(marshal.loads(cleaned).co_filename,'sample')
        with self.assertRaises(MarshalError):Reader(data,'3.99')
        with self.assertRaises(MarshalError):Reader(data,'3.12',pyarmor=True).parse()

    def test_untagged_gcm_stream_returns_plaintext(self):
        key=bytes(range(16));iv=bytes(range(12));plain=b'known test body'
        encrypted=Cipher(algorithms.AES(key),modes.GCM(iv)).encryptor().update(plain)
        self.assertEqual(decrypt_gcm_stream(key,iv,encrypted),plain)

    def test_real_fixture_hashes_and_failure_receipts(self):
        manifest=json.loads((ROOT/'manifest.json').read_text(encoding='utf-8'))
        self.assertEqual(len(manifest['cases']),30)
        self.assertEqual(sum(c['validation_status']=='PASS' for c in manifest['cases']),6)
        for case in manifest['cases']:
            self.assertFalse(case['synthetic'])
            if case['validation_status']=='FAIL':self.assertTrue(case['reason'])
        for item in manifest['files']:
            self.assertEqual(hashlib.sha256((ROOT/item['path']).read_bytes()).hexdigest(),item['sha256'])

    def test_gui_analysis_registration(self):
        from kestrel.core.analysis import analyze
        result=analyze(str(ROOT/'8.4.0/default/fixture_source.py'))
        self.assertIsNone(result.error)
        self.assertEqual(result.format,'PyArmor Python')
        self.assertEqual(result.python_version,'3.12')
        self.assertTrue(any(e.container=='pyarmor' and e.pyc_magic and e.python_version=='3.12' for e in result.entries))
