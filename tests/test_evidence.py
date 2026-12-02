import json
import io
import contextlib
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from test_binary import build_pe
from kestrel.core.blob_evidence import facts,compare,magic_type
from kestrel.core.native_refs import inspect_native
from kestrel.core.detection import protector_clues,detect


class EvidenceTests(unittest.TestCase):
    def test_signatures_entropy_histogram_and_no_crypto_claim(self):
        for data,label in [(b'\x1bLua\x52','Lua bytecode'),(b'\x89PNG\r\n\x1a\n','PNG'),
                (b'OggS','Ogg'),(b'RIFF\0\0\0\0WAVE','RIFF/WAVE'),(b'\0\1\0\0','TrueType font'),(b'????','unknown')]:
            self.assertEqual(magic_type(data),label)
        uniform=facts(bytes(range(256))*4)
        self.assertEqual(uniform['entropy_bits_per_byte'],8.0)
        self.assertEqual(uniform['byte_histogram'],[4]*256)
        self.assertIn('neither is established',uniform['interpretation'])
        repeated=facts(b'AB'*100)
        self.assertEqual(repeated['repeating_prefix_period'],2)
        self.assertEqual(repeated['entropy_bits_per_byte'],1.0)
        self.assertEqual(facts(b'')['entropy_bits_per_byte'],0)

    def test_comparison_offsets_duplicates_and_nonmatching_data(self):
        block=bytes(range(256))*16
        r=compare({'one':block*2,'two':b'x'*4096+block,'copy':block*2})['pairs']
        self.assertFalse(r[0]['identical_bytes'])
        self.assertEqual(r[0]['shared_aligned_blocks'][0],{'left_offset':0,'right_offset':4096,'length':4096})
        self.assertTrue(r[1]['identical_bytes'])
        self.assertIn('unresolved',r[0]['keystream_reuse'])

    def test_protector_clues_are_not_confirmed_detections(self):
        clues=protector_clues(b'ordinary text mentioning Themida',['.text','.vmp0'])
        self.assertEqual({c['confidence'] for c in clues},{'guessed'})
        self.assertEqual({c['name'] for c in clues},{'VMProtect','Themida'})
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'sample.exe';path.write_bytes(b'x'*4096)
            with patch('kestrel.core.detection.backend',return_value=None):
                self.assertEqual(detect(path)['status'],'unresolved')

    def test_external_signature_results_are_marked_as_signatures_not_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'sample.exe';path.write_bytes(b'X'*4096)
            def detector(args,**options):
                self.assertEqual(args[1:],['-j',str(path.resolve())])
                self.assertNotEqual(args[0],str(path))
                options['stdout'].write(b'{"detects":[{"values":[{"type":"protector","name":"Fixture signature"}]}]}')
                return SimpleNamespace(returncode=0)
            with patch('kestrel.core.detection.backend',return_value=str(Path(directory)/'trusted-diec.exe')), patch('kestrel.core.detection.subprocess.run',side_effect=detector):
                result=detect(path)
            self.assertEqual(result['status'],'signature results')
            self.assertEqual(result['confidence'],'guessed')
            self.assertFalse(result['executed_target'])

    def test_cli_evidence_and_file_detection(self):
        from kestrel.cli import main
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'sample.exe';path.write_bytes(build_pe(False))
            output=io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(['detect',str(path)]),0)
            result=json.loads(output.getvalue())
            self.assertEqual(result['format'],'PE32')
            self.assertFalse(result['executed'])
            output=io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(['evidence',str(path)]),0)
            measured=json.loads(output.getvalue())
            self.assertEqual(measured['measurements']['size'],path.stat().st_size)
            self.assertEqual(sum(measured['measurements']['byte_histogram']),path.stat().st_size)

    def test_native_readfile_and_string_references_x86_and_x64(self):
        for is64 in (False,True):
            with self.subTest(x64=is64):
                data=bytearray(build_pe(False,is64));data.extend(b'\0'*(0x800-len(data)))
                optional=0x98;section=optional+(240 if is64 else 224)
                struct.pack_into('<I',data,optional+16,0x2000)
                base=0x140000000 if is64 else 0x400000
                struct.pack_into('<Q' if is64 else '<I',data,optional+(24 if is64 else 28),base)
                struct.pack_into('<IIII',data,section+8,0x600,0x2000,0x600,0x200)
                struct.pack_into('<I',data,section+36,0x60000020)
                struct.pack_into('<II',data,optional+(112 if is64 else 96)+8,0x2200,40)
                struct.pack_into('<IIIII',data,0x400,0x2240,0,0,0x2280,0x2260)
                for offset in (0x440,0x460):struct.pack_into('<Q' if is64 else '<I',data,offset,0x22a0)
                data[0x480:0x48d]=b'KERNEL32.dll\0';data[0x4a0:0x4ab]=b'\0\0ReadFile\0'
                data[0x500:0x50e]=b'data_base.bin\0'
                if is64:
                    code=b'\x48\x8d\x0d'+struct.pack('<i',0x2300-0x2007)
                    code+=b'\xff\x15'+struct.pack('<i',0x2260-0x200d)
                else:
                    code=b'\x68'+struct.pack('<I',base+0x2300)+b'\xff\x15'+struct.pack('<I',base+0x2260)
                code+=b'\xe8'+struct.pack('<i',0x2030-(0x2000+len(code)+5))+b'\xff\xd0\xc3'
                data[0x200:0x200+len(code)]=code;data[0x230:0x233]=b'\x31\xc0\xc3'
                with tempfile.TemporaryDirectory() as directory:
                    path=Path(directory)/'sample.exe';path.write_bytes(data)
                    report,graph=inspect_native(path)
                api=next(i for i in report['imports'] if i['name'].endswith('!ReadFile'))
                self.assertTrue(api['references'])
                string=next(i for i in report['strings'] if i['text']=='data_base.bin')
                self.assertTrue(string['references'])
                self.assertEqual(string['file_offset'],0x500)
                self.assertTrue(any(call['target']=='unresolved' for call in report['calls']))
                self.assertTrue(all(f['confidence']=='guessed' for f in report['functions']))
                self.assertTrue(graph.graph['edges'])
                self.assertFalse(report['file_overview']['executed'])
