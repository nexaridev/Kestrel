import hashlib
import importlib.util
import marshal
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from kestrel.core.models import ModuleEntry,Kind,Status
from kestrel.core.normalize.pyarmor import extract_payloads,normalize_entries
from kestrel.core.normalize.pyarmor_projection import project,recover_source
from kestrel.core.risk_scan import scan,RULES

FIXTURE=Path(__file__).parent/'fixtures/pyarmor-matrix/8.4.0/default'

class BundleNormalizationTests(unittest.TestCase):
    def entries(self):
        source=(FIXTURE/'fixture_source.py').read_text(encoding='utf-8')
        raw=marshal.dumps(compile(source,'fixture_source.py','exec'))
        wrapper=ModuleEntry('fixture_source',Kind.ENTRYPOINT,'archive',payload=raw,python_version='3.12')
        runtime=ModuleEntry('pyarmor_runtime_000000/pyarmor_runtime.pyd',Kind.NATIVE,'archive',payload=next(FIXTURE.rglob('*.pyd')).read_bytes())
        return [wrapper,runtime],raw

    def test_compiled_wrapper_and_pyc_extraction(self):
        entries,raw=self.entries()
        self.assertEqual(len(extract_payloads(raw,'3.12')),1)
        self.assertEqual(len(extract_payloads(importlib.util.MAGIC_NUMBER+bytes(12)+raw)),1)

    def test_archive_runtime_resolution_and_preservation(self):
        entries,raw=self.entries();reports=normalize_entries(entries)
        self.assertFalse(reports[0]['partial'])
        self.assertTrue(reports[0]['validation_dword_matches'])
        self.assertEqual(entries[0].provenance['protector'],'PyArmor')
        self.assertEqual(entries[0].evidence['pyarmor']['original_wrapper_sha256'],hashlib.sha256(raw).hexdigest())
        self.assertEqual(next(e.payload for e in entries if e.container=='pyarmor-original'),raw)
        code=marshal.loads(entries[0].payload)
        self.assertIsInstance(code,types.CodeType)
        before=entries[0].payload
        source,warnings=recover_source(code)
        self.assertIn('ANALYSIS-ONLY',source)
        self.assertTrue(any('INCOMPLETE' in w for w in warnings))
        self.assertEqual(entries[0].payload,before)
        self.assertEqual(normalize_entries(entries),[])

    def test_missing_runtime_is_partial(self):
        entries,raw=self.entries();entries=entries[:1]
        report=normalize_entries(entries)[0]
        self.assertTrue(report['partial'])
        self.assertEqual(entries[0].payload,raw)
        self.assertEqual(entries[0].status,Status.PARTIAL)

class RiskScanTests(unittest.TestCase):
    def entry(self,data=b'',code=None,kind=Kind.ENTRYPOINT):
        return ModuleEntry('demo',kind,'archive',payload=data,code=code)

    def test_rules_have_unique_ids_and_evidence(self):
        self.assertGreaterEqual(len(RULES),50)
        self.assertEqual(len(RULES),len({r[0] for r in RULES}))
        data=b'CreateRemoteThread WriteProcessMemory Software\\Microsoft\\Windows\\CurrentVersion\\Run'
        result=scan(SimpleNamespace(entries=[self.entry(data)]))
        self.assertTrue(result['not_a_safety_verdict'])
        self.assertTrue({'remote-thread','write-memory','registry-run'} <= {f['id'] for f in result['findings']})
        self.assertTrue(all(f['evidence'] and f['location'] for f in result['findings']))

    def test_utf16_and_decoded_names_without_exec(self):
        code=compile('import requests\nrequests.get("https://example.invalid")\nraise RuntimeError("NEVER EXECUTE")','fixture','exec')
        result=scan(SimpleNamespace(entries=[self.entry('shell:startup'.encode('utf-16le'),code)]))
        self.assertTrue({'requests','startup-folder'} <= {f['id'] for f in result['findings']})

    def test_encrypted_and_dependency_gaps_are_explicit(self):
        e=self.entry(b'__pyarmor__');e.evidence['pyarmor']={'partial':True}
        result=scan(SimpleNamespace(entries=[e,self.entry(b'CreateRemoteThread',kind=Kind.THIRD_PARTY)]))
        self.assertTrue(result['partial'])
        self.assertNotIn('remote-thread',{f['id'] for f in result['findings']})
        self.assertIn('dependency skipped',{c['status'] for c in result['coverage']})

    def test_no_clean_verdict_for_unmatched_data(self):
        result=scan(SimpleNamespace(entries=[self.entry(b'ordinary text')]))
        self.assertEqual(result['verdict'],'no indicators found in inspected data')
        self.assertTrue(result['not_a_safety_verdict'])

if __name__=='__main__':unittest.main()
