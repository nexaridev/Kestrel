import dis
import importlib.util
from pathlib import Path
import unittest


class OpcodeAuditTests(unittest.TestCase):
    def test_inventory_is_exhaustive_and_global_has_verified_evidence(self):
        path=Path(__file__).resolve().parents[1]/'scripts/audit_python_opcodes.py'
        spec=importlib.util.spec_from_file_location('kestrel_opcode_audit',path)
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        report=module.audit()
        rows={row['opcode']:row for row in report['opcodes']}
        self.assertEqual(set(rows),set(dis.opmap))
        self.assertEqual({row['opcode'] for row in report['runtime_specializations']},set(dis._all_opmap)-set(dis.opmap))
        self.assertTrue(rows['LOAD_GLOBAL']['direct_dispatch'])
        self.assertTrue(any('global_read_and_builtin_call' in x for x in rows['LOAD_GLOBAL']['verified_examples']))
        self.assertTrue(rows['MAP_ADD']['verified_examples'])
        self.assertFalse(report['target_code_executed'])
        self.assertFalse(any('<audit-error>' in f['problems'] for f in report['fixtures']))
