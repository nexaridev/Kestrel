from pathlib import Path
import tempfile
import unittest

from scripts.compare_python_engines import check_output


class EngineComparisonTests(unittest.TestCase):
    def test_identical_source_verifies_without_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker=Path(tmp)/'must-not-exist'
            source=f'open({str(marker)!r},"w").write("executed")\nraise RuntimeError("never run")\n'
            report=check_output(compile(source,'input','exec',dont_inherit=True),source)
            self.assertEqual(report['status'],'verified')
            self.assertFalse(marker.exists())

    def test_syntax_valid_wrong_branch_is_not_verified(self):
        original=compile('def choose(x):\n return 1 if x else 2\n','input','exec',dont_inherit=True)
        report=check_output(original,'def choose(x):\n return 1\n')
        self.assertNotEqual(report['status'],'verified')
        self.assertIn('choose',report['unverified_groups'])

    def test_extra_or_missing_scope_prevents_full_verification(self):
        original=compile('def ready():\n return 1\n','input','exec',dont_inherit=True)
        self.assertNotEqual(check_output(original,'pass\n')['status'],'verified')
        self.assertNotEqual(check_output(original,'def ready():\n return 1\ndef extra():\n pass\n')['status'],'verified')

    def test_invalid_python_is_reported_separately(self):
        result=check_output(compile('x=1','input','exec'),'def broken(:')
        self.assertEqual(result['status'],'invalid Python')
        self.assertEqual(result['verified_groups'],0)
