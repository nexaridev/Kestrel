import contextlib
import importlib.util
import io
import json
import marshal
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from kestrel.core.decompiler import RecoveryDecompiler, _bytecode_mismatches, output_is_incomplete
from kestrel.core.recovery import recover


class NativeRecoveryTests(unittest.TestCase):
    def test_constant_list_extension_keeps_neighboring_functions(self):
        self.assert_recovers("TOOLS=['pen','text','line','arrow']\ndef run(x):\n return x+1\n")

    def test_context_manager_with_and_without_binding(self):
        self.assert_recovers("def save(path,data):\n with open(path,'wb') as stream:\n  stream.write(data)\n return 1\n")
        self.assert_recovers("def lock():\n with manager():\n  work()\n")

    def test_large_for_loop_with_extended_argument_target(self):
        body='\n'.join(f'  output({n})' for n in range(180))
        self.assert_recovers('def many(items):\n for item in items:\n'+body+'\n')

    def test_optimized_tuple_subscripts_recover_evaluation_order(self):
        self.assert_recovers('def pair(items,i):\n a,b=items[i],items[i+1]\n return a+b\n')

    def assert_recovers(self, source):
        original = compile(source, 'fixture.py', 'exec', dont_inherit=True)
        result = recover(original)
        self.assertTrue(result.complete, result.source)
        self.assertTrue(result.verified)
        recovered = compile(result.source, 'recovered.py', 'exec', dont_inherit=True)
        self.assertEqual(_bytecode_mismatches(original, recovered), [])
        return result.source

    def test_imports_literals_operations_and_aliases(self):
        self.assert_recovers('import math as maths\nfrom pathlib import Path, PurePath as Pure\nx=10\nvalues=[x,20]\nconfig={"x":x,"values":values}\nresult = values[0] + maths.sqrt(25)\n')

    def test_function_signatures_defaults_and_keywords(self):
        self.assert_recovers('def calc(x, /, y=10, *args, factor=2, **kwargs):\n return (x+y)*factor\nresult = calc(3, factor=4)\n')

    def test_classes_super_properties_and_chained_calls(self):
        self.assert_recovers('class App(Base):\n def __init__(self, start=0):\n  super().__init__()\n  self.value=start\n  ttk.Label(self, text="Hello").pack(fill="x")\n @property\n def doubled(self):\n  return self.value*2\n')

    def test_branch_for_while_and_unpacking(self):
        self.assert_recovers('def total(items):\n result=0\n for name,(value,other) in items:\n  if value>0:\n   result+=value\n  else:\n   result-=other\n while result<100:\n  result+=1\n return result\n')

    def test_terminal_module_else_and_elif_without_forward_jump(self):
        source=self.assert_recovers("password='1234'\ninputed=input('>>> ')\nif inputed==password:\n print('secret')\nelse:\n print('wrong')\n exit\n")
        self.assertIn('else:',source)
        source=self.assert_recovers("x=1\nif x==1:\n print('one')\nelif x==2:\n print('two')\nelse:\n print('other')\n")
        self.assertIn('elif x == 2:',source)
        self.assertIn('else:',source)

    def test_returning_elif_chain_and_guard_continuation(self):
        source=self.assert_recovers("def f(x):\n if x==1:\n  return 'one'\n elif x==2:\n  return 'two'\n else:\n  return 'other'\n")
        self.assertIn('elif x == 2:',source)
        self.assert_recovers("def f(x):\n if x:\n  return 1\n print('after false')\n return 2\n")

    def test_conditional_expression_and_short_circuit_return(self):
        self.assert_recovers('def pick(flag,x,y):\n return (x or y) if flag else (x and y)\n')

    def test_chained_comparison_and_boolean_raising_guards(self):
        self.assert_recovers('def validate(count,discount,tax):\n if not 1<=count<=10000:\n  raise ValueError("quantity")\n if not discount.is_finite() or not tax.is_finite():\n  raise ValueError("finite")\n if not 0<=discount<=100 or not 0<=tax<=100:\n  raise ValueError("percent")\n return count*discount+tax\n')

    def test_exception_handler_returns_and_unpacked_results(self):
        self.assert_recovers('def update(self):\n try:\n  first,second=calculate(self.value.get())\n except (ValueError,KeyError) as error:\n  report(str(error))\n  return\n self.output.set(first+second)\n')

    def test_module_try_multiple_handlers(self):
        self.assert_recovers('try:\n result=read()\nexcept ValueError as error:\n result=str(error)\nexcept TypeError:\n result="bad type"\nprint(result)\n')

    def test_fstrings_annotations_and_lambda_closures(self):
        self.assert_recovers('class App:\n title: str = "Hello"\n def bind(self):\n  self.connect(lambda event: self.update(event))\n def update(self, value):\n  return f"Value {value!r:>10}"\n')

    def test_unsupported_scope_is_partial_and_neighbors_survive(self):
        result = recover(compile('def ready(x):\n return x+1\ndef stream():\n yield 1\n', 'sample', 'exec'))
        self.assertFalse(result.complete)
        self.assertIn('ready', result.verified)
        self.assertIn('stream', result.problems)
        self.assertIn('INCOMPLETE', result.source)
        self.assertIn('def ready', result.source)

    def test_wrong_generated_source_is_never_verified(self):
        original = compile('x = 1', 'sample', 'exec')
        with patch('kestrel.core.recovery.ast.unparse', return_value='x = 999'):
            result = recover(original)
        self.assertFalse(result.complete)
        self.assertEqual(result.verified, ())

    def test_native_recovery_never_executes_input(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / 'must-not-exist'
            self.assert_recovers(f'open({str(marker)!r}, "w").write("executed")\nraise RuntimeError("do not run")\n')
            self.assertFalse(marker.exists())

    def test_default_engine_does_not_call_pycdc_for_verified_source(self):
        backend = RecoveryDecompiler()
        backend.path = 'missing-pycdc.exe'
        code = compile('def add(x):\n return x+1\n', 'sample', 'exec')
        with patch('kestrel.core.decompiler.subprocess.run') as external:
            source, warnings = backend.decompile(marshal.dumps(code), importlib.util.MAGIC_NUMBER)
        external.assert_not_called()
        self.assertEqual(warnings, [])
        self.assertIn('Kestrel native', source)

    def test_missing_pycdc_still_recovers_and_partial_stays_flagged(self):
        backend = RecoveryDecompiler('native')
        backend.path = None
        source, warnings = backend.decompile(marshal.dumps(compile('def gen():\n yield 1', 'sample', 'exec')), None)
        self.assertIsNotNone(source)
        self.assertTrue(output_is_incomplete(warnings))

    def test_foreign_magic_is_rejected_without_unmarshalling(self):
        backend = RecoveryDecompiler('native')
        with patch('kestrel.core.decompiler.marshal.loads') as loader:
            source, warnings = backend.decompile(b'foreign bytecode', b'BAD!')
        loader.assert_not_called()
        self.assertIsNone(source)
        self.assertIn('matching', warnings[0])

    def test_cli_decompile_reports_native_source_as_json(self):
        from kestrel.cli import main
        from kestrel.core.pyc import build_pyc
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'sample.pyc'
            path.write_bytes(build_pyc(marshal.dumps(compile('x=10\nprint(x)', 'sample', 'exec')), importlib.util.MAGIC_NUMBER))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(['decompile', str(path), '--engine', 'native'])
            result = json.loads(output.getvalue())
        self.assertEqual(status, 0, result)
        self.assertTrue(result['complete'])
        self.assertFalse(result['executed'])
        self.assertIn('x = 10', result['source'])

    def test_auto_engine_keeps_verified_external_fallback(self):
        from types import SimpleNamespace
        original = 'def generate_samples():\n yield 1\n'
        backend = RecoveryDecompiler()
        backend.path = 'pycdc.exe'
        with patch('kestrel.core.decompiler.subprocess.run', return_value=SimpleNamespace(returncode=0, stdout=original, stderr='')):
            source, warnings = backend.decompile(marshal.dumps(compile(original, 'sample', 'exec')), None)
        self.assertFalse(output_is_incomplete(warnings))
        self.assertIn('yield 1', source)
