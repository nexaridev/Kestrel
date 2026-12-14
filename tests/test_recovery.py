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
    def test_finally_restores_state_before_normal_continuation(self):
        self.assert_recovers('def parse(ctx,items):\n previous=ctx.depth\n ctx.depth+=1\n try:\n  a,b=read(items)\n finally:\n  ctx.depth=previous\n return a,b\n')

    def test_one_time_if_guard_is_not_part_of_repeated_loop(self):
        self.assert_recovers('def advance(owner,items,index):\n if isinstance(owner,str):\n  while index+1<len(items) and items[index]==owner:\n   consume(items[index])\n   index+=2\n return index\n')

    def test_multiline_guard_keeps_generator_and_following_code(self):
        self.assert_recovers('def collect(items,a,b,c):\n if (a < 2\n     or not any(x for x in items)\n     or c == b):\n  return None\n return tuple(items)\n')

    def test_chained_guard_with_duplicated_return(self):
        self.assert_recovers('def bounded(start,value,end):\n if not start < value < end:\n  return None\n return value\n')

    def test_try_terminal_returns_skip_unreachable_comprehension_cleanup(self):
        self.assert_recovers('def collect(items,flag):\n scratch=[x for x in items]\n try:\n  value=convert(items)\n  if not flag:\n   return None\n  return value,any(x for x in items)\n except ValueError:\n  return None\n')

    def test_large_nested_else_uses_containing_join(self):
        source='def choose(a,b):\n if a:\n  if b:\n'
        source += ''.join('   use(%d)\n' % n for n in range(100))
        source += '  else:\n   other()\n else:\n  fallback()\n finish()\n'
        self.assert_recovers(source)

    def test_implicit_module_exception_exits_are_not_return_statements(self):
        for source in (
            'try:\n work()\nexcept Exception:\n fallback()\n',
            'try:\n work()\nexcept Exception as e:\n fallback(e)\n',
            'if flag:\n try:\n  work()\n except Exception:\n  fallback()\n',
            'try:\n work()\nexcept ValueError:\n fallback()\nexcept Exception:\n other()\n',
            'class C:\n try:\n  work()\n except Exception:\n  fallback()\n',
        ):
            with self.subTest(source=source):
                self.assert_recovers(source)

    def test_class_comprehension_restores_three_bindings(self):
        self.assert_recovers('class Memory:\n fields = [(name, helper) for name in (1,2)]\n')

    def test_try_spans_inlined_comprehension(self):
        self.assert_recovers('def read(settings):\n try:\n  a,b,c = [int(v.get()) for v,_,_ in settings]\n  if any(v for v in settings):\n   raise ValueError()\n except ValueError:\n  return\n return a,b,c\n')

    def test_except_break_unwinds_for_iterator(self):
        self.assert_recovers('def scan(items):\n for item in items:\n  try:\n   consume(item)\n  except ValueError:\n   break\n finish()\n')

    def test_terminal_compound_while_with_nested_loop(self):
        self.assert_recovers('def spin(a,b,c):\n while a() and b():\n  while c():\n   for item in range(5):\n    consume(item)\n  finish()\n')

    def test_named_exception_handler_loop_cleanup(self):
        self.assert_recovers('def collect(items):\n try:\n  work()\n except ValueError as error:\n  for item in items:\n   consume(item,error)\n return None\n')

    def test_starred_calls_and_tuple_construction_intrinsics(self):
        self.assert_recovers('def call(f,x,items):\n return f(x,*items)\n')
        self.assert_recovers('def build(items):\n return (*items,1),{*items,2}\n')

    def test_comprehension_captured_cell_and_exception_cleanup(self):
        self.assert_recovers('def collect(items):\n return [any(y==x for y in items) for x in items]\n')
        self.assert_recovers('def collect(items):\n try:\n  work()\n except ValueError:\n  result=[x for x in items if x]\n  return result\n')

    def test_boolean_filter_decision_trees(self):
        self.assert_recovers('def collect(items):\n return next(x for x in items if x.a or x.b and (x.c or x.d))\n')
        self.assert_recovers('def collect(items):\n return tuple(\n  x for x in items\n  if x.a or x.b\n )\n')

    def test_chained_comparisons_as_values_preserve_evaluation(self):
        self.assert_recovers('def check(a,b,c):\n return a()<=b()<c()\n')
        self.assert_recovers('def check(a,b,c):\n result=a<=b<c\n return result\n')
        self.assert_recovers('def check(items,x):\n return any(e.start<=x<e.end for e in items)\n')

    def test_nested_loop_break_aliases(self):
        self.assert_recovers('def scan(rows):\n for row in rows:\n  for value in row:\n   if value:\n    break\n')

    def test_folded_membership_frozenset(self):
        self.assert_recovers('def check(value):\n return value in {"A","B","C"}\n')

    def test_terminal_unconditional_loops(self):
        self.assert_recovers('def consume_forever():\n while True:\n  consume()\n')
        self.assert_recovers('def first(items):\n while True:\n  value=next(items)\n  if value:\n   return value\n')

    def test_extended_argument_loop_back_edges(self):
        import dis
        source='def scan(items):\n index=0\n while index<len(items):\n  if items[index]:\n   index+=2\n   continue\n'+''.join(f'  consume(index,{n})\n' for n in range(80))+'  index+=1\n return index\n'
        original=compile(source,'fixture.py','exec',dont_inherit=True)
        self.assertTrue(any(i.opname=='EXTENDED_ARG' for i in dis.get_instructions(original.co_consts[0])))
        self.assert_recovers(source)

    def test_scope_dependencies_use_actual_parents_without_importing(self):
        source='import absent_target_package\ndef outer(x):\n return (\n  value for value in x\n  if isinstance(value,int)\n )\n'
        result=recover(compile(source,'fixture.py','exec',dont_inherit=True))
        self.assertTrue(result.complete,result.problems)
        analysis=result.analysis
        child=analysis['scopes']['outer.<locals>.<genexpr>']
        self.assertEqual(child['parents'],['outer'])
        self.assertTrue(child['independently_verified'])
        self.assertEqual(analysis['imports'][0]['module'],'absent_target_package')
        self.assertFalse(analysis['external_files_read'])

    def test_missing_child_is_only_a_possible_cascade(self):
        from kestrel.core.recovery import analyze_scope_dependencies
        code=compile('def outer():\n return (x for x in items)\n','fixture.py','exec')
        problems={'outer':'Unstructured jump.',
            'outer.<locals>.<genexpr>':'Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.'}
        analysis=analyze_scope_dependencies(code,('<module>',),problems)
        child=analysis['scopes']['outer.<locals>.<genexpr>']
        self.assertEqual(child['possible_cascade_from'],['outer'])
        self.assertEqual(child['status'],'unresolved')
        self.assertFalse(child['independently_verified'])

    def test_multiline_comprehension_filters_retain_jump_layout(self):
        self.assert_recovers('def collect(items):\n return tuple(\n  x for x in items\n  if isinstance(x,int)\n )\n')
        self.assert_recovers('def collect(items):\n return {\n  quote for quote,depth in items\n  if depth==0\n }\n')

    def test_while_continue_with_implicit_and_explicit_returns(self):
        body='def walk(pending):\n while pending:\n  node=pending.pop()\n  if node is None:\n   continue\n  consume(node)\n'
        self.assert_recovers(body)
        self.assert_recovers(body+' return None\n')

    def test_conditional_return_split_exception_ranges(self):
        self.assert_recovers('def choose(x):\n try:\n  return (x,1,2) if test(x) else None\n except ValueError:\n  return None\n')

    def test_extended_argument_between_exception_match_and_branch(self):
        body=''.join(f'  consume({n})\n' for n in range(80))
        self.assert_recovers('def protect():\n try:\n  return work()\n except ValueError:\n'+body+'  return None\n')

    def test_wrong_multiline_source_is_never_verified(self):
        source='def collect(items):\n return tuple(\n  x for x in items\n  if isinstance(x,int)\n )\n'
        with patch('kestrel.core.recovery._SourceUnparser.visit', return_value='pass'):
            result=recover(compile(source,'fixture.py','exec',dont_inherit=True))
        self.assertFalse(result.complete)
        self.assertNotIn('collect',result.verified)

    def test_nonlocal_in_partial_parent_does_not_hide_verified_neighbors(self):
        source='def ready(x):\n return x+1\ndef outer(value):\n count=0\n match value:\n  case [a,b]: pass\n def change():\n  nonlocal count\n  count+=1\n return change\n'
        result=recover(compile(source,'fixture.py','exec',dont_inherit=True))
        self.assertFalse(result.complete)
        self.assertIn('outer',result.problems)
        self.assertIn('ready',result.verified)
        compile(result.source,'partial.py','exec')

    def test_generator_yield_delegation_and_closure(self):
        self.assert_recovers('def stream(items):\n yield 1\n result=yield from items\n return result\n')
        self.assert_recovers('def walk(node):\n yield node\n for child in node.children:\n  if child.ready:\n   yield from walk(child)\n')
        self.assert_recovers('def outer(value):\n def stream():\n  yield value\n return stream\n')

    def test_return_break_continue_and_nested_loop_cleanup(self):
        self.assert_recovers('def first(items):\n for item in items:\n  if item:\n   return item\n return None\n')
        self.assert_recovers('def visit(items):\n for item in items:\n  if item<0:\n   continue\n  if item==0:\n   break\n  consume(item)\n return None\n')
        self.assert_recovers('def first(rows):\n for row in rows:\n  for item in row:\n   if item:\n    return item\n return None\n')

    def test_context_manager_returns_and_fallthrough(self):
        self.assert_recovers("def read(path):\n with open(path) as stream:\n  return stream.read()\n")
        self.assert_recovers("def read(path):\n with open(path) as stream:\n  data=stream.read()\n if data:\n  return data\n")
        self.assert_recovers("def read(path):\n try:\n  with open(path) as stream:\n   data=stream.read()\n  return data\n except OSError:\n  return None\n")

    def test_try_return_and_raising_handler(self):
        self.assert_recovers("def parse(value):\n try:\n  return parse_value(value).body\n except ValueError as error:\n  raise RuntimeError('invalid') from error\n")

    def test_tuple_assignment_evaluation_order(self):
        self.assert_recovers('def assign():\n seen,out=set(),[]\n return seen,out\n')
        self.assert_recovers('class Frame:\n def __init__(self,engine,code,kind):\n  self.engine,self.code,self.kind=engine,code,kind\n')

    def test_membership_guards_in_loop(self):
        self.assert_recovers("def collect(items,seen):\n out=[]\n for item in items:\n  if item not in seen and '.' in item:\n   out.append(item)\n return out\n")

    def test_chained_comparison_ternary_inside_generator(self):
        self.assert_recovers('def display(items):\n return "".join(chr(b) if 32<=b<127 else "." for b in items)\n')

    def test_single_expression_fstrings(self):
        self.assert_recovers('def display(value):\n return f"{value:02x}"\n')
        self.assert_recovers('def display(items):\n return " ".join(f"{value:02x}" for value in items)\n')
        self.assert_recovers('def display(value):\n return f"prefix {value!r:>10}"\n')

    def test_global_and_nonlocal_writes(self):
        self.assert_recovers('x=1\ndef change():\n global x\n x=2\n del x\n')
        self.assert_recovers('def outer():\n value=1\n def change():\n  nonlocal value\n  value=2\n  del value\n return change\n')

    def test_load_global_reads_and_builtin_calls(self):
        import dis
        source='RATE=10\ndef calculate(value):\n return abs(value)*RATE\n'
        code=compile(source,'fixture.py','exec',dont_inherit=True)
        function=next(c for c in code.co_consts if hasattr(c,'co_code'))
        self.assertEqual([i.argval for i in dis.get_instructions(function) if i.opname=='LOAD_GLOBAL'],['abs','RATE'])
        recovered=self.assert_recovers(source)
        self.assertIn('abs(value) * RATE',recovered)

    def test_future_annotations_are_not_double_stringized(self):
        self.assert_recovers('from __future__ import annotations\ndef convert(value: bytes) -> list[str]:\n return [str(x) for x in value]\nclass Box:\n value: str\n')

    def test_comprehension_restores_multiple_locals(self):
        self.assert_recovers('def collect(items):\n return {index:item for index,item in enumerate(items)}\n')

    def test_inline_python312_list_comprehension(self):
        self.assert_recovers("def parse(spec):\n parts=[p.strip('<>') for p in spec.lower().split('+')]\n return parts\n")

    def test_filtered_generator_expression(self):
        self.assert_recovers("def count(items):\n return sum(1 for item in items if item.kind=='num')+1\n")
        self.assert_recovers("def total(items):\n return sum(item.value for item in items)\n")

    def test_shared_boolean_exits_and_guard_continuation(self):
        self.assert_recovers("def check(self,key):\n if self.vk is not None and getattr(key,'vk',None)==self.vk:\n  return True\n ch=getattr(key,'char',None)\n return ch is not None and ch.lower()==self.key\n")
        self.assert_recovers("def keys(ctrl,k):\n if ctrl and k=='z':\n  undo()\n  return\n if ctrl and k=='s':\n  save()\n  return\n if not ctrl and k in keys:\n  select(k)\n  return\n fallback()\n")

    def test_boolean_or_if_else_and_nested_join(self):
        self.assert_recovers("def choose(a,b,c):\n if a is None or b<5 or c<5:\n  clear()\n else:\n  show()\n update()\n")
        self.assert_recovers("def choose(a,b,c):\n if a:\n  if b and c:\n   show()\n elif b not in c or b==c:\n  clear()\n update()\n")

    def test_terminal_conditional_call_and_lambda(self):
        self.assert_recovers("def cursor(key):\n set_cursor(Qt.Hand if key=='pick' else Qt.Cross)\n")
        self.assert_recovers("class App:\n def bind(self):\n  connect(lambda reason: self.capture() if reason==Trigger else None)\n")

    def test_terminal_conditional_return_none(self):
        self.assert_recovers("def mod(key):\n name=getattr(key,'name',None)\n return name.split('_')[0] if name else None\n")

    def test_filtered_and_nested_comprehensions(self):
        for source in ("def f(items):\n return [x for x in items if x]\n", "def f(items):\n return sum(x+y for x in items for y in items)\n", "def f(items):\n return {x:x*2 for x in items if x>1}\n", "def f(items):\n return {x*2 for x in items}\n"):
            with self.subTest(source=source):
                self.assert_recovers(source)

    def test_async_comprehensions_remain_explicitly_partial(self):
        result=recover(compile("async def f(items):\n return [x async for x in items]\n",'fixture.py','exec'))
        self.assertFalse(result.complete)
        self.assertIn('f',result.problems)

    def test_collection_updates_deletions_and_unpacking(self):
        self.assert_recovers('values={'+','.join(f'{i}:{i+1}' for i in range(22))+'}\n')
        self.assert_recovers('def merge(a,b):\n return {**a,**b}\n')
        self.assert_recovers('def change(a,b):\n a[1:3]=b\n del a.value\n del a[0]\n')
        self.assert_recovers('def unpack(values):\n a,*b,c=values\n return b\n')

    def test_errors_include_opcode_and_offset(self):
        result=recover(compile('def check(x):\n assert x,"required"\n','fixture.py','exec'))
        self.assertIn('LOAD_ASSERTION_ERROR at offset',result.problems['check'])
        self.assertIn('LOAD_ASSERTION_ERROR at offset',result.source)

    def test_verification_reports_first_instruction_difference(self):
        from kestrel.core.recovery import verification_problem
        first=compile('x=1','x','exec')
        second=compile('x=2','x','exec')
        reason=verification_problem([first],[second])
        self.assertIn('LOAD_CONST at offset 2',reason)
        self.assertIn('first difference',reason)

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
        result = recover(compile('def ready(x):\n return x+1\nasync def stream():\n await fetch()\n', 'sample', 'exec'))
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
        source, warnings = backend.decompile(marshal.dumps(compile('async def gen():\n yield 1', 'sample', 'exec')), None)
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
        original = 'async def generate_samples():\n yield 1\n'
        backend = RecoveryDecompiler()
        backend.path = 'pycdc.exe'
        with patch('kestrel.core.decompiler.subprocess.run', return_value=SimpleNamespace(returncode=0, stdout=original, stderr='')):
            source, warnings = backend.decompile(marshal.dumps(compile(original, 'sample', 'exec')), None)
        self.assertFalse(output_is_incomplete(warnings))
        self.assertIn('yield 1', source)
