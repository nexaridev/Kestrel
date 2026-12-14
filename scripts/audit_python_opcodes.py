"""Inventory every local CPython opcode and test authored source without executing it."""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import dis
import json
import marshal
import opcode
from pathlib import Path
import subprocess
import sys
import tempfile
import types

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from kestrel.core import recovery


FIXTURES = {
    'global_read_and_builtin_call': 'RATE=10\ndef calculate(x):\n return abs(x)*RATE\n',
    'global_write_delete': 'x=1\ndef update():\n global x\n x=2\n del x\n',
    'nonlocal_write_delete': 'def outer():\n x=1\n def inner():\n  nonlocal x\n  x=2\n  del x\n return inner\n',
    'local_delete_check': 'def local(flag):\n if flag:\n  x=1\n print(x)\n del x\n',
    'class_closure': 'def outer(x):\n class Child:\n  value=x\n return Child\n',
    'slice_assignment': 'def update(a,b):\n a[1:3]=b\n',
    'slice_read': 'def read(a):\n return a[1:3]\n',
    'class_type_alias': 'class C:\n value=1\n type Alias=tuple[value,int]\n',
    'slice_read_step': 'def read(a):\n return a[1:9:2]\n',
    'delete_attribute_subscript': 'def remove(obj,key):\n del obj.value\n del obj[key]\n',
    'unpack_star': 'def unpack(values):\n a,*b,c=values\n return b\n',
    'mapping_expansion': 'def merge(a,b):\n return {**a,**b}\n',
    'keyword_expansion': 'def call(f,a,b):\n return f(*a,**b)\n',
    'positional_expansion': 'def call(f,a):\n return f(*a)\n',
    'tuple_set_expansion': 'def build(a):\n return (*a,1),{*a,2}\n',
    'unary_ops': 'def unary(x):\n return -x, +x, not x, ~x\n',
    'comparison_ops': 'def compare(a,b):\n return a is b,a is not b,a in b,a not in b,a<b,a<=b,a==b,a!=b,a>b,a>=b\n',
    'assertion': 'def check(x):\n assert x,"required"\n',
    'import_star': 'from math import *\n',
    'annotations': 'x:int=1\nclass C:\n value:str="x"\n',
    'list_comprehension_filter': 'def build(items):\n return [x*2 for x in items if x]\n',
    'set_comprehension': 'def build(items):\n return {x*2 for x in items}\n',
    'dict_comprehension': 'def build(items):\n return {x:x*2 for x in items}\n',
    'generator_function': 'def generate():\n yield 1\n',
    'generator_delegate': 'def generate(items):\n yield from items\n',
    'generator_send_cleanup': 'def generate(items):\n result=yield from items\n return result\n',
    'generator_expression_filters': 'def total(items):\n return sum(x for x in items if x>1 if x<9)\n',
    'async_await': 'async def fetch():\n return await request()\n',
    'async_iteration': 'async def fetch(items):\n async for x in items:\n  consume(x)\n',
    'async_context': 'async def fetch(manager):\n async with manager as value:\n  consume(value)\n',
    'async_comprehension': 'async def fetch(items):\n return [x async for x in items]\n',
    'async_generator': 'async def fetch():\n yield 1\n',
    'match_mapping': 'def match_it(x):\n match x:\n  case {"key":value}: return value\n  case _: return None\n',
    'match_sequence': 'def match_it(x):\n match x:\n  case [a,b]: return a+b\n  case _: return None\n',
    'match_class': 'def match_it(x):\n match x:\n  case Point(a,b): return a+b\n  case _: return None\n',
    'except_star': 'try:\n work()\nexcept* ValueError as errors:\n report(errors)\n',
    'try_finally': 'def protect():\n try:\n  work()\n finally:\n  cleanup()\n',
    'exception_chaining': 'def protect():\n try:\n  work()\n except ValueError as error:\n  raise RuntimeError("failed") from error\n',
    'bare_reraise': 'try:\n work()\nexcept:\n raise\n',
    'type_alias': 'type Pair = tuple[int,int]\n',
    'generic_function': 'def identity[T](x:T)->T:\n return x\n',
    'generic_class': 'class Box[T]:\n value:T\n',
    'generic_bound': 'def identity[T:int](x:T)->T:\n return x\n',
    'generic_constraints': 'def identity[T:(int,str)](x:T)->T:\n return x\n',
    'context_return': 'def read(path):\n with open(path) as stream:\n  return stream.read()\n',
    'loop_break_continue': 'def loop(items):\n for x in items:\n  if x==1:\n   continue\n  if x==2:\n   break\n  consume(x)\n',
    'infinite_loop': 'def loop():\n while True:\n  consume()\n',
    'chained_assignment': 'a=b=source()\n',
    'augmented_subscript': 'def update(a,key):\n a[key]+=1\n',
    'augmented_attribute': 'def update(a):\n a.value+=1\n',
    'format_conversions': 'def format_it(x):\n return f"{x!s} {x!r} {x!a} {x:>10}"\n',
    'extended_arguments': 'def many():\n' + '\n'.join(f' output({n})' for n in range(280))+'\n',
}
for symbol in ('+', '-', '*', '/', '//', '%', '**', '<<', '>>', '|', '&', '^', '@'):
    FIXTURES[f'binary_{symbol}'] = f'def operation(a,b):\n return a {symbol} b\n'


def fixtures():
    result = dict(FIXTURES)
    tree = ast.parse((ROOT/'tests/test_recovery.py').read_text(encoding='utf-8'))
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == 'assert_recovers' and node.args
                and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
            result[f'regression_line_{node.lineno}'] = node.args[0].value
    for name in ('kestrel/core/pyc.py','kestrel/core/decompiler.py','kestrel/core/recovery.py','kestrel/bc_to_code.py'):
        result['self:'+name] = (ROOT/name).read_text(encoding='utf-8')
    return result


def dispatcher():
    """Read only the top-level opcode dispatch conditions, not incidental mentions."""
    tree = ast.parse((ROOT/'kestrel/core/recovery.py').read_text(encoding='utf-8'))
    scope = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Scope')
    method = next(n for n in scope.body if isinstance(n, ast.FunctionDef) and n.name == 'region')
    branch = next(n for n in ast.walk(method) if isinstance(n, ast.If)
                  and ast.unparse(n.test) == 'op in SKIP')
    tests = []
    while isinstance(branch, ast.If):
        tests.append(compile(ast.Expression(branch.test), '<opcode-dispatch>', 'eval'))
        branch = branch.orelse[0] if len(branch.orelse) == 1 else None
    return tests


def walk(code):
    yield code
    for child in code.co_consts:
        if isinstance(child, types.CodeType):
            yield from walk(child)


def audit(executable=None):
    evidence = {name: {'verified': [], 'unresolved': []} for name in dis.opmap}
    results = []
    with tempfile.TemporaryDirectory() as directory:
        for index, (name, source) in enumerate(fixtures().items()):
            code = compile(source, f'<audit:{name}>', 'exec', dont_inherit=True)
            try:
                recovered = recovery.recover(code)
                verified = set(recovered.verified)
                problems = recovered.problems
                result = {'fixture': name, 'complete': recovered.complete,
                          'verified_scopes': list(recovered.verified), 'problems': problems}
            except Exception as exc:
                verified = set()
                problems = {'<audit-error>': f'{type(exc).__name__}: {exc}'}
                result = {'fixture': name, 'complete': False, 'verified_scopes': [], 'problems': problems}
            if executable:
                path = Path(directory)/f'{index}.marshal'
                path.write_bytes(marshal.dumps(code))
                process = subprocess.run([str(executable), str(path), '--marshal', '--json'],
                                         capture_output=True, encoding='utf-8', timeout=30)
                try:
                    frozen = json.loads(process.stdout)
                    result['frozen_matches'] = (process.returncode == (0 if result['complete'] else 2)
                        and frozen['complete'] == result['complete']
                        and frozen['verified_scopes'] == result['verified_scopes']
                        and frozen['problems'] == problems)
                except (ValueError, KeyError):
                    result['frozen_matches'] = False
                    result['frozen_error'] = process.stderr[:500]
            results.append(result)
            for scope in walk(code):
                key = 'verified' if scope.co_qualname in verified else 'unresolved'
                for op in {i.opname for i in dis.get_instructions(scope, show_caches=True)}:
                    evidence[op][key].append(f'{name}: {scope.co_qualname}')
    dispatch = dispatcher()
    rows = []
    for name, number in sorted(dis.opmap.items(), key=lambda pair: pair[1]):
        direct = any(eval(test, {'__builtins__': {}},
                         {'op': name, 'SKIP': recovery.SKIP, 'LOADS': recovery.LOADS, 'STORES': recovery.STORES})
                     for test in dispatch)
        seen = evidence[name]
        if number >= opcode.MIN_PSEUDO_OPCODE:
            status = 'compiler pseudo-op (not stored in .pyc)'
        elif name.startswith('INSTRUMENTED_'):
            status = 'runtime instrumentation (not implemented directly)'
        elif name in ('RESERVED', 'INTERPRETER_EXIT'):
            status = 'reserved/internal runtime instruction'
        elif seen['verified']:
            status = 'verified in fixtures' if direct else 'verified only through a recognized pattern'
        elif seen['unresolved']:
            status = 'handler present; no verified fixture' if direct else 'unsupported in tested fixtures'
        else:
            status = 'handler present; untested' if direct else 'no handler; no compiled fixture'
        rows.append({'opcode': name, 'number': number, 'direct_dispatch': direct,
                     'status': status, 'verified_examples': seen['verified'],
                     'unresolved_examples': seen['unresolved']})
    specialized = [{'opcode': name, 'number': number,
                    'base_opcode': next((base for base,names in dis._specializations.items() if name in names), None),
                    'status': 'runtime specialization; audit uses dis(adaptive=False), not direct specialized dispatch'}
                   for name,number in sorted(dis._all_opmap.items(), key=lambda pair: pair[1]) if name not in dis.opmap]
    return {'python': sys.version, 'target_code_executed': False,
            'summary': dict(Counter(row['status'] for row in rows)),
            'fixtures': results, 'opcodes': rows, 'runtime_specializations': specialized}


def markdown(report):
    lines = ['# Python opcode recovery audit', '', f"Runtime: `{report['python'].splitlines()[0]}`.", '',
             f"Inventoried all {len(report['opcodes'])} entries in `dis.opmap`, plus {len(report['runtime_specializations'])} runtime specializations.",
             f"Compiled {len(report['fixtures'])} authored fixtures; target code was never executed.", '',
             'A verified example proves that a containing scope round-trips through the recovery engine. It does not prove that every argument, stack state or control-flow layout using that opcode works.', '',
             'Recognized-pattern support can consume instructions inside a larger construct without a standalone opcode handler. Runtime specialization and instrumentation are separate from ordinary on-disk bytecode.', '',
             '| Opcode | Status | Verified scopes / unresolved scopes in fixtures |', '|---|---|---|']
    for row in report['opcodes']:
        lines.append(f"| `{row['opcode']}` | {row['status']} | {len(row['verified_examples'])} / {len(row['unresolved_examples'])} |")
    lines.extend(['', '## Runtime specializations', '', '| Opcode | Base instruction |', '|---|---|'])
    lines.extend(f"| `{row['opcode']}` | `{row['base_opcode']}` |" for row in report['runtime_specializations'])
    lines.extend(['', '## Fixtures with incomplete recovery', ''])
    for fixture in report['fixtures']:
        if not fixture['complete']:
            lines.append(f"- `{fixture['fixture']}`: " + '; '.join(f'{name}: {reason}' for name,reason in fixture['problems'].items()))
    if any('frozen_matches' in f for f in report['fixtures']):
        count = sum(f.get('frozen_matches', False) for f in report['fixtures'])
        lines.extend(['', f"Standalone EXE parity: {count}/{len(report['fixtures'])} fixtures match the source engine."])
    lines.extend(['', 'Reproduce:', '', '```powershell',
                  'python scripts/audit_python_opcodes.py --json validation/opcode-audit.json --markdown docs/python-opcode-support.md',
                  '# Add --executable dist/bytecode/kestrel-bc-to-c.exe to test the standalone EXE too.', '```', ''])
    return '\n'.join(lines)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json', type=Path, required=True)
    parser.add_argument('--markdown', type=Path, required=True)
    parser.add_argument('--executable', type=lambda p: Path(p).resolve())
    args = parser.parse_args()
    report = audit(args.executable)
    args.json.write_text(json.dumps(report, indent=2), encoding='utf-8')
    args.markdown.write_text(markdown(report), encoding='utf-8')
    print(json.dumps({'opcodes': len(report['opcodes']), 'specializations': len(report['runtime_specializations']),
                      'fixtures': len(report['fixtures']), 'summary': report['summary']}))
