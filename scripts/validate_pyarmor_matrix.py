"""Validate generated fixtures statically; never import or execute protected output."""
import ast
import dis
import hashlib
import json
import marshal
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:sys.path.insert(0,str(ROOT))
from kestrel.core.normalize.pyarmor import normalize_file

def scopes(code):
    yield code
    for item in code.co_consts:
        if isinstance(item,type(code)):yield from scopes(item)

def verify_expected_body(source, result):
    if result['partial'] or result['pyc'] is None:raise AssertionError('Incomplete result is not verification')
    expected=next(c for c in scopes(compile(source,'fixture_source','exec',dont_inherit=True)) if c.co_qualname=='Counter.increment')
    recovered=next(c for c in scopes(marshal.loads(result['pyc'][16:])) if c.co_qualname=='Counter.increment')
    if expected.co_names!=recovered.co_names or recovered.co_varnames not in (expected.co_varnames,expected.co_varnames+('__assert_armored__',)):raise AssertionError('Function symbol tables changed beyond the observed opaque assertion local')
    mapped=bytearray(expected.co_code)
    for instruction in dis.get_instructions(expected):
        if instruction.opname=='LOAD_CONST':
            index=recovered.co_consts.index(instruction.argval)
            if index>255:raise AssertionError('Fixture constant mapping exceeds one byte')
            mapped[instruction.offset+1]=index
    # The required opaque enter/exit instrumentation remains. Compare the full
    # original function body, excluding RESUME and RETURN_VALUE handled by it.
    if expected.co_code[-2:]!=bytes((dis.opmap['RETURN_VALUE'],0)):raise AssertionError('Unexpected fixture return shape')
    body=bytes(mapped[2:-2])
    record=next(f for f in result['functions'] if f['function']=='Counter.increment')
    segment=bytes.fromhex(record['segment_hex'])
    if body not in segment:raise AssertionError('Decrypted function bytecode body differs from compiled fixed source')
    if not result['validation_dword_matches']:raise AssertionError('Inner validation dword mismatch')
    return {'function':'Counter.increment','expected_body_bytes':len(body),'expected_body_sha256':hashlib.sha256(body).hexdigest(),'verified':True,'comparison':'exact body bytes after constant-pool index remapping; opaque wrapper retained'}

def validate(root):
    manifest=json.loads((root/'manifest.json').read_text(encoding='utf-8'))
    source=(root/'fixture_source.py').read_text(encoding='utf-8')
    for case in manifest['cases']:
        if case.get('generation_exit_code')!=0:
            case['validation_status']='FAIL';continue
        path=root/case['version']/case['mode']/'fixture_source.py'
        try:
            reports=normalize_file(path)
            if len(reports)!=1:raise AssertionError('Expected one protected payload')
            result=reports[0]
            case['normalization']={key:value for key,value in result.items() if key not in ('pyc','functions')}
            case['functions']=[{key:value for key,value in f.items() if key!='segment_hex'} for f in result.get('functions',[])]
            if result['partial']:
                case.update(status='normalization_failed',validation_status='FAIL',reason=result['unsupported_reason'])
            else:
                proof=verify_expected_body(source,result)
                case.update(status='verified',validation_status='PASS',reason=None,bytecode_proof=proof,normalized_pyc_sha256=hashlib.sha256(result['pyc']).hexdigest())
        except (ValueError,AssertionError,StopIteration,TypeError) as exc:
            case.update(status='validation_failed',validation_status='FAIL',reason=str(exc))
    manifest['files']=[]
    for path in sorted(root.rglob('*')):
        if path.is_file() and path.name!='manifest.json':
            data=path.read_bytes();manifest['files'].append({'path':path.relative_to(root).as_posix(),'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),'synthetic':path.name.startswith('synthetic-')})
    manifest['acceptance_complete']=all(c['validation_status']=='PASS' for c in manifest['cases'])
    (root/'manifest.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    return manifest

if __name__=='__main__':
    result=validate(Path(sys.argv[1]))
    for c in result['cases']:print(c['version'],c['mode'],c['validation_status'],c.get('reason') or 'validation dword and expected function body matched')
