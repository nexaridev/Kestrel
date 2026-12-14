"""Compare raw standalone decompiler output using identical static checks."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import marshal
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time
import warnings

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from kestrel.core.decompiler import _code_objects,_normalized_instructions,_normalized_exception_entries
from scripts.audit_python_opcodes import fixtures


def signature(code):
    return (code.co_argcount,code.co_posonlyargcount,code.co_kwonlyargcount,code.co_flags,
            code.co_varnames,code.co_freevars,code.co_cellvars,
            _normalized_instructions(code),_normalized_exception_entries(code))


def check_output(original,text):
    expected=_code_objects(original)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            candidate=compile(text,'<benchmark-output>','exec',dont_inherit=True)
    except (SyntaxError,ValueError,TypeError,RecursionError) as exc:
        return {'status':'invalid Python','verified_groups':0,'total_groups':len(expected),
                'syntax_error':f'{type(exc).__name__}: {exc}'}
    actual=_code_objects(candidate)
    verified=[]
    for name,codes in expected.items():
        group=actual.get(name,[])
        if len(codes)==len(group) and all(signature(a)==signature(b) for a,b in zip(codes,group)):
            verified.append(name)
    complete=len(verified)==len(expected) and set(actual)==set(expected)
    return {'status':'verified' if complete else 'partial' if verified else 'valid Python; no verified scopes',
            'verified_groups':len(verified),'total_groups':len(expected),
            'unverified_groups':[name for name in expected if name not in verified]}


def run_tool(executable,input_path,original,folder,timeout):
    stdout,stderr=folder/'stdout.txt',folder/'stderr.txt'
    start=time.perf_counter()
    result={}
    try:
        with stdout.open('wb') as out,stderr.open('wb') as err:
            process=subprocess.run([str(executable),str(input_path)],stdout=out,stderr=err,
                                   timeout=timeout,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        result['exit_code']=process.returncode
    except subprocess.TimeoutExpired:
        result['status']='timeout'
    except OSError as exc:
        result.update(status='launch error',error=str(exc))
    result['seconds']=round(time.perf_counter()-start,6)
    result['stdout_bytes']=stdout.stat().st_size if stdout.exists() else 0
    if 'status' not in result:
        if result['stdout_bytes']>8<<20:
            result['status']='output limit'
        else:
            data=stdout.read_bytes()
            text=data.decode('utf-8-sig',errors='replace')
            if not text.strip():
                result['status']='no output'
            else:
                result.update(check_output(original,text))
    if stderr.exists():
        with stderr.open('rb') as stream:
            result['diagnostics']=stream.read(1200).decode('utf-8',errors='replace')
    result.setdefault('verified_groups',0)
    result.setdefault('total_groups',len(_code_objects(original)))
    return result


def corpus(extra_sample=None):
    cases=[]
    for name,source in fixtures().items():
        suite='self' if name.startswith('self:') else 'regression' if name.startswith('regression_') else 'features'
        cases.append((suite,name,compile(source,f'<benchmark:{name}>','exec',dont_inherit=True)))
    library=Path(sys.base_prefix)/'Lib'
    for name in ('textwrap.py','json/decoder.py','heapq.py','bisect.py','csv.py'):
        path=library/name
        cases.append(('stdlib',name,compile(path.read_bytes(),f'<stdlib:{name}>','exec',dont_inherit=True)))
    if extra_sample:
        # Compatible local marshal data is parsed, never executed. No sample
        # source or recovered source is written into the benchmark reports.
        cases.append(('private','local extra sample',marshal.loads(extra_sample.read_bytes())))
    return cases


def compare(kestrel,pycdc,timeout=20,extra_sample=None,corpus_manifest=None):
    if os.name=='nt':
        import ctypes
        ctypes.windll.kernel32.SetErrorMode(0x0001|0x0002)
    engines={'Kestrel':kestrel,'pycdc':pycdc}
    report={'python':sys.version,'magic':importlib.util.MAGIC_NUMBER.hex(),
            'target_code_executed':False,'timeout_seconds':timeout,
            'engines':{name:{'path':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()} for name,path in engines.items()},
            'cases':[]}
    payloads={}
    if corpus_manifest:
        records=json.loads(corpus_manifest.read_text(encoding='utf-8'))
        cases=[]
        for record in records:
            payload=(corpus_manifest.parent/record['file']).read_bytes()
            payloads[(record['suite'],record['name'])]=payload
            cases.append((record['suite'],record['name'],marshal.loads(payload)))
        report['fixed_corpus']=True
    else:
        cases=corpus(extra_sample)
    with tempfile.TemporaryDirectory(prefix='kestrel-comparison-') as tmp:
        folder=Path(tmp)
        for index,(suite,name,code) in enumerate(cases):
            payload=payloads[(suite,name)] if corpus_manifest else marshal.dumps(code)
            input_path=folder/'input.pyc'
            input_path.write_bytes(importlib.util.MAGIC_NUMBER+bytes(12)+payload)
            case={'suite':suite,'name':name,'pyc_sha256':hashlib.sha256(input_path.read_bytes()).hexdigest(),'results':{}}
            order=list(engines.items())
            if index%2:order.reverse()
            for engine,path in order:
                case['results'][engine]=run_tool(path,input_path,code,folder,timeout)
            report['cases'].append(case)
            print(f"{index+1}: {suite}/{name}: "+' | '.join(f"{engine}={case['results'][engine]['status']}" for engine in engines),flush=True)
    report['summary']={}
    for engine in engines:
        results=[case['results'][engine] for case in report['cases']]
        report['summary'][engine]={'statuses':dict(Counter(r['status'] for r in results)),
            'verified_groups':sum(r['verified_groups'] for r in results),
            'total_groups':sum(r['total_groups'] for r in results),
            'median_seconds':statistics.median(r['seconds'] for r in results),
            'total_seconds':sum(r['seconds'] for r in results),
            'nonzero_exit_codes':sum(r.get('exit_code',0)!=0 for r in results)}
    return report


def markdown(report):
    count=len(report['cases'])
    lines=['# Kestrel vs pycdc: local Python 3.12 comparison','',
           f"Runtime: `{report['python'].splitlines()[0]}`. Inputs: **{count} identical .pyc files**. Target/recovered code was never executed.",'',
           '| Metric | Kestrel | pycdc |','|---|---:|---:|']
    for title,key in [('Fully verified files','verified'),('Partially verified files','partial'),('Valid Python, no verified scopes','valid Python; no verified scopes'),('Invalid Python output','invalid Python'),('No output','no output'),('Timeouts','timeout')]:
        values=[report['summary'][engine]['statuses'].get(key,0) for engine in ('Kestrel','pycdc')]
        lines.append(f'| {title} | {values[0]} | {values[1]} |')
    values=[report['summary'][e] for e in ('Kestrel','pycdc')]
    lines.append(f"| Verified scope groups | {values[0]['verified_groups']}/{values[0]['total_groups']} | {values[1]['verified_groups']}/{values[1]['total_groups']} |")
    lines.append(f"| Median executable time | {values[0]['median_seconds']:.3f}s | {values[1]['median_seconds']:.3f}s |")
    lines.extend(['','## Full recovery by corpus group','','| Corpus | Files | Kestrel fully verified | pycdc fully verified |','|---|---:|---:|---:|'])
    for suite in dict.fromkeys(c['suite'] for c in report['cases']):
        cases=[c for c in report['cases'] if c['suite']==suite]
        good=[sum(c['results'][e]['status']=='verified' for c in cases) for e in ('Kestrel','pycdc')]
        lines.append(f'| {suite} | {len(cases)} | {good[0]} | {good[1]} |')
    lines.extend(['','## Method and limits','',
        '- Both standalone executables receive the same header, marshal payload and input path. Invocation order alternates between cases.',
        '- Raw pycdc output is checked directly; no Kestrel syntax repairs or fallback source are applied to it.',
        '- Both outputs are compiled, not executed, and checked with the same normalized instructions, exception tables, argument metadata, local names, closure cells and compiler flags. Missing/extra scopes prevent full verification.',
        '- A bytecode mismatch can reject behaviorally equivalent source. These figures measure strict reconstruction, not a proof of behavioral correctness or readable-output quality.',
        '- The feature/regression corpus was developed for Kestrel, so it favors cases Kestrel has worked on. Five independent standard-library modules and Kestrel itself are reported separately. This is not a representative benchmark of all software.',
        '- Only CPython 3.12 is tested. The pycdc binary is the locally available build, not a verified latest upstream release. Its exact SHA-256 is recorded below.',
        '- Timing is one end-to-end executable invocation per file. Kestrel includes Python startup, one-file extraction and its internal verification; pycdc is a native executable and does not perform that verification. These are not isolated algorithm timings.',
        '- A private extra sample, when present, contributes only measurements; no private source is published here.','',
        '## Executable identity',''])
    for engine,identity in report['engines'].items():
        lines.append(f"- {engine}: SHA-256 `{identity['sha256']}`")
    lines.extend(['','## Per-file results','','| Corpus / case | Kestrel | pycdc |','|---|---|---|'])
    for case in report['cases']:
        values=[case['results'][e] for e in ('Kestrel','pycdc')]
        lines.append(f"| {case['suite']} / `{case['name']}` | {values[0]['status']} ({values[0]['verified_groups']}/{values[0]['total_groups']}) | {values[1]['status']} ({values[1]['verified_groups']}/{values[1]['total_groups']}) |")
    lines.extend(['','Reproduce:','', '```powershell',
                  'python scripts/compare_python_engines.py --kestrel dist/bytecode/kestrel-bc-to-c.exe --pycdc tools/pycdc.exe --json validation/engine-comparison.json --markdown docs/python-engine-comparison.md',
                  '```',''])
    return '\n'.join(lines)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kestrel',type=lambda p:Path(p).resolve(),required=True)
    parser.add_argument('--pycdc',type=lambda p:Path(p).resolve(),required=True)
    parser.add_argument('--json',type=Path,required=True)
    parser.add_argument('--markdown',type=Path,required=True)
    parser.add_argument('--sample-marshal',type=Path)
    parser.add_argument('--corpus-manifest',type=Path,help='Reuse saved marshal payloads for an unchanged before/after corpus')
    parser.add_argument('--timeout',type=int,default=20)
    args=parser.parse_args()
    report=compare(args.kestrel,args.pycdc,args.timeout,args.sample_marshal,args.corpus_manifest)
    args.json.write_text(json.dumps(report,indent=2),encoding='utf-8')
    args.markdown.write_text(markdown(report),encoding='utf-8')
    print(json.dumps(report['summary'],indent=2),flush=True)
