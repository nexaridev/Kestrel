"""Development corpus generator: use preinstalled isolated PyArmor environments.

Never installs packages or executes generated samples. Vendor tools may use the network.
Each environment must be ROOT/VERSION/Scripts/python.exe (Windows) or bin/python.
Unavailable environments and rejected trial/pro options are recorded, not passed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import struct
import shutil

VERSIONS = ('8.0.0','8.4.0','8.6.0','9.0.0','9.3.0')
MODES = {'default': [], 'mix-str': ['--mix-str'], 'restrict': ['--restrict'],
         'outer': ['--outer'], 'bcc': ['--enable-bcc'], 'jit': ['--enable-jit']}
SOURCE = """def classify(value):
    try:
        if value > 10:
            return 'classification-large'
        return 'classification-small'
    except TypeError:
        return 'classification-invalid'

class Counter:
    def __init__(self, start=0):
        self.value = start
    def increment(self):
        self.value += 1
        return self.value

if __name__ == '__main__':
    print(classify(7))
"""

def generate(env_root, output, preferred_root=None):
    output.mkdir(parents=True, exist_ok=False)
    source=output/'fixture_source.py'
    source.write_text(SOURCE,encoding='utf-8')
    for name, protection in [('synthetic-bytecode-envelope.bin',0),('synthetic-native-envelope.bin',9)]:
        data=bytearray(68)
        data[:8]=b'PY000000'
        data[9:11]=bytes((3,12))
        data[12:16]=bytes.fromhex('cb0d0d0a')
        data[20]=protection
        struct.pack_into('<II',data,28,52,16)
        (output/name).write_bytes(data)
    (output/'README.txt').write_text('Synthetic envelopes are parser test vectors, not real PyArmor fixtures. Generation statuses are recorded in manifest.json. Generated protected samples are never executed.\n',encoding='utf-8')
    cases=[]
    for version in VERSIONS:
        roots=([preferred_root] if preferred_root else [])+[env_root]
        candidates=[root/version/relative for root in roots for relative in ('Scripts/python.exe','bin/python')]
        python=next((p for p in candidates if p.is_file()),None)
        for mode, flags in MODES.items():
            case={'version':version,'mode':mode,'status':'generation_failed','synthetic':False,'generated_sample_executed':False,'requested_flags':flags}
            if python is None:
                case['reason']='Isolated environment does not exist.'
                cases.append(case)
                continue
            destination=output/version/mode
            home=env_root/version/'corpus-home'
            home.mkdir(parents=True,exist_ok=True)
            public=python.parent.parent/'Lib/site-packages/pyarmor/public_capsule.zip'
            if version=='8.0.0' and public.is_file() and not (home/'.pyarmor_capsule.zip').exists():
                shutil.copyfile(public,home/'.pyarmor_capsule.zip')
            try:
                probe=subprocess.run([str(python),'-c','import importlib.metadata; print(importlib.metadata.version("pyarmor"))'],capture_output=True,text=True,timeout=30)
                installed=probe.stdout.strip()
                case['reported_version']=installed
                if probe.returncode or installed.rstrip('.0') != version.rstrip('.0'):
                    case['reason']='PyArmor distribution unavailable or wrong version: '+(probe.stderr[-2000:] or installed)
                else:
                    effective=list(flags)
                    help_result=subprocess.run([str(python),'-m','pyarmor.cli','gen','-h'],capture_output=True,text=True,timeout=30)
                    if mode in ('bcc','jit') and flags[0] not in help_result.stdout and '--enable ' in help_result.stdout:
                        effective=['--enable',mode]
                    case['effective_flags']=effective
                    result=subprocess.run([str(python),'-m','pyarmor.cli','--home',str(output/version/'tool-home'),'gen',*effective,'-O',str(destination),str(source)],capture_output=True,text=True,timeout=120)
                    case['generation_exit_code']=result.returncode
                    case['generation_log']=(result.stdout+result.stderr)[-8000:]
                    case['status']='normalization_failed' if result.returncode==0 else 'generation_failed'
                    case['reason']='Generated; static normalization has not succeeded.' if result.returncode==0 else (result.stderr or result.stdout)[-2000:]
                    if mode=='outer' and result.returncode==0:
                        key_result=subprocess.run([str(python),'-m','pyarmor.cli','--home',str(output/version/'tool-home'),'gen','key','-e','2020-01-01','-O',str(destination)],capture_output=True,text=True,timeout=120)
                        case['outer_key_exit_code']=key_result.returncode
                        case['outer_key_log']=(key_result.stdout+key_result.stderr)[-4000:]
            except (OSError,subprocess.TimeoutExpired) as exc:
                case['reason']=str(exc)
            cases.append(case)
    manifest=[]
    for path in sorted(output.rglob('*')):
        if path.is_file():
            digest=hashlib.sha256()
            with path.open('rb') as stream:
                for chunk in iter(lambda:stream.read(1<<20),b''):
                    digest.update(chunk)
            manifest.append({'path':path.relative_to(output).as_posix(),'bytes':path.stat().st_size,'sha256':digest.hexdigest(), 'kind':'synthetic supplied-layout test vector; not PyArmor-generated' if path.name.startswith('synthetic-') else 'source or tool-generated artifact'})
    report={'generator_may_contact_vendor':True,'installation_performed_by_generator':False,'samples_executed':False,'cases':cases,'files':manifest}
    (output/'manifest.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--env-root',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--preferred-env-root',type=Path)
    args=parser.parse_args()
    report=generate(args.env_root.resolve(),args.output.resolve(),args.preferred_env_root.resolve() if args.preferred_env_root else None)
    print(json.dumps({'cases':len(report['cases']),'validated':0,'report':str(args.output/'manifest.json')}))
