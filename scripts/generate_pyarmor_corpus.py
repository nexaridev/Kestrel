"""Offline corpus generator: use preinstalled isolated PyArmor environments.

Never installs packages, accesses the network, or executes generated samples.
Each environment must be ROOT/VERSION/Scripts/python.exe (Windows) or bin/python.
Unavailable environments and rejected trial/pro options are recorded, not passed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import struct

VERSIONS = ('8.0.0','8.4.0','8.6.0','9.0.0','9.3.0')
MODES = {'default': [], 'mix-str': ['--mix-str'], 'restrict': ['--restrict'],
         'outer': ['--outer'], 'bcc': ['--enable-bcc'], 'jit': ['--enable-jit']}
SOURCE = """def classify(value):
    try:
        if value > 10:
            return 'large'
        return 'small'
    except TypeError:
        return 'invalid'

class Counter:
    def __init__(self, start=0):
        self.value = start
    def increment(self):
        self.value += 1
        return self.value

if __name__ == '__main__':
    print(classify(7))
"""

def generate(env_root, output):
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
        candidates=[env_root/version/'Scripts/python.exe',env_root/version/'bin/python']
        python=next((p for p in candidates if p.is_file()),None)
        for mode, flags in MODES.items():
            case={'version':version,'mode':mode,'status':'not_tested','generated_sample_executed':False}
            if python is None:
                case['reason']='No preinstalled offline environment; network and installation are disabled.'
                cases.append(case)
                continue
            destination=output/version/mode
            try:
                probe=subprocess.run([str(python),'-m','pyarmor.cli','--version'],capture_output=True,text=True,timeout=30)
                case['reported_version']=(probe.stdout+probe.stderr)[-4000:]
                if probe.returncode or version not in case['reported_version']:
                    case['reason']='Installed tool version not verified; generation skipped.'
                else:
                    result=subprocess.run([str(python),'-m','pyarmor.cli','gen',*flags,'-O',str(destination),str(source)],capture_output=True,text=True,timeout=120)
                    case['generation_exit_code']=result.returncode
                    case['generation_log']=(result.stdout+result.stderr)[-8000:]
                    case['status']='generated_not_validated' if result.returncode==0 else 'generation_failed'
                    case['reason']='No validated static decryptor exists; generation alone is not acceptance.'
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
    report={'network_used':False,'installation_performed':False,'samples_executed':False,'cases':cases,'files':manifest}
    (output/'manifest.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--env-root',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    report=generate(args.env_root.resolve(),args.output.resolve())
    print(json.dumps({'cases':len(report['cases']),'validated':0,'report':str(args.output/'manifest.json')}))
