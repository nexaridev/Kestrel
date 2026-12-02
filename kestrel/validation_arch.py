"""Extend an existing fixed-fixture matrix with installed x86 and native compilers."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

from .validation import SAMPLES
from .core.analysis import analyze
from .core import pyc
from .core.decompiler import RecoveryDecompiler as ExternalDecompiler, output_is_incomplete

C_SAMPLES = [
    "int add(int a,int b){return a+b;} int main(){return add(1,2)==3?0:1;}",
    "int total(int n){int r=0;for(int i=0;i<n;i++){if(i%2)r+=i;else r-=i;}return r;} int main(){return total(4)==2?0:1;}",
    "class Counter { int x; public: Counter(int n):x(n){} int add(int n){return x+=n;} }; int main(){Counter c(2);return c.add(3)==5?0:1;}",
    "int divide(int n){try{if(!n)throw 1;return 10/n;}catch(int){return 0;}} int main(){return divide(0);}",
    "template<class T> T twice(T n){return n+n;} struct Base {virtual int value() const=0; virtual ~Base(){} }; struct Item:Base {int value() const override{return twice(3);} }; int main(){Item x;Base* p=&x;return p->value()==6?0:1;}",
]


def save_report(report, root):
    report['counts'] = dict(Counter(r.get('decompilation', r.get('build', 'error')) for r in report['rows']))
    (root / 'report.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    lines = ['# Kestrel validation', '', 'Five fixed harmless program structures per format. Input artifacts were not executed.', '', '| Format | Sample | Architecture | Extraction | Recovery |', '|---|---|---|---|---|']
    for row in report['rows']:
        lines.append('| ' + ' | '.join(str(row.get(k, '—')).replace('|','/') for k in ('format','sample','architecture','extraction','decompilation')) + ' |')
    lines += ['', '## Counts', '', json.dumps(report['counts']), '', '## Coverage limits', ''] + ['- ' + n for n in report['limitations']]
    if report.get('fixture_correction'):
        lines += ['', '## Harness correction', '', report['fixture_correction']]
    (root / 'report.md').write_text('\n'.join(lines), encoding='utf-8')


def run(root, python32=None, native=False):
    root = root.resolve()
    report = json.loads((root / 'report.json').read_text())
    decompiler = ExternalDecompiler()
    def command(args, folder, log, env=None):
        process = subprocess.run(args, cwd=folder, capture_output=True, text=True, errors='replace', timeout=180, env=env)
        log.write_text(process.stdout + process.stderr, encoding='utf-8')
        if process.returncode:
            raise ValueError(f"Build exited {process.returncode}; see {log}")
    def record(target, sample, label, arch, member=None):
        row = {'format':label, 'sample':sample, 'architecture':arch, 'path':str(target.relative_to(root)), 'provenance':'real compiler/builder output', 'input_executed':False}
        try:
            result = analyze(str(target))
            if result.error:
                raise ValueError(result.error)
            row.update(extraction='passed', detected_format=result.format, warnings=result.warnings, properties=result.properties)
            if member:
                entry, = [e for e in result.entries if e.name == member]
                text, warnings = decompiler.decompile(entry.payload, entry.pyc_magic or None)
                row['decompiler_warnings'] = warnings
                row['decompilation'] = 'unavailable' if text is None else ('partial' if output_is_incomplete(warnings) or 'DISASSEMBLY FALLBACK' in text or 'NotImplementedError' in text else 'recovered')
                if text:
                    output = root / 'recovered' / (label.replace(' ','_') + '-' + arch + '-' + sample + '.txt')
                    output.write_text(text, encoding='utf-8')
                    row['recovered_output'] = str(output.relative_to(root))
            else:
                row['decompilation'] = 'not implemented for this format'
        except Exception as exc:
            row['error'] = f'{type(exc).__name__}: {exc}'
        report['rows'].append(row)
        save_report(report, root)
        print(json.dumps(row), flush=True)
    if python32:
        python32 = python32.resolve()
        bits = subprocess.check_output([str(python32), '-c', "import struct; print(struct.calcsize('P')*8)"], text=True).strip()
        if bits != '32':
            raise ValueError('The supplementary toolchain must be a 32-bit interpreter')
        report['environment']['python32'] = subprocess.check_output([str(python32), '-c', 'import sys; print(sys.version)'], text=True).strip()
        folder_root = root / 'x86-python'
        folder_root.mkdir(exist_ok=False)
        for sample, source in SAMPLES:
            folder = folder_root / sample
            folder.mkdir()
            script = folder / 'specimen.py'
            script.write_text(source, encoding='utf-8')
            pyc_path = folder / 'specimen.pyc'
            command([str(python32), '-c', 'import py_compile,sys;py_compile.compile(sys.argv[1],cfile=sys.argv[2],doraise=True)',str(script),str(pyc_path)], folder, folder / 'py_compile.log')
            record(pyc_path,sample,'PYC x86 producer','x86','specimen')
            for layout in ('onefile','onedir'):
                destination = folder / layout
                destination.mkdir()
                try:
                    command([str(python32), '-m','PyInstaller','--noconfirm','--clean','--'+layout,
                        '--distpath',str(destination/'dist'),'--workpath',str(destination/'work'),
                        '--specpath',str(destination),str(script)],folder,destination/'build.log')
                    exe = destination/'dist'/('specimen.exe' if layout=='onefile' else 'specimen/specimen.exe')
                    with exe.open('rb') as stream:
                        stream.seek(60)
                        pe, = struct.unpack('<I',stream.read(4))
                        stream.seek(pe+4)
                        machine, = struct.unpack('<H',stream.read(2))
                    if machine != 0x14c:
                        raise ValueError('Generated binary does not have an x86 machine header')
                    record(exe,sample,'PyInstaller '+layout,'x86','specimen')
                except Exception as exc:
                    report['rows'].append({'format':'PyInstaller '+layout,'sample':sample,'architecture':'x86','build':'failed','error':str(exc)})
                    save_report(report,root)
                    print(str(exc),flush=True)
        report['limitations'] = [n for n in report['limitations'] if not n.startswith('Only installed CPython') and not n.startswith('x86/x64/AnyCPU')]
        report['limitations'].append('Actual Python 3.12 x86 and x64 builds were inspected; ARM64 and other Python build versions were not built here.')
    if native:
        vswhere = Path(os.environ.get('ProgramFiles(x86)','C:/Program Files (x86)')) / 'Microsoft Visual Studio/Installer/vswhere.exe'
        install = subprocess.check_output([str(vswhere),'-latest','-products','*','-requires','Microsoft.VisualStudio.Component.VC.Tools.x86.x64','-property','installationPath'], text=True).strip()
        vcvars = Path(install) / 'VC/Auxiliary/Build/vcvarsall.bat'
        folder_root = root / 'native-cpp-verified'
        folder_root.mkdir(exist_ok=False)
        for arch in ('x86','x64'):
            # The command contains only the discovered vendor installation path and fixed architecture.
            environment_text = subprocess.check_output('cmd.exe /d /s /c ""' + str(vcvars) + '" ' + arch + ' >nul && set"', text=True)
            env = {key.upper(): value for key, value in os.environ.items()}
            for line in environment_text.splitlines():
                if '=' in line and not line.startswith('='):
                    key,value = line.split('=',1)
                    env[key.upper()]=value
            import shutil
            compiler = shutil.which('cl.exe', path=env.get('PATH'))
            if not compiler:
                raise ValueError('Visual C++ compiler was not found in the developer environment')
            for index,(sample,_) in enumerate(SAMPLES):
                folder = folder_root / (sample + '-' + arch)
                folder.mkdir()
                source = folder / 'specimen.cpp'
                source.write_text(C_SAMPLES[index],encoding='utf-8')
                exe = folder / 'specimen.exe'
                try:
                    command([compiler,'/nologo','/EHsc','/Od','/MT','/Fe:'+str(exe),'/Fo:'+str(folder/'specimen.obj'),str(source)],folder,folder/'build.log',env=env)
                    record(exe,sample,'Native PE inspection',arch)
                except Exception as exc:
                    report['rows'].append({'format':'Native PE inspection','sample':sample,'architecture':arch,'build':'failed','error':str(exc)})
                    save_report(report,root)
                    print(str(exc),flush=True)
    save_report(report,root)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report-dir',required=True,type=Path)
    parser.add_argument('--python32',type=Path)
    parser.add_argument('--native',action='store_true')
    args=parser.parse_args()
    report=run(args.report_dir,args.python32,args.native)
    print(json.dumps({'counts':report['counts']}))
