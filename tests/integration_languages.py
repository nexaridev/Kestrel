"""Optional real-tool matrix on authored fixtures; never runs the native/JVM inputs.

Run after installing Ghidra/CFR, MSVC and a JDK:
  python tests/integration_languages.py --output validation/language-matrix
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from kestrel.core.language_backends import analyze_native, analyze_jvm

C_BODIES = [
    'return q * 10;',
    'if(q<0)return -1; else if(q>10)return q*8; else return q*10;',
    'int total=0; for(int i=0;i<q;i++){if(i%2)total+=i;else total-=i;} return total;',
    'switch(q){case 0:return 7;case 1:return 10;case 2:return 30;default:return q+3;}',
    'int a[4]={3,5,7,11}; int result=0; for(int i=0;i<4;i++){ if(q>a[i])result+=q*a[i]; else result-=a[i];} return result;',
]
JAVA_BODIES = [
    'return q * 10;',
    'if(q<0)return -1; else if(q>10)return q*8; else return q*10;',
    'int total=0; for(int i=0;i<q;i++){if(i%2==1)total+=i;else total-=i;} return total;',
    'switch(q){case 0:return 7;case 1:return 10;case 2:return 30;default:return q+3;}',
    'try { java.util.List<Integer> values=java.util.Arrays.asList(3,5,7,11); int total=0; for(int v:values)total+=q/v; return total; } catch(ArithmeticException e){return -1;}',
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True)
    parser.add_argument('--vcvars', default=r'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat')
    args = parser.parse_args()
    root = Path(args.output).resolve(); root.mkdir(parents=True, exist_ok=False)
    results = []
    for arch in ('x86', 'x64'):
        folder = root / arch; folder.mkdir()
        commands = ['@echo off', f'call "{args.vcvars}" {arch} >nul']
        for level, body in enumerate(C_BODIES, 1):
            source = folder / f'level{level}.c'
            source.write_text('__declspec(dllexport) int estimate(int q){' + body + '}\n', encoding='ascii')
            commands.append(f'cl /nologo /Od /GS- /LD /Fe:level{level}.dll level{level}.c /link /NOENTRY /NODEFAULTLIB /INCREMENTAL:NO')
            commands.append('if errorlevel 1 exit /b 1')
        (folder / 'compile.cmd').write_text('\n'.join(commands), encoding='ascii')
        subprocess.run(['cmd', '/c', 'compile.cmd'], cwd=folder, check=True, capture_output=True)
        for level in range(1, 6):
            path = folder / f'level{level}.dll'
            report = analyze_native(path, max_functions=5)
            recovered = [f for f in report['functions'] if 'estimate' in f['name']]
            assert recovered and 'return' in recovered[0]['source'], report
            (folder / f'level{level}.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
            results.append({'backend': 'Ghidra', 'architecture': arch, 'level': level, 'functions': len(report['functions']), 'ok': True})
            print(json.dumps(results[-1]), flush=True)
    folder = root / 'jvm'; folder.mkdir()
    for level, body in enumerate(JAVA_BODIES, 1):
        name = f'Level{level}'
        source = folder / (name + '.java')
        source.write_text('public class ' + name + '{public static int estimate(int q){' + body + '}}', encoding='ascii')
        release = (8, 11, 17, 21, 25)[level - 1]
        subprocess.run(['javac', '--release', str(release), str(source)], check=True, capture_output=True)
        report = analyze_jvm(folder / (name + '.class'))
        assert any('estimate' in f['source'] and 'return' in f['source'] for f in report['classes'])
        (folder / f'level{level}.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
        results.append({'backend': 'CFR', 'java_release': release, 'level': level, 'ok': True})
        print(json.dumps(results[-1]), flush=True)
    jar = folder / 'fixtures.jar'
    subprocess.run(['jar', '--create', '--file', str(jar), '-C', str(folder), 'Level1.class', '-C', str(folder), 'Level5.class'], check=True, capture_output=True)
    report = analyze_jvm(jar)
    assert len(report['classes']) == 2
    results.append({'backend': 'CFR', 'format': 'JAR', 'classes': 2, 'ok': True})
    (root / 'results.json').write_text(json.dumps({'checks': results, 'targets_executed': False}, indent=2), encoding='utf-8')
    print('All authored language fixtures recovered.', flush=True)


if __name__ == '__main__':
    main()
