"""Optional Detect It Easy CLI integration; only the detector is launched."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from functools import lru_cache
from pathlib import Path


def backend():
    configured = os.environ.get('KESTREL_DIEC')
    if configured and Path(configured).is_file():
        return str(Path(configured).resolve())
    from .language_backends import tool_root
    roots = [tool_root().parent, Path(__file__).resolve().parents[2], Path(getattr(sys,'_MEIPASS',''))]
    if getattr(sys,'frozen',False):
        roots.insert(0,Path(sys.executable).parent)
    for root in roots:
        path = root/'tools'/'die'/'diec.exe'
        if path.is_file():
            return str(path)
    return shutil.which('diec.exe') or shutil.which('diec')


def detect(path):
    path = Path(path).resolve()
    size = path.stat().st_size
    if size < 4096:
        return {'status':'unresolved','reason':'External signature scan skipped for inputs smaller than 4 KiB; native header parsing still available'}
    stat = path.stat()
    return _detect_cached(str(path),stat.st_size,stat.st_mtime_ns,backend())


@lru_cache(maxsize=8)
def _detect_cached(path, size, mtime, executable):
    if not executable:
        return {'status':'unresolved', 'reason':'Detect It Easy CLI is not installed. Use python -m kestrel.die_setup or KESTREL_DIEC.',
                'protector_status':'unresolved; missing detector is not evidence of no protection'}
    if Path(executable).resolve()==Path(path).resolve():
        return {'status':'unresolved','reason':'Detector path is the target file; refusing to launch the input','executed_target':False}
    try:
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
            run = subprocess.run([executable,'-j',str(Path(path).resolve())],cwd=str(Path(executable).parent),
                stdout=output,stderr=errors,timeout=45,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
            output.seek(0)
            data = output.read((2 << 20)+1)
            if run.returncode or len(data)>2 << 20:
                return {'status':'unresolved','reason':'Detector failed or exceeded the 2 MiB output limit','exit_code':run.returncode}
            value = json.loads(data.decode('utf-8-sig'))
            return {'status':'signature results', 'confidence':'guessed', 'backend':str(executable),
                    'evidence':'Detect It Easy signature matches; signatures are identification evidence, not proof of protection or behavior',
                    'result':value,'executed_target':False}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return {'status':'unresolved','reason':str(exc),'executed_target':False}


def protector_clues(data, sections):
    clues=[]
    for name, prefixes in [('UPX',('UPX',)),('ASPack',('.aspack','.adata')),('MPRESS',('.MPRESS',)),
                           ('VMProtect',('.vmp',)),('Themida / WinLicense',('.themida','.winlice')),('Enigma',('.enigma',))]:
        matches=[s for s in sections if s.lower().startswith(tuple(p.lower() for p in prefixes))]
        if matches:
            clues.append({'name':name,'confidence':'guessed','evidence':'Section name(s): '+', '.join(matches),
                          'caveat':'Section names can be spoofed; no protector is established by this alone'})
    for marker in (b'VMProtect',b'Themida',b'WinLicense',b'Enigma Protector'):
        offset=data.find(marker)
        if offset>=0:
            clues.append({'name':marker.decode(),'confidence':'guessed','evidence':f'Literal string at file offset 0x{offset:x}',
                          'caveat':'Could be ordinary application text; not a confirmed protector'})
    return clues
