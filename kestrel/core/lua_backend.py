"""Optional unluac source recovery. Java parses the chunk; Lua is never run."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def backend():
    configured = os.environ.get('KESTREL_UNLUAC')
    if configured and Path(configured).suffix.lower() == '.jar' and Path(configured).is_file():
        return Path(configured)
    from .language_backends import tool_root
    roots = [tool_root().parent, Path(__file__).resolve().parents[2]]
    if getattr(sys, 'frozen', False):
        roots.insert(0, Path(sys.executable).parent)
        roots.insert(0, Path(getattr(sys, '_MEIPASS', sys.executable)))
    return next((root / 'tools/unluac.jar' for root in roots if (root / 'tools/unluac.jar').is_file()), None)


def decompile(data):
    from .lua import parse, scopes
    root, _ = parse(data)
    if not any(prototype.lines for _,prototype in scopes(root)):
        return '-- Lua source recovery unavailable: debugging information was stripped.\n-- Inspect Lua bytecode, constants and flow instead.\n', [
            'Lua source recovery unavailable for stripped chunks: unluac needs debug information for reliable reconstruction. Bytecode and flow remain available.']
    jar, java = backend(), shutil.which('java')
    if not jar or not java:
        missing = 'unluac.jar' if not jar else 'Java'
        return f'-- Lua source recovery unavailable: {missing} is not installed.\n-- Lua bytecode, flow graph, constants and hex remain available.\n', [
            f'Lua source recovery unavailable: install Java and configure KESTREL_UNLUAC with unluac.jar. Missing: {missing}.']
    with tempfile.TemporaryDirectory(prefix='kestrel-lua-') as folder:
        source, output, errors = [Path(folder) / name for name in ('input.luac', 'output.lua', 'errors.txt')]
        source.write_bytes(data)
        try:
            with output.open('wb') as stdout, errors.open('wb') as stderr:
                process = subprocess.run([java, '-Xmx256m', '-Dfile.encoding=UTF-8', '-jar', str(jar), str(source)],
                    stdout=stdout, stderr=stderr, timeout=25, creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        except (OSError, subprocess.TimeoutExpired) as exc:
            return '-- Lua source recovery could not finish. Choose Lua bytecode for inspection.\n', [f'Lua source recovery unavailable: {exc}']
        if process.returncode or output.stat().st_size > 8 << 20:
            detail = errors.read_bytes()[:2500].decode('utf-8', 'replace')
            return '-- Lua source recovery failed. Choose Lua bytecode for inspection.\n', [
                'Lua source recovery failed in unluac. Native bytecode and flow remain available.',
                'unluac diagnostics: '+(detail or f'exit {process.returncode} / output limit exceeded')]
        text = output.read_bytes().decode('utf-8', 'replace').replace('\r\n','\n')
        if not text.strip():
            return '-- unluac returned no Lua source.\n', ['Lua source recovery failed: empty output.']
    warnings = ['Lua source recovered with unluac; best effort, not round-trip verified. Input was not executed.']
    if not root.lines:
        warnings.append('Debug information is stripped; local names and reconstruction may be incomplete.')
    return '-- Recovered Lua source by unluac. Inspect against Lua bytecode before relying on it.\n'+text, warnings
