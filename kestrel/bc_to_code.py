"""Standalone, static Python bytecode-to-source frontend."""
from __future__ import annotations

import argparse
import io
import json
import marshal
from pathlib import Path
import sys
import types

from . import __version__
from .core import pyc
from .core.recovery import recover


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='kestrel-bc-to-c',
        description='Recover Python source from bytecode without executing it. '
                    'The input must match this build\'s CPython bytecode version.',
        epilog='Exit codes: 0 verified recovery; 2 partial recovery; 1 input/output error. '
               'Despite the executable name, output is Python, not C.')
    parser.add_argument('input', type=Path, nargs='?', help='Python .pyc file')
    parser.add_argument('-o', '--output', type=Path, help='Write UTF-8 output to a new file instead of stdout')
    parser.add_argument('--marshal', action='store_true', help='Read a raw marshaled module code object without a .pyc header')
    parser.add_argument('--json', action='store_true', help='Emit source, verification status and diagnostics as JSON')
    parser.add_argument('--project-root', type=Path, help='Inspect local import candidates under this directory for static context (JSON only)')
    parser.add_argument('--version', action='version', version=f'Kestrel BC-to-Code {__version__} / CPython {sys.version_info.major}.{sys.version_info.minor} / magic {pyc.LOCAL_MAGIC.hex()}')
    args = parser.parse_args(argv)
    if args.input is None:
        parser.error('a .pyc input file is required')
    if args.project_root and not args.json:
        parser.error('--project-root requires --json')
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8', errors='backslashreplace')
    try:
        with args.input.open('rb') as stream:
            data = stream.read((64 << 20) + 1)
        if len(data) > 64 << 20:
            raise ValueError('Input exceeds the 64 MiB limit.')
        if not args.marshal:
            if len(data) < 16:
                raise ValueError('Truncated .pyc header.')
            if data[:4] != pyc.LOCAL_MAGIC:
                raise ValueError(f'Input is Python {pyc.version_from_magic(data[:4])} '
                                 f'(magic {data[:4].hex()}); this build requires '
                                 f'Python {sys.version_info.major}.{sys.version_info.minor} '
                                 f'(magic {pyc.LOCAL_MAGIC.hex()}).')
            if int.from_bytes(data[4:8], 'little') not in (0, 1, 3):
                raise ValueError('Invalid .pyc header flags.')
            data = data[16:]
        payload = io.BytesIO(data)
        code = marshal.load(payload)
        if payload.read(1):
            raise ValueError('Unexpected trailing bytes after the code object.')
        if not isinstance(code, types.CodeType) or code.co_name != '<module>':
            raise ValueError('Input must contain a module code object.')
        result = recover(code)
        report = {'ok': True, 'complete': result.complete, 'executed': False,
                  'engine': 'kestrel-native', 'version': __version__,
                  'python_version': f'{sys.version_info.major}.{sys.version_info.minor}',
                  'verified_scopes': list(result.verified), 'problems': result.problems,
                  'source': result.source, 'scope_analysis': result.analysis}
        if args.project_root:
            from .core.recovery_analysis import analyze_project_imports
            report['project_context'] = analyze_project_imports(code, args.project_root)
        output = json.dumps(report, ensure_ascii=False, indent=2) + '\n' if args.json else result.source
        if args.output:
            with args.output.open('x', encoding='utf-8', newline='\n') as stream:
                stream.write(output)
        else:
            sys.stdout.write(output)
        if not result.complete:
            print(f'Partial recovery: {len(result.verified)} scopes verified; '
                  f'{len(result.problems)} unresolved.', file=sys.stderr)
            for name, reason in result.problems.items():
                print(f'{name}: {reason}', file=sys.stderr)
        return 0 if result.complete else 2
    except (OSError, ValueError, TypeError, EOFError, RecursionError, IndexError) as exc:
        print(f'kestrel-bc-to-c: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
