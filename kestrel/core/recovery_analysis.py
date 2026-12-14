"""Optional, bounded static context from explicitly selected project files."""
from pathlib import Path
import dis
import io
import marshal
import types

from . import pyc
from .recovery import recover


def analyze_project_imports(code, project_root, *, max_files=32, max_bytes=8 << 20):
    """Inspect local import candidates; never use them to approve target scopes.

    A matching local filename is context, not proof of Python's runtime import
    resolution. Relative/dynamic imports and external packages stay unresolved.
    """
    root = Path(project_root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError('Project root must be a directory.')
    queue, seen, reports = [code], set(), []
    visited_scopes = {}
    consumed = 0
    while queue:
        current = queue.pop(0)
        if id(current) in visited_scopes:
            continue
        if len(visited_scopes) >= 500:
            return {'files': reports, 'truncated': True, 'executed': False}
        visited_scopes[id(current)] = current
        queue.extend(c for c in current.co_consts if isinstance(c, types.CodeType))
        instructions = list(dis.get_instructions(current))
        for index, instruction in enumerate(instructions):
            if instruction.opname != 'IMPORT_NAME':
                continue
            name = instruction.argval
            if name in seen:
                continue
            seen.add(name)
            if len(reports) >= max_files:
                return {'files': reports, 'truncated': True, 'executed': False}
            record = {'module': name, 'resolution': 'unresolved'}
            reports.append(record)
            level = instructions[index - 2] if index >= 2 else None
            if not level or level.opname != 'LOAD_CONST' or level.argval != 0:
                record['reason'] = 'Relative or nonliteral import; package context is required.'
                continue
            if not name or not all(part.isidentifier() for part in name.split('.')):
                record['reason'] = 'Import name is not a static module path.'
                continue
            stem = root.joinpath(*name.split('.'))
            candidates = [stem.with_suffix('.py'), stem / '__init__.py',
                          stem.with_suffix('.pyc'), stem / '__init__.pyc']
            path = next((p.resolve() for p in candidates
                         if p.is_file() and p.resolve().is_relative_to(root)), None)
            if path is None:
                record['reason'] = 'No local source or compatible PYC candidate under the selected root.'
                continue
            record['path'] = str(path)
            try:
                remaining = max_bytes - consumed
                with path.open('rb') as stream:
                    data = stream.read(remaining + 1)
                if len(data) > remaining:
                    record['reason'] = 'Project context byte limit reached.'
                    return {'files': reports, 'truncated': True, 'executed': False}
                consumed += len(data)
                if path.suffix == '.py':
                    child = compile(data, str(path), 'exec', dont_inherit=True)
                else:
                    if len(data) < 16 or data[:4] != pyc.LOCAL_MAGIC or int.from_bytes(data[4:8], 'little') not in (0, 1, 3):
                        raise ValueError('PYC header is incompatible or invalid.')
                    payload = io.BytesIO(data[16:])
                    child = marshal.load(payload)
                    if payload.read(1) or not isinstance(child, types.CodeType) or child.co_name != '<module>':
                        raise ValueError('PYC does not contain one complete module.')
                result = recover(child)
                record.update(resolution='local candidate', complete=result.complete,
                    verified_scopes=list(result.verified), problems=result.problems,
                    scope_analysis=result.analysis)
                queue.append(child)
            except (OSError, SyntaxError, ValueError, TypeError, EOFError, RecursionError, IndexError) as exc:
                record['reason'] = str(exc)
    return {'files': reports, 'truncated': False, 'executed': False}
