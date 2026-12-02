from __future__ import annotations

import re
import tokenize
import sys
import shutil
import subprocess
from collections.abc import Iterable
from pathlib import Path


def python_command(selected=None):
    """A frozen executable is not an interchangeable Python interpreter."""
    if selected:
        command=[str(Path(selected).resolve())]
    elif not getattr(sys,'frozen',False):
        command=[sys.executable]
    else:
        executable=shutil.which('python.exe') or shutil.which('python')
        if not executable:
            raise ValueError('Building EXEs requires Python with PyInstaller installed; use --python PATH. Inspection does not need Python installed.')
        command=[executable]
    probe=subprocess.run(command+['-c','import PyInstaller'],capture_output=True,timeout=20,
        creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    if probe.returncode:
        raise ValueError('The build interpreter needs PyInstaller. Install it with python -m pip install pyinstaller, or choose --python PATH.')
    return command


def reserve_build_directory(parent: Path, source_name: str) -> Path:
    """Create a fresh output directory without touching any existing files."""
    stem = Path(source_name).stem
    safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._-") or "application"
    base = f"{safe_stem}-rebuilt"
    candidate = parent / base
    suffix = 2
    while True:
        try:
            candidate.mkdir()
            return candidate
        except FileExistsError:
            candidate = parent / f"{base}-{suffix}"
            suffix += 1


def resolve_python_modules(
    source: Path,
    module_sources: Iterable[Path],
) -> list[tuple[Path, str]]:
    """Validate extra Python files and resolve their import roots and names."""
    entrypoint = source.resolve()
    modules: list[tuple[Path, str]] = []
    seen_paths: set[Path] = set()
    seen_names: dict[str, Path] = {}

    for candidate in module_sources:
        path = candidate.resolve()
        if path == entrypoint or path in seen_paths:
            continue
        if path.suffix.lower() != ".py" or not path.is_file():
            raise ValueError(f"Not a Python source file: {path}")
        seen_paths.add(path)

        if path.name == "__init__.py":
            parts = [path.parent.name]
            import_root = path.parent.parent
        else:
            parts = [path.stem]
            import_root = path.parent

        while (import_root / "__init__.py").is_file():
            parts.insert(0, import_root.name)
            import_root = import_root.parent

        if not all(part.isidentifier() for part in parts):
            raise ValueError(
                f"Cannot import {path.name!r}: module and package names "
                "must be valid Python identifiers."
            )
        import_name = ".".join(parts)
        if import_name == entrypoint.stem:
            raise ValueError(
                f"Module {import_name!r} conflicts with the entrypoint name."
            )
        previous = seen_names.get(import_name)
        if previous is not None and previous != path:
            raise ValueError(
                f"Multiple selected files resolve to module {import_name!r}: "
                f"{previous} and {path}"
            )
        seen_names[import_name] = path
        modules.append((import_root, import_name))

    return modules


def pyinstaller_arguments(
    source: Path,
    output_directory: Path,
    modules: Iterable[tuple[Path, str]],
) -> list[str]:
    """Build the PyInstaller CLI arguments for one entrypoint and its modules."""
    args = [
        "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile",
        "--name", source.stem,
        "--distpath", str(output_directory),
        "--workpath", str(output_directory / "_work"),
        "--specpath", str(output_directory / "_spec"),
    ]
    seen_roots: set[Path] = set()
    for import_root, module_name in modules:
        if import_root not in seen_roots:
            args.extend(["--paths", str(import_root)])
            seen_roots.add(import_root)
        args.extend(["--hidden-import", module_name])
    args.append(str(source))
    return args


def validate_sources(paths: Iterable[Path]) -> None:
    """Check source syntax for the build interpreter without executing it."""
    for path in dict.fromkeys(paths):
        with tokenize.open(path) as stream:
            source = stream.read()
        compile(source, str(path), "exec", dont_inherit=True)


def prepare_quick_build(source_text: str, destination: Path) -> tuple[Path, Path]:
    """Snapshot current edits without requiring a separate Save Python step."""
    destination = destination.resolve()
    if destination.exists():
        raise FileExistsError('Choose a new filename. Existing files are never overwritten.')
    if destination.suffix.lower() != '.exe':
        raise ValueError('Choose an .exe filename.')
    compile(source_text, '<edited-source>', 'exec', dont_inherit=True)
    output = reserve_build_directory(destination.parent, destination.stem)
    sources = output / '_sources'
    sources.mkdir()
    source = sources / (destination.stem + '.py')
    source.write_text(source_text, encoding='utf-8')
    return source, output
