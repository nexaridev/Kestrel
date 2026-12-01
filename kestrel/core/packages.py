"""Read Python distribution containers without importing or executing their contents."""
from __future__ import annotations

import io
import tokenize
import zipfile
from pathlib import Path

from . import pyc, pyz
from .models import Kind, ModuleEntry

MAX_MEMBER = 64 << 20
MAX_TOTAL = 256 << 20


def read_package(path: str):
    """Return (format, entries, warnings), or None for a CArchive candidate."""
    suffix = Path(path).suffix.lower()
    with open(path, "rb") as stream:
        head = stream.read(12)
    warnings = []
    if head.startswith(pyz.PYZ_MAGIC):
        return "PyInstaller PYZ", pyz.parse(Path(path).read_bytes(), warnings), warnings
    if suffix == ".pyc":
        data = Path(path).read_bytes()
        if len(data) < pyc.header_size(data[:4]) or data[2:4] != b"\r\n":
            raise ValueError("Invalid or truncated Python bytecode header.")
        entry = ModuleEntry(Path(path).stem, Kind.USER_MODULE, "pyc",
                            payload=data[pyc.header_size(data[:4]):], pyc_magic=data[:4])
        entry.size = len(entry.payload)
        return "Python bytecode", [entry], warnings
    if suffix == ".bin":
        return None
    if not zipfile.is_zipfile(path):
        if suffix in (".zip", ".pyz", ".pyzw", ".pex", ".whl", ".egg"):
            raise ValueError("This file is not a readable Python ZIP package or PYZ archive.")
        return None
    formats = {".pex": "PEX", ".whl": "Python wheel", ".egg": "Python egg",
               ".pyz": "Python zipapp", ".pyzw": "Python zipapp"}
    entries = []
    total = 0
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            name = info.filename
            if info.file_size > MAX_MEMBER or total + info.file_size > MAX_TOTAL:
                warnings.append(f"{name}: package read limit exceeded; entry skipped")
                continue
            total += info.file_size
            try:
                data = archive.read(info)
                entry = ModuleEntry(name, Kind.RESOURCE, "zip", payload=data, size=len(data))
                if name.endswith(".py"):
                    encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
                    entry.source = data.decode(encoding)
                    entry.kind = Kind.ENTRYPOINT if name == "__main__.py" else Kind.USER_MODULE
                elif name.endswith(".pyc"):
                    if len(data) < pyc.header_size(data[:4]) or data[2:4] != b"\r\n":
                        raise ValueError("invalid Python bytecode header")
                    entry.pyc_magic = data[:4]
                    entry.payload = data[pyc.header_size(data[:4]):]
                    entry.kind = Kind.USER_MODULE
                elif name.lower().endswith((".pyd", ".dll", ".so", ".dylib")):
                    entry.kind = Kind.NATIVE
                entries.append(entry)
            except (ValueError, OSError, RuntimeError, zipfile.BadZipFile, UnicodeError, SyntaxError) as exc:
                warnings.append(f"{name}: {exc}; entry skipped")
    return formats.get(suffix, "Python ZIP / zipapp"), entries, warnings
