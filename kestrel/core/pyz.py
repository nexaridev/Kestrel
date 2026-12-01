from __future__ import annotations

import marshal
import struct
import zlib

from .models import Kind, ModuleEntry

PYZ_MAGIC = b"PYZ\0"


def parse(data: bytes, warnings: list[str] | None = None) -> list[ModuleEntry]:
    """Read a PyInstaller PYZ header and marshalled table of contents.

    Module payloads stay marshalled so foreign-version bytecode is not loaded.
    A damaged module does not prevent recovery of the other entries.
    """
    warnings = warnings if warnings is not None else []
    if len(data) < 12:
        raise ValueError("PYZ archive is too short (expected a 12-byte header).")
    if data[:4] != PYZ_MAGIC:
        raise ValueError("PYZ signature was not found at the start of the archive.")
    pyc_magic = data[4:8]
    toc_off, = struct.unpack_from("!i", data, 8)
    if not 12 <= toc_off < len(data):
        raise ValueError("PYZ table of contents offset is outside the archive.")
    try:
        toc = marshal.loads(data[toc_off:])
    except (ValueError, TypeError, EOFError) as exc:
        raise ValueError(f"Cannot read PYZ table of contents: {exc}") from exc
    if isinstance(toc, dict):
        toc = list(toc.items())
    if not isinstance(toc, (list, tuple)):
        raise ValueError("PYZ table of contents must contain named entries.")

    out: list[ModuleEntry] = []
    for index, item in enumerate(toc):
        name = f"entry {index}"
        try:
            name, metadata = item
            if not isinstance(name, str):
                raise ValueError("module name is not text")
            tcode, position, length = metadata
            if not all(type(value) is int for value in (tcode, position, length)):
                raise ValueError("entry metadata must contain integers")
            if tcode not in (0, 1, 2, 3):
                raise ValueError(f"unsupported PYZ type {tcode}")
            if tcode == 3:  # Namespace packages have no code payload.
                continue
            if position < 12 or length < 0 or position + length > toc_off:
                raise ValueError("payload extends outside the PYZ data region")
            payload = zlib.decompress(data[position:position + length])
        except (ValueError, TypeError, zlib.error) as exc:
            warnings.append(f"PYZ {name}: {exc}; entry skipped")
            continue
        out.append(ModuleEntry(
            name=name, kind=Kind.RESOURCE if tcode == 2 else Kind.USER_MODULE,
            container="pyz", typecode=str(tcode), payload=payload,
            pyc_magic=pyc_magic if tcode != 2 else b"", size=len(payload),
        ))
    return out
