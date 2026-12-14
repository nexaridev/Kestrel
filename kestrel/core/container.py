from __future__ import annotations

import os
import struct
import zlib

from .models import Kind, ModuleEntry, Status
from . import pyz

MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
_COOKIE_V2 = struct.Struct("!8sIIII64s")
_COOKIE_V1 = struct.Struct("!8sIIII")
_TOC_ENTRY = struct.Struct("!IIIIBc")
_TOC_FIXED = _TOC_ENTRY.size               # 18
_SCAN = 1 << 20


class ArchiveError(Exception):
    pass


class CArchive:
    """Parser for the trailing PyInstaller CArchive container."""

    def __init__(self, path: str):
        self.path = path
        self.warnings: list[str] = []
        self.pyver = 0
        self._start = 0
        self._f = open(path, "rb")
        try:
            self._size = os.fstat(self._f.fileno()).st_size
            self._cookie_at = self._find_cookie()
        except Exception:
            self._f.close()
            raise

    # --- cookie -------------------------------------------------------
    def _try_cookie(self, at: int):
        for st in (_COOKIE_V2, _COOKIE_V1):
            self._f.seek(at)
            buf = self._f.read(st.size)
            if len(buf) < st.size or buf[:8] != MAGIC:
                continue
            fields = st.unpack(buf)
            lengthof, toc_off, toc_len = fields[1], fields[2], fields[3]

            # The archive starts before the cookie.
            pkg_start = at + st.size - lengthof
            if pkg_start < 0 or pkg_start > at:
                continue
            if not toc_len or toc_len > (64 << 20):
                continue
            if pkg_start + toc_off + toc_len > at:
                continue

            self._cookie = fields
            self._cookie_struct = st
            self._start = pkg_start
            self.pyver = fields[4]
            return fields
        return None

    _CHUNK = 8 << 20

    def _find_cookie(self) -> int:
        pos, carry = self._size, b""
        while pos > 0:
            start = max(0, pos - self._CHUNK)
            self._f.seek(start)
            buf = self._f.read(pos - start) + carry
            idx = buf.rfind(MAGIC)
            while idx != -1:
                absolute = start + idx
                if self._try_cookie(absolute) is not None:
                    return absolute
                idx = buf.rfind(MAGIC, 0, idx)
            carry = buf[:len(MAGIC) - 1]
            pos = start
        raise ArchiveError(
            "PyInstaller signature was not found. The file may not be a "
            "PyInstaller executable, or its archive may be damaged."
        )

    # --- parsing ------------------------------------------------------
    def load(self, *, expand_pyz: bool = True) -> list[ModuleEntry]:
        toc_off, toc_len = self._cookie[2], self._cookie[3]
        self._f.seek(self._start + toc_off)
        toc = self._f.read(toc_len)

        entries: list[ModuleEntry] = []
        pos = 0
        while pos + _TOC_FIXED <= len(toc):
            elen, off, clen, ulen, compressed, raw_code = _TOC_ENTRY.unpack_from(toc, pos)
            if elen < _TOC_FIXED or pos + elen > len(toc):
                self.warnings.append(f"Invalid TOC entry at offset {pos}")
                break
            raw_name = toc[pos + _TOC_FIXED:pos + elen].rstrip(b"\0")
            pos += elen
            name = raw_name.decode("utf-8", "replace")
            code = raw_code.decode("ascii", "replace")
            if off + clen > self._cookie[2]:
                self.warnings.append(f"{name}: payload extends outside archive data; entry skipped")
                continue

            self._f.seek(self._start + off)
            blob = self._f.read(clen)
            payload = self._inflate(blob, name) if compressed else blob
            if payload is None:
                continue

            if code in ("z", "s", "m"):
                if name.lower().endswith(".pyz"):
                    if not expand_pyz:
                        entries.append(ModuleEntry(name=name,kind=Kind.RESOURCE,container='archive',
                                                   typecode=code,payload=payload,size=len(payload)))
                        continue
                    try:
                        entries.extend(pyz.parse(payload, self.warnings))
                    except Exception as exc:      # noqa: BLE001
                        self.warnings.append(f"PYZ {name}: {exc}")
                    continue
                entries.append(ModuleEntry(
                    name=name, kind=Kind.USER_MODULE, container="archive",
                    typecode=code, payload=payload, size=len(payload),
                ))
            elif code == "b":
                entries.append(ModuleEntry(
                    name=name, kind=Kind.NATIVE, container="archive",
                    typecode=code, payload=payload, size=len(payload),
                    status=Status.NATIVE,
                ))
            else:
                entries.append(ModuleEntry(
                    name=name, kind=Kind.RESOURCE, container="archive",
                    typecode=code, payload=payload, size=len(payload),
                ))
        if pos != len(toc):
            self.warnings.append(f"Archive TOC is incomplete at offset {pos}.")
        return entries

    def _inflate(self, blob: bytes, name: str) -> bytes | None:
        try:
            return zlib.decompress(blob)
        except zlib.error:
            self.warnings.append(f"{name}: zlib decompression failed; entry skipped")
            return None

    def close(self) -> None:
        try:
            self._f.close()
        except Exception:        # noqa: BLE001
            pass
