from __future__ import annotations

import dis
import importlib.util
import io
import marshal
import re
import sys
import types
from contextlib import redirect_stdout

LOCAL_MAGIC = importlib.util.MAGIC_NUMBER
_PRINTABLE = re.compile(rb"[\x20-\x7e\t]{4,}")


def header_size(magic: bytes) -> int:
    """Use release-version metadata, never individual magic-number bytes."""
    version = version_from_magic(magic)
    if version == "Unknown":
        return 16
    major, minor = (int(part) for part in version.split("."))
    if major < 3 or (major == 3 and minor <= 2):
        return 8
    return 12 if minor <= 6 else 16


# Release bytecode signatures; unknown/development signatures stay unknown.
_RELEASE_MAGICS = {
    62211: "2.7", 3131: "3.0", 3151: "3.1", 48: "3.2",
    3230: "3.3", 3310: "3.4", 3350: "3.5", 3351: "3.5",
    3379: "3.6", 3394: "3.7", 3413: "3.8", 3425: "3.9",
    3439: "3.10", 3495: "3.11", 3531: "3.12", 3571: "3.13", 3627: "3.14",
}


def version_from_magic(magic: bytes) -> str:
    if magic == LOCAL_MAGIC:
        return f"{sys.version_info.major}.{sys.version_info.minor}"
    if len(magic) != 4 or magic[2:] != b"\r\n":
        return "Unknown"
    return _RELEASE_MAGICS.get(int.from_bytes(magic[:2], "little"), "Unknown")


def version_from_cookie(value: int) -> str:
    if value <= 0:
        return "Unknown"
    major, minor = divmod(value, 100 if value >= 100 else 10)
    return f"{major}.{minor}" if major in (2, 3) else "Unknown"


def describe_magic(magic: bytes) -> str:
    version = version_from_magic(magic)
    match = "matches local CPython" if magic == LOCAL_MAGIC else "requires a different interpreter"
    return f"Python {version} / {magic.hex() or 'no signature'} ({match})"


def strip_header(data: bytes, magic: bytes | None = None) -> bytes:
    m = magic or data[:4]
    return data[header_size(m):]


def load_code(payload: bytes):
    """Load a payload without its .pyc header; raise ValueError if incompatible."""
    code = marshal.loads(payload)
    if not isinstance(code, types.CodeType):
        raise ValueError("Payload is not a Python code object.")
    return code


def _walk(code):
    yield code
    for const in getattr(code, "co_consts", ()) or ():
        if hasattr(const, "co_code"):
            yield from _walk(const)


def disassemble(code) -> str:
    buf = io.StringIO()
    with redirect_stdout(buf):
        for co in _walk(code):
            buf.write(f"\n=== {co.co_qualname if hasattr(co, 'co_qualname') else co.co_name} "
                      f"(argcount={co.co_argcount}, stack={co.co_stacksize}, "
                      f"flags=0x{co.co_flags:04x}) ===\n")
            try:
                dis.dis(co, file=buf, depth=0)
            except Exception as exc:      # noqa: BLE001
                buf.write(f"<disassembly failed: {exc}>\n")
    return buf.getvalue()


def strings_of(code, limit: int = 20000) -> list[str]:
    out: list[str] = []
    for co in _walk(code):
        for const in getattr(co, "co_consts", ()) or ():
            if isinstance(const, str):
                out.append(const)
            elif isinstance(const, (bytes, bytearray)):
                out.append(repr(bytes(const)))
        out.extend(co.co_names)
        out.extend(co.co_varnames)
        if len(out) > limit:
            return out[:limit]
    return out


def imports_of(code) -> list[str]:
    found: list[str] = []
    for co in _walk(code):
        for ins in dis.get_instructions(co):
            if ins.opname in ("IMPORT_NAME", "IMPORT_FROM") and isinstance(ins.argval, str):
                found.append(ins.argval)
        for name in co.co_names:
            if name not in found and "." in name:
                found.append(name)
    seen, out = set(), []
    for item in found:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def raw_strings(data: bytes, limit: int = 5000) -> list[str]:
    """Extract strings from raw bytes; works across Python versions."""
    return [m.group().decode("latin-1") for m in _PRINTABLE.finditer(data)][:limit]


def hexdump(data: bytes, width: int = 16, limit: int = 1 << 18) -> str:
    lines = []
    for off in range(0, min(len(data), limit), width):
        chunk = data[off:off + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3 - 1)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:08x}  {hexpart}  {text}")
    if len(data) > limit:
        lines.append(f"... truncated, {len(data)} bytes total")
    return "\n".join(lines)


def build_pyc(code_payload: bytes, magic: bytes | None = None) -> bytes:
    """Build a valid .pyc for the external decompiler."""
    m = magic or LOCAL_MAGIC
    if len(m) != 4:
        m = LOCAL_MAGIC
    return m + bytes(header_size(m) - 4) + code_payload
