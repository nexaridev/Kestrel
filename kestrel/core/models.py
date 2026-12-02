from __future__ import annotations

import enum
from dataclasses import dataclass, field


class Status(str, enum.Enum):
    PENDING = "pending"
    DECOMPILED = "decompiled"     # Readable text is available.
    PARTIAL = "partial"           # pycdc reported an incomplete reconstruction.
    BYTECODE_ONLY = "bytecode"    # Only bytecode or a hex dump is available.
    NATIVE = "native"             # .pyd / .dll / .so
    FAILED = "failed"             # Decompiler and fallback both failed.
    EXTRACTED = "extracted"       # Binary was extracted but not analyzed.


class Kind(str, enum.Enum):
    ENTRYPOINT = "entrypoint"
    USER_MODULE = "user"
    THIRD_PARTY = "third_party"
    STDLIB = "stdlib"
    NATIVE = "native"
    RESOURCE = "resource"


@dataclass
class ModuleEntry:
    name: str
    kind: Kind
    container: str                  # "archive" | "pyz"
    typecode: str = ""
    payload: bytes = b""            # Marshalled code or raw bytes.
    pyc_magic: bytes = b""
    status: Status = Status.PENDING
    notes: str = ""
    size: int = 0
    content_type: str = ""
    origin_path: str = ""
    diagnostics: str = ""
    python_version: str = "Unknown"
    source: str | None = None    # Packaged Python or original standalone Lua text.
    code: object | None = None      # Compatible Python code object or native Lua Prototype.
    confidence: str = 'unresolved'
    provenance: dict = field(default_factory=dict)
    evidence: dict = field(default_factory=dict)

    def label(self) -> str:
        return self.name
