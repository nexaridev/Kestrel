from __future__ import annotations

import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from kestrel.core.container import MAGIC, CArchive
from kestrel.core.models import Kind, Status

TOC_ENTRY = struct.Struct("!IIIIBc")
COOKIE = struct.Struct("!8sIIII64s")


def build_archive(entries: list[tuple[str, str, bytes, bool]]) -> bytes:
    data = bytearray()
    toc = bytearray()
    for name, typecode, payload, compressed in entries:
        blob = zlib.compress(payload) if compressed else payload
        offset = len(data)
        data.extend(blob)
        encoded_name = name.encode("utf-8") + b"\0"
        toc.extend(TOC_ENTRY.pack(
            TOC_ENTRY.size + len(encoded_name), offset, len(blob), len(payload),
            int(compressed), typecode.encode("ascii"),
        ))
        toc.extend(encoded_name)

    toc_offset = len(data)
    data.extend(toc)
    data.extend(COOKIE.pack(
        MAGIC, len(data) + COOKIE.size, toc_offset, len(toc), 311, b"python311.dll",
    ))
    return bytes(data)


class CArchiveTests(unittest.TestCase):
    def test_reads_typecode_and_compression_flag_independently(self) -> None:
        module_payload = b"marshalled Python module"
        native_payload = b"MZ native extension"
        resource_payload = b"plain resource"
        archive_data = build_archive([
            ("sample", "m", module_payload, True),
            ("bz2.pyd", "b", native_payload, True),
            ("config.dat", "x", resource_payload, False),
        ])

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.exe"
            path.write_bytes(archive_data)
            archive = CArchive(str(path))
            try:
                module, native, resource = archive.load()
            finally:
                archive.close()

        self.assertEqual((module.name, module.typecode, module.kind), ("sample", "m", Kind.USER_MODULE))
        self.assertEqual(module.payload, module_payload)
        self.assertEqual((native.name, native.typecode, native.kind, native.status),
                         ("bz2.pyd", "b", Kind.NATIVE, Status.NATIVE))
        self.assertEqual(native.payload, native_payload)
        self.assertEqual((resource.typecode, resource.kind, resource.payload),
                         ("x", Kind.RESOURCE, resource_payload))


if __name__ == "__main__":
    unittest.main()
