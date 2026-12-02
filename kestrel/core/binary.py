"""Bounded read-only PE and .NET header inspection. No assembly loading."""
from __future__ import annotations

import os
import struct
from .models import Kind, ModuleEntry, Status

MAX_SECTION = 32 << 20
MAX_TOTAL = 128 << 20


def inspect_pe(path: str):
    with open(path, "rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        def read(offset, length):
            if offset < 0 or length < 0 or offset + length > size:
                raise ValueError(f"PE data range outside file: offset {offset}, length {length}")
            stream.seek(offset)
            data = stream.read(length)
            if len(data) != length:
                raise ValueError("PE file changed or was truncated while reading")
            return data
        if size < 2 or read(0, 2) != b"MZ":
            return None
        if size < 64:
            raise ValueError("Truncated DOS/PE header")
        pe, = struct.unpack("<I", read(60, 4))
        if read(pe, 4) != b"PE\0\0":
            return None
        machine, count, _, _, _, optional_size, characteristics = struct.unpack("<HHIIIHH", read(pe + 4, 20))
        if not 1 <= count <= 96:
            raise ValueError("Invalid or unsupported PE section count")
        optional = pe + 24
        magic, = struct.unpack("<H", read(optional, 2))
        if magic not in (0x10b, 0x20b):
            raise ValueError("Unsupported PE optional-header format")
        directory_offset = 96 if magic == 0x10b else 112
        if optional_size < directory_offset:
            raise ValueError("PE optional header is truncated")
        header = read(optional, optional_size)
        directory_count, = struct.unpack_from("<I", header, directory_offset - 4)
        section_table = optional + optional_size
        sections = []
        for index in range(count):
            raw = read(section_table + index * 40, 40)
            name = raw[:8].split(b"\0", 1)[0].decode("ascii", "replace")
            virtual_size, rva, raw_size, raw_at = struct.unpack_from("<IIII", raw, 8)
            sections.append((name, rva, virtual_size, raw_at, raw_size))
        header_size, = struct.unpack_from("<I", header, 60)
        def map_rva(rva, length):
            if rva < header_size and rva + length <= header_size:
                read(rva, length)
                return rva
            for name, start, virtual_size, raw_at, raw_size in sections:
                delta = rva - start
                if 0 <= delta and delta + length <= raw_size:
                    read(raw_at + delta, length)
                    return raw_at + delta
            raise ValueError(f"PE RVA 0x{rva:x} has no file-backed range of {length} bytes")
        properties = {
            "Architecture": {0x14c: "x86", 0x8664: "x64", 0xaa64: "ARM64", 0x1c4: "ARM"}.get(machine, f"0x{machine:04x}"),
            "PE format": "PE32" if magic == 0x10b else "PE32+",
            "Binary type": "DLL" if characteristics & 0x2000 else "Executable",
            "Section count": str(count),
        }
        warnings = []
        entries = [ModuleEntry("PE headers", Kind.RESOURCE, "pe", payload=read(0, min(header_size, size, 1 << 20)), status=Status.EXTRACTED)]
        total = len(entries[0].payload)
        for index, (name, rva, virtual_size, raw_at, raw_size) in enumerate(sections):
            if raw_size == 0:
                continue
            if raw_size > MAX_SECTION or total + raw_size > MAX_TOTAL:
                warnings.append(f"Section {name}: read limit exceeded; skipped")
                continue
            try:
                payload = read(raw_at, raw_size)
            except ValueError as exc:
                warnings.append(f"Section {name}: {exc}; skipped")
                continue
            total += raw_size
            entries.append(ModuleEntry(f"{index:02d} {name}", Kind.NATIVE, "pe", payload=payload,
                status=Status.NATIVE, notes=f"Raw section bytes. RVA 0x{rva:x}; file offset 0x{raw_at:x}. See native reference reports for bounded static instruction references; native source is not recovered."))
            entry = entries[-1]
            entry.confidence = 'verified'
            entry.provenance = {'source_file':os.path.abspath(path), 'section':name, 'rva':rva,
                                'offset':raw_at,'length':len(payload),'offset_basis':'original file bytes'}
            from .blob_evidence import facts
            entry.evidence = facts(payload)
        format_name = "Windows PE (native inspection)"
        if directory_count > 14:
            if directory_offset + 15 * 8 > len(header):
                raise ValueError("PE CLR data directory extends outside the optional header")
            clr_rva, clr_size = struct.unpack_from("<II", header, directory_offset + 14 * 8)
            if clr_rva:
                format_name = ".NET managed PE"
                entries.append(ModuleEntry("Recovered C# / CIL", Kind.RESOURCE, "dotnet-code", origin_path=os.path.abspath(path),
                    status=Status.EXTRACTED, notes="Read-only managed decompilation through optional ILSpy backend."))
                warnings.append("Managed C# / CIL recovery requires the optional ILSpy backend. Native machine code is not decompiled.")
                try:
                    if clr_size < 72:
                        raise ValueError("CLR header is shorter than 72 bytes")
                    clr = read(map_rva(clr_rva, 72), 72)
                    cb, major, minor, metadata_rva, metadata_size, flags, entrypoint = struct.unpack_from("<IHHIIII", clr)
                    if cb < 72 or cb > clr_size:
                        raise ValueError("Invalid CLR header size")
                    properties.update({"CLR header version": f"{major}.{minor}", "CLR flags": f"0x{flags:08x}",
                        "IL only": "Yes" if flags & 1 else "No / mixed-mode possible",
                        "Entry point token / RVA": f"0x{entrypoint:08x}",
                        "Source language": "Not determined by the PE header"})
                    if metadata_size > MAX_SECTION:
                        raise ValueError("Managed metadata exceeds the read limit")
                    metadata = read(map_rva(metadata_rva, metadata_size), metadata_size)
                    if len(metadata) < 20 or metadata[:4] != b"BSJB":
                        raise ValueError("Invalid .NET metadata signature")
                    version_size, = struct.unpack_from("<I", metadata, 12)
                    if not 1 <= version_size <= len(metadata) - 20:
                        raise ValueError("Invalid metadata version-string length")
                    properties["Metadata runtime signature"] = metadata[16:16 + version_size].rstrip(b"\0").decode("utf-8", "replace")
                    position = (16 + version_size + 3) & ~3
                    if position + 4 > len(metadata):
                        raise ValueError("Truncated metadata stream header")
                    _, streams = struct.unpack_from("<HH", metadata, position)
                    position += 4
                    if streams > 64:
                        raise ValueError("Metadata stream count exceeds the read limit")
                    for index in range(streams):
                        if position + 8 > len(metadata):
                            raise ValueError("Truncated metadata stream directory")
                        offset, length = struct.unpack_from("<II", metadata, position)
                        name_at = position + 8
                        end = metadata.find(b"\0", name_at, min(name_at + 32, len(metadata)))
                        if end < 0:
                            raise ValueError("Invalid metadata stream name")
                        name = metadata[name_at:end].decode("ascii", "replace")
                        position = (end + 4) & ~3
                        if offset + length > len(metadata):
                            raise ValueError(f"Metadata stream {name} lies outside the metadata region")
                        if total + length > MAX_TOTAL:
                            warnings.append(f"Metadata stream {name}: total read limit exceeded; skipped")
                            continue
                        total += length
                        entries.append(ModuleEntry(name, Kind.RESOURCE, "dotnet-metadata", payload=metadata[offset:offset + length],
                            status=Status.EXTRACTED, notes="Read-only CLR metadata stream; this is not Python bytecode."))
                    properties["Metadata streams"] = str(streams)
                except ValueError as exc:
                    warnings.append(f".NET metadata: {exc}")
        for entry in entries:
            entry.size = len(entry.payload)
        return format_name, entries, warnings, properties
