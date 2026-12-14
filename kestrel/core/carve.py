"""Bounded signature inspection of otherwise unrecognized .bin files."""
import io
import struct
import zipfile
import zlib
from pathlib import Path
from .models import ModuleEntry, Kind, Status
from .assets import asset_entry

LIMIT = 64 << 20


def inspect_bin(path):
    with open(path, "rb") as stream:
        data = stream.read(LIMIT + 1)
    warnings = []
    if len(data) > LIMIT:
        warnings.append("Only the first 64 MiB was scanned.")
        data = data[:LIMIT]
    entries = []
    total = 0
    for signature, extension in [(b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpg"), (b"PK\x03\x04", "zip")]:
        at = 0
        count = 0
        while count < 100:
            start = data.find(signature, at)
            if start < 0:
                break
            at = start + len(signature)
            try:
                if extension == "png":
                    end = start + 8
                    while True:
                        if end + 12 > len(data):
                            raise ValueError("truncated PNG chunk")
                        length, = struct.unpack_from("!I", data, end)
                        stop = end + length + 12
                        if stop > len(data):
                            raise ValueError("truncated PNG payload")
                        chunk_type = data[end+4:end+8]
                        crc, = struct.unpack_from("!I", data, stop-4)
                        if zlib.crc32(data[end+4:stop-4]) & 0xffffffff != crc:
                            raise ValueError("PNG checksum mismatch")
                        end = stop
                        if chunk_type == b"IEND":
                            break
                elif extension == "jpg":
                    end = data.find(b"\xff\xd9", at)
                    if end < 0:
                        raise ValueError("no JPEG end marker")
                    end += 2
                else:
                    end_marker = data.find(b"PK\x05\x06", at)
                    if end_marker < 0 or end_marker + 22 > len(data):
                        raise ValueError("no complete ZIP end record")
                    comment_size, = struct.unpack_from("<H", data, end_marker + 20)
                    end = end_marker + 22 + comment_size
                    if end > len(data):
                        raise ValueError("truncated ZIP comment")
                    with zipfile.ZipFile(io.BytesIO(data[start:end])) as archive:
                        budget = 0
                        for info in archive.infolist()[:100]:
                            if info.is_dir() or info.file_size > (16 << 20) or total + info.file_size > LIMIT:
                                continue
                            with archive.open(info) as member:
                                payload = member.read(min(info.file_size, 16 << 20) + 1)
                            budget += len(payload)
                            total += len(payload)
                            entries.append(asset_entry(f"zip@{start:x}/{info.filename}", payload,
                                notes="Embedded ZIP member; not written to disk or executed."))
                if total + end - start > LIMIT:
                    warnings.append("Embedded payload budget reached; remaining candidates skipped.")
                    break
                payload = data[start:end]
                total += len(payload)
                entries.append(ModuleEntry(f"{extension}@0x{start:x}.{extension}", Kind.RESOURCE, "bin-carved", payload=payload, size=len(payload),
                    status=Status.EXTRACTED, content_type="image" if extension != "zip" else "", notes=f"Signature candidate at file offset 0x{start:x}; carved boundaries are best effort."))
                at = end
                count += 1
            except (ValueError, OSError, zipfile.BadZipFile, RuntimeError, zlib.error) as exc:
                warnings.append(f"{extension} signature at 0x{start:x}: {exc}")
                count += 1
    # RIFF carries a reliable length; preview WAVE audio and WebP images.
    at = 0
    for _ in range(100):
        start = data.find(b'RIFF', at)
        if start < 0:
            break
        at = start + 4
        if start + 12 > len(data) or data[start+8:start+12] not in (b'WAVE', b'WEBP'):
            continue
        length, = struct.unpack_from('<I', data, start + 4)
        end = start + 8 + length
        if length < 4 or end > len(data) or total + end - start > LIMIT:
            continue
        extension = 'wav' if data[start+8:start+12] == b'WAVE' else 'webp'
        payload = data[start:end]
        entries.append(asset_entry(f'{extension}@0x{start:x}.{extension}', payload,
                       notes=f'RIFF asset at file offset 0x{start:x}; length validated.'))
        total += len(payload)
        at = end
    count = len(entries)
    if not count:
        message = ('No supported embedded files were found. This binary may use a custom archive format, compression, '
                   'or encryption. Random strings are not recovered source code. Raw bytes remain available for inspection.')
        entries.append(asset_entry('Inspection report.txt', message.encode(), 'bin'))
    if warnings and Path(path).stat().st_size > LIMIT and Path(path).stat().st_size <= 512 << 20:
        data = Path(path).read_bytes()
    raw = asset_entry('Raw binary',data,'bin',str(Path(path).resolve()),measure=len(data)<=LIMIT)
    raw.content_type = 'blob'
    raw.provenance = {'source_file':str(Path(path).resolve()),'offset':0,'length':len(data),'offset_basis':'original file bytes'}
    entries.append(raw)
    for entry in entries:
        if entry.container == 'bin-carved':
            offset = int(entry.name.split('@0x')[1].split('.')[0],16)
            entry.provenance = {'source_file':str(Path(path).resolve()),'offset':offset,
                                'length':len(entry.payload),'offset_basis':'original file bytes'}
            entry.confidence = 'guessed'
        elif entry.name.startswith(('wav@0x','webp@0x')):
            offset = int(entry.name.split('@0x')[1].split('.')[0],16)
            entry.provenance = {'source_file':str(Path(path).resolve()),'offset':offset,'length':len(entry.payload),'offset_basis':'original file bytes'}
            entry.confidence = 'guessed'
        elif entry.name.startswith('zip@'):
            offset = int(entry.name.split('@')[1].split('/')[0],16)
            entry.provenance = {'source_file':str(Path(path).resolve()),'zip_file_offset':offset,
                                'archive_entry':entry.name.split('/',1)[1],'offset_basis':'decompressed ZIP member bytes',
                                'length':len(entry.payload),'offset':0}
            entry.confidence = 'verified'
    return "Binary signature inspection", entries, warnings, {"Scan bytes": str(len(data)), "Embedded candidates / members": str(count), "Limits": "64 MiB scan; PNG/JPEG/ZIP/WAVE/WebP signatures; custom/encrypted formats need a reader"}
