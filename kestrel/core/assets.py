"""Classify extracted assets without running scripts or invoking external viewers."""
from pathlib import PurePosixPath
from .models import Kind, ModuleEntry, Status
from .blob_evidence import facts


def asset_entry(name, payload, container='bin-member', origin_path='', notes='', *, measure=True):
    entry = ModuleEntry(name, Kind.RESOURCE, container, payload=payload, size=len(payload),
                        status=Status.EXTRACTED, origin_path=origin_path, notes=notes)
    if measure:
        entry.evidence = facts(payload)
    entry.provenance = {'source_file': origin_path, 'member': name, 'offset_basis': 'not recorded'}
    suffix = PurePosixPath(name.replace('\\', '/')).suffix.lower()
    if payload.startswith((b'\x89PNG\r\n\x1a\n', b'\xff\xd8\xff', b'GIF87a', b'GIF89a', b'BM')) or payload[:4] == b'RIFF' and payload[8:12] == b'WEBP':
        entry.content_type = 'image'
    elif suffix == '.svg' and b'<svg' in payload[:4096]:
        entry.content_type = 'svg'
    elif payload[:4] == b'RIFF' and payload[8:12] == b'WAVE' or payload.startswith((b'OggS', b'fLaC', b'ID3')) or suffix in ('.mp3', '.ogg', '.wav', '.flac', '.m4a'):
        entry.content_type = 'audio'
    elif suffix in ('.ks', '.lua', '.py', '.c', '.cpp', '.h', '.cs', '.json', '.txt', '.xml', '.csv', '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.map', '.css', '.html', '.svg', '.ini', '.md', '.yaml', '.yml', '.toml') and len(payload) <= 8 << 20:
        try:
            text = payload.decode('utf-8-sig')
        except UnicodeDecodeError:
            return entry
        if '\x00' not in text:
            entry.source = text
            entry.content_type = 'text'
            if suffix == '.lua':
                entry.container = 'lua'
                entry.content_type = 'lua-source'
                entry.kind = Kind.ENTRYPOINT if PurePosixPath(name).name == 'Bebras_main.lua' else Kind.USER_MODULE
    return entry
