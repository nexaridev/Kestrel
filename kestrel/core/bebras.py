"""Bounded reader for Bebras' length-prefixed zlib VFS archives."""
import struct
import zlib
from pathlib import Path, PurePosixPath
from .assets import asset_entry

LIMIT = 64 << 20
MAX_MEMBERS = 4096


def unpack(data):
    if len(data) < 6 or data[4] & 15 != 8 or (data[4] * 256 + data[5]) % 31:
        return None
    expected, = struct.unpack_from('<I', data)
    if not 8 <= expected <= LIMIT:
        raise ValueError('Bebras archive declared size exceeds the 64 MiB limit or is invalid')
    decoder = zlib.decompressobj()
    try:
        body = decoder.decompress(data[4:], expected + 1)
    except zlib.error as exc:
        raise ValueError(f'Invalid Bebras compressed data: {exc}') from exc
    if len(body) != expected or not decoder.eof or decoder.unused_data:
        raise ValueError('Bebras archive decompressed size or stream boundary mismatch')
    pos = 0
    def integer():
        nonlocal pos
        if pos + 4 > len(body):
            raise ValueError('Truncated Bebras archive directory')
        value, = struct.unpack_from('<I', body, pos)
        pos += 4
        return value
    count = integer()
    if not 1 <= count <= MAX_MEMBERS:
        raise ValueError('Bebras member count exceeds limit or is invalid')
    rows, names = [], set()
    for _ in range(count):
        length = integer()
        if not 1 <= length <= 1024 or pos + length > len(body):
            raise ValueError('Invalid Bebras member name length')
        try:
            name = body[pos:pos + length].decode('utf-8')
        except UnicodeDecodeError as exc:
            raise ValueError('Bebras member name is not UTF-8') from exc
        pos += length
        path = PurePosixPath(name.replace('\\', '/'))
        if path.is_absolute() or '..' in path.parts or ':' in name or '\x00' in name or name in names:
            raise ValueError('Unsafe or duplicate Bebras member name')
        names.add(name)
        rows.append((name, integer()))
    payload_size = integer()
    if payload_size != len(body) - pos or sum(size for _, size in rows) != payload_size:
        raise ValueError('Bebras directory member sizes do not match its data area')
    result = []
    for name, size in rows:
        result.append((name, body[pos:pos + size]))
        pos += size
    return result


def inspect_archive(path):
    path = Path(path)
    if path.suffix.lower() != '.bin':
        return None
    with path.open('rb') as stream:
        header = stream.read(6)
        if len(header) < 6 or header[4] & 15 != 8 or (header[4] * 256 + header[5]) % 31:
            return None
        data = header + stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError('Bebras compressed input exceeds the 64 MiB limit')
    members = unpack(data)
    entries = [asset_entry(name, payload, 'bebras', str(path.resolve()),
               'Original archive member; decompressed without executing scripts.') for name, payload in members]
    return 'Bebras VFS archive', entries, [], {'Archive members': str(len(entries)),
        'Source recovery': 'Original Lua source and assets; no decompilation required',
        'Compression': 'Length-prefixed zlib; validated directory and member boundaries'}


def companion_archives(path):
    """Only recognize this engine by its own distinctive embedded strings."""
    path = Path(path)
    if path.stat().st_size > 32 << 20:
        return None
    data = path.read_bytes()
    if not all(marker in data for marker in (b'Bebras_main.lua', b'try_chain_vfs_encrypted', b'data_base.bin')):
        return None
    entries, warnings, loaded, protected = [], [], [], []
    total = 0
    extracted_total = 0
    for candidate in sorted(path.parent.glob('data_*.bin'))[:16]:
        # Do not follow adjacent symlinks or read outside the input directory.
        if candidate.is_symlink() or candidate.resolve().parent != path.resolve().parent:
            continue
        try:
            if total + candidate.stat().st_size > LIMIT:
                warnings.append(f'{candidate.name}: companion input budget exceeded')
                continue
            total += candidate.stat().st_size
            result = inspect_archive(candidate)
            if result:
                size = sum(entry.size for entry in result[1])
                if extracted_total + size > LIMIT:
                    warnings.append(f'{candidate.name}: companion decompressed asset budget exceeded')
                    continue
                extracted_total += size
                for entry in result[1]:
                    entry.name = candidate.name + '/' + entry.name
                    entries.append(entry)
                loaded.append(candidate.name)
            else:
                protected.append(candidate.name)
                message = ('This companion file is not a plain Bebras zlib archive. The engine supports encrypted VFS files; '
                           'this file may be encrypted. No files or source were recovered from it. It has not been executed.')
                entries.append(asset_entry(candidate.name + '/Archive status.txt', message.encode(), 'bebras', str(candidate)))
        except (ValueError, OSError) as exc:
            warnings.append(f'{candidate.name}: {exc}')
    properties = {'Engine': 'Bebras C++ host with embedded Lua 5.2',
        'Opened companion archives': ', '.join(loaded) or 'None found',
        'Protected / unsupported companion archives': ', '.join(protected) or 'None',
        'Native source': 'C++ machine code is not decompiled; original companion Lua is displayed when available'}
    if protected:
        warnings.append('Encrypted / unsupported companion archives remain unopened: ' + ', '.join(protected))
    return entries, warnings, properties
