"""Editable image text and Windows version resources. Targets are never executed."""
import ctypes
import io
import os
from pathlib import Path
import re
import struct
import tempfile
import zlib

from PIL import Image
from .images import MAX_FILE, MAX_PIXELS

VERSION_FIELDS = ('FileDescription', 'CompanyName', 'ProductName', 'FileVersion',
                  'ProductVersion', 'LegalCopyright', 'OriginalFilename', 'InternalName', 'Comments')
IMAGE_FIELDS = ('Title', 'Author', 'Description', 'Subject', 'Keywords', 'Copyright', 'Software')
XP_TAGS = {'Title': 40091, 'Description': 40092, 'Author': 40093, 'Keywords': 40094, 'Subject': 40095}
ASCII_TAGS = {'Author': 315, 'Description': 270, 'Copyright': 33432, 'Software': 305}


def image_fields(payload):
    if len(payload) > MAX_FILE:
        raise ValueError('Image exceeds the 64 MiB editing limit.')
    with Image.open(io.BytesIO(payload)) as image:
        if image.format not in ('PNG', 'JPEG'):
            raise ValueError('Metadata editing currently supports PNG and JPEG images.')
        if image.width * image.height > MAX_PIXELS:
            raise ValueError('Image exceeds the 16-megapixel editing limit.')
        image.load()
        exif = image.getexif()
        fields = dict.fromkeys(IMAGE_FIELDS, '')
        if image.format == 'JPEG':
            for name, tag in ASCII_TAGS.items():
                fields[name] = str(exif.get(tag, ''))
            for name, tag in XP_TAGS.items():
                if tag in exif:
                    fields[name] = bytes(exif[tag]).decode('utf-16-le').rstrip('\0')
        if image.format == 'PNG':
            fields.update({k: v for k, v in image.text.items() if isinstance(v, str)})
        return image.format, fields


def _png_chunk(kind, data):
    return struct.pack('!I', len(data)) + kind + data + struct.pack('!I', zlib.crc32(kind + data) & 0xffffffff)


def edit_image(payload, destination, fields):
    """Preserve compressed pixels and unrelated records; replace selected text/EXIF."""
    fmt, _ = image_fields(payload)
    target = Path(destination)
    if target.suffix.lower() not in (('.png',) if fmt == 'PNG' else ('.jpg', '.jpeg')):
        raise ValueError('Save the copy in the original image format.')
    if any(not isinstance(k, str) or not isinstance(v, str) for k, v in fields.items()):
        raise ValueError('Metadata names and values must be text.')
    if fmt == 'PNG':
        # iTXt supports Unicode. Keep image data, profiles, animation and EXIF as-is.
        output = bytearray(payload[:8])
        offset = 8
        while offset + 12 <= len(payload):
            length, = struct.unpack_from('!I', payload, offset)
            end = offset + 12 + length
            if end > len(payload):
                raise ValueError('Truncated PNG chunk.')
            kind = payload[offset + 4:offset + 8]
            if kind == b'IEND':
                for key, value in fields.items():
                    if not value:
                        continue
                    encoded = key.encode('latin-1')
                    if not 1 <= len(encoded) <= 79 or b'\0' in encoded:
                        raise ValueError('PNG field names must contain 1–79 Latin-1 characters without nulls.')
                    output.extend(_png_chunk(b'iTXt', encoded + b'\0\0\0\0\0' + value.encode('utf-8')))
                output.extend(payload[offset:])
                break
            if kind not in (b'tEXt', b'zTXt', b'iTXt'):
                output.extend(payload[offset:end])
            offset = end
        else:
            raise ValueError('PNG has no complete end record.')
    else:
        unknown = set(fields) - set(IMAGE_FIELDS)
        if unknown:
            raise ValueError('Unsupported JPEG field: ' + ', '.join(sorted(unknown)))
        with Image.open(io.BytesIO(payload)) as image:
            exif = image.getexif()
            for name, tag in XP_TAGS.items():
                exif.pop(tag, None)
                if fields.get(name):
                    exif[tag] = (fields[name] + '\0').encode('utf-16-le')
            for name, tag in ASCII_TAGS.items():
                value = fields.get(name, '')
                exif.pop(tag, None)
                if value:
                    if not value.isascii():
                        if name in XP_TAGS:
                            continue  # Stored losslessly in the Unicode XP field above.
                        raise ValueError(f'{name} is an ASCII EXIF field. Use Description for Unicode text.')
                    exif[tag] = value
            data = exif.tobytes()
        if len(data) + 2 > 65535:
            raise ValueError('JPEG EXIF data exceeds the 64 KiB segment limit.')
        output = bytearray(b'\xff\xd8\xff\xe1' + struct.pack('!H', len(data) + 2) + data)
        offset = 2
        while offset < len(payload):
            start = offset
            if payload[offset] != 255:
                raise ValueError('Invalid JPEG marker.')
            while offset < len(payload) and payload[offset] == 255:
                offset += 1
            if offset >= len(payload):
                raise ValueError('Truncated JPEG marker.')
            marker = payload[offset]
            offset += 1
            if marker in (0xda, 0xd9):
                output.extend(payload[start:])
                break
            if marker == 1 or 0xd0 <= marker <= 0xd7:
                output.extend(payload[start:offset])
                continue
            if offset + 2 > len(payload):
                raise ValueError('Truncated JPEG segment.')
            length, = struct.unpack_from('!H', payload, offset)
            end = offset + length
            if length < 2 or end > len(payload):
                raise ValueError('Invalid JPEG segment length.')
            if not (marker == 0xe1 and payload[offset + 2:end].startswith(b'Exif\0\0')):
                output.extend(payload[start:end])
            offset = end
        else:
            raise ValueError('JPEG has no image data.')
    with target.open('xb') as stream:
        stream.write(output)


def _parse_version(data, start=0, depth=0):
    if depth > 8 or start + 6 > len(data):
        raise ValueError('Invalid version resource.')
    length, count, kind = struct.unpack_from('<HHH', data, start)
    end = start + length
    if length < 8 or end > len(data):
        raise ValueError('Truncated version resource.')
    position = start + 6
    key_start = position
    while position + 2 <= end and data[position:position + 2] != b'\0\0':
        position += 2
    if position + 2 > end:
        raise ValueError('Unterminated version resource key.')
    key = data[key_start:position].decode('utf-16-le')
    position = (position + 5) & ~3
    size = count * 2 if kind == 1 else count
    if position + size > end:
        raise ValueError('Invalid version value length.')
    value = data[position:position + size]
    position = (position + size + 3) & ~3
    children = []
    while position + 6 <= end:
        child, next_at = _parse_version(data, position, depth + 1)
        children.append(child)
        position = (next_at + 3) & ~3
    return {'key': key, 'kind': kind, 'value': value, 'children': children}, end


def _pack_version(node):
    value = node['value']
    body = bytearray(struct.pack('<HHH', 0, len(value) // 2 if node['kind'] == 1 else len(value), node['kind']))
    body.extend((node['key'] + '\0').encode('utf-16-le'))
    body.extend(b'\0' * (-len(body) % 4))
    body.extend(value)
    for child in node['children']:
        body.extend(b'\0' * (-len(body) % 4))
        body.extend(_pack_version(child))
    if len(body) > 65535:
        raise ValueError('Version resource exceeds 64 KiB.')
    struct.pack_into('<H', body, 0, len(body))
    return bytes(body)


def _node(key, value=b'', children=(), kind=1):
    return {'key': key, 'kind': kind, 'value': value, 'children': list(children)}


def _version_resources(pe):
    resources = []
    for entry in getattr(getattr(pe, 'DIRECTORY_ENTRY_RESOURCE', None), 'entries', []):
        if entry.id == 16:
            for name in entry.directory.entries:
                for language in name.directory.entries:
                    info = language.data.struct
                    raw = pe.get_data(info.OffsetToData, info.Size)
                    resources.append((str(name.name) if name.name else name.id, language.id, _parse_version(raw)[0]))
    return resources


def pe_fields(path):
    import pefile
    try:
        parsed = pefile.PE(str(path))
    except pefile.PEFormatError as exc:
        raise ValueError('Choose a PNG, JPEG, or valid Windows EXE/DLL file.') from exc
    with parsed as pe:
        fields = dict.fromkeys(VERSION_FIELDS, '')
        for _, _, root in _version_resources(pe):
            for block in root['children']:
                if block['key'] == 'StringFileInfo':
                    for table in block['children']:
                        fields.update({s['key']: s['value'].decode('utf-16-le').rstrip('\0') for s in table['children']})
                        return fields
        return fields


def _update_version(root, fields):
    block = next((n for n in root['children'] if n['key'] == 'StringFileInfo'), None)
    if block is None:
        block = _node('StringFileInfo', children=[_node('040904B0')])
        root['children'].append(block)
    if not block['children']:
        block['children'].append(_node('040904B0'))
    previous = {s['key']: s['value'].decode('utf-16-le').rstrip('\0') for s in block['children'][0]['children']}
    for table in block['children']:
        table['children'] = [_node(k, (v + '\0').encode('utf-16-le')) for k, v in fields.items() if v]
    fixed = bytearray(root['value'])
    for name, at in [('FileVersion', 8), ('ProductVersion', 16)]:
        if fields.get(name) and fields[name] != previous.get(name):
            if not re.fullmatch(r'\d+(?:\.\d+){0,3}', fields[name]):
                raise ValueError(f'{name} must use up to four numbers, such as 1.2.3.4.')
            parts = [int(v) for v in fields[name].split('.')]
            if max(parts) > 65535:
                raise ValueError(f'{name} components must be between 0 and 65535.')
            parts += [0] * (4 - len(parts))
            if len(fixed) >= at + 8:
                struct.pack_into('<II', fixed, at, parts[0] << 16 | parts[1], parts[2] << 16 | parts[3])
    root['value'] = bytes(fixed)


def edit_pe(source, destination, fields):
    if os.name != 'nt':
        raise ValueError('EXE/DLL metadata editing requires Windows.')
    import pefile
    target = Path(destination)
    if target.suffix.lower() not in ('.exe', '.dll', '.pyd', '.scr'):
        raise ValueError('Choose a Windows executable or library filename (.exe, .dll, .pyd, .scr).')
    if target.resolve() == Path(source).resolve():
        raise ValueError('Choose a new filename for the edited copy.')
    if any(not isinstance(k, str) or not isinstance(v, str) or '\0' in k + v for k, v in fields.items()):
        raise ValueError('Metadata names and values must be text without null characters.')
    original = Path(source).read_bytes()
    try:
        parsed = pefile.PE(data=original)
    except pefile.PEFormatError as exc:
        raise ValueError('The source is no longer a valid Windows executable.') from exc
    with parsed as pe:
        resources = _version_resources(pe)
        end = max(pe.OPTIONAL_HEADER.SizeOfHeaders, *(s.PointerToRawData + s.SizeOfRawData for s in pe.sections))
        if end > len(original):
            raise ValueError('Truncated PE section data.')
        overlay = original[end:]
        sections = {s.Name: s.get_data() for s in pe.sections if s.Name.rstrip(b'\0') != b'.rsrc'}
        security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        signature_at, signature_size = security.VirtualAddress, security.Size
        if signature_size and signature_at < end:
            raise ValueError('Unsupported certificate location inside PE sections.')
        dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    if not resources:
        fixed = struct.pack('<13I', 0xFEEF04BD, 0x10000, 0, 0, 0, 0, 0x3f, 0, 0x40004, 2 if dll else 1, 0, 0, 0)
        resources = [(1, 1033, _node('VS_VERSION_INFO', fixed, [
            _node('VarFileInfo', children=[_node('Translation', struct.pack('<HH', 1033, 1200), kind=0)])], kind=0))]
    changes = []
    for name, language, root in resources:
        _update_version(root, fields)
        changes.append((name, language, _pack_version(root)))
    api = ctypes.WinDLL('kernel32', use_last_error=True)
    api.BeginUpdateResourceW.argtypes = [ctypes.c_wchar_p, ctypes.c_int]
    api.BeginUpdateResourceW.restype = ctypes.c_void_p
    api.UpdateResourceW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ushort, ctypes.c_void_p, ctypes.c_uint]
    api.UpdateResourceW.restype = ctypes.c_int
    api.EndUpdateResourceW.argtypes = [ctypes.c_void_p, ctypes.c_int]
    api.EndUpdateResourceW.restype = ctypes.c_int
    with tempfile.TemporaryDirectory(prefix='kestrel-metadata-') as directory:
        temporary = Path(directory) / 'copy.exe'
        temporary.write_bytes(original[:end])
        handle = api.BeginUpdateResourceW(str(temporary), False)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            for name, language, data in changes:
                name_arg = ctypes.c_wchar_p(name) if isinstance(name, str) else ctypes.c_void_p(name)
                buffer = ctypes.create_string_buffer(data)
                if not api.UpdateResourceW(handle, ctypes.c_void_p(16), ctypes.cast(name_arg, ctypes.c_void_p), language, buffer, len(data)):
                    raise ctypes.WinError(ctypes.get_last_error())
        except BaseException:
            api.EndUpdateResourceW(handle, True)
            raise
        if not api.EndUpdateResourceW(handle, False):
            raise ctypes.WinError(ctypes.get_last_error())
        updated = temporary.read_bytes()
        with pefile.PE(data=updated) as pe:
            if any(next((s.get_data() for s in pe.sections if s.Name == name), None) != data for name, data in sections.items()):
                raise ValueError('Resource update changed a non-resource section; copy was not saved.')
            if signature_size:
                pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress = len(updated) + signature_at - end
                pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size = signature_size
            updated = pe.write() + overlay
        with target.open('xb') as stream:
            stream.write(updated)
