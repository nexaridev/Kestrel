"""Bounded reader for Android XML start tags, including compiled binary XML."""
import struct
from xml.etree import ElementTree


def tags(data):
    if len(data) > 8 << 20:
        raise ValueError('Manifest too large')
    if data[:2] != b'\x03\x00':
        if b'<!' in data.replace(b'\0', b''):
            raise ValueError('Unsupported XML declaration')
        try:
            for node in ElementTree.fromstring(data).iter():
                yield node.tag, {k.split('}')[-1]: v for k, v in node.attrib.items()
                                 if not k.startswith('{') or k.startswith('{http://schemas.android.com/apk/res/android}')}
        except ElementTree.ParseError as exc:
            raise ValueError('Malformed XML') from exc
        return
    _, pos, end = struct.unpack_from('<HHI', data)
    if end != len(data) or pos < 8:
        raise ValueError('Invalid XML length')
    strings = []
    budget = 16 << 20
    while pos < end:
        kind, header, length = struct.unpack_from('<HHI', data, pos)
        if not 8 <= header <= length or pos + length > end:
            raise ValueError('Invalid XML chunk')
        chunk = memoryview(data)[pos:pos+length]
        pos += length
        if kind == 1:
            count, _, flags, start = struct.unpack_from('<4I', chunk, 8)
            if count > 100000 or header + count * 4 > start:
                raise ValueError('Invalid string pool')
            for i in range(count):
                off = start + struct.unpack_from('<I', chunk, header + i*4)[0]
                if flags & 256:
                    off += 2 if chunk[off] & 128 else 1
                    size = chunk[off]
                    off += 1
                    if size & 128:
                        size = ((size & 127) << 8) | chunk[off]
                        off += 1
                    encoding = 'utf-8'
                else:
                    size = struct.unpack_from('<H', chunk, off)[0]
                    off += 2
                    if size & 32768:
                        size = ((size & 32767) << 16) | struct.unpack_from('<H', chunk, off)[0]
                        off += 2
                    size *= 2
                    encoding = 'utf-16le'
                budget -= size
                if budget < 0 or off + size > length:
                    raise ValueError('Invalid XML string')
                strings.append(bytes(chunk[off:off+size]).decode(encoding, 'replace'))
        elif kind == 0x102:
            name, start, stride, count = struct.unpack_from('<IHHH', chunk, header+4)
            if stride < 20 or header + start + stride*count > length:
                raise ValueError('Invalid attributes')
            attrs = {}
            for i in range(count):
                ns, key, raw, _, _, typ, value = struct.unpack_from('<IIIHBBI', chunk, header+start+i*stride)
                if ns != 0xffffffff and strings[ns] != 'http://schemas.android.com/apk/res/android':
                    continue
                if typ == 3:
                    text = strings[value]
                elif typ == 18:
                    text = 'true' if value else 'false'
                elif typ == 1:
                    text = f'@0x{value:08x}'
                else:
                    text = strings[raw] if raw != 0xffffffff else str(value)
                budget -= len(text) + len(strings[key])
                if budget < 0:
                    raise ValueError('XML expansion limit')
                attrs[strings[key]] = text
            yield strings[name], attrs


def report(data):
    result = {'permissions': [], 'components': [], 'features': []}
    for tag, attrs in tags(data):
        if tag in ('manifest', 'uses-sdk', 'application'):
            result[tag] = attrs
        elif tag in ('uses-permission', 'uses-permission-sdk-23', 'uses-permission-sdk-m'):
            result['permissions'].append({'tag': tag, **attrs})
        elif tag in ('activity', 'activity-alias', 'service', 'receiver', 'provider'):
            result['components'].append({'type': tag, **attrs})
        elif tag == 'uses-feature':
            result['features'].append(attrs)
    if 'manifest' not in result:
        raise ValueError('Missing manifest tag')
    return result
