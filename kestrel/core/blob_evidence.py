"""Measured blob facts. Statistical hints never establish encryption or a key."""
import hashlib
import math
from collections import Counter


def magic_type(data):
    for signature, label in ((b'\x1bLua', 'Lua bytecode'), (b'\x1bLJ', 'LuaJIT bytecode'),
            (b'\x89PNG\r\n\x1a\n', 'PNG'), (b'\xff\xd8\xff', 'JPEG'), (b'OggS', 'Ogg'),
            (b'fLaC', 'FLAC'), (b'ID3', 'MP3 (ID3)'), (b'GIF87a', 'GIF'), (b'GIF89a', 'GIF'),
            (b'\x00\x01\x00\x00', 'TrueType font'), (b'true', 'TrueType font'),
            (b'OTTO', 'OpenType font'), (b'ttcf', 'Font collection'), (b'wOFF', 'WOFF font'),
            (b'wOF2', 'WOFF2 font'), (b'PK\x03\x04', 'ZIP'), (b'MZ', 'DOS/PE candidate')):
        if data.startswith(signature):
            return label
    if data.startswith(b'RIFF'):
        return {b'WAVE': 'RIFF/WAVE', b'WEBP': 'RIFF/WebP', b'AVI ': 'RIFF/AVI'}.get(data[8:12], 'RIFF')
    return 'unknown'


def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    return -sum((count/n) * math.log2(count/n) for count in Counter(data).values())


def facts(data):
    histogram = Counter(data)
    n = len(data)
    h = -sum((count/n) * math.log2(count/n) for count in histogram.values()) if n else 0.0
    windows = [round(entropy(data[i:i+65536]), 6) for i in range(0, len(data), 65536)]
    prefix = data[:4096]
    period = next((p for p in range(1, min(65, len(prefix)//4 + 1))
                   if all(prefix[i] == prefix[i % p] for i in range(len(prefix)))), None)
    return {'confidence': 'verified', 'size': n, 'magic_type': magic_type(data),
        'magic_confidence': 'unresolved' if magic_type(data) == 'unknown' else 'verified',
        'first_32_bytes_hex': data[:32].hex(' '), 'sha256': hashlib.sha256(data).hexdigest(),
        'entropy_bits_per_byte': round(h, 6), 'entropy_window_bytes': 65536,
        'window_entropy': windows, 'byte_histogram': [histogram.get(i, 0) for i in range(256)],
        'repeating_prefix_period': period, 'prefix_bytes_checked': len(prefix),
        'interpretation': 'High entropy is consistent with compression or encryption; neither is established by entropy. '
                          'Repeating data may be padding or structure; no XOR or keystream is inferred.'}


def compare(blobs):
    """Compare full hashes, first 4 KiB and aligned 4 KiB blocks; bounded inputs."""
    names = list(blobs)
    hashes = {name: hashlib.sha256(blobs[name]).digest() for name in names}
    blocks = {}
    for name in names:
        index = {}
        data = blobs[name]
        for offset in range(0, min(len(data), 16 << 20) - 4095, 4096):
            block = data[offset:offset+4096]
            if len(set(block)) <= 1:
                continue  # Common zero padding is not useful similarity evidence.
            index.setdefault(hashlib.sha256(block).digest(), offset)
        blocks[name] = index
    pairs = []
    for i, left in enumerate(names):
        for right in names[i+1:]:
            a, b = blobs[left], blobs[right]
            prefix = 0
            for x, y in zip(a[:4096], b[:4096]):
                if x != y:
                    break
                prefix += 1
            shared = []
            for digest, offset in blocks[left].items():
                if digest in blocks[right]:
                    other = blocks[right][digest]
                    if a[offset:offset+4096] == b[other:other+4096]:
                        shared.append({'left_offset': offset, 'right_offset': other, 'length': 4096})
                        if len(shared) == 8:
                            break
            pairs.append({'left': left, 'right': right, 'same_size': len(a) == len(b),
                'identical_bytes': hashes[left] == hashes[right] and a == b,
                'matching_prefix_bytes_up_to_4096': prefix, 'shared_aligned_blocks': shared,
                'confidence': 'verified', 'keystream_reuse': 'unresolved; byte similarity does not prove keystream reuse'})
    return {'pairs': pairs, 'limits': 'First 4096 prefix bytes; aligned 4096-byte blocks in first 16 MiB per input; at most 8 matches per pair. Constant padding excluded.'}


def report_text(value):
    import json
    return json.dumps(value, ensure_ascii=False, indent=2)
