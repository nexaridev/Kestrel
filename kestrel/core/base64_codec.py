"""Strict Base64 decoding for static inspection; decoded content is never run."""
import base64
import binascii

MAX_INPUT = 16 << 20


def decode_base64(text: str, allow_missing_padding=True) -> bytes:
    if len(text) > MAX_INPUT:
        raise ValueError('Base64 input exceeds the 16 MiB limit.')
    text = text.strip()
    if text.lower().startswith('data:'):
        header, separator, text = text.partition(',')
        if not separator or not header.lower().endswith(';base64'):
            raise ValueError('The data URI must use Base64 encoding.')
    compact = ''.join(text.split())
    if not compact:
        raise ValueError('Paste a Base64 value to decode.')
    try:
        encoded = compact.encode('ascii')
    except UnicodeEncodeError as exc:
        raise ValueError('Base64 input must contain ASCII characters.') from exc
    if allow_missing_padding:
        encoded += b'=' * (-len(encoded) % 4)
    try:
        return base64.b64decode(encoded, altchars=b'-_', validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError('Invalid Base64. Check the characters and padding; paste only the encoded value or a Base64 data URI.') from exc
