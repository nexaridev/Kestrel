"""Built-in, bounded static inspection plugins. Never imports or executes input."""
import ast
import base64
import zlib

LIMIT = 8 << 20
PLUGINS = [
    ('pyarmor', (b'__pyarmor__', b'pyarmor_runtime', b'pytransform')),
    ('pyminifier', (b'pyminifier',)),
    ('nuitka', (b'__nuitka', b'Nuitka')),
]

def inspect_obfuscation(data):
    if len(data) > LIMIT:
        return {'plugins': [], 'note': 'Static plugin input exceeds 8 MiB; no decoding attempted.'}
    matches = [{'plugin': name, 'evidence': [m.decode() for m in markers if m in data],
                'status': 'marker detected; not proof of protection',
                'decoding': 'Runtime-protected payload is not statically decrypted.'}
               for name, markers in PLUGINS if any(m in data for m in markers)]
    from .normalize.pyarmor import inspect_candidates
    pyarmor = inspect_candidates(data)
    decoded = []
    try:
        tree = ast.parse(data.decode('utf-8-sig'))
    except (SyntaxError, UnicodeError, ValueError, RecursionError):
        return {'plugins': matches, 'decoded_literals': decoded, 'pyarmor': pyarmor, 'input_executed': False}
    # Only literal codec expressions; no eval, imports, arbitrary function calls or marshal loads.
    def literal(node, depth=0):
        if depth > 6:
            raise ValueError('Nested codec limit')
        if isinstance(node, ast.Constant) and isinstance(node.value, (bytes, str)):
            return node.value.encode() if isinstance(node.value, str) else node.value
        if not isinstance(node, ast.Call) or node.keywords or len(node.args) != 1 or not isinstance(node.func, ast.Attribute) or not isinstance(node.func.value, ast.Name):
            raise ValueError('Not a literal codec expression')
        owner, method = node.func.value.id, node.func.attr
        raw = literal(node.args[0], depth + 1)
        if (owner, method) == ('base64', 'b64decode'):
            result = base64.b64decode(raw, validate=True)
        elif (owner, method) == ('zlib', 'decompress'):
            decoder = zlib.decompressobj()
            result = decoder.decompress(raw, LIMIT + 1)
            if not decoder.eof or decoder.unconsumed_tail:
                raise ValueError('Compressed literal exceeds limit or is incomplete')
        else:
            raise ValueError('Unsupported codec')
        if len(result) > LIMIT:
            raise ValueError('Decoded literal exceeds limit')
        return result
    for node in ast.walk(tree):
        if len(decoded) >= 32:
            break
        if isinstance(node, ast.Call):
            try:
                raw = literal(node)
            except (ValueError, TypeError, zlib.error):
                continue
            decoded.append({'line': node.lineno, 'bytes': len(raw), 'text_preview': raw[:20000].decode('utf-8', 'backslashreplace'), 'truncated': len(raw)>20000})
    return {'plugins': matches, 'decoded_literals': decoded, 'pyarmor': pyarmor, 'input_executed': False}
