"""Fail-closed PyArmor envelope inspection, based on an unverified supplied layout.

This is not a working decryptor. No runtime key extraction or modified marshal
reader exists in Kestrel yet. Never feed encrypted data to the CPython reader.
"""
from dataclasses import dataclass
import ast
import re
import struct
from ..pyc import version_from_magic

MAX_INPUT = 8 << 20
SIGNATURE = re.compile(rb"PY[0-9]{6}")

@dataclass(frozen=True)
class Envelope:
    runtime_id: str
    python_version: str
    pyc_magic: bytes
    protection_type: int
    ciphertext_offset: int
    ciphertext_size: int

    def report(self):
        return {'runtime_id': self.runtime_id, 'python_version': self.python_version,
                'pyc_magic': self.pyc_magic.hex(), 'protection_type': self.protection_type,
                'ciphertext_offset': self.ciphertext_offset, 'ciphertext_size': self.ciphertext_size,
                'layout_evidence': 'user-supplied layout; not validated against real runtimes'}

class EnvelopeError(ValueError):
    pass

def parse_envelope(data):
    if len(data) > MAX_INPUT:
        raise EnvelopeError('PyArmor envelope exceeds the 8 MiB inspection budget')
    if len(data) < 52 or SIGNATURE.fullmatch(data[:8]) is None:
        raise EnvelopeError('Missing or truncated PyArmor envelope signature/header')
    major, minor = data[9], data[10]
    magic = data[12:16]
    version = version_from_magic(magic)
    if version == 'Unknown' or version != f'{major}.{minor}':
        raise EnvelopeError('Unknown Python version or inconsistent version/magic; no opcode table selected')
    offset, size = struct.unpack_from('<II', data, 28)
    if offset < 52 or size == 0 or offset > len(data) or size > len(data) - offset:
        raise EnvelopeError('Ciphertext range falls outside the supplied envelope')
    return Envelope(data[2:8].decode('ascii'), version, magic, data[20], offset, size)

def normalize(data):
    """Return diagnostics only until a runtime-specific decoder is verified.

    No pyc field is ever populated; partial encrypted bytes are not valid PYC.
    An unknown function set is represented explicitly, never as an empty list.
    """
    report = {'format': 'pyarmor', 'partial': True, 'pyc': None,
              'still_encrypted_functions': None, 'function_inventory': 'unavailable before decryption',
              'opaque_calls': ['__pyarmor_enter_*', '__pyarmor_leave_*'],
              'input_executed': False, 'route': 'unsupported'}
    try:
        envelope = parse_envelope(data)
    except EnvelopeError as exc:
        return {**report, 'unsupported_reason': str(exc)}
    report['envelope'] = envelope.report()
    if envelope.protection_type == 9:
        return {**report, 'route': 'native',
                'unsupported_reason': 'Protection type 9: native protection; BCC/JIT recovery is not implemented. No bytecode decoding attempted.'}
    return {**report, 'unsupported_reason': 'No verified runtime-specific key extractor, envelope authentication, marshal-dialect reader or per-code decoder is available. Encrypted data was not parsed as CPython marshal.'}

def inspect_candidates(data):
    """Inspect raw envelopes or literal payloads passed to __pyarmor__; no eval."""
    if len(data) > MAX_INPUT:
        return []
    if SIGNATURE.fullmatch(data[:8]):
        return [normalize(data)]
    try:
        tree = ast.parse(data.decode('utf-8-sig'))
    except (UnicodeError, SyntaxError, ValueError, RecursionError):
        return []
    results = []
    for node in ast.walk(tree):
        if len(results) >= 32:
            break
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name) or node.func.id != '__pyarmor__':
            continue
        for arg in node.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, bytes) and SIGNATURE.fullmatch(arg.value[:8]):
                results.append({'source_line': node.lineno, **normalize(arg.value)})
    return results
