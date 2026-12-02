"""Constrained C-literal edits mapped to same-width x86/x64 PE immediates."""
import hashlib
from pathlib import Path
import re

from .project import fingerprint

LEXER = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\s+|0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*|[A-Za-z_$][\w$]*|.', re.S)
INTEGER = re.compile(r'(?:0[xX][0-9a-fA-F]+|\d+)[uUlL]*\Z')


def literal_change(original, edited, with_context=False):
    def tokens(text):
        return [m[0] for m in LEXER.finditer(text) if not m[0].isspace() and not m[0].startswith(('//', '/*'))]
    before, after = tokens(original), tokens(edited)
    differences = [i for i, (a, b) in enumerate(zip(before, after)) if a != b]
    if len(before) != len(after) or len(differences) != 1:
        raise ValueError('Change exactly one integer literal. Structural C edits require rebuilding and relocation.')
    index = differences[0]
    if not INTEGER.fullmatch(before[index]) or not INTEGER.fullmatch(after[index]):
        raise ValueError('This patcher supports one integer constant; use Rename for analysis names')
    def number(text):
        text = text.rstrip('uUlL')
        return int(text, 16 if text.lower().startswith('0x') else 10)
    # A leading unary minus is preserved by the token comparison.
    negative = index > 0 and before[index - 1] == '-' and (index < 2 or before[index - 2] in ('=', '(', ',', 'return', ':'))
    sign = -1 if negative else 1
    old, new = sign * number(before[index]), sign * number(after[index])
    previous = before[index - 2] if negative else before[index - 1] if index else ''
    if previous == '=' and index > 1 and before[index - 2] in ('<', '>', '!', '='):
        previous = 'compare'
    elif previous == '<' and index > 1 and before[index - 2] == '<':
        previous = 'shift-left'
    elif previous == '>' and index > 1 and before[index - 2] == '>':
        previous = 'shift-right'
    return (old, new, previous) if with_context else (old, new)


def plan(path, report, function, edited_source, displayed_source=None):
    import pefile
    import capstone
    from capstone.x86 import X86_OP_IMM
    path = Path(path).resolve()
    if path.stat().st_size > 64 << 20:
        raise ValueError('Native patch input exceeds 64 MiB')
    if fingerprint(path) != report.get('sha256') or report.get('backend') != 'Ghidra':
        raise ValueError('Ghidra report does not match this executable')
    record = next((f for f in report.get('functions', []) if f['address'] == function), None)
    if not record:
        raise ValueError('Function is absent from the analysis report')
    old, new, context = literal_change(displayed_source if displayed_source is not None else record['source'], edited_source, True)
    allowed = {'*': ('imul',), '+': ('add',), '-': ('sub',), '&': ('and',), '|': ('or',), '^': ('xor',),
        'shift-left': ('shl',), 'shift-right': ('shr', 'sar'), '<': ('cmp', 'test'), '>': ('cmp', 'test'),
        'compare': ('cmp', 'test'), '=': ('mov', 'movabs'), 'return': ('mov', 'movabs')}.get(context)
    if not allowed:
        raise ValueError('This integer is not in a supported assignment, arithmetic operation or comparison')
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != report['sha256']:
        raise ValueError('Input changed while planning the patch')
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError as exc:
        raise ValueError('Constant patching currently supports native x86/x64 PE EXE/DLL files') from exc
    try:
        if pe.FILE_HEADER.Machine not in (0x14c, 0x8664):
            raise ValueError('Native constant patching supports x86 and x64 only')
        decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if pe.FILE_HEADER.Machine == 0x8664 else capstone.CS_MODE_32)
        decoder.detail = True
        addresses = {int(line.split()[0], 16) for b in record.get('blocks', []) for line in b['instructions']}
        candidates = []
        for address in sorted(addresses):
            rva = address - pe.OPTIONAL_HEADER.ImageBase
            section = next((s for s in pe.sections if s.VirtualAddress <= rva < s.VirtualAddress + s.SizeOfRawData), None)
            if section is None or not section.Characteristics & 0x20000000:
                continue
            offset = section.PointerToRawData + rva - section.VirtualAddress
            instruction = next(decoder.disasm(data[offset:offset + 15], address, count=1), None)
            if not instruction or instruction.mnemonic not in allowed:
                continue
            width = instruction.imm_size
            if width not in (1, 2, 4, 8) or not instruction.imm_offset:
                continue
            operands = [o for o in instruction.operands if o.type == X86_OP_IMM]
            if len(operands) != 1:
                continue
            operand = operands[0]
            operand_mask = (1 << (operand.size * 8)) - 1
            if old & operand_mask != operand.imm & operand_mask:
                continue
            if not -(1 << (width * 8 - 1)) <= new < 1 << (width * 8):
                continue
            replacement = (new & ((1 << (width * 8)) - 1)).to_bytes(width, 'little')
            patched_instruction = bytearray(instruction.bytes)
            patched_instruction[instruction.imm_offset:instruction.imm_offset + width] = replacement
            decoded = next(decoder.disasm(bytes(patched_instruction), address, count=1), None)
            if not decoded or decoded.size != instruction.size or decoded.mnemonic != instruction.mnemonic:
                continue
            patched_operands = [o for o in decoded.operands if o.type == X86_OP_IMM]
            if len(patched_operands) != 1 or patched_operands[0].imm & operand_mask != new & operand_mask:
                continue
            site = offset + instruction.imm_offset
            candidates.append({'file_offset': site, 'address': hex(address), 'before': data[site:site + width].hex(),
                'after': replacement.hex(), 'instruction_before': instruction.mnemonic + ' ' + instruction.op_str,
                'instruction_after': decoded.mnemonic + ' ' + decoded.op_str})
        if len(candidates) != 1:
            raise ValueError(f'Expected one unambiguous machine constant; found {len(candidates)}. Optimized expressions, repeated literals or wider values cannot be patched from this edit.')
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        return {'schema': 1, 'input': str(path), 'sha256': report['sha256'], 'function': function,
            'old_value': old, 'new_value': new, 'patch': candidates[0], 'format': 'PE', 'executed': False,
            'confidence': 'guessed', 'signature_will_be_invalidated': bool(directory.Size),
            'warning': 'Only this encoded immediate changes. Decompiled expressions are approximate; inspect and test the new copy. Existing Authenticode signatures become invalid.'}
    finally:
        pe.close()


def apply(plan, output):
    import pefile
    source, target = Path(plan['input']).resolve(), Path(output).resolve()
    if source == target or target.exists():
        raise ValueError('Choose a new output filename; existing files are never overwritten')
    if fingerprint(source) != plan['sha256']:
        raise ValueError('Input changed since the patch was planned')
    data = bytearray(source.read_bytes())
    if hashlib.sha256(data).hexdigest() != plan['sha256']:
        raise ValueError('Input changed while reading the patch source')
    patch = plan['patch']
    before, after = bytes.fromhex(patch['before']), bytes.fromhex(patch['after'])
    offset = patch['file_offset']
    if not before or len(before) != len(after) or offset < 0 or offset + len(before) > len(data) or data[offset:offset + len(before)] != before:
        raise ValueError('Original bytes do not match the patch')
    data[offset:offset + len(before)] = after
    pe = pefile.PE(data=bytes(data), fast_load=True)
    try:
        checksum_offset = pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
        data[checksum_offset:checksum_offset + 4] = pe.generate_checksum().to_bytes(4, 'little')
    finally:
        pe.close()
    with target.open('xb') as stream:
        stream.write(data)
    return {'output': str(target), 'sha256': hashlib.sha256(data).hexdigest(),
            'original_unchanged': True, 'patch': patch, 'checksum_updated': True, 'executed': False,
            'warning': plan['warning']}
