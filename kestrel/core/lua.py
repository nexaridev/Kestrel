"""Bounded static readers for standard PUC Lua 5.1–5.4 binary chunks.

Layouts follow the versioned lundump.c / lopcodes.h specifications published
at https://www.lua.org/source/. No Lua VM loads or executes input chunks.
"""
from dataclasses import dataclass, field
import json
import math
from pathlib import Path
import struct

from .models import Kind, ModuleEntry, Status
from .lua_opcodes import OPCODES

SIGNATURE = b'\x1bLua'
MAX_FILE = 64 << 20
MAX_ITEMS = 200000
SUPPORTED = ('5.1', '5.2', '5.3', '5.4')


@dataclass
class Prototype:
    version: str
    start: int
    end: int = 0
    code_offset: int = 0
    source: bytes | None = None
    first_line: int = 0
    last_line: int = 0
    parameters: int = 0
    vararg: int = 0
    stack: int = 0
    words: list = field(default_factory=list)
    constants: list = field(default_factory=list)
    children: list = field(default_factory=list)
    upvalues: list = field(default_factory=list)
    locals: list = field(default_factory=list)
    upvalue_names: list = field(default_factory=list)
    lines: list = field(default_factory=list)
    chunk: bytes = field(default=b'', repr=False)
    main: bool = False


class Reader:
    def __init__(self, data):
        if len(data) > MAX_FILE:
            raise ValueError('Lua chunk exceeds the 64 MiB inspection limit.')
        self.data, self.position = data, 0
        self.endian, self.int_size, self.size_t, self.integer_size, self.number_size = '<', 4, 8, 8, 8
        self.integral, self.functions, self.instruction_count = False, 0, 0
        self.version = ''

    def read(self, count):
        if count < 0 or count > len(self.data) - self.position:
            raise ValueError(f'Truncated Lua chunk at file offset 0x{self.position:x}.')
        result = self.data[self.position:self.position + count]
        self.position += count
        return result

    def byte(self):
        return self.read(1)[0]

    def fixed(self, size, signed=False):
        return int.from_bytes(self.read(size), 'little' if self.endian == '<' else 'big', signed=signed)

    def unsigned(self):
        if self.version != '5.4':
            value = self.fixed(self.int_size, signed=True)
            if value < 0:
                raise ValueError('Negative Lua vector size or debug offset.')
            return value
        value = 0
        for _ in range(10):
            byte = self.byte()
            value = (value << 7) | (byte & 127)
            if value > (1 << 63) - 1:
                raise ValueError('Lua variable-length integer overflow.')
            if byte & 128:
                return value
        raise ValueError('Lua variable-length integer is too long.')

    def count(self, minimum=1):
        value = self.unsigned()
        if value > MAX_ITEMS or value * minimum > len(self.data) - self.position:
            raise ValueError('Lua vector exceeds the available bytes or inspection limit.')
        return value

    def string(self):
        if self.version == '5.4':
            size = self.unsigned()
        elif self.version == '5.3':
            size = self.byte()
            if size == 255:
                size = self.fixed(self.size_t)
        else:
            size = self.fixed(self.size_t)
        if size == 0:
            return None
        if size > 8 << 20:
            raise ValueError('Lua string exceeds the 8 MiB inspection limit.')
        if self.version in ('5.1', '5.2'):
            data = self.read(size)
            if data[-1:] != b'\0':
                raise ValueError('Lua string is missing its terminator.')
            return data[:-1]
        return self.read(size - 1)

    def number(self):
        if self.integral:
            return self.fixed(self.number_size, signed=True)
        return struct.unpack(self.endian + ('d' if self.number_size == 8 else 'f'), self.read(self.number_size))[0]

    def header(self):
        if self.read(4) != SIGNATURE:
            raise ValueError('Not a standard Lua binary chunk.')
        byte = self.byte()
        self.version = f'{byte >> 4}.{byte & 15}'
        if self.version not in SUPPORTED:
            raise ValueError(f'Lua {self.version} bytecode is not supported by this reader.')
        if self.byte() != 0:
            raise ValueError('Nonstandard Lua bytecode format.')
        if self.version in ('5.1', '5.2'):
            endian = self.byte()
            if endian not in (0, 1):
                raise ValueError('Invalid Lua endianness flag.')
            self.endian = '<' if endian else '>'
            self.int_size, self.size_t, instruction_size, self.number_size, integral = self.read(5)
            self.integral = bool(integral)
            if integral not in (0, 1):
                raise ValueError('Invalid Lua number representation.')
            if self.version == '5.2' and self.read(6) != b'\x19\x93\r\n\x1a\n':
                raise ValueError('Invalid Lua 5.2 header marker.')
        else:
            if self.read(6) != b'\x19\x93\r\n\x1a\n':
                raise ValueError('Invalid Lua header marker.')
            if self.version == '5.3':
                self.int_size, self.size_t, instruction_size, self.integer_size, self.number_size = self.read(5)
            else:
                instruction_size, self.integer_size, self.number_size = self.read(3)
            if self.integer_size not in (4, 8) or self.number_size not in (4, 8):
                raise ValueError('Unsupported Lua integer/number size.')
            marker = self.read(self.integer_size)
            if int.from_bytes(marker, 'little', signed=True) == 0x5678:
                self.endian = '<'
            elif int.from_bytes(marker, 'big', signed=True) == 0x5678:
                self.endian = '>'
            else:
                raise ValueError('Invalid Lua integer check value.')
            if self.number() != 370.5:
                raise ValueError('Unsupported Lua floating-point format.')
        if instruction_size != 4 or self.int_size not in (4, 8) or self.size_t not in (4, 8) or self.number_size not in (4, 8):
            raise ValueError('Unsupported Lua field sizes; instructions must be 32-bit.')

    def prototype(self, parent_source=None, depth=0):
        self.functions += 1
        if self.functions > 1000 or depth > 40:
            raise ValueError('Lua function count or nesting exceeds the inspection limit.')
        p = Prototype(self.version, self.position)
        if self.version != '5.2':
            p.source = self.string() or parent_source
        p.first_line, p.last_line = self.unsigned(), self.unsigned()
        upcount = self.byte() if self.version == '5.1' else 0
        p.parameters, p.vararg, p.stack = self.read(3)
        if p.stack < 2 or p.parameters > p.stack:
            raise ValueError('Invalid Lua function register/parameter count.')
        count = self.count(4)
        self.instruction_count += count
        if self.instruction_count > MAX_ITEMS:
            raise ValueError('Lua chunk exceeds the total instruction limit.')
        p.code_offset = self.position
        p.words = list(struct.unpack(self.endian + str(count) + 'I', self.read(count * 4)))
        for _ in range(self.count()):
            tag = self.byte()
            if tag == 0:
                value = None
            elif tag == 1:
                value = False if self.version == '5.4' else bool(self.byte())
            elif self.version == '5.4' and tag == 17:
                value = True
            elif tag == (19 if self.version == '5.4' else 3):
                value = self.number()
            elif tag == (3 if self.version == '5.4' else 19) and self.version in ('5.3', '5.4'):
                value = self.fixed(self.integer_size, signed=True)
            elif tag == 4 or tag == 20 and self.version in ('5.3', '5.4'):
                value = self.string()
                if value is None:
                    raise ValueError('Null Lua string constant.')
            else:
                raise ValueError(f'Unsupported Lua constant tag {tag}.')
            p.constants.append(value)
        def upvalues():
            if self.version == '5.1':
                p.upvalues = [()] * upcount
            else:
                size = 3 if self.version == '5.4' else 2
                p.upvalues = [tuple(self.read(size)) for _ in range(self.count(size))]
        def children():
            p.children = [self.prototype(p.source, depth + 1) for _ in range(self.count())]
        if self.version in ('5.1', '5.2'):
            children()
            upvalues()
        else:
            upvalues()
            children()
        if self.version == '5.2':
            p.source = self.string() or parent_source
        line_count = self.count(1 if self.version == '5.4' else self.int_size)
        if self.version == '5.4':
            deltas = struct.unpack(str(line_count) + 'b', self.read(line_count))
            absolute = {self.unsigned(): self.unsigned() for _ in range(self.count(2))}
            line = p.first_line
            for pc, delta in enumerate(deltas):
                line = absolute[pc] if pc in absolute else line + delta
                p.lines.append(line)
        else:
            p.lines = [self.unsigned() for _ in range(line_count)]
        for _ in range(self.count()):
            name, start, end = self.string(), self.unsigned(), self.unsigned()
            if start > end or end > len(p.words):
                raise ValueError('Invalid Lua local-variable lifetime.')
            p.locals.append((name, start, end))
        count = self.count()
        if self.version == '5.4' and count:
            count = len(p.upvalues)
        if count > len(p.upvalues):
            raise ValueError('Lua upvalue names exceed the descriptor count.')
        p.upvalue_names = [self.string() for _ in range(count)]
        p.end = self.position
        return p


def parse(data):
    reader = Reader(data)
    reader.header()
    upcount = reader.byte() if reader.version in ('5.3', '5.4') else None
    root = reader.prototype()
    root.main = True
    if upcount is not None and upcount != len(root.upvalues):
        raise ValueError('Lua main closure upvalue count does not match its prototype.')
    for _, prototype in scopes(root):
        prototype.chunk = data
    return root, {'Lua version': reader.version, 'Byte order': 'Little-endian' if reader.endian == '<' else 'Big-endian',
        'Instruction width': '32 bits', 'Functions': str(reader.functions), 'Instructions': str(reader.instruction_count),
        'Trailing bytes': str(len(data) - reader.position)}


def scopes(root):
    result = []
    def visit(p, name):
        result.append((name, p))
        for index, child in enumerate(p.children):
            visit(child, f'{name}/function_{index}@{child.first_line}')
    visit(root, '<main>' if root.main else f'<function@{root.first_line}>')
    return result


def value_text(value):
    if isinstance(value, bytes):
        binary = False
        try:
            units = [ord(char) for char in value.decode('utf-8')]
        except UnicodeDecodeError:
            binary = True
            units = list(value)
        escaped = []
        for unit in units:
            if unit in (34, 92):
                escaped.append(chr(92) + chr(unit))
            elif unit < 32 or unit == 127 or binary and unit >= 128:
                escaped.append(chr(92) + f'{unit:03d}')
            else:
                escaped.append(chr(unit))
        return chr(34) + ''.join(escaped) + chr(34)
    if value is None: return 'nil'
    if value is True: return 'true'
    if value is False: return 'false'
    if isinstance(value, float) and not math.isfinite(value): return 'NaN' if math.isnan(value) else 'Infinity' if value > 0 else '-Infinity'
    return str(value)


def instructions(p):
    names = OPCODES[p.version]
    result = []
    for pc, word in enumerate(p.words):
        if p.version == '5.4':
            opcode, a, b, c, k = word & 127, (word >> 7) & 255, (word >> 16) & 255, (word >> 24) & 255, (word >> 15) & 1
            bx, ax = word >> 15, word >> 7
            sbx, sj = bx - 65535, ax - 16777215
        else:
            opcode, a, b, c, k = word & 63, (word >> 6) & 255, (word >> 23) & 511, (word >> 14) & 511, 0
            bx, ax = word >> 14, word >> 6
            sbx, sj = bx - 131071, 0
        name = names[opcode] if opcode < len(names) else f'UNKNOWN_{opcode}'
        jump = None
        if name == 'JMP': jump = pc + 1 + (sj if p.version == '5.4' else sbx)
        elif name in ('FORLOOP', 'FORPREP', 'TFORLOOP') and not (name == 'TFORLOOP' and p.version == '5.1'):
            jump = pc + 1 + (-(bx) if name.endswith('LOOP') else bx + 1) if p.version == '5.4' else pc + 1 + sbx
        elif name == 'TFORPREP' and p.version == '5.4':
            jump = pc + 1 + bx
        argument = f'A={a} B={b} C={c}' + (f' k={k}' if p.version == '5.4' else '')
        if name in ('LOADK', 'GETGLOBAL', 'SETGLOBAL', 'CLOSURE'):
            argument = f'A={a} Bx={bx}'
        if name in ('LOADK', 'GETGLOBAL', 'SETGLOBAL') and bx < len(p.constants):
            argument += ' ; ' + value_text(p.constants[bx])[:180]
        if jump is not None:
            argument = f'A={a} -> instruction {jump + 1}'
        result.append(dict(pc=pc, offset=p.code_offset + pc * 4, opname=name, argument=argument,
            A=a, B=b, C=c, k=k, Bx=bx, Ax=ax, sBx=sbx, jump=jump,
            line=p.lines[pc] if pc < len(p.lines) else None))
    return result


def explain(p, item):
    op, a, b, c = item['opname'], item['A'], item['B'], item['C']
    def constant(index):
        return value_text(p.constants[index])[:140] if index < len(p.constants) else f'unknown constant K{index}'
    def rk(value):
        return constant(value & 255) if value & 256 else f'R{value}'
    if op == 'MOVE': return f'Sets register R{a} to the value in R{b}.'
    if op == 'LOADK': return f'Sets register R{a} to {constant(item["Bx"])}.'
    if op in ('LOADI', 'LOADF'): return f'Sets register R{a} to number {item["sBx"]}.'
    if op in ('LOADTRUE', 'LOADFALSE', 'LFALSESKIP'): return f'Sets R{a} to {"true" if op == "LOADTRUE" else "false"}.' + (' Skips the next instruction.' if op == 'LFALSESKIP' else '')
    if op == 'LOADBOOL': return f'Sets R{a} to {"true" if b else "false"}.' + (' Skips the next instruction.' if c else '')
    if op == 'LOADNIL': return f'Sets registers R{a} through R{b if p.version == "5.1" else a+b} to nil.'
    if op == 'GETGLOBAL': return f'Reads global {constant(item["Bx"])} into R{a}.'
    if op == 'SETGLOBAL': return f'Sets global {constant(item["Bx"])} to R{a}.'
    if op == 'GETUPVAL': return f'Reads captured value (upvalue {b}) into R{a}.'
    if op == 'SETUPVAL': return f'Sets captured value (upvalue {b}) to R{a}.'
    if op == 'GETTABUP': return f'Reads field {constant(c) if p.version == "5.4" else rk(c)} from captured table {b} into R{a}.'
    if op in ('GETTABLE', 'GETFIELD', 'GETI'):
        key = constant(c) if op == 'GETFIELD' else str(c) if op == 'GETI' else f'R{c}' if p.version == '5.4' else rk(c)
        return f'Reads item {key} from R{b} into R{a}.'
    if op.startswith('SET') and op in ('SETTABLE', 'SETTABUP', 'SETFIELD', 'SETI'):
        return f'Stores a value into {"captured table" if op == "SETTABUP" else "table register"} {a}; operands: {item["argument"]}.'
    if op == 'NEWTABLE': return f'Creates a table in R{a}.'
    if op == 'SELF': return f'Looks up a method on R{b} and keeps its receiver for the next call.'
    operators = {'ADD':'+','SUB':'-','MUL':'*','DIV':'/','MOD':'%','POW':'^','IDIV':'//','BAND':'&','BOR':'|','BXOR':'~','SHL':'<<','SHR':'>>'}
    if op in operators: return f'Sets R{a} to {f"R{b}" if p.version == "5.4" else rk(b)} {operators[op]} {f"R{c}" if p.version == "5.4" else rk(c)}.'
    if op in ('ADDI', 'SHRI', 'SHLI'):
        value = c - 127
        expression = f'{value} << R{b}' if op == 'SHLI' else f'R{b} {"+" if op == "ADDI" else ">>"} {value}'
        return f'Sets R{a} to {expression}.'
    if op.endswith('K') and op[:-1] in operators: return f'Sets R{a} to R{b} {operators[op[:-1]]} {constant(c)}.'
    if op in ('UNM', 'BNOT', 'NOT', 'LEN'): return f'Sets R{a} to {dict(UNM="the negation", BNOT="the bitwise inverse", NOT="the logical negation", LEN="the length")[op]} of R{b}.'
    if op == 'CONCAT': return f'Concatenates register values into R{a}.'
    if op in ('CALL', 'TAILCALL'):
        args = 'the open argument list' if b == 0 else f'{b-1} argument(s)'
        result = 'returns its results to the caller' if op == 'TAILCALL' else 'keeps a variable number of results' if c == 0 else 'discards the return values' if c == 1 else f'keeps {c-1} result(s) starting in R{a}'
        return f'Calls the function in R{a} with {args}; {result}.'
    if op in ('RETURN', 'RETURN0', 'RETURN1'): return 'Returns to the caller' + ('.' if op == 'RETURN0' else f' with values starting in R{a}.')
    if item['jump'] is not None:
        return f'{"Continues" if op in ("JMP", "FORPREP", "TFORPREP") else "Updates/checks the loop; may continue"} at instruction {item["jump"]+1}.'
    if op in ('EQ', 'LT', 'LE', 'EQK', 'EQI', 'LTI', 'LEI', 'GTI', 'GEI'):
        return f'Compares values ({item["argument"]}); depending on the result, skips the next instruction or executes it.'
    if op in ('TEST', 'TESTSET'): return f'Tests a value for truthiness; selects whether to execute or skip the next instruction ({item["argument"]}).'
    if op == 'TFORLOOP': return 'Calls/checks the generic iterator and selects whether the loop continues.'
    if op == 'CLOSURE': return f'Creates nested function {item["Bx"]} in R{a}, capturing its upvalues.'
    if op == 'VARARG': return f'Reads variable arguments into registers starting at R{a}.'
    if op in ('CLOSE', 'TBC'): return 'Manages captured or to-be-closed values when leaving their scope.'
    if op.startswith('MMBIN'): return 'Runs the arithmetic metamethod fallback when the preceding operation needs one.'
    if op in ('EXTRAARG', 'SETLIST_DATA'): return 'Supplies auxiliary data for the preceding instruction.'
    return f'{op}: inspect the register operands for details ({item["argument"]}).'


def control_flow(p):
    items = instructions(p)
    if not items:
        return {'blocks': [], 'edges': []}
    conditional = {'EQ','LT','LE','EQK','EQI','LTI','LEI','GTI','GEI','TEST','TESTSET'}
    terminal = {'RETURN','RETURN0','RETURN1','TAILCALL'}
    auxiliary = set()
    for item in items:
        pc, op = item['pc'], item['opname']
        if op.startswith('UNKNOWN_'):
            raise ValueError('Lua flow is unavailable because an unknown opcode was found.')
        if op == 'LOADKX' or op == 'NEWTABLE' and p.version == '5.4' or op == 'SETLIST' and item['C'] == 0 and p.version != '5.4':
            auxiliary.add(pc + 1)
        if op == 'CLOSURE' and p.version == '5.1' and item['Bx'] < len(p.children):
            auxiliary.update(range(pc+1, pc+1+len(p.children[item['Bx']].upvalues)))
    successors = {}
    leaders = {0}
    for item in items:
        pc, op = item['pc'], item['opname']
        if pc in auxiliary:
            continue
        following = pc + 1
        while following in auxiliary:
            following += 1
        paths = []
        jump = item['jump']
        if op in terminal:
            pass
        elif jump is not None:
            pure_jump = op in ('JMP', 'TFORPREP') or op == 'FORPREP' and p.version != '5.4'
            paths.append((jump, 'jump' if pure_jump else 'branch', explain(p,item)))
            if not pure_jump:
                paths.append((following, 'fallthrough', 'The loop takes its other path.'))
        elif op in conditional or op == 'TFORLOOP' and p.version == '5.1':
            paths = [(pc+1, 'fallthrough', 'The test executes the next instruction.'),
                     (pc+2, 'branch', 'The test skips the next instruction.')]
        elif op == 'LFALSESKIP' or op == 'LOADBOOL' and item['C']:
            paths = [(pc+2, 'jump', 'Loads a Boolean and skips the next instruction.')]
        else:
            paths = [(following, 'fallthrough', 'Execution continues to the next instruction.')]
        for destination, _, _ in paths:
            if destination < 0 or destination > len(items) or destination in auxiliary:
                raise ValueError(f'Lua control-flow target {destination+1} is outside executable instructions.')
        successors[pc] = [path for path in paths if path[0] < len(items)]
        if op in terminal or jump is not None or op in conditional or len(paths) != 1 or paths and paths[0][0] != following:
            leaders.update(destination for destination,_,_ in paths if destination < len(items))
            if following < len(items): leaders.add(following)
    blocks = []
    for item in items:
        pc = item['pc']
        if pc in leaders:
            blocks.append(dict(id=item['offset'], instructions=[], explanation=[], label=f'Lua block | instruction {pc+1}'))
        if not blocks:
            continue
        block = blocks[-1]
        block['instructions'].append({k:item[k] for k in ('offset','opname','argument')})
        if pc not in auxiliary:
            block['explanation'].append(explain(p,item))
    owner = {i['offset']:b['id'] for b in blocks for i in b['instructions']}
    edges = []
    for block in blocks:
        pcs = [(i['offset']-p.code_offset)//4 for i in block['instructions']]
        last = next((pc for pc in reversed(pcs) if pc not in auxiliary), None)
        if last is None: continue
        for destination, kind, reason in successors[last]:
            edges.append(dict(source=block['id'], target=owner[p.code_offset+destination*4], kind=kind, explanation=reason))
    return {'blocks':blocks, 'edges':edges, 'language':'Lua', 'version':p.version}


def disassemble(p):
    lines = [f'Lua {p.version} | {p.parameters} parameters | {p.stack} registers | {len(p.upvalues)} upvalues',
             f'File offsets shown in hex; instruction numbers start at 1. Prototype 0x{p.start:x}–0x{p.end:x}.', '']
    for item in instructions(p):
        lines.append(f"{item['offset']:08x}  {item['pc'] + 1:5}  {item['opname']:12} {item['argument']}")
    lines += ['', 'CONSTANTS']
    lines += [f'K{n} = {value_text(value)}' for n,value in enumerate(p.constants)]
    lines += ['', 'LOCALS (debug names; registers are reused)']
    lines += [f'{(name or b"?").decode("utf-8", "replace")} : instructions {start + 1}..{end}' for name,start,end in p.locals]
    return '\n'.join(lines)


def inspect_lua(path):
    path = Path(path)
    with path.open('rb') as stream:
        head = stream.read(6)
        recognized = head.startswith(SIGNATURE) or head.startswith(b'\x1bLJ')
        if not recognized and path.suffix.lower() not in ('.lua', '.luac'):
            return None
        stream.seek(0)
        data = stream.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError('Lua file exceeds the 64 MiB inspection limit.')
    if head.startswith(SIGNATURE) and len(head) < 6:
        raise ValueError('Truncated Lua bytecode header.')
    if not recognized:
        if path.suffix.lower() == '.luac':
            raise ValueError('The .luac file has no recognized Lua bytecode signature.')
        try:
            source = data.decode('utf-8-sig')
        except UnicodeDecodeError as exc:
            raise ValueError('Lua source is not UTF-8 text or a recognized binary chunk.') from exc
        return 'Lua source', [ModuleEntry(path.name, Kind.ENTRYPOINT, 'lua', payload=data, size=len(data),
            source=source, content_type='lua-source', origin_path=str(path), status=Status.EXTRACTED)], [], {'Language': 'Lua', 'Lua version': 'Not established by source text'}
    version = 'LuaJIT' if head.startswith(b'\x1bLJ') else f'{head[4] >> 4}.{head[4] & 15}' if len(head) >= 5 else 'Unknown'
    if version not in SUPPORTED:
        warning = f'{version} bytecode detected. This reader supports standard Lua 5.1–5.4; hex and raw strings remain available.'
        return 'LuaJIT bytecode' if version == 'LuaJIT' else f'Lua {version} bytecode', [ModuleEntry(path.name, Kind.RESOURCE, 'lua',
            payload=data, size=len(data), notes=warning, content_type='lua-unsupported', origin_path=str(path), status=Status.BYTECODE_ONLY)], [warning], {'Language': 'Lua', 'Lua version': version}
    root, properties = parse(data)
    properties['Language'] = 'Lua'
    entries = [ModuleEntry(name, Kind.ENTRYPOINT if p.main else Kind.USER_MODULE, 'lua', payload=data[p.start:p.end],
        size=p.end - p.start, code=p, content_type='lua-bytecode', origin_path=str(path), status=Status.BYTECODE_ONLY,
        notes=f'Lua {p.version}; prototype file offset 0x{p.start:x}; {len(p.words)} instructions.') for name,p in scopes(root)]
    warnings = ['Trailing bytes after Lua chunk are present.'] if int(properties['Trailing bytes']) else []
    return f'Lua {version} bytecode', entries, warnings, properties
