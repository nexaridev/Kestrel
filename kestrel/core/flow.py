"""Static control-flow graphs for bytecode compatible with the local interpreter."""
from __future__ import annotations

import dis
import types


def scopes(code: types.CodeType):
    from .native_refs import NativeGraph
    if isinstance(code, NativeGraph):
        return [(code.graph.get('scope', 'Native calls (guessed)'), code)]
    from .lua import Prototype, scopes as lua_scopes
    if isinstance(code, Prototype):
        return lua_scopes(code)
    result = []
    def visit(current, path):
        result.append((path, current))
        for index, item in enumerate(current.co_consts):
            if isinstance(item, types.CodeType):
                visit(item, f"{path}/{item.co_name}@{index}")
    visit(code, "<module>")
    return result


def control_flow(code: types.CodeType, *, max_block_instructions: int | None = None) -> dict:
    from .native_refs import NativeGraph
    if isinstance(code, NativeGraph):
        return code.graph
    from .lua import Prototype, control_flow as lua_flow
    if isinstance(code, Prototype):
        return lua_flow(code)
    instructions = list(dis.get_instructions(code))
    if not instructions:
        return {"blocks": [], "edges": []}
    jumps = set(dis.hasjabs) | set(dis.hasjrel)
    offsets = {i.offset for i in instructions}
    leaders = {instructions[0].offset}
    exception_entries = getattr(dis.Bytecode(code), "exception_entries", ())
    for index, instruction in enumerate(instructions):
        if instruction.opcode in jumps and instruction.argval in offsets:
            leaders.add(instruction.argval)
        if (instruction.opcode in jumps or instruction.opname in
                {"RETURN_VALUE", "RETURN_CONST", "RAISE_VARARGS", "RERAISE", "YIELD_VALUE"}):
            if index + 1 < len(instructions):
                leaders.add(instructions[index + 1].offset)
    for entry in exception_entries:
        leaders.update(value for value in (entry.start, entry.end, entry.target) if value in offsets)
    # Optional presentation segmentation: retain every real branch boundary and
    # connect added straight-line segments with ordinary fallthrough edges.
    if max_block_instructions is not None:
        if not 8 <= max_block_instructions <= 200:
            raise ValueError('Display segment size must be between 8 and 200 instructions.')
        count = 0
        for instruction in instructions:
            if instruction.offset in leaders:
                count = 0
            elif count >= max_block_instructions and instruction.starts_line is not None:
                leaders.add(instruction.offset)
                count = 0
            count += 1
    blocks = []
    for instruction in instructions:
        if instruction.offset in leaders:
            blocks.append({"id": instruction.offset, "instructions": []})
        blocks[-1]["instructions"].append({"offset": instruction.offset,
            "opname": instruction.opname, "argument": instruction.argrepr[:200]})
    owner = {item["offset"]: block["id"] for block in blocks for item in block["instructions"]}
    edges = []
    def edge(source, target, kind):
        item = {"source": source, "target": target, "kind": kind}
        if item not in edges:
            edges.append(item)
    by_offset = {i.offset: i for i in instructions}
    for index, block in enumerate(blocks):
        last = by_offset[block["instructions"][-1]["offset"]]
        unconditional = last.opname in {"JUMP_ABSOLUTE", "JUMP_FORWARD", "JUMP_BACKWARD", "JUMP_BACKWARD_NO_INTERRUPT"}
        terminal = last.opname in {"RETURN_VALUE", "RETURN_CONST", "RAISE_VARARGS", "RERAISE"}
        if last.opcode in jumps and last.argval in owner:
            edge(block["id"], owner[last.argval], "jump" if unconditional else "branch")
        if not unconditional and not terminal and index + 1 < len(blocks):
            edge(block["id"], blocks[index + 1]["id"], "resume" if last.opname == "YIELD_VALUE" else "fallthrough")
        for entry in exception_entries:
            if any(entry.start <= i["offset"] < entry.end for i in block["instructions"]) and entry.target in owner:
                edge(block["id"], owner[entry.target], "exception")
    from .explain import annotate_graph
    graph = {"blocks": blocks, "edges": edges}
    annotate_graph(code,graph)
    return graph
