"""Analysis-only source projection. Decoded bytecode is never changed or exported.

Only exact protection-hook patterns are omitted from a temporary code copy.
The ordinary verifier still runs; this view always remains explicitly partial.
"""
import dis
import types

class ProjectionError(ValueError):pass

def _varint(value,first=False):
    chunks=[value&63];value>>=6
    while value:chunks.append(value&63);value>>=6
    chunks.reverse()
    return bytes((v|(64 if i<len(chunks)-1 else 0)|(128 if first and i==0 else 0)) for i,v in enumerate(chunks))

def _table(entries):
    return b''.join(_varint(e.start//2,True)+_varint((e.end-e.start)//2)+_varint(e.target//2)+_varint(e.depth*2+e.lasti) for e in entries)

def project(code):
    if code.co_cellvars or code.co_freevars:raise ProjectionError('Closure-bearing protection wrappers need a separate projection profile')
    constants=tuple(project(v) if isinstance(v,types.CodeType) else v for v in code.co_consts)
    instructions=list(dis.get_instructions(code));raw=bytearray(code.co_code)
    enters=[(i,v) for i,v in enumerate(instructions) if v.opname=='LOAD_CONST' and isinstance(v.argval,str) and v.argval.startswith('__pyarmor_enter_')]
    if not enters:return code.replace(co_consts=constants)
    if len(enters)!=1:raise ProjectionError('Ambiguous entry hook')
    i,enter=enters[0]
    expected=['PUSH_NULL','LOAD_CONST','LOAD_CONST','BUILD_TUPLE','CALL_FUNCTION_EX','POP_TOP','RESUME']
    if i<1 or [v.opname for v in instructions[i-1:i+6]]!=expected:raise ProjectionError('Unrecognized entry hook pattern')
    metadata=instructions[i+1].argval
    if not isinstance(metadata,bytes) or len(metadata)!=20:raise ProjectionError('Unrecognized entry metadata')
    start=metadata[11]
    import struct
    end=start+struct.unpack_from('<I',metadata,12)[0]
    tails=[]
    pattern=['PUSH_NULL','LOAD_CONST','LOAD_CONST','BUILD_TUPLE','CALL_FUNCTION_EX','POP_TOP','RETURN_VALUE']
    for j,item in enumerate(instructions):
        part=instructions[j:j+7]
        if [p.opname for p in part]==pattern and isinstance(part[1].argval,str) and part[1].argval.startswith(('__pyarmor_exit_','__pyarmor_leave_')) and part[2].argval==metadata:tails.append(item.offset)
    if len(tails)!=1:raise ProjectionError('Unrecognized normal exit hook')
    tail=tails[0]
    handler=next((j for j,item in enumerate(instructions) if item.offset==end),None)
    part=instructions[handler:handler+11] if handler is not None else []
    if [p.opname for p in part]!=['PUSH_EXC_INFO','PUSH_NULL','LOAD_CONST','NOP','LOAD_CONST','CALL','POP_TOP','RERAISE','COPY','POP_EXCEPT','RERAISE'] or not str(part[2].argval).startswith(('__pyarmor_exit_','__pyarmor_leave_')) or part[4].argval!=metadata:raise ProjectionError('Unrecognized exception exit hook')
    cleanup=part[8].offset
    def nop(a,b):
        if a%2 or b%2 or not 0<=a<=b<=len(raw):raise ProjectionError('Invalid projection range')
        raw[a:b]=bytes((dis.opmap['NOP'],0))*((b-a)//2)
    nop(instructions[i-1].offset,start)
    table=list(dis.Bytecode(code).exception_entries)
    preserved=[e for e in table if e.target not in (end,cleanup)]
    if any(e.target>=end or e.end>end for e in preserved):raise ProjectionError('Source exception region overlaps protection epilogue')
    targets={e.target for e in preserved}
    targets.update(v.argval for v in instructions if v.opcode in dis.hasjrel+dis.hasjabs and isinstance(v.argval,int) and v.argval<end)
    for j,item in enumerate(instructions):
        if item.opcode not in dis.hasjrel+dis.hasjabs or item.argval!=tail:continue
        if item.opname not in ('JUMP_FORWARD','JUMP_BACKWARD'):raise ProjectionError('Conditional transfer to protection exit')
        raw[item.offset:item.offset+2]=bytes((dis.opmap['RETURN_VALUE'],0))
        finish=min([target for target in targets if target>item.offset]+[end])
        nop(item.offset+2,finish)
    names=list(code.co_varnames)
    if '__assert_armored__' in names:
        local=names.index('__assert_armored__')
        if local<code.co_argcount+code.co_kwonlyargcount:raise ProjectionError('Protection local overlaps parameters')
        for item in instructions:
            if item.offset>=end:break
            if item.opname in ('LOAD_FAST','LOAD_FAST_CHECK','LOAD_FAST_AND_CLEAR','STORE_FAST','DELETE_FAST'):
                if item.arg==local:raise ProjectionError('Protection local is used by body')
                if item.arg>local:
                    if item.arg>255:raise ProjectionError('Wide local remapping is not supported')
                    raw[item.offset+1]=item.arg-1
        names.pop(local)
    return code.replace(co_code=bytes(raw[:end]),co_consts=constants,co_varnames=tuple(names),co_nlocals=len(names),co_exceptiontable=_table(preserved))

def recover_source(code):
    from ..recovery import recover
    try:
        projected=project(code)
        result=recover(projected)
        text='# ANALYSIS-ONLY PyArmor body view.\n# Protection hooks are omitted from this view only; decoded Bytecode remains unchanged.\n# This is not verified against the original protected instruction stream.\n\n'+result.source.split('\n\n',1)[-1]
        return text,['PyArmor payload decoded. INCOMPLETE analysis-only body projection; use Bytecode for ground truth.']+['Projection check '+name+': '+reason for name,reason in result.problems.items()]
    except (ProjectionError,ValueError,TypeError,IndexError) as exc:
        return '# PyArmor payload decoded; source projection unavailable: '+str(exc)+'\n# Select Bytecode or Flow to inspect the decrypted functions.\n',['PyArmor source projection incomplete: '+str(exc)]
