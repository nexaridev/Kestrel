"""Cross-layer indexes from available static data; call targets remain candidates."""
import dis
import re
import types
from .explain import explain_block,resolved_instructions
from .pyc import raw_strings


def codes(root):
    todo=[root];seen=set()
    while todo:
        code=todo.pop()
        if not isinstance(code,types.CodeType) or id(code) in seen:continue
        seen.add(id(code));yield code
        todo.extend(c for c in code.co_consts if isinstance(c,types.CodeType))


def search_entry(entry,query,xref=False):
    needle=query.casefold()
    base={'module':entry.name,'container':entry.container}
    if not xref:
        for line,text in enumerate(entry.source.splitlines() if entry.source is not None else raw_strings(entry.payload),1):
            if needle in text.casefold():yield {**base,'layer':'source' if entry.source is not None else 'strings','line':line,'text':text[:2000]}
    for code in codes(entry.code):
        for instruction in dis.get_instructions(code):
            value=str(instruction.argval)
            matches=(value.casefold()==needle if xref else needle in (instruction.opname+' '+instruction.argrepr).casefold())
            if matches:
                role='write / definition' if instruction.opname.startswith(('STORE_','DELETE_')) else 'constant' if instruction.opname=='LOAD_CONST' else 'import' if instruction.opname.startswith('IMPORT_') else 'read / reference'
                yield {**base,'layer':'bytecode','scope_name':code.co_qualname,'offset':instruction.offset,'original_source_line':instruction.positions.lineno,'role':role,'text':f'{code.co_qualname}: {instruction.offset} {instruction.opname} {instruction.argrepr}'[:2000]}


def call_graph(result,limit=300):
    nodes=[];edges=[];lookup={};truncated=False
    def node(key,label,module='',container='',scope='',kind='function'):
        nonlocal truncated
        if key in lookup:return lookup[key]
        if len(nodes)>=limit:truncated=True;return None
        index=len(nodes);lookup[key]=index;nodes.append({'id':index,'label':label,'module':module,'container':container,'scope_name':scope,'kind':kind});return index
    entries=[e for e in result.entries if getattr(e.kind,'value',e.kind) in ('entrypoint','user')]
    for entry in entries:
        local=list(codes(entry.code));by_name={}
        for code in local:
            index=node((entry.container,entry.name,code.co_qualname),entry.name+' / '+code.co_qualname,entry.name,entry.container,code.co_qualname)
            by_name.setdefault(code.co_name,[]).append(index)
        for code in local:
            owner=lookup.get((entry.container,entry.name,code.co_qualname))
            if owner is None:continue
            instructions=list(resolved_instructions(code))
            for instruction in instructions:
                if instruction.opname=='IMPORT_NAME':
                    target=node(('import',str(instruction.argval)),str(instruction.argval),kind='import')
                    if target is not None:edges.append({'source':owner,'target':target,'kind':'import','confidence':'verified import instruction','offset':instruction.offset})
            for line in explain_block(instructions):
                match=re.match(r'Calls ([\w.]+)(?:\(\)| with)',line)
                if not match:continue
                name=match[1];candidates=by_name.get(name,[])
                target=candidates[0] if len(candidates)==1 else node(('call',name),name,kind='external candidate')
                if target is not None and not any(e['source']==owner and e['target']==target and e['kind']=='call' for e in edges):edges.append({'source':owner,'target':target,'kind':'call','confidence':'named call candidate; runtime binding may differ'})
    return {'nodes':nodes,'edges':edges,'truncated':truncated,'scope':'Application and project modules','confidence':'Imports are direct bytecode evidence. Call links are symbolic candidates, not proven runtime targets.'}
