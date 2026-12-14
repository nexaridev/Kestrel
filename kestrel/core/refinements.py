"""Explicit analyst edits; never a claim of recovered runtime types."""
import io
import keyword
import tokenize


def rename_source(source,old,new):
    if not old.isidentifier() or not new.isidentifier() or keyword.iskeyword(new):
        raise ValueError('Use a valid non-keyword identifier.')
    tokens=list(tokenize.generate_tokens(io.StringIO(source).readline))
    if old!=new and any(t.type==tokenize.NAME and t.string==new for t in tokens):
        raise ValueError('The replacement identifier already exists in this module; choose a distinct name.')
    rows=source.splitlines(keepends=True);changes={};count=0
    for token in tokens:
        if token.type==tokenize.NAME and token.string==old:
            changes.setdefault(token.start[0]-1,[]).append((token.start[1],token.end[1]));count+=1
    for row,spans in changes.items():
        for start,end in reversed(spans):rows[row]=rows[row][:start]+new+rows[row][end:]
    result=''.join(rows)
    compile(result,'<analyst-edit>','exec',dont_inherit=True)
    return {'source':result,'replacements':count,'scope':'module-wide lexical identifier edit; strings/comments unchanged','type_propagation':False}
