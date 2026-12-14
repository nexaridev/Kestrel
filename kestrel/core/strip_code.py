"""Conservative, static reachability of module-level Python functions."""
import ast
from collections import Counter


def strip_unused(source, *, closed_world=False):
    tree=ast.parse(source)
    definitions=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))]
    names={node.name for node in definitions}
    duplicates={name for name,count in Counter(node.name for node in definitions).items() if count>1}
    def loads(node):
        return {n.id for n in ast.walk(node) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Load)} & names
    graph={node.name:loads(node) for node in definitions}
    roots=set(duplicates)
    for statement in tree.body:
        if not isinstance(statement,(ast.FunctionDef,ast.AsyncFunctionDef)):
            roots.update(loads(statement))
        if isinstance(statement,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='__all__' for t in statement.targets):
            roots.update(n.value for n in ast.walk(statement.value) if isinstance(n,ast.Constant) and isinstance(n.value,str) and n.value in names)
    reasons={name:'duplicate definition' for name in duplicates}
    for node in definitions:
        signature=[*node.args.defaults,*node.args.kw_defaults,node.returns,
                   *(a.annotation for a in [*node.args.posonlyargs,*node.args.args,*node.args.kwonlyargs]),
                   node.args.vararg.annotation if node.args.vararg else None,
                   node.args.kwarg.annotation if node.args.kwarg else None]
        if node.decorator_list:
            roots.add(node.name);reasons[node.name]='decorated function'
        elif any(value is not None and not isinstance(value,ast.Constant) for value in signature):
            roots.add(node.name);reasons[node.name]='definition-time expression'
        elif node.name.startswith('__') or not closed_world and not node.name.startswith('_'):
            roots.add(node.name);reasons[node.name]='public or special entry point'
    dynamic_names={'exec','eval','globals','locals','vars','getattr','setattr','__import__','compile'}
    dynamic=sorted({n.func.id for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in dynamic_names})
    if any(isinstance(n,ast.ImportFrom) and any(a.name=='*' for a in n.names) for n in ast.walk(tree)):
        dynamic.append('import *')
    warnings=[]
    if dynamic:
        roots.update(names)
        warnings.append('No functions removed: dynamic lookup or execution prevents a reliable closed call graph ('+', '.join(dynamic)+').')
    reachable=set(roots)
    pending=list(roots)
    while pending:
        for name in graph.get(pending.pop(),set())-reachable:
            reachable.add(name);pending.append(name)
    removed=[{'name':node.name,'line':node.lineno,'end_line':node.end_lineno} for node in definitions if node.name not in reachable]
    lines=source.splitlines(keepends=True)
    for item in reversed(removed):
        del lines[item['line']-1:item['end_line']]
    output=''.join(lines)
    compile(output,'<kestrel-stripped-check>','exec',dont_inherit=True)
    return {'source':output,'removed':removed,'preserved':sorted(reachable),
            'preservation_reasons':reasons,'warnings':warnings,'closed_world':closed_world,
            'executed':False,'scope':'module-level functions only; methods and nested definitions are preserved'}
