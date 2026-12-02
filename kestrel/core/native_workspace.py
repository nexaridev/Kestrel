"""Persistent, reversible analysis overlays and bounded static SSA navigation."""
from copy import deepcopy
import re

from .language_backends import rename_identifiers, TOKEN
from .native_refs import NativeGraph


class NativeWorkspace:
    def __init__(self, report, state=None):
        self.report = report
        self.state = deepcopy(state or {})
        if not isinstance(self.state, dict):
            raise ValueError('Invalid native analysis state')
        for key in ('aliases', 'globals', 'types', 'comments', 'structs'):
            self.state.setdefault(key, {})
            if not isinstance(self.state[key], dict):
                raise ValueError('Invalid native analysis records')
        self.state.setdefault('undo', [])
        self.state.setdefault('redo', [])
        if any(not isinstance(self.state[key], list) or len(self.state[key]) > 20 for key in ('undo', 'redo')):
            raise ValueError('Invalid analysis undo history')

    def function(self, address):
        function = next((f for f in self.report.get('functions', []) if f['address'] == address), None)
        if function is None:
            raise ValueError('Function not present in the recovered report')
        return function

    def snapshot(self):
        return {key: deepcopy(self.state[key]) for key in ('aliases', 'globals', 'types', 'comments', 'structs')}

    def edit(self, action, address='', **values):
        previous = self.snapshot()
        try:
            if action == 'rename':
                old, new = values['old'], values['new']
                rename_identifiers('', {old: new})
                names = self.state['globals'] if values.get('scope') == 'global' else self.state['aliases'].setdefault(address, {})
                if values.get('scope') != 'global':
                    self.function(address)
                original = next((key for key, value in names.items() if value == old), old)
                if new in names.values() and names.get(original) != new:
                    raise ValueError('That analysis name is already assigned')
                names[original] = new
            elif action == 'type':
                self.function(address)
                symbol, typename = values['symbol'], values['type']
                rename_identifiers('', {symbol: symbol})
                if not re.fullmatch(r'[A-Za-z_][\w :*\[\]0-9]{0,119}', typename):
                    raise ValueError('Enter a C type such as uint32_t, char * or struct Context *')
                symbol = next((old for old, new in self.names(address).items() if new == symbol), symbol)
                self.state['types'].setdefault(address, {})[symbol] = typename
            elif action == 'comment':
                self.function(address)
                line, text = int(values['line']), values['text']
                if not 1 <= line <= 100000 or not isinstance(text, str) or len(text) > 4000:
                    raise ValueError('Invalid line comment')
                self.state['comments'].setdefault(address, {})[str(line)] = text
            elif action == 'field':
                self.function(address)
                for value in (values['base'], values['struct'], values['field']):
                    rename_identifiers('', {value: value})
                offset = int(str(values['offset']), 0)
                if not 0 <= offset <= 1 << 24:
                    raise ValueError('Struct offset exceeds the analysis limit')
                base = self.state['structs'].setdefault(address, {}).setdefault(values['base'], {'name': values['struct'], 'fields': {}})
                base['fields'][str(offset)] = {'name': values['field'], 'type': values.get('type', 'unresolved')}
            else:
                raise ValueError('Unknown analysis edit')
        except Exception:
            self.state.update(previous)
            raise
        self.state['undo'] = [*self.state['undo'][-19:], previous]
        self.state['redo'] = []

    def undo(self):
        if self.state['undo']:
            self.state['redo'].append(self.snapshot())
            self.state.update(self.state['undo'].pop())

    def redo(self):
        if self.state['redo']:
            self.state['undo'].append(self.snapshot())
            self.state.update(self.state['redo'].pop())

    def names(self, address):
        return {**self.state['globals'], **self.state['aliases'].get(address, {})}

    def render(self, address):
        function = self.function(address)
        names = self.names(address)
        text = rename_identifiers(function.get('source', ''), names)
        def replace_code(pattern, replacement, source):
            protected = [(m.start(), m.end()) for m in TOKEN.finditer(source) if m[0].startswith(('"', "'", '//', '/*'))]
            return pattern.sub(lambda m: m[0] if any(a <= m.start() < b for a,b in protected) else replacement(m), source)
        # User type/field projections annotate the C view; they do not alter
        # Ghidra's database or establish a proven memory layout.
        for symbol, typename in self.state['types'].get(address, {}).items():
            symbol = names.get(symbol, symbol)
            pattern = re.compile(r'(?m)^(\s*)(?!(?:return|if|else|while|switch|case)\b)(?:unsigned\s+|signed\s+|struct\s+)?[A-Za-z_]\w*(?:\s*\*\s*)?\s+' + re.escape(symbol) + r'\b(?=\s*[;=])')
            text = replace_code(pattern, lambda m: m[1] + typename + ' ' + symbol, text)
            header, separator, body = text.partition('{')
            parameter = re.compile(r'([,(]\s*)(?:unsigned\s+|signed\s+|struct\s+)?[A-Za-z_]\w*(?:\s*\*)?\s+' + re.escape(symbol) + r'\b')
            header = parameter.sub(lambda m: m[1] + typename + ' ' + symbol, header)
            text = header + separator + body
        for base, structure in self.state['structs'].get(address, {}).items():
            base = names.get(base, base)
            for offset, field in structure['fields'].items():
                value = int(offset)
                literal = r'(?:' + str(value) + '|' + hex(value) + r')\b'
                pattern = re.compile(r'\*\s*\(\s*[A-Za-z_][\w\s]*\*\s*\)\s*\(\s*' + re.escape(base) + r'\s*\+\s*' + literal + r'\s*\)')
                text = replace_code(pattern, lambda m: base + '->' + field['name'], text)
        return text

    def xrefs(self, symbol):
        records = []
        for function in self.report.get('functions', []):
            text = self.render(function['address'])
            for token in TOKEN.finditer(text):
                if token[0] != symbol:
                    continue
                tail = text[token.end():token.end() + 20]
                kind = 'write (text heuristic)' if re.match(r'\s*(?:=(?!=)|\+=|-=|\+\+|--|\*=)', tail) else 'read/reference (text heuristic)'
                records.append({'function': function['address'], 'name': function['name'],
                    'line': text.count('\n', 0, token.start()) + 1, 'kind': kind, 'confidence': 'guessed'})
                if len(records) >= 2000:
                    return records
        return records

    def calls(self, address):
        function = self.function(address)
        callers = [{'name': f['name'], 'address': f['address']} for f in self.report.get('functions', [])
                   if any(c['address'] == address for c in f.get('calls', []))]
        return {'callers': callers, 'callees': function.get('calls', []),
                'limits': 'Recovered direct/static calls; indirect calls and unexported functions may be absent'}

    def disconnected(self, address):
        function = self.function(address)
        blocks = {b['address']: b for b in function.get('blocks', [])}
        if address not in blocks:
            return set()
        queue, reached = [address], set()
        while queue:
            node = queue.pop()
            if node in reached or node not in blocks:
                continue
            reached.add(node)
            queue.extend(e['target'] for e in blocks[node].get('edges', []))
        return set(blocks) - reached

    def trace(self, address, symbol):
        function = self.function(address)
        names = self.names(address)
        original = next((old for old, new in names.items() if new == symbol), symbol)
        operations = function.get('data_flow', [])
        definitions = {op['output']['id']: op for op in operations if op.get('output')}
        seeds = {value['id'] for op in operations for value in [*op.get('inputs', []), *([op['output']] if op.get('output') else [])]
                 if value.get('name') == original}
        queue, visited, result = list(seeds), set(), []
        while queue and len(result) < 200:
            node = queue.pop()
            if node in visited:
                continue
            visited.add(node)
            operation = definitions.get(node)
            if operation:
                result.append(operation)
                queue.extend(v['id'] for v in operation.get('inputs', []) if not v.get('constant'))
        return {'symbol': symbol, 'operations': result,
            'limits': 'Backward trace across recovered static SSA definitions, including all recovered versions of the selected symbol. No runtime values or whole-program alias proof.',
            'status': 'guessed' if result else 'unresolved: no recovered SSA definition for this symbol'}

    def call_graph(self, address, depth=2):
        if not 0 <= depth <= 5:
            raise ValueError('Call graph depth must be 0–5')
        known = {f['address']: f for f in self.report.get('functions', [])}
        self.function(address)
        visited, queue, edges = {}, [(address, 0)], []
        while queue and len(visited) < 300:
            node, level = queue.pop(0)
            if node in visited:
                continue
            record = known.get(node, {'name': node, 'calls': []})
            visited[node] = record
            if level < depth:
                for callee in record.get('calls', [])[:100]:
                    edges.append((node, callee['address']))
                    queue.append((callee['address'], level + 1))
        ids = {node: index for index, node in enumerate(visited)}
        return NativeGraph({'scope': 'Recovered call reachability',
            'blocks': [{'id': ids[node], 'label': self.state['globals'].get(record['name'], record['name']) + ' @ ' + node,
                        'instructions': [], 'explanation': ['Recovered function' if node in known else 'Target outside the exported function set; body unresolved']} for node, record in visited.items()],
            'edges': [{'source': ids[a], 'target': ids[b], 'kind': 'call', 'explanation': 'Recovered static call; execution and indirect targets are not established'} for a, b in edges if a in ids and b in ids]})
