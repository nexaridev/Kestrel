"""Interactive, project-backed navigation around native pseudocode."""
import json
from pathlib import Path
import re

from PySide6.QtCore import QObject, QEvent, Qt
from PySide6.QtGui import QTextCursor, QShortcut, QKeySequence
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QTabWidget, QPlainTextEdit, QListWidget,
    QListWidgetItem, QCheckBox, QInputDialog, QMessageBox, QMenu, QDialog)

from ..core.native_workspace import NativeWorkspace
from .code_view import CodeView


class PseudocodeTools(QObject):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.workspace = None
        self.address = None
        self.history, self.history_index, self.replaying = [], -1, False
        self.pending_line = None
        self._syncing = False
        self.back_shortcut = QShortcut(QKeySequence('Alt+Left'), window)
        self.forward_shortcut = QShortcut(QKeySequence('Alt+Right'), window)
        self.back_shortcut.activated.connect(lambda: self.navigate_history(-1) if self.address else None)
        self.forward_shortcut.activated.connect(lambda: self.navigate_history(1) if self.address else None)
        self.panel = QWidget(); layout = QVBoxLayout(self.panel); layout.setContentsMargins(5, 0, 0, 0)
        self.edit_toggle = QCheckBox('Edit C integer constants')
        self.edit_toggle.setToolTip('Enable integer edits, then Apply C edit. Arbitrary C reconstruction cannot be compiled in place.')
        self.edit_toggle.toggled.connect(self._toggle_edit)
        layout.addWidget(self.edit_toggle)
        self.noise_toggle = QCheckBox('Dim blocks unconnected by recovered CFG')
        self.noise_toggle.setToolTip('A reachability hint only: missing indirect or exception edges can make reachable code look disconnected.')
        self.noise_toggle.toggled.connect(self.source_ready)
        layout.addWidget(self.noise_toggle)
        self.demangle_toggle = QCheckBox('Show recovered signatures in call list')
        self.demangle_toggle.setChecked(True); self.demangle_toggle.toggled.connect(self._refresh_notes)
        layout.addWidget(self.demangle_toggle)
        self.tabs = QTabWidget(); layout.addWidget(self.tabs)
        self.instructions = CodeView(); self.instructions.setReadOnly(True)
        self.instructions.highlighter.set_language('c')
        self.instructions.cursorPositionChanged.connect(self.assembly_cursor_changed)
        self.calls_list = QListWidget(); self.xref_list = QListWidget()
        self.trace_text = QListWidget()
        self.trace_text.itemClicked.connect(self._activate_item)
        self.trace_text.itemActivated.connect(self._activate_item)
        self.notes = QPlainTextEdit(); self.notes.setReadOnly(True)
        for widget, title in ((self.instructions, 'ASM'), (self.calls_list, 'Calls'),
                              (self.xref_list, 'Refs'), (self.trace_text, 'Trace'), (self.notes, 'Notes')):
            self.tabs.addTab(widget, title)
        from .flow_view import FlowView
        from PySide6.QtWidgets import QPushButton
        self.mini_flow = FlowView()
        for widget in self.mini_flow.findChildren(QPushButton):
            widget.hide()
        for widget in (self.mini_flow.selector, self.mini_flow.presentation, self.mini_flow.note, self.mini_flow.color_legend, self.mini_flow.details):
            widget.hide()
        self.mini_flow.block_picked.connect(self._block_picked)
        self.tabs.addTab(self.mini_flow, 'CFG')
        self.calls_list.itemActivated.connect(self._activate_item)
        self.calls_list.itemClicked.connect(self._activate_item)
        self.xref_list.itemActivated.connect(self._activate_item)
        self.xref_list.itemClicked.connect(self._activate_item)
        self.panel.setMinimumWidth(250)
        self.panel.hide()
        window.view.cursorPositionChanged.connect(self.cursor_changed)
        window.view.symbol_clicked.connect(self.jump_symbol)
        window.view.rename_requested.connect(self.rename)
        window.view.installEventFilter(self)
        window.view.setContextMenuPolicy(Qt.CustomContextMenu)
        window.view.customContextMenuRequested.connect(self.context_menu)
        window.view.constant_resolver = self.resolve_constant

    def set_entry(self, entry):
        active = bool(entry and entry.container == 'native-code' and self.window.mode.currentText() == 'C pseudocode')
        self.panel.setVisible(active)
        if not active:
            self.window.view.line_comments = {}
            self.window.view.dim_lines = set()
            self.address = None
            return
        report = next((r for r in self.window.language_reports if r['backend'] == 'Ghidra'), None)
        if report is None:
            return
        self.workspace = NativeWorkspace(report, self.window.native_workspace_state)
        for key, names in self.window.identifier_aliases.items():
            self.workspace.state['aliases'].setdefault(key, {}).update(names)
        address = entry.provenance['function']
        changed = self.address != address
        if self.address != address and not self.replaying:
            self.history = self.history[:self.history_index+1]
            self.history.append((address, 1)); self.history_index = len(self.history)-1
        self.address = address
        if changed:
            from ..core.language_backends import report_entries
            cfg = next((e for e in report_entries({'functions':[self.workspace.function(address)], **{k:v for k,v in report.items() if k != 'functions'}}) if e.container == 'native-cfg'), None)
            if cfg:
                self.mini_flow.set_entry(cfg); self.mini_flow.fit()
        self._refresh_notes()

    def _toggle_edit(self, checked):
        if self.address:
            self.window.view.setReadOnly(not checked)

    def current_symbol(self):
        word = self.window.view.identifier()
        return word if re.fullmatch(r'[A-Za-z_]\w*', word or '') else ''

    def _commit(self):
        self.window.native_workspace_state = self.workspace.state
        self.window.identifier_aliases = self.workspace.state['aliases']
        address = self.address
        self.window._add_language_report(self.workspace.report)
        entry = next(e for e in self.window.entries if e.container == 'native-code' and e.provenance['function'] == address)
        self.window.show_module(entry)

    def rename(self, word='', global_scope=False):
        if not self.address:
            return
        word = word or self.current_symbol()
        if not word:
            word, ok = QInputDialog.getText(self.window, 'Rename identifier', 'Current identifier')
            if not ok:
                return
        new, ok = QInputDialog.getText(self.window, 'Rename globally' if global_scope else 'Rename in function', 'New analysis name', text=word)
        if ok:
            self._edit('rename', old=word, new=new, scope='global' if global_scope else 'local')

    def _edit(self, action, **values):
        try:
            entry = self.window.current
            key = self.window._entry_key(entry)
            draft = self.window.native_edits.get(key)
            if draft and action != 'rename':
                raise ValueError('Apply or undo pending C literal edits before changing type, layout or comments')
            self.workspace.edit(action, self.address, **values)
            if action == 'rename':
                from ..core.language_backends import rename_identifiers
                for identity, text in list(self.window.native_edits.items()):
                    if identity == key or values.get('scope') == 'global' and identity[0] == 'native-code':
                        self.window.native_edits[identity] = rename_identifiers(text, {values['old']: values['new']})
            self._commit()
        except (ValueError, KeyError) as exc:
            QMessageBox.warning(self.window, 'Analysis edit failed', str(exc))

    def retype(self):
        symbol = self.current_symbol()
        if not symbol:
            return
        value, ok = QInputDialog.getText(self.window, 'User type projection', 'C type for ' + symbol + '\nAnalysis annotation; does not re-run Ghidra or change machine code.', text='uint32_t')
        if ok:
            self._edit('type', symbol=symbol, type=value)

    def comment(self):
        line = self.window.view.textCursor().blockNumber()+1
        old = self.workspace.state['comments'].get(self.address, {}).get(str(line), '')
        text, ok = QInputDialog.getMultiLineText(self.window, 'Comment on line ' + str(line), 'Project note', text=old)
        if ok:
            self._edit('comment', line=line, text=text)

    def field(self):
        sample = {'base': self.current_symbol() or 'ctx', 'struct': 'Context', 'offset': '0x18', 'field': 'flags', 'type': 'uint32_t'}
        text, ok = QInputDialog.getMultiLineText(self.window, 'User struct field projection',
            'Named layout assumption; only matching pointer-offset expressions are projected.\nThis is not a proven recovered struct.', text=json.dumps(sample, indent=2))
        if ok:
            try:
                values = json.loads(text)
                self._edit('field', **values)
            except (ValueError, TypeError) as exc:
                QMessageBox.warning(self.window, 'Invalid field definition', str(exc))

    def undo(self):
        self.workspace.undo(); self._commit()

    def redo(self):
        self.workspace.redo(); self._commit()

    def xrefs(self, symbol=''):
        if not self.address:
            return
        symbol = symbol or self.current_symbol()
        self.xref_list.clear()
        for record in self.workspace.xrefs(symbol):
            item = QListWidgetItem(f"{record['name']}:{record['line']} · {record['kind']}")
            item.setData(Qt.UserRole, (record['function'], record['line'])); self.xref_list.addItem(item)
        self.tabs.setCurrentWidget(self.xref_list)

    def trace(self):
        if self.address:
            trace = self.workspace.trace(self.address, self.current_symbol())
            self.trace_text.clear()
            self.trace_text.addItem(trace['status'])
            function = self.workspace.function(self.address)
            for operation in trace['operations']:
                output = operation.get('output', {}).get('name', '(effect)')
                inputs = ', '.join(v.get('value', v['name']) for v in operation.get('inputs', []))
                item = QListWidgetItem(operation['address'] + ' · ' + output + ' ← ' + operation['operation'] + '(' + inputs + ')')
                mapping = next((m for m in function.get('line_map', []) if operation['address'] in m['addresses']), None)
                if mapping:
                    item.setData(Qt.UserRole, (self.address, mapping['line']))
                item.setToolTip(json.dumps(operation, ensure_ascii=False, indent=2) + '\n\n' + trace['limits'])
                self.trace_text.addItem(item)
            self.tabs.setCurrentWidget(self.trace_text)

    def jump_symbol(self, symbol):
        if not self.address:
            return
        for function in self.workspace.report['functions']:
            names = self.workspace.names(function['address'])
            if symbol in (function['name'], names.get(function['name'])):
                self.jump(function['address'], 1); return
        self.xrefs(symbol)

    def _activate_item(self, item):
        target = item.data(Qt.UserRole)
        if target:
            self.jump(*target)

    def jump(self, address, line=1):
        entry = next((e for e in self.window.entries if e.container == 'native-code' and e.provenance['function'] == address), None)
        if not entry:
            self.window.status.setText('Target body is outside the exported function set. Analyze more functions or select its address with the CLI.')
            return
        self.pending_line = line
        self.window.show_module(entry)

    def navigate_history(self, delta):
        index = self.history_index + delta
        if 0 <= index < len(self.history):
            self.history_index = index
            address, line = self.history[index]
            self.replaying = True
            try:
                self.jump(address, line)
            finally:
                self.replaying = False

    def source_ready(self):
        if not self.address or not self.workspace:
            return
        comments = self.workspace.state['comments'].get(self.address, {})
        self.window.view.line_comments = {int(line): text for line, text in comments.items()}
        self.window.view.gutter.update()
        function = self.workspace.function(self.address)
        disconnected = self.workspace.disconnected(self.address) if self.noise_toggle.isChecked() else set()
        unreachable_addresses = {line.split()[0] for b in function.get('blocks', []) if b['address'] in disconnected for line in b['instructions']}
        self.window.view.dim_lines = {m['line'] for m in function.get('line_map', []) if m['addresses'] and set(m['addresses']) <= unreachable_addresses}
        self.window.view.highlight_symbols()
        if self.pending_line is not None:
            line = self.pending_line; self.pending_line = None
            self.window.view.unfold_all()
            cursor = QTextCursor(self.window.view.document().findBlockByNumber(max(0, line-1)))
            self.window.view.setTextCursor(cursor); self.window.view.centerCursor()
        self.cursor_changed()

    def _block_picked(self, number):
        function = self.workspace.function(self.address) if self.workspace and self.address else None
        if not function or not 0 <= number < len(function.get('blocks', [])):
            return
        addresses = {line.split()[0] for line in function['blocks'][number]['instructions']}
        mapping = next((m for m in function.get('line_map', []) if addresses.intersection(m['addresses'])), None)
        if mapping:
            self.pending_line = mapping['line']; self.source_ready()

    def cursor_changed(self):
        if not self.address or not self.workspace or self._syncing:
            return
        line = self.window.view.textCursor().blockNumber()+1
        if self.history and 0 <= self.history_index < len(self.history):
            self.history[self.history_index] = (self.address, line)
        function = self.workspace.function(self.address)
        mapping = next((m for m in function.get('line_map', []) if m['line'] == line), None)
        addresses = set(mapping.get('addresses', [])) if mapping else set()
        lines = []
        if addresses:
            lines.append('Ghidra token addresses for line ' + str(line) + '; loaded instruction bytes, not a source-equivalence proof.\n')
        else:
            lines.append('No exact token mapping on this line. Function-level instructions follow.\n')
        for block in function.get('blocks', []):
            encoded = block.get('encoded', [])
            if encoded:
                for record in encoded:
                    if not addresses or record['address'] in addresses:
                        lines.append(record['address'] + '  ' + record['instruction'] + '\n    ' + record['loaded_bytes'])
                        original = self.raw_bytes(record['address'], len(record['loaded_bytes'])//2)
                        if original:
                            offset, data = original
                            lines.append('    file ' + hex(offset) + ': ' + data.hex(' '))
            elif not addresses:
                lines.extend(block['instructions'])
        if len(lines) == 1:
            lines.append('Token address has no exported instruction; unresolved.')
        self._syncing = True
        try:
            self.instructions.setPlainText('\n'.join(lines)[:80000])
        finally:
            self._syncing = False
        self._refresh_notes()

    def assembly_cursor_changed(self):
        if self._syncing or not self.address or not self.workspace:
            return
        text = self.instructions.textCursor().block().text()
        address = text.split()[0] if text.split() else ''
        mapping = next((m for m in self.workspace.function(self.address).get('line_map', []) if address in m['addresses']), None)
        if mapping:
            self._syncing = True
            try:
                self.window.view.unfold_all()
                cursor = QTextCursor(self.window.view.document().findBlockByNumber(mapping['line']-1))
                self.window.view.setTextCursor(cursor); self.window.view.centerCursor()
            finally:
                self._syncing = False

    def _refresh_notes(self):
        if not self.address:
            return
        info = self.workspace.calls(self.address)
        self.calls_list.clear()
        for kind in ('callers', 'callees'):
            for record in info[kind]:
                known = next((f for f in self.workspace.report['functions'] if f['address'] == record['address']), {})
                name = known.get('signature', record['name']) if self.demangle_toggle.isChecked() else next((s for s in known.get('symbols', []) if s.startswith(('_Z', '?', '_R'))), record['name'])
                name = self.workspace.state['globals'].get(record['name'], name)
                item = QListWidgetItem(kind[:-1] + ': ' + name + ' @ ' + record['address'])
                item.setData(Qt.UserRole, (record['address'], 1)); self.calls_list.addItem(item)
        comments = self.workspace.state['comments'].get(self.address, {})
        types = self.workspace.state['types'].get(self.address, {})
        structures = self.workspace.state['structs'].get(self.address, {})
        self.notes.setPlainText('User analysis annotations; layouts and type projections are assumptions.\n\n' +
            '\n'.join('Line ' + line + ': ' + text for line, text in comments.items()) +
            '\n\nTypes: ' + json.dumps(types, ensure_ascii=False, indent=2) + '\n\nStructs: ' + json.dumps(structures, ensure_ascii=False, indent=2) +
            '\n\nRecovered symbols (original mangled name may be unavailable):\n' + '\n'.join(self.workspace.function(self.address).get('symbols', [])))

    def call_graph(self):
        from .flow_view import FlowView
        from ..core.models import ModuleEntry, Kind
        dialog = QDialog(self.window); dialog.setWindowTitle('Recovered call reachability'); dialog.resize(1000, 700)
        layout = QVBoxLayout(dialog); flow = FlowView()
        graph = self.workspace.call_graph(self.address)
        flow.set_entry(ModuleEntry('Call graph', Kind.NATIVE, 'native-analysis', content_type='native-graph', code=graph))
        def jump_node(number):
            block = next((b for b in graph.graph['blocks'] if b['id'] == number), None)
            target = block['label'].rsplit(' @ ', 1)[-1] if block else ''
            if any(f['address'] == target for f in self.workspace.report['functions']):
                dialog.accept(); self.jump(target)
        flow.block_picked.connect(jump_node)
        layout.addWidget(flow); dialog.exec()

    def context_menu(self, point):
        menu = self.window.view.createStandardContextMenu()
        if self.address:
            menu.addSeparator()
            for title, callback in [('Rename identifier · Shift+R', self.rename), ('Rename across recovered functions', lambda: self.rename(global_scope=True)),
                ('Type projection · Y', self.retype), ('Comment on line · ;', self.comment), ('Define struct offset', self.field),
                ('Jump to definition · Ctrl+click', lambda: self.jump_symbol(self.current_symbol())), ('Cross-references · X', self.xrefs),
                ('Trace recovered definitions · D', self.trace), ('Call reachability graph', self.call_graph),
                ('Fold / unfold block', self.window.view.toggle_fold), ('Unfold all', self.window.view.unfold_all),
                ('Undo analysis annotation', self.undo), ('Redo analysis annotation', self.redo)]:
                menu.addAction(title, callback)
        menu.exec(self.window.view.mapToGlobal(point))

    def eventFilter(self, watched, event):
        if self.address and event.type() == QEvent.KeyPress:
            if event.modifiers() & Qt.AltModifier and event.key() in (Qt.Key_Left, Qt.Key_Right):
                self.navigate_history(-1 if event.key() == Qt.Key_Left else 1); return True
            if event.modifiers() == Qt.ShiftModifier and event.key() == Qt.Key_R:
                self.rename(); return True
            if self.window.view.isReadOnly():
                actions = {Qt.Key_Y: self.retype, Qt.Key_Semicolon: self.comment, Qt.Key_X: self.xrefs, Qt.Key_D: self.trace}
                if event.key() in actions and event.modifiers() == Qt.NoModifier:
                    actions[event.key()](); return True
        return super().eventFilter(watched, event)

    def resolve_constant(self, value):
        if not self.address or not self.window.loaded_result:
            return ''
        try:
            import pefile
            path = Path(self.window.loaded_result.path)
            identity = (str(path), path.stat().st_mtime_ns, self.workspace.report.get('sha256'))
            if getattr(self, '_image_identity', None) != identity:
                self._image_identity = identity
                self._pe = None
                self._image = path.read_bytes()
                self._pe = pefile.PE(data=self._image, fast_load=True)
            rva = value - self._pe.OPTIONAL_HEADER.ImageBase
            if not any(s.VirtualAddress <= rva < s.VirtualAddress + s.SizeOfRawData for s in self._pe.sections):
                return ''
            offset = self._pe.get_offset_from_rva(rva)
            raw = self._image[offset:offset+200].split(b'\0', 1)[0]
            text = raw.decode('utf-8')
            return 'File offset ' + hex(offset) + ': ' + repr(text) if len(text) >= 4 and text.isprintable() else ''
        except (OSError, ValueError, UnicodeError, pefile.PEFormatError):
            return ''

    def raw_bytes(self, address, length):
        try:
            # Initializes/refreshes the same bounded PE read used by tooltips.
            self.resolve_constant(0)
            if getattr(self, '_pe', None) is None:
                return None
            rva = int(address,16) - self._pe.OPTIONAL_HEADER.ImageBase
            if not any(s.VirtualAddress <= rva and rva + length <= s.VirtualAddress + s.SizeOfRawData for s in self._pe.sections):
                return None
            offset = self._pe.get_offset_from_rva(rva)
            return offset, self._image[offset:offset+length]
        except (ValueError, AttributeError):
            return None
