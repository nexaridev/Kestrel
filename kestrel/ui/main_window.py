from __future__ import annotations

import importlib.util
import os
import re
import sys
from dataclasses import replace
from pathlib import Path

from PySide6.QtCore import QEvent, QProcess, QSize, Qt, QThreadPool, QObject, Slot
from PySide6.QtGui import QAction, QIcon, QKeySequence, QShortcut, QTextCursor, QTextDocument, QImage, QPixmap
from PySide6.QtWidgets import (QComboBox, QFileDialog, QHBoxLayout, QLabel,
                               QLineEdit, QMainWindow, QMessageBox, QPushButton,
                               QApplication, QSpinBox, QMenuBar, QScrollArea, QTabWidget, QSizeGrip, QSplitter, QStackedWidget, QTabBar, QToolBar, QToolButton, QVBoxLayout, QWidget)

from ..core import pyc
from .. import __version__
from ..core.analysis import AnalysisWorker, RenderTask
from ..core.build import (
    pyinstaller_arguments,
    reserve_build_directory,
    resolve_python_modules,
    validate_sources,
    prepare_quick_build,
)
from ..core.decompiler import RecoveryDecompiler, output_is_incomplete
from ..core.models import Kind, ModuleEntry, Status
from .code_view import CodeView
from .meta_panel import MetaPanel
from .module_tree import ModuleTree
from .welcome import Welcome
from .flow_view import FlowView

MODES = ["Approx. Python", "JavaScript / TS", "C pseudocode", "Java source", "Bytecode", 'Lua source', 'Lua bytecode', 'Text / Code', 'File detection', 'Blob evidence', "Flow graph", "Hex / Bytes", "Strings / Imports", "Image preview", 'Audio preview', "C# source", "CIL instructions", "Metadata"]
MODE_KEYS = {
    "JavaScript / TS": "javascript",
    "C pseudocode": "pseudocode", "Java source": "java",
    'File detection':'detection', 'Blob evidence':'blob',
    'Text / Code': 'text', 'Audio preview': 'audio',
    'Lua source':'lua', 'Lua bytecode':'lua-bytecode',
    "Metadata": "metadata",
    "Image preview": "image", "C# source": "csharp", "CIL instructions": "cil",
    "Hex / Bytes": "hex",
    "Flow graph": "graph",
    "Approx. Python": "approx",
    "Bytecode": "bytecode",
    "Strings / Imports": "strings",
}
KIND_LABELS = {
    Kind.ENTRYPOINT: "Application script",
    Kind.USER_MODULE: "Project module",
    Kind.THIRD_PARTY: "Third-party package",
    Kind.STDLIB: "Python standard library",
    Kind.NATIVE: "Native extension",
    Kind.RESOURCE: "Resource",
}
COPYRIGHT = f"Copyright (c) 2026 Nexaridev - Kestrel v{__version__}"


def available_modes(entry):
    modes = {'Hex / Bytes', 'Strings / Imports'}
    if entry.content_type == 'text' and Path(entry.name).suffix.lower() in ('.js','.mjs','.cjs','.jsx','.ts','.tsx'):
        modes.add('JavaScript / TS')
    if entry.container == 'asar':
        modes.add('Text / Code')
    if entry.payload:
        modes.add('Blob evidence')
    if entry.container == 'native-code':
        modes.add('C pseudocode')
    elif entry.container == 'jvm-code':
        modes.add('Java source')
    elif entry.content_type == 'native-cfg':
        modes = {'Flow graph'}
    elif entry.container == 'lua':
        if entry.content_type == 'lua-source' or entry.code is not None and entry.code.main:
            modes.add('Lua source')
        if entry.code is not None:
            modes.update({'Lua bytecode', 'Flow graph'})
    elif entry.content_type == 'native-graph':
        modes = {'Flow graph'}
    elif entry.content_type == 'detection':
        modes.update({'File detection','Text / Code'})
    elif entry.container == 'dotnet-code':
        modes.update({'C# source', 'CIL instructions'})
    elif entry.content_type in ('image', 'svg'):
        modes.add('Image preview')
    elif entry.content_type == 'audio':
        modes.add('Audio preview')
    elif entry.content_type == 'text':
        modes.add('Text / Code')
    elif entry.content_type == 'metadata':
        modes.add('Metadata')
    elif entry.container != "asar" and entry.kind not in (Kind.NATIVE, Kind.RESOURCE):
        if entry.source is not None or entry.code is not None:
            modes.add('Approx. Python')
        if entry.code is not None:
            modes.update({'Bytecode', 'Flow graph'})
    return [mode for mode in MODES if mode in modes]


BANNER = (
    "Recovered code is best-effort. Names and control flow may be inaccurate; "
    "compare with Bytecode before relying on it."
)


class RenderReceiver(QObject):
    """GUI-owned slots are disconnected automatically when a window closes."""
    def __init__(self, window, generation, entry):
        super().__init__(window)
        self.generation, self.entry = generation, entry

    @Slot(object, str, str, list)
    def ok(self, rendered, mode, text, warnings):
        self.parent()._receive_render(self.generation, self.entry, rendered, mode, text, warnings)
        self.deleteLater()

    @Slot(object, str, str)
    def error(self, rendered, mode, message):
        self.parent()._receive_render_error(self.generation, self.entry, rendered, mode, message)
        self.deleteLater()


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowFlag(Qt.FramelessWindowHint, True)
        self.setAcceptDrops(True)
        QApplication.instance().installEventFilter(self)
        self.setWindowTitle("Kestrel - Recovery Workbench")
        self.resize(1480, 900)
        self.setMinimumSize(1080, 640)
        self.icon_path = Path(__file__).parent / "assets" / "kestrel.ico"
        if not self.icon_path.is_file():
            self.icon_path = self.icon_path.with_suffix(".svg")
        if self.icon_path.is_file():
            self.setWindowIcon(QIcon(str(self.icon_path)))
        self.decompiler = RecoveryDecompiler('native')
        self._recovery_engine = 'native'
        self._engine_states = {}
        self._render_generation = 0
        self.pool = QThreadPool.globalInstance()
        self.loaded_result = None
        self.entries: list[ModuleEntry] = []
        self.current: ModuleEntry | None = None
        self.cache: dict[tuple[str, str, str], tuple[str, list[str]]] = {}
        self.worker: AnalysisWorker | None = None
        self.build_process: QProcess | None = None
        self.active_build_source: Path | None = None
        self.active_build_inputs: list[Path] = []
        self.active_build_directory: Path | None = None
        self.active_build_name = ""
        self.active_export_target = None
        self.build_output = ""
        self.source_buffers: dict[tuple[str, str], str] = {}
        self.saved_sources: dict[tuple[str, str], Path] = {}
        self.unsaved_sources: set[tuple[str, str]] = set()
        self.editable_entries: set[tuple[str, str]] = set()
        self._loading_editor = False
        self.tab_modes: dict[tuple[str, str], str] = {}
        self.bookmarks = {}
        self.annotations = {}
        self.native_workspace_state = {}
        self.native_edits = {}
        self.language_reports = []
        self.identifier_aliases = {}
        self._pending_project = None

        self._create_actions()
        self._create_interface()
        self._connect_actions()
        self._sync_decompiler_note()
        self._set_global_properties()

    def _create_actions(self) -> None:
        self.open_action = QAction("Open package...", self)
        self.open_action.setShortcut(QKeySequence.Open)
        self.save_action = QAction("Save Python", self)
        self.save_action.setShortcut(QKeySequence.Save)
        self.save_as_action = QAction("Save Python As...", self)
        self.save_as_action.setShortcut(QKeySequence("Ctrl+Shift+S"))
        self.build_action = QAction("Build edited EXE…", self)
        self.values_action = QAction('Change values…', self)
        self.save_lua_action = QAction('Save Lua text…', self)
        self.save_lua_action.triggered.connect(self._save_lua_text)
        self.find_action = QAction("Find...", self)

        self.menus = QMenuBar()
        file_menu = self.menus.addMenu("&File")
        file_menu.addAction(self.open_action)
        file_menu.addAction('Open Node.js / Next.js folder...', self._open_js_folder)
        file_menu.addAction("Save analysis project...", self._save_project)
        file_menu.addAction("Open analysis project...", self._open_project)
        file_menu.addSeparator()
        file_menu.addAction(self.save_action)
        file_menu.addAction(self.save_as_action)
        file_menu.addAction(self.build_action)
        self.patch_native_action = file_menu.addAction('Apply C edit...', self._patch_native)
        self.patch_native_action.setEnabled(False)
        file_menu.addAction(self.save_lua_action)
        file_menu.addAction('Advanced build from saved Python…', self.build_saved_python)
        file_menu.addSeparator()
        export_action = file_menu.addAction("Export selected bytes...")
        file_menu.addAction('Extract project to…', lambda: self._extract_project('source'))
        file_menu.addAction('Extract PYC / PYZ / Lua / LUAC to…', lambda: self._extract_project('bytecode'))
        file_menu.addAction('Strip unused functions…', self._strip_unused_functions)
        export_action.triggered.connect(self.export_selected_bytes)
        image_export = file_menu.addAction("Save image with cleaned metadata...")
        image_export.triggered.connect(self._export_clean_image)
        self.metadata_action = file_menu.addAction('Edit metadata…')
        self.metadata_action.triggered.connect(self._edit_metadata)
        file_menu.addSeparator()
        exit_action = file_menu.addAction("Exit Kestrel")
        exit_action.setShortcut(QKeySequence.Quit)
        exit_action.triggered.connect(self.close)
        window_menu = self.menus.addMenu("&Window")
        window_menu.addAction("Minimize", self.showMinimized)
        window_menu.addAction("Maximize / Restore", self._toggle_maximized)
        edit_menu = self.menus.addMenu("&Edit")
        edit_menu.addAction(self.find_action)
        edit_menu.addAction(self.values_action)
        scratchpad_action = edit_menu.addAction("Byte Scratchpad...")
        scratchpad_action.triggered.connect(self._open_byte_scratchpad)

        navigate_menu = self.menus.addMenu("&Navigate")
        navigate_menu.addAction("Annotate current module...", self._annotate_module)
        navigate_menu.addAction("Find symbol / string references...", self._find_references)
        functions = navigate_menu.addAction("Functions...")
        functions.setShortcut(QKeySequence("Ctrl+P"))
        functions.triggered.connect(self._show_functions)
        bookmark = navigate_menu.addAction("Toggle bookmark")
        bookmark.setShortcut(QKeySequence("F2"))
        bookmark.triggered.connect(self._toggle_bookmark)
        bookmarks = navigate_menu.addAction("Bookmarks...")
        bookmarks.setShortcut(QKeySequence("Ctrl+B"))
        bookmarks.triggered.connect(self._show_bookmarks)
        analyze_menu = self.menus.addMenu("&Analyze")
        analyze_menu.addAction('Recover native / JVM code...', self._recover_language)
        analyze_menu.addAction('Rename pseudocode identifier...', self._rename_identifier)
        analyze_menu.addAction('Base64 decoder…', self._open_base64_decoder)
        sandbox_action = analyze_menu.addAction("Run in Windows Sandbox...")
        sandbox_action.triggered.connect(self._run_sandbox)
        report_action = analyze_menu.addAction("Open sandbox report...")
        report_action.triggered.connect(self._open_sandbox_report)
        help_menu = self.menus.addMenu("&Help")
        help_menu.addAction('Credits and licenses...', self._show_credits)
        about = help_menu.addAction("About Kestrel")
        about.triggered.connect(self._about_kestrel)

        self.topbar = QWidget()
        self.topbar.setObjectName("topbar")
        top = QHBoxLayout(self.topbar)
        top.setContentsMargins(10, 0, 0, 0)
        top.setSpacing(4)
        mark = QToolButton()
        mark.setIcon(QIcon(str(self.icon_path)))
        mark.setIconSize(QSize(22, 22))
        mark.setToolTip("Kestrel home")
        mark.clicked.connect(lambda: self.workspace_stack.setCurrentIndex(0))
        top.addWidget(mark)
        for label, index, tip in [("‹", 0, "Home"), ("›", 1, "Workspace")]:
            navigation = QPushButton(label)
            navigation.setObjectName("windowControl")
            navigation.setFixedSize(30, 30)
            navigation.setToolTip(tip)
            navigation.clicked.connect(lambda checked=False, target=index: self.workspace_stack.setCurrentIndex(target))
            top.addWidget(navigation)
        top.addWidget(self.menus)
        self.window_caption = QLabel("KESTREL  /  Recovery Workbench")
        self.window_caption.setObjectName("windowCaption")
        self.window_caption.setAttribute(Qt.WA_TransparentForMouseEvents)
        top.addStretch(1)
        top.addWidget(self.window_caption)
        top.addStretch(1)
        for label, callback, tooltip in [("—", self.showMinimized, "Minimize"),
                                          ("□", self._toggle_maximized, "Maximize / restore"),
                                          ("×", self.close, "Close")]:
            button = QPushButton(label)
            button.setObjectName("closeWindow" if tooltip == "Close" else "windowControl")
            button.setFixedSize(44, 34)
            button.setToolTip(tooltip)
            button.clicked.connect(callback)
            top.addWidget(button)
        self.topbar.installEventFilter(self)
        self.setMenuWidget(self.topbar)
        self.save_action.setEnabled(False)
        self.save_as_action.setEnabled(False)
        self.build_action.setEnabled(False)

    def _create_interface(self) -> None:
        self.banner = QLabel(BANNER)
        self.banner.setObjectName("warning")
        self.banner.setWordWrap(True)

        self.status = QLabel("Ready to inspect a package or binary.")
        self.status.setObjectName("status")

        self.tree = ModuleTree(self.show_module)
        self.view = CodeView()
        self.view.setObjectName("codeView")
        self.view.textChanged.connect(self._editor_changed)
        self.meta = MetaPanel()

        center = QWidget()
        center_layout = QVBoxLayout(center)
        center_layout.setContentsMargins(12, 10, 12, 8)
        center_layout.setSpacing(8)

        self.module_tabs = QTabBar()
        self.module_tabs.setObjectName("moduleTabs")
        self.module_tabs.setDocumentMode(True)
        self.module_tabs.setTabsClosable(True)
        self.module_tabs.setMovable(True)
        self.module_tabs.setExpanding(False)
        self.module_tabs.setUsesScrollButtons(True)
        self.module_tabs.setElideMode(Qt.ElideMiddle)
        self.module_tabs.currentChanged.connect(self._activate_tab)
        self.module_tabs.tabCloseRequested.connect(self._close_tab)
        center_layout.addWidget(self.module_tabs)

        self.editor_title = QLabel("No module selected")
        self.editor_title.setObjectName("editorTitle")
        self.mode = QComboBox()
        self.mode.addItems(MODES)
        self.mode.currentIndexChanged.connect(self._rerender)
        self.engine_label = QLabel('ENGINE')
        self.engine_label.setObjectName('subtle')
        self.engine_selector = QComboBox()
        self.engine_selector.addItem('Kestrel', 'native')
        self.engine_selector.addItem('pycdc', 'pycdc')
        self.engine_selector.setToolTip('Choose the Python recovery engine. Each engine keeps its own output and edits.')
        self.engine_selector.currentIndexChanged.connect(self._change_engine)
        self.mode_note = QLabel()
        self.mode_note.setObjectName("modeNote")
        self.mode_note.setWordWrap(True)
        self.mode_note.hide()

        self.find_bar = QWidget()
        find_layout = QHBoxLayout(self.find_bar)
        find_layout.setContentsMargins(0, 0, 0, 0)
        self.find_input = QLineEdit()
        self.find_input.setPlaceholderText("Find in current view...")
        self.find_result = QLabel()
        self.find_previous = QPushButton("Previous")
        self.find_next = QPushButton("Next")
        self.find_close = QPushButton("Close")
        find_layout.addWidget(self.find_input, 1)
        find_layout.addWidget(self.find_result)
        find_layout.addWidget(self.find_previous)
        find_layout.addWidget(self.find_next)
        find_layout.addWidget(self.find_close)
        self.find_bar.hide()

        editor_header = QHBoxLayout()
        editor_header.setSpacing(10)
        editor_header.addWidget(self.editor_title, 1)
        editor_header.addWidget(self.engine_label)
        editor_header.addWidget(self.engine_selector)
        mode_label = QLabel("VIEW")
        mode_label.setObjectName("subtle")
        editor_header.addWidget(mode_label)
        self.mode.setMinimumWidth(190)
        editor_header.addWidget(self.mode)
        self.hex_offset = QSpinBox()
        self.hex_offset.setPrefix("Byte offset ")
        self.hex_offset.setMaximum(2_147_483_647)
        self.hex_offset.setSingleStep(16384)
        self.hex_offset.setToolTip("Jump to an offset in the selected payload. Each page shows 16 KiB.")
        self.hex_offset.hide()
        self.hex_offset.valueChanged.connect(lambda: self._rerender() if MODE_KEYS[self.mode.currentText()] == "hex" else None)
        editor_header.addWidget(self.hex_offset)
        center_layout.addLayout(editor_header)
        center_layout.addWidget(self.mode_note)
        center_layout.addWidget(self.find_bar)
        self.editor_stack = QStackedWidget()
        from .pseudocode_tools import PseudocodeTools
        self.pseudo_tools = PseudocodeTools(self)
        self.code_splitter = QSplitter(Qt.Horizontal)
        self.code_splitter.addWidget(self.view); self.code_splitter.addWidget(self.pseudo_tools.panel)
        self.code_splitter.setSizes([650, 340]); self.code_splitter.setStretchFactor(0, 2)
        self.editor_stack.addWidget(self.code_splitter)
        self.flow_view = FlowView()
        self.flow_view.block_picked.connect(lambda offset: self.status.setText(f"Selected static node/address {offset:#x}. See the graph details for evidence." if self.current and self.current.content_type=='native-graph' else f"Selected bytecode block at offset {offset}. Switch to Bytecode for its instructions."))
        self.editor_stack.addWidget(self.flow_view)
        self.image_label = QLabel("Select a supported image resource.")
        self.image_label.setAlignment(Qt.AlignCenter)
        self.image_scroll = QScrollArea()
        self.image_scroll.setWidgetResizable(True)
        self.image_scroll.setWidget(self.image_label)
        self.editor_stack.addWidget(self.image_scroll)
        self.audio_preview = None
        self.evidence_view = None
        center_layout.addWidget(self.editor_stack, 1)

        split = QSplitter(Qt.Horizontal)
        split.addWidget(self.tree)
        split.addWidget(center)
        split.addWidget(self.meta)
        split.setChildrenCollapsible(False)
        split.setSizes([260, 850, 370])
        split.setStretchFactor(1, 1)
        self.tree.setMinimumWidth(210)
        self.meta.setMinimumWidth(250)

        brand = QLabel("KESTREL")
        brand.setObjectName("brand")
        brand_tag = QLabel("RECOVERY WORKBENCH")
        brand_tag.setObjectName("brandTag")
        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(12, 4, 12, 0)
        brand_row.setSpacing(12)
        if self.icon_path.is_file():
            icon_label = QLabel()
            icon_label.setPixmap(QIcon(str(self.icon_path)).pixmap(30, 30))
            brand_row.addWidget(icon_label)
        brand_row.addWidget(brand)
        brand_row.addWidget(brand_tag)
        for action in (self.open_action, self.save_action, self.values_action, self.build_action, self.patch_native_action):
            button = QToolButton()
            button.setDefaultAction(action)
            action.changed.connect(lambda b=button, a=action: b.setVisible(a.isVisible()))
            if action is self.patch_native_action:
                button.setText('Apply C edit')
            brand_row.addWidget(button)
        summary_button = QPushButton("File info")
        summary_button.clicked.connect(self._show_package_properties)
        brand_row.addWidget(summary_button)
        metadata_button = QPushButton('Edit metadata…')
        metadata_button.clicked.connect(self._edit_metadata)
        brand_row.addWidget(metadata_button)
        brand_row.addStretch(1)
        self.package_summary = QLabel("STATIC INSPECTION  /  Ready")
        self.package_summary.setObjectName("packageSummary")
        brand_row.addWidget(self.package_summary)
        self.brand_strip = QWidget()
        self.brand_strip.setObjectName("brandStrip")
        self.brand_strip.setLayout(brand_row)
        self.brand_strip.installEventFilter(self)
        for label in self.brand_strip.findChildren(QLabel):
            label.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.brand_strip.setToolTip("Drag to move В· double-click to maximize or restore")

        footer = QHBoxLayout()
        footer.addWidget(self.status, 1)
        copyright_label = QLabel(COPYRIGHT)
        copyright_label.setObjectName("subtle")
        footer.addWidget(copyright_label)
        footer.addWidget(QSizeGrip(self))
        footer.setContentsMargins(8, 0, 12, 4)

        root = QWidget()
        layout = QVBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        layout.addWidget(self.brand_strip)
        layout.addWidget(self.banner)
        self.workspace_stack = QStackedWidget()
        self.welcome = Welcome(self.open_file)
        self.workspace_stack.addWidget(self.welcome)
        self.workspace_stack.addWidget(split)
        from .instructions import Instructions
        self.main_tabs = QTabWidget()
        self.main_tabs.addTab(self.workspace_stack, "Workbench")
        self.main_tabs.addTab(Instructions(), "Instructions")
        layout.addWidget(self.main_tabs, 1)
        self.banner.hide()
        layout.addLayout(footer)
        self.setCentralWidget(root)

        self.close_tab_shortcut = QShortcut(QKeySequence("Ctrl+W"), self)
        self.close_tab_shortcut.activated.connect(lambda: self._close_tab(self.module_tabs.currentIndex()) if self.module_tabs.currentIndex() >= 0 else None)
        self.next_tab_shortcut = QShortcut(QKeySequence("Ctrl+Tab"), self)
        self.next_tab_shortcut.activated.connect(lambda: self._step_tab(1))
        self.previous_tab_shortcut = QShortcut(QKeySequence("Ctrl+Shift+Tab"), self)
        self.previous_tab_shortcut.activated.connect(lambda: self._step_tab(-1))
        self.find_shortcut = QShortcut(QKeySequence.Find, self)
        self.find_shortcut.activated.connect(self._open_find)
        self.find_escape = QShortcut(QKeySequence("Escape"), self.find_bar)
        self.find_escape.setContext(Qt.WidgetWithChildrenShortcut)
        self.find_escape.activated.connect(self._close_find)

    def _open_js_folder(self):
        path = QFileDialog.getExistingDirectory(self, 'Open JavaScript project or .next build folder')
        if path:
            self.open_file(path)

    def _patch_native(self):
        if not self.current or self.current.container != 'native-code':
            return
        from ..core.native_patch import plan, apply
        try:
            report = next(r for r in self.language_reports if r['backend'] == 'Ghidra')
            patch = plan(self.loaded_result.path, report, self.current.provenance['function'], self.view.toPlainText(), self.current.source)
            site = patch['patch']
            review = f"{site['address']}: {site['instruction_before']} → {site['instruction_after']}\nFile offset {site['file_offset']:#x}: {site['before']} → {site['after']}\n\n{patch['warning']}"
            answer = QMessageBox.question(self, 'Review native constant patch', review, QMessageBox.Save | QMessageBox.Cancel, QMessageBox.Cancel)
            if answer != QMessageBox.Save:
                return
            original = Path(self.loaded_result.path)
            output, _ = QFileDialog.getSaveFileName(self, 'Save patched binary copy', str(original.with_name(original.stem + '-patched' + original.suffix)), 'Binary files (*.exe *.dll);;All files (*)')
            if not output:
                return
            result = apply(patch, output)
            self.status.setText('Patched copy saved: ' + result['output'] + '. Reopen it to refresh analysis.')
        except (ValueError, OSError, StopIteration) as exc:
            QMessageBox.warning(self, 'Native edit could not be applied', str(exc))

    def _show_credits(self):
        from PySide6.QtWidgets import QDialog, QTextBrowser
        from ..core.credits import credits
        dialog = QDialog(self); dialog.setWindowTitle('Kestrel — Credits and licenses'); dialog.resize(850, 620)
        layout = QVBoxLayout(dialog); browser = QTextBrowser(); browser.setOpenExternalLinks(True)
        info = credits()
        browser.setMarkdown(info['credits'] + '\n\n' + '\n\n'.join('## ' + name + '\n\n```text\n' + text + '\n```' for name, text in info['licenses'].items()))
        layout.addWidget(browser); dialog.exec()

    def _recover_language(self):
        if not self.loaded_result:
            return
        from .language_dialog import LanguageDialog
        dialog = LanguageDialog(self.loaded_result.path, self)
        if dialog.exec() and dialog.report:
            self._add_language_report(dialog.report)

    def _add_language_report(self, report):
        from ..core.language_backends import report_entries
        from ..core.project import fingerprint
        if not self.loaded_result or report.get('sha256') != fingerprint(self.loaded_result.path):
            raise ValueError('Recovered report does not match the open input')
        self.language_reports = [r for r in self.language_reports if r.get('backend') != report.get('backend')]
        self.language_reports.append(report)
        entries = report_entries(report, self.identifier_aliases, self.native_workspace_state)
        self._render_generation += 1
        self.cache.clear()
        containers = {e.container for e in entries}
        previous = [e for e in self.entries if e.container in containers]
        identities = {(e.container, e.provenance.get('function')): e for e in entries}
        for old in previous:
            replacement = identities.get((old.container, old.provenance.get('function')))
            if replacement is None:
                continue
            before, after = self._entry_key(old), self._entry_key(replacement)
            if before != after:
                for mapping in (self.native_edits, self.tab_modes, self.annotations):
                    if before in mapping:
                        mapping[after] = mapping.pop(before)
                for key, (bookmarked, mode, scope) in list(self.bookmarks.items()):
                    if self._entry_key(bookmarked) == before:
                        del self.bookmarks[key]
                        self.bookmarks[(*after, mode, scope)] = (replacement, mode, scope)
        self.entries[:] = [e for e in self.entries if e.container not in containers]
        self.entries.extend(entries)
        replacements = {self._entry_key(e): e for e in entries}
        for index in range(self.module_tabs.count()):
            old = self.module_tabs.tabData(index)
            replacement = replacements.get(self._entry_key(old))
            if replacement is None and old.container in ('native-code','native-cfg'):
                replacement = next((e for e in entries if e.container == old.container and e.provenance.get('function') == old.provenance.get('function')), None)
            if replacement:
                self.module_tabs.setTabData(index, replacement)
        blocked = self.tree.blockSignals(True)
        self.tree.set_entries(self.entries)
        self.tree.blockSignals(blocked)
        if entries:
            self.show_module(entries[0])
        self.status.setText(f'Recovered {len(report.get("functions", report.get("classes", [])))} scopes. Ctrl+P: functions. Save an analysis project to retain names and results.')

    def _rename_identifier(self):
        self.pseudo_tools.rename()

    def _save_project(self):
        if not self.loaded_result:
            return
        from ..core.project import save
        path, _ = QFileDialog.getSaveFileName(self, "Save analysis project", "analysis.kestrel.json", "Analysis project (*.kestrel.json)")
        if not path:
            return
        def row(entry, **extra):
            return dict(container=entry.container, name=entry.name, **extra)
        state = {
            "annotations": [dict(container=k[0], name=k[1], **v) for k,v in self.annotations.items()],
            "bookmarks": [row(e, mode=m, scope=s) for e,m,s in self.bookmarks.values()],
            "tabs": [row(self.module_tabs.tabData(i)) for i in range(self.module_tabs.count())],
            "sources": [dict(container=k[0], name=k[1], text=v, engine=engine)
                for engine, buffers in {**{e:s['buffers'] for e,s in self._engine_states.items()}, self._recovery_engine:self.source_buffers}.items()
                for k,v in buffers.items()],
            "recovery_engine": self._recovery_engine,
            "language_reports": self.language_reports,
            "native_workspace": self.native_workspace_state,
            "native_edits": [dict(container=k[0], name=k[1], text=v) for k,v in self.native_edits.items()],
            "identifier_aliases": self.identifier_aliases,
        }
        if Path(path).resolve() == Path(self.loaded_result.path).resolve():
            QMessageBox.warning(self, "Choose another file", "Save the analysis project to a new path.")
            return
        try:
            save(path,self.loaded_result.path,state)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Project save failed",str(exc))
            return
        self.status.setText("Analysis project saved with its input hash.")

    def _open_project(self):
        from ..core.project import load
        path, _ = QFileDialog.getOpenFileName(self,"Open analysis project","","Analysis project (*.kestrel.json)")
        if not path:
            return
        try:
            data=load(path)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            QMessageBox.warning(self,"Project load failed",str(exc))
            return
        self.open_file(data['input'],data)

    def _restore_project(self, document):
        entries={self._entry_key(e):e for e in self.entries}
        state=document['state']
        self.native_workspace_state = state.get('native_workspace', {})
        self.identifier_aliases = state.get('identifier_aliases', {})
        for report in state.get('language_reports', []):
            self._add_language_report(report)
        entries={self._entry_key(e):e for e in self.entries}
        selected_engine = state.get('recovery_engine', 'native')
        if selected_engine in ('native', 'pycdc'):
            self.engine_selector.setCurrentIndex(self.engine_selector.findData(selected_engine))
        for item in state.get('annotations',[]):
            key=(item.get('container'),item.get('name'))
            if key in entries:
                self.annotations[key]={"alias":str(item.get('alias','')), "comment":str(item.get('comment',''))}
        for item in state.get('native_edits', []):
            key=(item.get('container'),item.get('name'))
            if key in entries and isinstance(item.get('text'),str):
                self.native_edits[key]=item['text']
        for item in state.get('sources',[]):
            key=(item.get('container'),item.get('name'))
            if key in entries and isinstance(item.get('text'),str):
                engine = item.get('engine', self._recovery_engine)
                if engine == self._recovery_engine:
                    self.source_buffers[key]=item['text']
                    self.unsaved_sources.add(key)
                elif engine in ('native', 'pycdc'):
                    saved = self._engine_states.setdefault(engine, self._empty_engine_state())
                    saved['buffers'][key] = item['text']
                    saved['unsaved'].add(key)
        for item in state.get('bookmarks',[]):
            key=(item.get('container'),item.get('name'))
            mode=item.get('mode','Approx. Python')
            scope=str(item.get('scope',''))
            if key in entries and mode in MODES:
                self.bookmarks[(*key,mode,scope)]=(entries[key],mode,scope)
        for item in state.get('tabs',[]):
            key=(item.get('container'),item.get('name'))
            if key in entries:
                self.show_module(entries[key])
        self._refresh_tab_labels()

    def _annotate_module(self):
        if self.current is None:
            return
        from PySide6.QtWidgets import QInputDialog
        key=self._entry_key(self.current)
        old=self.annotations.get(key,{})
        alias, accepted=QInputDialog.getText(self,"Analysis name","Display name",text=old.get('alias',self.current.name))
        if not accepted:
            return
        comment, accepted=QInputDialog.getMultiLineText(self,"Analysis comment","Notes",old.get('comment',''))
        if accepted:
            self.annotations[key]={"alias":alias,"comment":comment}
            self._refresh_tab_labels()
            self.status.setText("Annotation updated. Save an analysis project to keep it.")

    def _find_references(self):
        import dis
        from PySide6.QtWidgets import QInputDialog
        from ..core.flow import scopes
        from .navigator import Navigator
        query, accepted=QInputDialog.getText(self,"Find references","Symbol or string text")
        if not accepted or not query:
            return
        targets=[]
        for entry in self.entries:
            if entry.container in ('native-code', 'jvm-code') or entry.content_type == 'text' and Path(entry.name).suffix.lower() in ('.js','.mjs','.cjs','.jsx','.ts','.tsx'):
                if query in (entry.source or ''):
                    targets.append((entry.name, (entry, 'C pseudocode' if entry.container == 'native-code' else 'Java source' if entry.container == 'jvm-code' else 'JavaScript / TS', '')))
                continue
            if entry.content_type in ('native-graph', 'native-cfg'):
                for block in entry.code.graph['blocks']:
                    if query in block['label'] or any(query in text for text in block['explanation']):
                        targets.append((block['label'],(entry,'Flow graph',entry.code.graph.get('scope','Native calls (guessed)'))))
                continue
            if entry.code is None:
                continue
            if entry.container == 'lua' and not entry.code.main:
                continue
            for name, code in scopes(entry.code):
                if len(targets) >= 2000:
                    break
                if entry.container == 'lua':
                    from ..core.lua import instructions, explain
                    for instruction in instructions(code):
                        if query in instruction['argument'] or query in explain(code,instruction):
                            targets.append((f"{entry.name} / {name} / {instruction['offset']}: {instruction['opname']}", (entry,'Flow graph',name)))
                            if len(targets) >= 2000: break
                    continue
                for instruction in dis.get_instructions(code):
                    if query in str(instruction.argval) and instruction.opname.startswith(('LOAD','IMPORT')):
                        label=f"{entry.name} / {name} / {instruction.offset}: {instruction.opname} {str(instruction.argval)[:100]}"
                        targets.append((label,(entry,"Flow graph",name)))
                        if len(targets)>=2000:
                            break
                if len(targets)>=2000:
                    break
            if len(targets)>=2000:
                break
        Navigator("Static symbol / string references",targets,self._navigate_target,self).exec()

    def _navigate_target(self, target) -> None:
        entry, mode, scope = target
        self.show_module(entry)
        self.mode.setCurrentText(mode)
        if mode == "Flow graph" and scope:
            index = self.flow_view.selector.findText(scope)
            if index >= 0:
                self.flow_view.selector.setCurrentIndex(index)

    def _show_functions(self) -> None:
        from ..core.flow import scopes
        from .navigator import Navigator
        targets = []
        for entry in self.entries:
            if entry.content_type == 'text' and Path(entry.name).suffix.lower() in ('.js','.mjs','.cjs','.jsx','.ts','.tsx'):
                from ..core.javascript import symbols
                for symbol in symbols(entry.source or ''):
                    targets.append((f"{entry.name} / {symbol['name']} (line {symbol['line']}; guessed)", (entry, 'JavaScript / TS', '')))
            if entry.container in ("native-code", "jvm-code"):
                targets.append((entry.name, (entry, "C pseudocode" if entry.container == "native-code" else "Java source", "")))
            if entry.code is not None:
                if entry.container == 'lua' and not entry.code.main:
                    continue
                for name, code in scopes(entry.code):
                    targets.append((f"{entry.name} / {name}", (entry, "Flow graph", name)))
        Navigator("Function navigator", targets, self._navigate_target, self).exec()

    def _toggle_bookmark(self) -> None:
        if self.current is None:
            return
        scope = self.flow_view.selector.currentText() if self.mode.currentText() == "Flow graph" else ""
        key = (*self._entry_key(self.current), self.mode.currentText(), scope)
        if key in self.bookmarks:
            del self.bookmarks[key]
            self.status.setText("Bookmark removed.")
        else:
            self.bookmarks[key] = (self.current, self.mode.currentText(), scope)
            self.status.setText("Bookmarked the current module and view. Open bookmarks with Ctrl+B.")

    def _show_bookmarks(self) -> None:
        from .navigator import Navigator
        targets = [(f"{entry.name} / {mode} / {scope}", target)
                   for target in self.bookmarks.values() for entry, mode, scope in [target]]
        Navigator("Workspace bookmarks", targets, self._navigate_target, self).exec()

    def _run_sandbox(self) -> None:
        from ..core.sandbox import available, prepare
        from PySide6.QtWidgets import QInputDialog
        if not available():
            QMessageBox.warning(self, "Sandbox unavailable", "Windows Sandbox is required. Use the optional installer component on a supported Windows Pro, Enterprise or Education edition.")
            return
        sample, _ = QFileDialog.getOpenFileName(self, "Select executable for disposable guest analysis", "", "Windows executable (*.exe)")
        if not sample:
            return
        duration, accepted = QInputDialog.getInt(self, "Observation window", "Observe for seconds (network disabled)", 30, 10, 120)
        if not accepted:
            return
        answer = QMessageBox.question(self, "Run isolated analysis", "The executable will run in a disposable Windows guest. Networking and clipboard are disabled. Only a dedicated input folder and report-output folder are shared. The executable can write to the report-output folder. Close the guest after collecting its report. Continue?", QMessageBox.Yes | QMessageBox.Cancel, QMessageBox.Cancel)
        if answer != QMessageBox.Yes:
            return
        try:
            parent = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Kestrel" / "sandbox-sessions"
            config = prepare(Path(sample), parent, duration)
            os.startfile(str(config))
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Sandbox session failed", str(exc))
            return
        self.status.setText(f"Sandbox requested. Report folder: {config.parent / 'output'}")
        self.meta.set_properties("Sandbox session", [("Configuration", str(config)), ("Report", str(config.parent / 'output/report.json')), ("Network", "Disabled"), ("Output", "Guest-writable dedicated folder; treat results as untrusted")])

    def _open_sandbox_report(self) -> None:
        from ..core.sandbox import summarize
        from PySide6.QtWidgets import QDialog, QPlainTextEdit
        import json
        path, _ = QFileDialog.getOpenFileName(self, "Open guest behavior report", "", "JSON report (*.json)")
        if not path:
            return
        try:
            result = summarize(Path(path))
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            QMessageBox.warning(self, "Invalid report", str(exc))
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Observed guest behavior")
        dialog.resize(850, 650)
        layout = QVBoxLayout(dialog)
        text = QPlainTextEdit()
        text.setReadOnly(True)
        text.setPlainText(json.dumps(result, indent=2, ensure_ascii=False))
        layout.addWidget(text)
        dialog.exec()

    def _about_kestrel(self) -> None:
        from .. import __version__
        from ..core.managed import backend
        QMessageBox.information(self, "About Kestrel", (
            f"Kestrel {__version__}\nStatic analysis and recovery workbench\n\n"
            f"Python {sys.version.split()[0]}\n"
            f"Python recovery: {self.engine_selector.currentText()}\nOptional pycdc: {self.decompiler.path or 'Not installed'}\n"
            f"Managed decompiler: {backend() or 'Unavailable'}\n\n{COPYRIGHT}"
        ))

    def _toggle_maximized(self) -> None:
        self.showNormal() if self.isMaximized() else self.showMaximized()

    def eventFilter(self, watched, event):
        if event.type() in (QEvent.DragEnter, QEvent.DragMove, QEvent.Drop) and isinstance(watched, QWidget) and (watched is self or self.isAncestorOf(watched)):
            urls = event.mimeData().urls()
            if len(urls) == 1 and urls[0].isLocalFile() and Path(urls[0].toLocalFile()).exists():
                event.acceptProposedAction()
                if event.type() == QEvent.Drop:
                    self.open_file(urls[0].toLocalFile())
                return True
            event.ignore()
            return True
        if watched in (getattr(self, "brand_strip", None), getattr(self, "topbar", None)):
            if event.type() == QEvent.MouseButtonDblClick and event.button() == Qt.LeftButton:
                self._toggle_maximized()
                return True
            if event.type() == QEvent.MouseButtonPress and event.button() == Qt.LeftButton:
                handle = self.windowHandle()
                if handle:
                    handle.startSystemMove()
                return True
        return super().eventFilter(watched, event)

    def _connect_actions(self) -> None:
        self.open_action.triggered.connect(lambda: self.open_file())
        self.save_action.triggered.connect(lambda: self.save_python())
        self.save_as_action.triggered.connect(lambda: self.save_python(save_as=True))
        self.build_action.triggered.connect(self.build_edited_exe)
        self.values_action.triggered.connect(self._change_values)
        self.find_action.triggered.connect(lambda: self._open_find())
        self.find_input.returnPressed.connect(self._find_text)
        self.find_input.textChanged.connect(lambda: self.find_result.clear())
        self.find_input.textChanged.connect(self.view.set_search_term)
        self.find_previous.clicked.connect(lambda: self._find_text(backward=True))
        self.find_next.clicked.connect(self._find_text)
        self.find_close.clicked.connect(self._close_find)

    def _set_global_properties(self) -> None:
        self.meta.set_properties("Properties", [
            ("Application", "Kestrel"),
            ("Purpose", "Recovery workbench"),
            ("Status", "No executable loaded"),
        ])

    def _entry_key(self, entry: ModuleEntry) -> tuple[str, str]:
        return entry.container, entry.name

    def _can_edit(self, entry: ModuleEntry | None = None) -> bool:
        entry = entry or self.current
        return bool(
            entry
            and MODE_KEYS[self.mode.currentText()] == "approx"
            and entry.kind not in (Kind.NATIVE, Kind.RESOURCE)
            and self._entry_key(entry) in self.editable_entries
        )

    def _set_editor_text(self, text: str, editable: bool) -> None:
        self.view.highlighter.set_language('lua' if self.current and self.current.container == 'lua' else 'c' if self.current and self.current.container in ('native-code','jvm-code') else 'javascript' if self.current and Path(self.current.name).suffix.lower() in ('.js','.mjs','.cjs','.jsx','.ts','.tsx') else 'python')
        self._loading_editor = True
        self.view.setReadOnly(not editable)
        self.view.setPlainText(text)
        self.view.document().setModified(
            bool(self.current and self._entry_key(self.current) in self.unsaved_sources)
        )
        self._loading_editor = False
        if self.current:
            suffix = "  -  unsaved" if self._entry_key(self.current) in self.unsaved_sources else ""
            self.editor_title.setText(f"{self.current.name}{suffix}")
        self._update_actions()

    def _editor_changed(self) -> None:
        if not self._loading_editor and not self.view.isReadOnly() and self.current and self.current.container == 'native-code' and MODE_KEYS[self.mode.currentText()] == 'pseudocode':
            self.native_edits[self._entry_key(self.current)] = self.view.toPlainText()
            self.editor_title.setText(self.current.name + ' — edited; apply to a new binary')
            self.status.setText('Native C edit held in memory. File → Apply C constant edit validates one integer change before saving a new copy.')
            return
        if self._loading_editor or not self.current or not self._can_edit():
            return
        key = self._entry_key(self.current)
        self.source_buffers[key] = self.view.toPlainText()
        self.unsaved_sources.add(key)
        self._refresh_tab_labels()
        self.editor_title.setText(f"{self.current.name}  -  unsaved")
        self.status.setText("Unsaved Python edits are held in memory; the input executable is unchanged.")
        self._update_actions()

    def _update_actions(self) -> None:
        editable = self._can_edit()
        self.patch_native_action.setVisible(bool(self.current and self.current.container == 'native-code'))
        self.patch_native_action.setEnabled(bool(self.current and self.current.container == 'native-code' and MODE_KEYS[self.mode.currentText()] == 'pseudocode'))
        self.save_lua_action.setEnabled(bool(self.current and MODE_KEYS[self.mode.currentText()] in ('lua', 'lua-bytecode')))
        self.save_action.setEnabled(editable)
        self.save_as_action.setEnabled(editable)
        self.build_action.setEnabled(editable and self.build_process is None)
        self.values_action.setEnabled(editable)
        for action in (self.save_action, self.values_action, self.build_action):
            action.setVisible(bool(self.current and self.current.kind not in (Kind.NATIVE, Kind.RESOURCE)))
        self.build_action.setToolTip(
            "Build the current edits into a new EXE. Dependencies come from the build environment; use Advanced build for extra modules."
            if editable else "Build unavailable: select original source or a reliable reconstruction in Approx. Python. Bytecode fallback is inspection-only."
        )

    def _open_find(self) -> None:
        self.workspace_stack.setCurrentIndex(1)
        selected = self.view.textCursor().selectedText()
        if selected and "\u2029" not in selected:
            self.find_input.setText(selected)
        self.find_bar.show()
        self.find_input.setFocus()
        self.find_input.selectAll()

    def _close_find(self) -> None:
        if self.find_bar.isVisible():
            self.find_bar.hide()
            self.view.setFocus()

    def _find_text(self, backward: bool = False) -> None:
        needle = self.find_input.text()
        if not needle:
            self.find_result.clear()
            return
        flags = QTextDocument.FindBackward if backward else QTextDocument.FindFlags()
        found = self.view.find(needle, flags)
        if not found:
            cursor = self.view.textCursor()
            cursor.movePosition(QTextCursor.End if backward else QTextCursor.Start)
            self.view.setTextCursor(cursor)
            found = self.view.find(needle, flags)
        self.find_result.setText("Found" if found else "No match")

    def open_file(self, path=None, project_data=None) -> None:
        if path is None or isinstance(path, bool):
            path, _ = QFileDialog.getOpenFileName(
            self, "Open package or binary", "",
            "Inspection files (*.exe *.bin *.class *.jar *.elf *.so *.dylib *.js *.mjs *.cjs *.ts *.tsx *.jsx *.map *.asar *.json *.pyz *.pyzw *.pex *.whl *.egg *.zip *.pyc *.dll *.lua *.luac *.png *.jpg *.jpeg *.webp *.gif *.tif *.tiff *.bmp *.ico);;All files (*)",
        )
        if not path:
            return
        if self.worker and self.worker.isRunning():
            self.status.setText("Please wait for the current package analysis to finish.")
            return
        if self.unsaved_sources or any(s['unsaved'] for s in self._engine_states.values()):
            answer = QMessageBox.question(
                self, "Unsaved Python edits",
                "Opening another executable will discard unsaved recovered-source edits. Continue?",
                QMessageBox.Yes | QMessageBox.Cancel,
                QMessageBox.Cancel,
            )
            if answer != QMessageBox.Yes:
                return
        self.main_tabs.setCurrentIndex(0)
        if self.audio_preview:
            self.audio_preview.pause()
        self.workspace_stack.setCurrentIndex(1)
        self.banner.show()
        self.module_tabs.blockSignals(True)
        while self.module_tabs.count():
            self.module_tabs.removeTab(0)
        self.module_tabs.blockSignals(False)
        self.tab_modes.clear()
        self.bookmarks.clear()
        self.annotations.clear()
        self.native_workspace_state.clear()
        self.pseudo_tools.history.clear()
        self.pseudo_tools.history_index = -1
        self.pseudo_tools.address = None
        self.native_edits.clear()
        self.language_reports.clear()
        self.identifier_aliases.clear()
        self.loaded_result = None
        self._render_generation += 1
        self._engine_states.clear()
        self.cache.clear()
        self.source_buffers.clear()
        self.saved_sources.clear()
        self.unsaved_sources.clear()
        self.editable_entries.clear()
        self.current = None
        self._set_editor_text("", editable=False)
        self.entries = []
        self.tree.set_entries([])
        self.status.setText(f"Analyzing {path}...")
        self.meta.set_properties("Properties", [("File", path), ("Status", "Analyzing...")])

        self._pending_project = project_data
        self.worker = AnalysisWorker(path)
        self.worker.progress.connect(self.status.setText)
        self.worker.done.connect(self._loaded)
        self.worker.failed.connect(self._failed)
        self.worker.start()

    def _failed(self, message: str) -> None:
        self._pending_project = None
        self.status.setText("Analysis failed")
        self.meta.set_properties("Analysis error", [
            ("File", self.worker.path if self.worker else "-"),
            ("Error", message),
        ])

    def _loaded(self, result) -> None:
        self.loaded_result = result
        self.entries = result.entries
        runtime = f"Python {result.python_version}" if result.python_version != "Not applicable" else result.properties.get("Architecture", "Image metadata" if result.format.startswith("Image ") else "Binary data")
        if result.format.startswith('Lua'):
            runtime = f"Lua VM {result.properties.get('Lua version', 'Unknown')}"
        self.package_summary.setText(f"{result.format}  /  {runtime}  /  {len(result.entries)} entries")
        self.package_summary.setToolTip(result.version_evidence)
        size = os.path.getsize(result.path)
        counts = {kind: sum(entry.kind is kind for entry in self.entries) for kind in Kind}
        self.tree.set_entries(self.entries)
        warnings = "\n".join(result.warnings) if result.warnings else "None"
        self.meta.set_properties("Package", [
            ("Path", result.path),
            ("File size", f"{size:,} bytes"),
            ("Package format", result.format),
            ("Detected Python", result.python_version),
            ("Detection evidence", result.version_evidence),
            ("PyInstaller Python version", str(result.pyver) if result.pyver else "Not specified"),
            ("PYZ magic", self._pyz_magic() or "-"),
            ("Local interpreter", pyc.describe_magic(pyc.LOCAL_MAGIC)),
            ("Total entries", str(len(self.entries))),
            ("Application scripts", str(counts[Kind.ENTRYPOINT])),
            ("Project modules", str(counts[Kind.USER_MODULE])),
            ("Third-party packages", str(counts[Kind.THIRD_PARTY])),
            ("Standard library", str(counts[Kind.STDLIB])),
            ("Native extensions", str(counts[Kind.NATIVE])),
            ("Resources", str(counts[Kind.RESOURCE])),
            ("Warnings", warnings),
            *result.properties.items(),
        ])
        self.status.setText(f"Loaded {len(self.entries)} entries from {Path(result.path).name}.")
        self._prime_marshal()
        if result.format.startswith('Lua') and not self.current and self.entries:
            self.show_module(self.entries[0])
        if result.format in ('Binary with Lua', 'Length-prefixed zlib archive', 'Binary signature inspection') and not self.current and self.entries:
            preferred = next((e for e in self.entries if e.kind == Kind.ENTRYPOINT), None)
            preferred = preferred or next((e for e in self.entries if e.content_type in ('lua-source', 'text', 'image', 'svg', 'audio')), self.entries[0])
            self.show_module(preferred)
        if self._pending_project:
            self._restore_project(self._pending_project)
            self._pending_project = None
        if result.python_version == "Not applicable":
            self._show_package_properties()
        if result.format.startswith("Image ") and not self.current:
            metadata_entry=next((entry for entry in self.entries if entry.content_type=="metadata"),None)
            if metadata_entry:
                self.show_module(metadata_entry)

    def _show_package_properties(self) -> None:
        result = self.loaded_result
        if result is None:
            self._set_global_properties()
            return
        self.meta.set_properties("File inspection", [
            ("Path", result.path), ("Format", result.format),
            ("Python version", result.python_version),
            ("Version evidence", result.version_evidence),
            ("Entries", str(len(result.entries))),
            *result.properties.items(),
            ("Container warnings", "\n".join(result.warnings) or "None; source recovery is checked separately for each module."),
            ("Mode", "Static inspection; input bytes are not modified"),
        ])
        detection = next((entry for entry in self.entries if entry.content_type == 'detection'), None)
        if detection and isinstance(self.sender(),QPushButton):
            self.show_module(detection)

    def _pyz_magic(self) -> str:
        for entry in self.entries:
            if entry.pyc_magic:
                return entry.pyc_magic.hex()
        return ""

    def _prime_marshal(self) -> None:
        for entry in self.entries:
            if entry.container == 'lua':
                continue
            if entry.kind in (Kind.NATIVE, Kind.RESOURCE):
                continue
            cookie_mismatch = (entry.python_version != "Unknown"
                               and entry.python_version != f"{sys.version_info.major}.{sys.version_info.minor}")
            if entry.source is None and (cookie_mismatch or (entry.pyc_magic and entry.pyc_magic != pyc.LOCAL_MAGIC)):
                entry.status = Status.BYTECODE_ONLY
                entry.notes = (f"Detected Python {entry.python_version}; local interpreter is "
                               f"{sys.version_info.major}.{sys.version_info.minor}. "
                               "Bytecode was not loaded with an incompatible interpreter. Strings and hex remain available.")
                continue
            try:
                if entry.source is not None:
                    entry.code = compile(entry.source, entry.name, "exec", dont_inherit=True)
                else:
                    entry.code = pyc.load_code(entry.payload)
            except Exception as exc:
                entry.status = Status.BYTECODE_ONLY
                entry.notes = f"marshal: {exc}"
        self.tree.rebuild()

    def _step_tab(self, direction: int) -> None:
        if self.module_tabs.count():
            self.module_tabs.setCurrentIndex((self.module_tabs.currentIndex() + direction) % self.module_tabs.count())

    def _refresh_tab_labels(self) -> None:
        for index in range(self.module_tabs.count()):
            entry = self.module_tabs.tabData(index)
            label = self.annotations.get(self._entry_key(entry),{}).get('alias') or entry.name.replace("\\", "/").rsplit("/", 1)[-1]
            if self._entry_key(entry) in self.unsaved_sources:
                label += " •"
            self.module_tabs.setTabText(index, label)

    def _activate_tab(self, index: int) -> None:
        entry = self.module_tabs.tabData(index) if index >= 0 else None
        if isinstance(entry, ModuleEntry):
            self.show_module(entry)
            blocked = self.tree.tree.blockSignals(True)
            self.tree.select_entry(entry)
            self.tree.tree.blockSignals(blocked)

    def _close_tab(self, index: int) -> None:
        entry = self.module_tabs.tabData(index)
        if entry is self.current:
            self.tab_modes[self._entry_key(entry)] = self.mode.currentText()
        self.module_tabs.removeTab(index)
        if self.module_tabs.count() == 0:
            self.current = None
            self.editor_stack.setCurrentIndex(0)
            self._set_editor_text("Select a module in the explorer to open a tab.", editable=False)
            self.editor_title.setText("No module selected")
            self._set_mode_note("")
        if entry and self._entry_key(entry) in self.unsaved_sources:
            self.status.setText("Tab closed. Unsaved edits remain in memory; reopen the module to continue.")

    def show_module(self, entry: ModuleEntry) -> None:
        if self.current is not None and self.current is not entry:
            self.tab_modes[self._entry_key(self.current)] = self.mode.currentText()
        index = next((i for i in range(self.module_tabs.count()) if self.module_tabs.tabData(i) is entry), -1)
        self.module_tabs.blockSignals(True)
        if index < 0:
            label = entry.name.replace("\\", "/").rsplit("/", 1)[-1]
            index = self.module_tabs.addTab(label)
            self.module_tabs.setTabData(index, entry)
            self.module_tabs.setTabToolTip(index, f"{entry.container} / {entry.name}")
        self.module_tabs.setCurrentIndex(index)
        self.module_tabs.blockSignals(False)
        self._refresh_tab_labels()
        choices = available_modes(entry)
        default_mode = 'JavaScript / TS' if 'JavaScript / TS' in choices else 'File detection' if entry.content_type == 'detection' else 'Blob evidence' if entry.content_type == 'blob' else 'C# source' if entry.container == 'dotnet-code' else 'Image preview' if entry.content_type in ('image', 'svg') else 'Audio preview' if entry.content_type == 'audio' else 'Text / Code' if entry.content_type == 'text' else 'Metadata' if entry.content_type == 'metadata' else choices[0]
        if entry.container == 'lua':
            default_mode = 'Lua source' if 'Lua source' in choices else 'Lua bytecode' if 'Lua bytecode' in choices else 'Hex / Bytes'
        preferred_mode = self.tab_modes.get(self._entry_key(entry), default_mode if entry.container == 'dotnet-code' or entry.content_type in ('image', 'svg', 'audio', 'text', 'metadata', 'lua-source', 'blob', 'detection') else self.mode.currentText())
        if entry.container == 'lua':
            preferred_mode = self.tab_modes.get(self._entry_key(entry), default_mode)
        self.mode.blockSignals(True)
        self.mode.clear()
        self.mode.addItems(choices)
        self.mode.setCurrentText(preferred_mode if preferred_mode in choices else default_mode)
        self.mode.blockSignals(False)
        self.workspace_stack.setCurrentIndex(1)
        self.current = entry
        self.editor_title.setText(entry.name)
        source_path = self.saved_sources.get(self._entry_key(entry))
        self.meta.set_properties("Module properties", [
            ("Name", entry.name),
            ('Confidence',entry.confidence),
            ('Source file',entry.provenance.get('source_file',entry.origin_path) or 'unresolved'),
            ('Provenance',str(entry.provenance) if entry.provenance else 'unresolved'),
            ('Magic type',entry.evidence.get('magic_type','not measured')),
            ('Entropy (bits/byte)',str(entry.evidence.get('entropy_bits_per_byte','not measured'))),
            ("Kind", KIND_LABELS[entry.kind]),
            ("Container", entry.container),
            ("Archive type", repr(entry.typecode)),
            ("Size", f"{entry.size:,} bytes"),
            ('Lua version' if entry.container == 'lua' else "Detected Python", entry.code.version if entry.container == 'lua' and entry.code is not None else entry.python_version),
            ("Python magic", entry.pyc_magic.hex() or "Not stored on this entry"),
            ("Status", entry.status.value.replace("_", " ").title()),
            ("Notes", entry.notes or "-"),
            ("Decompiler diagnostics", entry.diagnostics or "None"),
            ("Saved source", str(source_path) if source_path else "Not saved"),
            ("Analysis name", self.annotations.get(self._entry_key(entry),{}).get("alias", "")),
            ("Analysis comment", self.annotations.get(self._entry_key(entry),{}).get("comment", "")),
        ])
        self._rerender()

    @staticmethod
    def _empty_engine_state():
        return dict(cache={}, buffers={}, saved={}, unsaved=set(), editable=set(), statuses={})

    def _change_engine(self):
        engine = self.engine_selector.currentData()
        if engine == self._recovery_engine:
            return
        self._engine_states[self._recovery_engine] = dict(
            cache={k:v for k,v in self.cache.items() if k[2] == 'approx'},
            buffers=self.source_buffers, saved=self.saved_sources, unsaved=self.unsaved_sources,
            editable=self.editable_entries,
            statuses={self._entry_key(e):(e.status, e.notes, e.diagnostics) for e in self.entries})
        state = self._engine_states.pop(engine, self._empty_engine_state())
        self.cache = {k:v for k,v in self.cache.items() if k[2] != 'approx'}
        self.cache.update(state['cache'])
        self.source_buffers, self.saved_sources = state['buffers'], state['saved']
        self.unsaved_sources, self.editable_entries = state['unsaved'], state['editable']
        for entry in self.entries:
            stored = state['statuses'].get(self._entry_key(entry))
            if stored:
                entry.status, entry.notes, entry.diagnostics = stored
            elif entry.kind not in (Kind.NATIVE, Kind.RESOURCE):
                entry.status, entry.notes, entry.diagnostics = Status.PENDING, '', ''
        self._recovery_engine = engine
        self._render_generation += 1
        self.decompiler = RecoveryDecompiler(engine)
        self._sync_decompiler_note()
        self.tree.rebuild()
        self._refresh_tab_labels()
        self._update_actions()
        self._rerender()

    def _receive_render(self, generation, original, rendered, mode, text, warnings):
        if generation != self._render_generation:
            return
        if mode in ('approx', 'lua'):
            original.diagnostics = rendered.diagnostics
        self._rendered(original, mode, text, warnings)

    def _receive_render_error(self, generation, original, _rendered, mode, message):
        if generation == self._render_generation:
            self._render_err(original, mode, message)

    def _set_mode_note(self, text: str) -> None:
        self.mode_note.setText(text)
        self.mode_note.setToolTip(text)
        self.mode_note.setVisible(bool(text))

    def _rerender(self) -> None:
        self.pseudo_tools.set_entry(self.current)
        if self.audio_preview:
            self.audio_preview.pause()
        use_engine = bool(self.current and self.current.source is None and MODE_KEYS[self.mode.currentText()] == 'approx')
        self.engine_label.setVisible(use_engine)
        self.engine_selector.setVisible(use_engine)
        if not self.current:
            return
        self.hex_offset.setVisible(MODE_KEYS[self.mode.currentText()] == "hex")
        if MODE_KEYS[self.mode.currentText()] in ('blob','detection'):
            if self.evidence_view is None:
                from .evidence_view import EvidenceView
                self.evidence_view = EvidenceView(self)
                self.editor_stack.addWidget(self.evidence_view)
            self.editor_stack.setCurrentWidget(self.evidence_view)
            self.evidence_view.set_entry(self.current, MODE_KEYS[self.mode.currentText()] == 'detection')
            self._set_mode_note('Measured bytes and explicit detection evidence. High entropy alone does not establish encryption.')
            self._update_actions()
            return
        if MODE_KEYS[self.mode.currentText()] == 'audio':
            if self.audio_preview is None:
                from .audio_preview import AudioPreview
                self.audio_preview = AudioPreview(self)
                self.editor_stack.addWidget(self.audio_preview)
            self.editor_stack.setCurrentWidget(self.audio_preview)
            self.audio_preview.set_entry(self.current)
            self._set_mode_note('Original audio asset. Click Play to listen; no automatic playback.')
            self._update_actions()
            return
        if MODE_KEYS[self.mode.currentText()] == "hex":
            self.editor_stack.setCurrentIndex(0)
            self.hex_offset.blockSignals(True)
            self.hex_offset.setMaximum(max(0,len(self.current.payload)-1))
            self.hex_offset.blockSignals(False)
            start=self.hex_offset.value()
            data=self.current.payload[start:start+16384]
            lines=[]
            for relative in range(0,len(data),16):
                chunk=data[relative:relative+16]
                ascii_text=''.join(chr(value) if 32<=value<127 else '.' for value in chunk)
                lines.append(f"{start+relative:08x}  {chunk.hex(' '):47}  {ascii_text}")
            self._set_editor_text('\n'.join(lines),editable=False)
            self._set_mode_note(f"Read-only bytes {start:,}–{start+len(data):,} of {len(self.current.payload):,}. Offsets are relative to this entry. Use Byte offset to read another page.")
            self._update_actions()
            return
        if MODE_KEYS[self.mode.currentText()] == "image":
            self.editor_stack.setCurrentIndex(2)
            from PySide6.QtCore import QBuffer, QIODevice
            from PySide6.QtGui import QImageReader
            buffer = QBuffer()
            buffer.setData(self.current.payload)
            buffer.open(QIODevice.ReadOnly)
            reader = QImageReader(buffer)
            size = reader.size()
            if self.current.content_type == 'svg':
                from .svg_preview import render_svg
                image = render_svg(self.current.payload)
            elif size.isValid() and size.width() * size.height() <= 16_000_000:
                image = reader.read()
            else:
                image = QImage()
            if image.isNull():
                self.image_label.setPixmap(QPixmap())
                self.image_label.setText("Image is invalid, unsupported, or exceeds the 16-megapixel preview limit.")
            else:
                self.image_label.setPixmap(QPixmap.fromImage(image).scaled(1000, 700, Qt.KeepAspectRatio, Qt.SmoothTransformation))
            self._set_mode_note("Read-only image preview. The input file is unchanged.")
            self._update_actions()
            return
        if MODE_KEYS[self.mode.currentText()] == "graph":
            self.editor_stack.setCurrentIndex(1)
            self.flow_view.set_entry(self.current)
            self._set_mode_note("")
            self._update_actions()
            return
        self.editor_stack.setCurrentIndex(0)
        key = (*self._entry_key(self.current), MODE_KEYS[self.mode.currentText()])
        editable = self._can_edit()
        if key in self.cache:
            text, warnings = self.cache[key]
            self._rendered(self.current,key[2],text,warnings)
            self._update_actions()
            return
        self._loading_editor = True
        self.view.setReadOnly(True)
        self.view.setPlainText("Rendering...")
        self._loading_editor = False
        self._set_mode_note("")
        original, generation = self.current, self._render_generation
        task = RenderTask(replace(original), key[2], self.decompiler)
        receiver = RenderReceiver(self, generation, original)
        task.signals.ok.connect(receiver.ok)
        task.signals.err.connect(receiver.error)
        self.pool.start(task)

    def _rendered(self, entry: ModuleEntry, mode: str, text: str, warnings: list[str]) -> None:
        self.cache[(*self._entry_key(entry), mode)] = (text, warnings)
        if mode == "approx":
            if (
                entry.kind not in (Kind.NATIVE, Kind.RESOURCE)
                and "fallback" not in " ".join(warnings).casefold()
                and not output_is_incomplete(warnings)
                and not any("marshal is incompatible" in warning.casefold() for warning in warnings)
            ):
                self.editable_entries.add(self._entry_key(entry))
            else:
                self.editable_entries.discard(self._entry_key(entry))
        if entry is self.current and mode == MODE_KEYS[self.mode.currentText()]:
            if mode == "approx":
                text = self.source_buffers.get(self._entry_key(entry), text)
            native_editable = mode == 'pseudocode' and entry.container == 'native-code'
            if native_editable:
                text = self.native_edits.get(self._entry_key(entry), text)
            self._set_editor_text(text, self._can_edit(entry) or native_editable and self.pseudo_tools.edit_toggle.isChecked())
            if native_editable:
                self.pseudo_tools.source_ready()
            if native_editable:
                warnings = [*warnings, 'Edit one integer constant, then File → Apply C constant edit. Structural edits cannot be applied by this patcher.']
            self._set_mode_note("; ".join(warnings))
        if warnings:
            entry.notes = "\n".join(warnings)
        if mode == "approx" and entry.kind not in (Kind.NATIVE, Kind.RESOURCE) and entry.status is not Status.FAILED:
            if output_is_incomplete(warnings):
                entry.status = Status.PARTIAL
                entry.confidence = 'unresolved'
            elif "fallback" in " ".join(warnings):
                entry.status = Status.BYTECODE_ONLY
                entry.confidence = 'unresolved'
            else:
                entry.status = Status.DECOMPILED
                entry.confidence = 'verified' if entry.source is not None or self._recovery_engine=='native' else 'guessed'
            self.tree.refresh_item(entry)
        if entry is self.current:
            # Refresh visible diagnostics without starting another render.
            self.meta.set_properties("Module properties", [
                ("Name", entry.name), ("Kind", KIND_LABELS[entry.kind]),
                ('Confidence',entry.confidence),('Provenance',str(entry.provenance) if entry.provenance else 'unresolved'),
                ('Magic type',entry.evidence.get('magic_type','not measured')),
                ('Lua version' if entry.container == 'lua' else "Detected Python", entry.code.version if entry.container == 'lua' and entry.code is not None else entry.python_version),
                ("Python magic", entry.pyc_magic.hex() or ("Not stored; using container" if entry.python_version != "Unknown" else "Not available")),
                ("Status", entry.status.value.title()),
                ("Recovery details", entry.notes or "No warnings"),
                ("Decompiler diagnostics", entry.diagnostics or "None"),
                ("Size", f"{entry.size:,} bytes"),
            ])

    def _render_err(self, entry: ModuleEntry, mode: str, message: str) -> None:
        entry.status = Status.FAILED
        self.tree.refresh_item(entry)
        if entry is self.current and mode == MODE_KEYS[self.mode.currentText()]:
            self._set_editor_text(f"# Render error ({mode}): {message}", editable=False)
            self._set_mode_note(message)

    def _open_base64_decoder(self):
        from .base64_decoder import Base64Decoder
        if not hasattr(self, '_base64_decoder'):
            self._base64_decoder = Base64Decoder(self)
        selected = self.view.textCursor().selectedText().replace('\u2029', '\n')
        if selected:
            self._base64_decoder.input.setPlainText(selected)
        self._base64_decoder.show()
        self._base64_decoder.raise_()
        self._base64_decoder.activateWindow()

    def _save_lua_text(self):
        if not self.current or MODE_KEYS[self.mode.currentText()] not in ('lua','lua-bytecode'):
            return
        path, _ = QFileDialog.getSaveFileName(self, 'Save displayed Lua text', 'recovered.lua' if self.mode.currentText() == 'Lua source' else 'lua-bytecode.txt', 'Lua/text (*.lua *.txt)', options=QFileDialog.DontConfirmOverwrite)
        if not path:
            return
        try:
            with Path(path).open('x', encoding='utf-8') as stream:
                stream.write(self.view.toPlainText())
        except OSError as exc:
            QMessageBox.warning(self, 'Lua text not saved', str(exc))
            return
        self.status.setText(f'Saved Lua inspection text to {path}.')

    def _open_byte_scratchpad(self) -> None:
        from .byte_scratchpad import ByteScratchpad

        if not hasattr(self, "_byte_scratchpad"):
            self._byte_scratchpad = ByteScratchpad(self)
        self._byte_scratchpad.show()
        self._byte_scratchpad.raise_()
        self._byte_scratchpad.activateWindow()

    def _export_clean_image(self):
        if self.current is None or self.current.content_type != "image":
            QMessageBox.information(self,"Select an image","Select an image entry first.")
            return
        from PySide6.QtWidgets import QInputDialog
        from ..core.images import save_clean_png
        description, accepted=QInputDialog.getMultiLineText(self,"New image metadata","Optional new Description. Leave blank to remove original metadata.")
        if not accepted:
            return
        path,_=QFileDialog.getSaveFileName(self,"Save new image copy","cleaned.png","PNG image (*.png)",options=QFileDialog.DontConfirmOverwrite)
        if not path:
            return
        try:
            save_clean_png(self.current.payload,path,description)
        except (OSError,ValueError) as exc:
            QMessageBox.warning(self,"Image export failed",str(exc))
            return
        self.status.setText("Saved a new PNG with original metadata removed. Only the new Description, if entered, is retained.")

    def _edit_metadata(self):
        from .metadata_editor import MetadataEditor
        image = self.current if self.current and self.current.content_type == 'image' else None
        if image is None and self.loaded_result and self.loaded_result.format.startswith('Image '):
            image = next((e for e in self.entries if e.content_type == 'image'), None)
        path = (image.origin_path or image.name) if image else str(self.loaded_result.path) if self.loaded_result else ''
        if not path:
            QMessageBox.information(self, 'Open a file', 'Open a PNG, JPEG, EXE or DLL first.')
            return
        try:
            dialog = MetadataEditor(path, image.payload if image else None, self)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, 'Metadata unavailable', str(exc))
            return
        if dialog.exec() and dialog.saved_path:
            self.status.setText(f'Saved edited metadata to {dialog.saved_path}.')

    def _extract_project(self, mode):
        if not self.loaded_result:
            self.status.setText('Open a package first.')
            return
        parent = QFileDialog.getExistingDirectory(self, 'Extract project to' if mode=='source' else 'Extract PYC / PYZ / Lua / LUAC to')
        if not parent:
            return
        from .project_export_dialog import ExportDialog
        from ..core.project_export import member_path
        base = member_path(Path(self.loaded_result.path).stem).name + ('-recovered' if mode=='source' else '-bytecode')
        directory = Path(parent)/base
        index = 2
        while directory.exists():
            directory = Path(parent)/(base+f'-{index}')
            index += 1
        options = {'mode':mode,'engine':self._recovery_engine,'sources':dict(self.source_buffers)}
        dialog = ExportDialog(self.loaded_result,directory,options,self)
        dialog.show()

    def _strip_unused_functions(self):
        if not self.current or self.mode.currentText() != 'Approx. Python':
            self.status.setText('Choose a Python source view first.')
            return
        from .strip_dialog import StripDialog
        dialog = StripDialog(self.view.toPlainText(),self._can_edit(),self)
        if dialog.exec() and dialog.result_source is not None:
            cursor=self.view.textCursor()
            cursor.beginEditBlock()
            cursor.select(QTextCursor.Document)
            cursor.insertText(dialog.result_source)
            cursor.endEditBlock()

    def export_selected_bytes(self) -> None:
        if self.current is None or not self.current.payload:
            return
        suggested = self.current.name.replace("\\", "/").rsplit("/", 1)[-1]
        suggested = re.sub(r'[<>:"|?*]', '_', suggested)
        path, _ = QFileDialog.getSaveFileName(self, "Export a copy of selected bytes", suggested)
        if not path:
            return
        target = Path(path)
        if self.loaded_result and target.resolve() == Path(self.loaded_result.path).resolve():
            QMessageBox.warning(self, "Choose a new path", "Export to a new file to preserve the input binary.")
            return
        try:
            target.write_bytes(self.current.payload)
        except OSError as exc:
            QMessageBox.warning(self, "Export failed", str(exc))
            return
        self.status.setText(f"Exported a copy to {target}.")

    def save_python(self, *, save_as: bool = False) -> bool:
        if not self.current or not self._can_edit():
            return False
        key = self._entry_key(self.current)
        target = None if save_as else self.saved_sources.get(key)
        if target is None:
            suggested = self.current.name.replace("\\", "/").split("/")[-1]
            suggested = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(suggested).stem) or "module"
            path, _ = QFileDialog.getSaveFileName(
                self, "Save recovered Python source",
                str(Path.home() / f"{suggested}.py"),
                "Python source (*.py)",
            )
            if not path:
                return False
            target = Path(path)
            if target.suffix.lower() != ".py":
                target = target.with_suffix(".py")
        try:
            target.write_text(self.view.toPlainText(), encoding="utf-8", newline="\n")
        except OSError as exc:
            QMessageBox.critical(self, "Save failed", str(exc))
            return False

        self.saved_sources[key] = target
        self.source_buffers[key] = self.view.toPlainText()
        self.unsaved_sources.discard(key)
        self._refresh_tab_labels()
        self.view.document().setModified(False)
        self.status.setText(f"Saved Python source to {target}. The input executable was not changed.")
        self.show_module(self.current)
        self._update_actions()
        return True

    def _change_values(self):
        if not self._can_edit():
            return
        from .value_editor import ValueEditor
        try:
            dialog = ValueEditor(self.view.toPlainText(), self)
        except SyntaxError as exc:
            QMessageBox.warning(self, 'Fix source syntax first', str(exc))
            return
        if dialog.exec() and dialog.result_source is not None:
            self.view.setPlainText(dialog.result_source)
            self.status.setText('Values updated in the source editor. Use Build edited EXE to export an executable.')

    def build_edited_exe(self):
        if not self.current or not self._can_edit() or self.build_process is not None:
            return
        if importlib.util.find_spec('PyInstaller') is None:
            QMessageBox.warning(self, 'Build tools unavailable', 'Install build tools with: python -m pip install "kestrel[build]"')
            return
        name = Path(self.current.name).stem + '-edited.exe'
        path, _ = QFileDialog.getSaveFileName(self, 'Save edited executable', str(Path.home() / name), 'Executable (*.exe)', options=QFileDialog.DontConfirmOverwrite)
        if not path:
            return
        try:
            source, output = prepare_quick_build(self.view.toPlainText(), Path(path))
            self._start_build(source, output, [], [], Path(path))
        except (OSError, ValueError, SyntaxError) as exc:
            QMessageBox.warning(self, 'Cannot build edited EXE', str(exc))

    def build_saved_python(self) -> None:
        if not self.current or not self._can_edit() or self.build_process is not None:
            return
        key = self._entry_key(self.current)
        if key in self.unsaved_sources:
            answer = QMessageBox.question(
                self, "Save before build",
                "Save the current Python edits before building?",
                QMessageBox.Yes | QMessageBox.Cancel,
                QMessageBox.Yes,
            )
            if answer != QMessageBox.Yes or not self.save_python():
                return

        source = self.saved_sources.get(key)
        if source is None or not source.is_file():
            if not self.save_python():
                return
            source = self.saved_sources.get(key)
        if source is None:
            return
        if importlib.util.find_spec("PyInstaller") is None:
            QMessageBox.warning(
                self, "PyInstaller is not installed",
                "Install the optional build tools with:\n\n"
                "python -m pip install \"kestrel[build]\"",
            )
            return

        support_files, _ = QFileDialog.getOpenFileNames(
            self,
            "Select optional Python modules to bundle (Cancel to skip)",
            str(source.parent),
            "Python files (*.py)",
        )
        support_sources = [Path(path).resolve() for path in support_files]
        try:
            modules = resolve_python_modules(source, support_sources)
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid Python modules", str(exc))
            return

        try:
            validate_sources([source, *support_sources])
        except (OSError, SyntaxError, UnicodeError) as exc:
            QMessageBox.warning(self, "Source cannot be built", f"Source validation failed before PyInstaller started:\n\n{exc}")
            return

        parent = QFileDialog.getExistingDirectory(
            self, "Choose a new output location", str(source.parent),
        )
        if not parent:
            return
        try:
            output_dir = reserve_build_directory(Path(parent), source.name)
            arguments = pyinstaller_arguments(source, output_dir, modules)
            (output_dir / "_work").mkdir()
            (output_dir / "_spec").mkdir()
        except OSError as exc:
            QMessageBox.critical(self, "Cannot create build directory", str(exc))
            return

        self._start_build(source, output_dir, modules, support_sources)

    def _start_build(self, source, output_dir, modules, support_sources, export_target=None):
        from ..core.build import python_command
        try:
            interpreter=python_command() if getattr(sys,'frozen',False) else [sys.executable]
        except (ValueError,OSError) as exc:
            QMessageBox.warning(self,'Build interpreter unavailable',str(exc))
            return
        arguments = pyinstaller_arguments(source, output_dir, modules)
        for folder in ('_work', '_spec'):
            (output_dir / folder).mkdir(exist_ok=True)
        name = source.stem
        self.active_export_target = export_target
        self.active_build_source = source
        self.active_build_inputs = list(dict.fromkeys([
            source.resolve(), *support_sources,
        ]))
        self.active_build_directory = output_dir
        self.active_build_name = name
        self.build_output = ""
        self.build_process = QProcess(self)
        self.build_process.setProgram(interpreter[0])
        self.build_process.setArguments(interpreter[1:]+arguments)
        self.build_process.setWorkingDirectory(str(source.parent))
        self.build_process.setProcessChannelMode(QProcess.MergedChannels)
        self.build_process.readyReadStandardOutput.connect(self._read_build_output)
        self.build_process.finished.connect(self._build_finished)
        self.build_process.errorOccurred.connect(self._build_error)
        self.build_action.setEnabled(False)
        self.status.setText(
            f"Building an executable from {len(self.active_build_inputs)} Python "
            f"file(s) in {output_dir}..."
        )
        self.build_process.start()

    def _read_build_output(self) -> None:
        if not self.build_process:
            return
        chunk = bytes(self.build_process.readAllStandardOutput()).decode("utf-8", "replace")
        self.build_output = (self.build_output + chunk)[-12000:]
        lines = [line.strip() for line in chunk.splitlines() if line.strip()]
        if lines:
            self.status.setText(lines[-1][:220])

    def _build_error(self, error) -> None:
        if self.build_process and error == QProcess.FailedToStart:
            detail = self.build_process.errorString()
            self.status.setText("Could not start PyInstaller.")
            QMessageBox.critical(self, "Build process could not start", detail)
            self.build_process = None
            self.active_build_source = None
            self.active_build_inputs = []
            self.active_build_directory = None
            self.active_build_name = ""
            self.active_export_target = None
            self._update_actions()

    def _build_finished(self, exit_code: int, _exit_status) -> None:
        self._read_build_output()
        self.build_process = None
        self._update_actions()
        source = self.active_build_source
        inputs = self.active_build_inputs
        output_dir = self.active_build_directory
        output_name = self.active_build_name
        self.active_build_source = None
        self.active_build_inputs = []
        self.active_build_directory = None
        self.active_build_name = ""
        export_target = self.active_export_target
        self.active_export_target = None
        if not source or not output_dir:
            return
        try:
            (output_dir / 'build.log').write_text(self.build_output, encoding='utf-8')
        except OSError:
            pass
        if exit_code == 0:
            executable = output_dir / f"{output_name}{'.exe' if os.name == 'nt' else ''}"
            if not executable.is_file():
                self.status.setText("Build finished, but the expected output file was not found.")
                return
            if export_target:
                try:
                    import shutil
                    with executable.open('rb') as original, export_target.open('xb') as exported:
                        shutil.copyfileobj(original, exported)
                except OSError as exc:
                    QMessageBox.warning(self, 'EXE built; export failed', f'The built EXE is available at {executable}.\n\n{exc}')
                    return
                executable = export_target
            self.status.setText(f"Build complete: {executable}")
            self.meta.set_properties("Build output", [
                ("Executable", str(executable)),
                ("Input Python files", "\n".join(str(path) for path in inputs)),
                ("Original executable", "Unchanged"),
            ])
        else:
            self.status.setText(f"Build failed (exit code {exit_code}).")
            QMessageBox.critical(
                self, "Build failed",
                self.build_output[-5000:] or f"PyInstaller exited with code {exit_code}.",
            )

    def _sync_decompiler_note(self) -> None:
        if self.decompiler.available:
            self.banner.setText(BANNER)
            self.banner.setToolTip(f"Selected engine: {self.engine_selector.currentText()}; pycdc: {self.decompiler.path or 'not installed'}")
        else:
            self.banner.setText(
                BANNER + " Approximate output requires pycdc; install it in ./tools or add it to PATH."
            )

