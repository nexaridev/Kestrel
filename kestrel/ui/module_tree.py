from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QLabel, QLineEdit, QTreeWidget, QTreeWidgetItem,
                               QVBoxLayout, QWidget)

from ..core.models import Kind, ModuleEntry, Status

GROUPS = [
    (Kind.ENTRYPOINT, "Application scripts"),
    (Kind.USER_MODULE, "Project modules"),
    (Kind.THIRD_PARTY, "Third-party packages"),
    (Kind.STDLIB, "Python standard library"),
    (Kind.NATIVE, "Native extensions"),
    (Kind.RESOURCE, "Resources"),
]
BADGE = {
    Status.DECOMPILED: "PY",
    Status.PARTIAL: "PART",
    Status.BYTECODE_ONLY: "BC",
    Status.NATIVE: "NAT",
    Status.FAILED: "ERR",
    Status.PENDING: "...",
    Status.EXTRACTED: "EXT",
}


class ModuleTree(QWidget):
    def __init__(self, on_pick, parent=None):
        super().__init__(parent)
        self._on_pick = on_pick
        self._entries: list[ModuleEntry] = []

        title = QLabel("EXPLORER")
        title.setObjectName("panelTitle")
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filter modules...")
        self.filter.setClearButtonEnabled(True)
        self.filter.textChanged.connect(self.rebuild)

        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setIndentation(14)
        self.tree.itemSelectionChanged.connect(self._picked)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 10, 10, 10)
        lay.setSpacing(8)
        lay.addWidget(title)
        lay.addWidget(self.filter)
        lay.addWidget(self.tree, 1)

    def set_entries(self, entries: list[ModuleEntry]) -> None:
        self._entries = entries
        self.rebuild()

    def refresh_item(self, entry: ModuleEntry) -> None:
        self.rebuild()

    def select_entry(self, entry: ModuleEntry) -> None:
        for index in range(self.tree.topLevelItemCount()):
            group = self.tree.topLevelItem(index)
            for child_index in range(group.childCount()):
                item = group.child(child_index)
                if item.data(0, Qt.UserRole) is entry:
                    self.tree.setCurrentItem(item)
                    return

    def rebuild(self) -> None:
        needle = self.filter.text().strip().casefold()
        selected = self.tree.currentItem()
        selected_entry = selected.data(0, Qt.UserRole) if selected else None
        was_blocked = self.tree.blockSignals(True)
        self.tree.clear()
        for kind, title in GROUPS:
            subset = [entry for entry in self._entries
                      if entry.kind is kind
                      and (not needle or needle in entry.name.casefold())]
            if not subset:
                continue
            root = QTreeWidgetItem([f"{title}  -  {len(subset)}"])
            root.setFlags(Qt.ItemIsEnabled)
            self.tree.addTopLevelItem(root)
            for entry in subset:
                badge = 'LUA' if entry.container == 'lua' else BADGE[entry.status]
                name = entry.name
                if entry.container in ('bebras','zlib-vfs') or entry.container == 'lua' and entry.origin_path.lower().endswith('.bin'):
                    name = name.replace('\\', '/').rsplit('/', 1)[-1]
                item = QTreeWidgetItem([f"{badge}  {name}"])
                item.setData(0, Qt.UserRole, entry)
                item.setToolTip(0, entry.name + '\nConfidence: '+entry.confidence + ('\n' + entry.notes if entry.notes else ''))
                root.addChild(item)
                if entry is selected_entry:
                    self.tree.setCurrentItem(item)
            root.setExpanded(True)
        self.tree.blockSignals(was_blocked)

    def _picked(self) -> None:
        items = self.tree.selectedItems()
        if not items:
            return
        entry = items[0].data(0, Qt.UserRole)
        if isinstance(entry, ModuleEntry):
            self._on_pick(entry)
