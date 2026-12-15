"""Dialog dello storico delle scansioni di NetSweeper (database SQLite)."""

from PySide6.QtWidgets import (
    QAbstractItemView, QDialog, QHBoxLayout, QMessageBox, QPushButton,
    QTableWidget, QTableWidgetItem, QVBoxLayout,
)

import db
from lang.language_manager import tr


class HistoryDialog(QDialog):
    """Elenca le scansioni salvate e permette di caricarle o eliminarle.

    ``on_load`` è una callback ``(scan: dict) -> None`` invocata quando
    l'utente sceglie «Carica»: riceve il dizionario di ``db.get_scan``.
    """

    COLS = ["ID", "Data", "Bersagli", "Host", "Porte", "Problemi"]

    def __init__(self, parent=None, on_load=None):
        super().__init__(parent)
        self.on_load = on_load
        self.setWindowTitle(tr("Storico scansioni"))
        self.resize(720, 420)
        lay = QVBoxLayout(self)

        self.table = QTableWidget(0, len(self.COLS))
        self.table.setHorizontalHeaderLabels([tr(c) for c in self.COLS])
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        lay.addWidget(self.table, 1)

        row = QHBoxLayout()
        b_load = QPushButton(tr("Carica"))
        b_del = QPushButton(tr("Elimina"))
        b_reload = QPushButton(tr("Aggiorna"))
        b_close = QPushButton(tr("Chiudi"))
        b_close.setStyleSheet("background-color:#d32f2f; color:#ffffff;")
        for b in (b_load, b_del, b_reload):
            row.addWidget(b)
        row.addStretch()
        row.addWidget(b_close)
        lay.addLayout(row)

        b_load.clicked.connect(self.do_load)
        b_del.clicked.connect(self.do_delete)
        b_reload.clicked.connect(self.refresh)
        b_close.clicked.connect(self.accept)
        self.table.doubleClicked.connect(lambda *_: self.do_load())
        self.refresh()

    def refresh(self):
        """Ricarica l'elenco delle scansioni dal database."""
        self._scans = db.list_scans()
        self.table.setRowCount(0)
        for s in self._scans:
            i = self.table.rowCount()
            self.table.insertRow(i)
            for c, v in enumerate((s["id"], s["started"], s["targets"],
                                   s["n_hosts"], s["n_ports"], s["n_findings"])):
                self.table.setItem(i, c, QTableWidgetItem(str(v)))
        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setStretchLastSection(True)

    def _selected_ids(self) -> list[int]:
        """Id delle scansioni selezionate (supporta la multi-selezione)."""
        rows = {idx.row() for idx in self.table.selectedIndexes()}
        return [int(self.table.item(r, 0).text())
                for r in sorted(rows) if self.table.item(r, 0)]

    def _selected_id(self) -> int | None:
        """Restituisce l'id della prima scansione selezionata, o None."""
        ids = self._selected_ids()
        return ids[0] if ids else None

    def do_load(self):
        """Carica la scansione selezionata nella finestra principale."""
        sid = self._selected_id()
        if sid is None:
            QMessageBox.information(self, tr("Nessuna selezione"),
                                    tr("Seleziona una scansione da caricare."))
            return
        scan = db.get_scan(sid)
        if scan is None:
            return
        if self.on_load:
            self.on_load(scan)
        self.accept()

    def do_delete(self):
        """Elimina le scansioni selezionate previa conferma."""
        ids = self._selected_ids()
        if not ids:
            return
        if len(ids) == 1:
            msg = tr("Eliminare la scansione #{sid}?").format(sid=ids[0])
        else:
            msg = f"{tr('Eliminare le scansioni selezionate')} ({len(ids)})?"
        if QMessageBox.question(self, tr("Elimina"), msg) == QMessageBox.Yes:
            for sid in ids:
                db.delete_scan(sid)
            self.refresh()
