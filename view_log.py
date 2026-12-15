"""Visualizzatore del file di log di NetSweeper."""

from PySide6.QtGui import QFontDatabase, QTextCursor
from PySide6.QtWidgets import (
    QDialog, QHBoxLayout, QPlainTextEdit, QPushButton, QVBoxLayout,
)

from lang.language_manager import tr
from logger import LOG_FILE


class LogViewerDialog(QDialog):
    """Mostra il contenuto di ``logs/net_sweeper.log`` con possibilità di aggiornamento."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(tr("Log dell'applicazione"))
        self.resize(760, 480)
        lay = QVBoxLayout(self)

        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        self.text.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
        lay.addWidget(self.text, 1)

        row = QHBoxLayout()
        b_reload = QPushButton(tr("Aggiorna"))
        b_reload.clicked.connect(self.reload)
        row.addWidget(b_reload)
        row.addStretch()
        b_close = QPushButton(tr("Chiudi"))
        b_close.setStyleSheet("background-color:#d32f2f; color:#ffffff;")
        b_close.clicked.connect(self.accept)
        row.addWidget(b_close)
        lay.addLayout(row)

        self.reload()

    def reload(self):
        """Ricarica il contenuto del file di log (mostrando le ultime 2000 righe)."""
        try:
            lines = LOG_FILE.read_text(encoding="utf-8", errors="replace") \
                .splitlines()[-2000:]
            self.text.setPlainText("\n".join(lines) if lines
                                   else tr("(log vuoto)"))
        except OSError:
            self.text.setPlainText(
                f"{tr('Nessun file di log trovato in:')}\n{LOG_FILE}")
        self.text.moveCursor(QTextCursor.End)
