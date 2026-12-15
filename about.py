"""Dialog «Informazioni» di NetSweeper."""

from PySide6.QtCore import Qt

from lang.language_manager import tr
from PySide6.QtWidgets import (
    QDialog, QHBoxLayout, QLabel, QPushButton, QVBoxLayout,
)

from version import VERSION

APP_NAME = "NetSweeper"
ORGANIZATION = "Tuxxle"
AUTHOR = "Nsfr750"
WEBSITE = "https://www.tuxxle.org"
GITHUB = "https://github.com/Nsfr750"
EMAIL = "nsfr750@yandex.com"
COPYRIGHT = "© Copyright 2024-2026 Nsfr750 - All rights reserved."
LICENSE = "GPLv3"


class AboutDialog(QDialog):
    """Finestra «Informazioni sull'applicazione»: versione, autore, licenza."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"{tr('Informazioni su')} {APP_NAME}")
        self.setModal(True)
        self.setMinimumWidth(420)
        lay = QVBoxLayout(self)

        title = QLabel(f"<h2>{APP_NAME}</h2>")
        title.setAlignment(Qt.AlignCenter)
        lay.addWidget(title)

        info = QLabel(
            f"<p align='center'><b>{tr('Versione')} {VERSION}</b><br>"
            f"{tr('Scanner di rete e rilevatore di esposizioni rischiose.')}</p>"
            f"<p align='center'>{tr('Sviluppato da')} <b>{AUTHOR}</b> — {ORGANIZATION}<br>"
            f"<a href='{WEBSITE}'>{WEBSITE}</a><br>"
            f"<a href='{GITHUB}'>{GITHUB}</a><br>"
            f"<a href='mailto:{EMAIL}'>{EMAIL}</a></p>"
            f"<p align='center'><small>{COPYRIGHT}<br>"
            f"{tr('Licenza')} {LICENSE}</small></p>"
            f"<p align='center'><small>{tr('Usare solo su reti e sistemi per cui si ha '
                                           'un\'autorizzazione esplicita.')}</small></p>")
        info.setOpenExternalLinks(True)
        info.setTextFormat(Qt.RichText)
        info.setWordWrap(True)
        lay.addWidget(info)

        row = QHBoxLayout()
        row.addStretch()
        b_close = QPushButton(tr("Chiudi"))
        b_close.setStyleSheet("background-color:#d32f2f; color:#ffffff;")
        b_close.clicked.connect(self.accept)
        row.addWidget(b_close)
        lay.addLayout(row)
