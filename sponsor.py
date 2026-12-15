"""Dialog «Sponsor» di NetSweeper con QR code per le donazioni.

I QR sono generati dalla sola matrice di ``qrcode`` e disegnati con
``QPainter``: nessuna dipendenza da PIL/pillow.
"""

from PySide6.QtCore import Qt
from PySide6.QtGui import QPainter, QPixmap
from lang.language_manager import tr

from PySide6.QtWidgets import (
    QDialog, QGroupBox, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget,
)

PAYPAL_URL = "https://paypal.me/3dmega"
MONERO_ADDRESS = ("47Jc6MC47WJVFhiQFYwHyBNQP5BEsjUPG6tc8R37FwcTY8K5Y3LvFzveSXo"
                  "GiaDQSxDrnCUBJ5WBj6Fgmsfix8VPD4w3gXF")


def qr_pixmap(data: str, box: int = 5, border: int = 2) -> QPixmap:
    """Genera un QR code come QPixmap usando la matrice di qrcode (senza PIL)."""
    import qrcode  # import differito: il pacchetto è opzionale per il resto dell'app

    qr = qrcode.QRCode(border=border, box_size=box)
    qr.add_data(data)
    qr.make(fit=True)
    matrix = qr.get_matrix()
    size = len(matrix) * box
    pm = QPixmap(size, size)
    pm.fill(Qt.white)
    p = QPainter(pm)
    p.setPen(Qt.NoPen)
    p.setBrush(Qt.black)
    for y, row in enumerate(matrix):
        for x, filled in enumerate(row):
            if filled:
                p.drawRect(x * box, y * box, box, box)
    p.end()
    return pm


def _donation_box(title: str, qr_data: str, text_html: str) -> QGroupBox:
    """Costruisce un riquadro con QR a sinistra e testo/link a destra."""
    box = QGroupBox(title)
    row = QHBoxLayout(box)
    qr = QLabel()
    qr.setPixmap(qr_pixmap(qr_data))
    qr.setFixedSize(qr.pixmap().size())
    row.addWidget(qr)
    lbl = QLabel(text_html)
    lbl.setOpenExternalLinks(True)
    lbl.setTextFormat(Qt.RichText)
    lbl.setTextInteractionFlags(Qt.TextBrowserInteraction)
    lbl.setWordWrap(True)
    row.addWidget(lbl, 1)
    return box


class SponsorDialog(QDialog):
    """Finestra per sostenere il progetto: PayPal e Monero con QR code."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(tr("Supporta NetSweeper"))
        self.setModal(True)
        lay = QVBoxLayout(self)

        lay.addWidget(QLabel(
            tr("NetSweeper è software libero. Se lo trovi utile, "
               "puoi sostenere lo sviluppo con una donazione:")))

        lay.addWidget(_donation_box(
            "PayPal", PAYPAL_URL,
            f"<b>PayPal</b><br><a href='{PAYPAL_URL}'>{PAYPAL_URL}</a><br>"
            f"<small>{tr('Inquadra il QR per aprire la pagina di donazione.')}</small>"))

        monero_uri = f"monero:{MONERO_ADDRESS}"
        lay.addWidget(_donation_box(
            "Monero (XMR)", monero_uri,
            f"<b>Monero</b><br><small style='font-family:monospace;'>"
            f"{MONERO_ADDRESS}</small><br>"
            f"<small>{tr('Inquadra il QR con un wallet compatibile URI monero:.')}</small>"))

        row = QHBoxLayout()
        row.addStretch()
        b_close = QPushButton(tr("Chiudi"))
        b_close.setStyleSheet("background-color:#d32f2f; color:#ffffff;")
        b_close.clicked.connect(self.accept)
        row.addWidget(b_close)
        lay.addLayout(row)
