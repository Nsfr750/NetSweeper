"""Temi dell'interfaccia di NetSweeper (chiaro/scuro).

Il tema scuro usa una palette scura sullo stile Fusion; il tema chiaro
ripristina la palette standard dello stile corrente. La scelta viene
persistita in ``config.json`` tramite il modulo ``config``.
"""

from PySide6.QtGui import QColor, QPalette

import config

THEMES = ("light", "dark")


def _dark_palette() -> QPalette:
    """Costruisce la palette per il tema scuro."""
    p = QPalette()
    base, alt, text = QColor(35, 35, 35), QColor(53, 53, 53), QColor(220, 220, 220)
    p.setColor(QPalette.ColorRole.Window, QColor(45, 45, 45))
    p.setColor(QPalette.ColorRole.WindowText, text)
    p.setColor(QPalette.ColorRole.Base, QColor(25, 25, 25))
    p.setColor(QPalette.ColorRole.AlternateBase, base)
    p.setColor(QPalette.ColorRole.ToolTipBase, alt)
    p.setColor(QPalette.ColorRole.ToolTipText, text)
    p.setColor(QPalette.ColorRole.Text, text)
    p.setColor(QPalette.ColorRole.Button, base)
    p.setColor(QPalette.ColorRole.ButtonText, text)
    p.setColor(QPalette.ColorRole.BrightText, QColor(255, 100, 100))
    p.setColor(QPalette.ColorRole.Link, QColor(66, 165, 245))
    p.setColor(QPalette.ColorRole.Highlight, QColor(60, 100, 160))
    p.setColor(QPalette.ColorRole.HighlightedText, QColor(255, 255, 255))
    p.setColor(QPalette.ColorRole.PlaceholderText, QColor(150, 150, 150))
    disabled = QColor(120, 120, 120)
    for role in (QPalette.ColorRole.WindowText, QPalette.ColorRole.Text,
                 QPalette.ColorRole.ButtonText):
        p.setColor(QPalette.ColorGroup.Disabled, role, disabled)
    return p


def apply(app, mode: str) -> bool:
    """Applica il tema ``mode`` ("light"|"dark") all'applicazione.

    Restituisce ``True`` se il tema è stato applicato, ``False`` se il nome
    non è riconosciuto.
    """
    if mode not in THEMES:
        return False
    if mode == "dark":
        app.setPalette(_dark_palette())
    else:
        app.setPalette(app.style().standardPalette())
    return True


def set_theme(app, mode: str) -> None:
    """Applica il tema e lo salva nella configurazione."""
    if apply(app, mode):
        config.set("theme", mode)
