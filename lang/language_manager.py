"""Gestore della lingua dell'interfaccia di NetSweeper.

Uso::

    from lang.language_manager import tr, set_language, language

    lbl = QLabel(tr("Configurazione"))
    set_language("en")

La chiave di traduzione è il testo sorgente in italiano: se una stringa non ha
traduzione per la lingua attiva viene restituito il testo originale.
"""

from lang.translations import LANGUAGES, TRANSLATIONS

_current = "it"


def language() -> str:
    """Restituisce il codice della lingua attiva (es. ``"it"``, ``"en"``)."""
    return _current


def set_language(code: str) -> bool:
    """Imposta la lingua attiva. Restituisce False se il codice non è supportato."""
    global _current
    if code not in LANGUAGES:
        return False
    _current = code
    return True


def tr(text: str) -> str:
    """Traduce ``text`` nella lingua attiva; senza traduzione restituisce il testo."""
    return TRANSLATIONS.get(_current, {}).get(text, text)
