"""Configurazione persistente di NetSweeper (file ``config.json``).

Salva le preferenze utente (lingua, tema, chiave pubblica per la verifica
delle regole remote, ultima configurazione di scansione) accanto
all'applicazione. Gli errori di I/O sono tollerati: senza file o senza
permessi di scrittura si usano i default.
"""

import json
import os

CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "config.json")

_cache: dict | None = None


def load() -> dict:
    """Legge la configurazione da disco (cache inclusa)."""
    global _cache
    if _cache is None:
        try:
            with open(CONFIG_FILE, encoding="utf-8") as fh:
                _cache = json.load(fh)
            if not isinstance(_cache, dict):
                _cache = {}
        except (OSError, ValueError):
            _cache = {}
    return _cache


def save() -> None:
    """Scrive la configurazione corrente su disco (best-effort)."""
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as fh:
            json.dump(load(), fh, indent=2, ensure_ascii=False)
    except OSError:
        pass


def get(key: str, default=None):
    """Restituisce un valore di configurazione o ``default``."""
    return load().get(key, default)


def set(key: str, value) -> None:  # noqa: A001 - nome intenzionale
    """Imposta un valore di configurazione e salva subito su disco."""
    load()[key] = value
    save()
