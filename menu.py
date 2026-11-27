"""Costruzione della barra dei menu di NetSweeper."""

from PySide6.QtGui import QAction

from about import AboutDialog
from help import HelpDialog
from lang.language_manager import language, tr
from sponsor import SponsorDialog
from view_log import LogViewerDialog


def _action(menu, label, window, slot):
    """Crea una QAction tradotta collegata a ``slot`` e la aggiunge al menu."""
    act = QAction(tr(label), window)
    act.triggered.connect(slot)
    menu.addAction(act)
    return act


def build_menu(window) -> None:
    """Crea i menu File / Strumenti / Aiuto sulla ``MainWindow``.

    ``window`` deve esporre i metodi ``export``, ``save_report``, ``open_rules``,
    ``show_history``, ``compare_export``, ``update_rules_online``,
    ``save_profile``, ``load_profile``, ``switch_language`` e ``close``.
    """
    mb = window.menuBar()

    m_file = mb.addMenu(tr("&File"))
    _action(m_file, "Salva profilo…", window, window.save_profile)
    _action(m_file, "Carica profilo…", window, window.load_profile)
    m_file.addSeparator()
    _action(m_file, "Esporta dati…", window, window.export)
    _action(m_file, "Report HTML/PDF…", window, window.save_report)
    m_file.addSeparator()
    _action(m_file, "Esci", window, window.close)

    m_tools = mb.addMenu(tr("&Strumenti"))
    _action(m_tools, "Regole di rilevamento…", window, window.open_rules)
    _action(m_tools, "Aggiorna regole online…", window, window.update_rules_online)
    m_tools.addSeparator()
    _action(m_tools, "Storico scansioni…", window, window.show_history)
    _action(m_tools, "Confronta con export JSON…", window, window.compare_export)
    m_tools.addSeparator()
    _action(m_tools, "Visualizza log…", window,
            lambda: LogViewerDialog(window).exec())
    m_tools.addSeparator()
    _action(m_tools, "Cerca CVE (NVD)…", window, window.show_cve_search)
    m_tools.addSeparator()
    m_lang = m_tools.addMenu(tr("Lingua / Language"))
    for code, label in (("it", "Italiano"), ("en", "English")):
        act = QAction(label, window)
        act.setCheckable(True)
        act.setChecked(language() == code)
        act.triggered.connect(
            lambda checked=False, c=code: window.switch_language(c))
        m_lang.addAction(act)
    m_theme = m_tools.addMenu(tr("Tema / Theme"))
    import config as _cfg
    for mode, label in (("light", tr("Chiaro / Light")),
                        ("dark", tr("Scuro / Dark"))):
        act = QAction(label, window)
        act.setCheckable(True)
        act.setChecked(_cfg.get("theme", "light") == mode)
        act.triggered.connect(
            lambda checked=False, m=mode: window.switch_theme(m))
        m_theme.addAction(act)

    m_help = mb.addMenu(tr("&Aiuto"))
    _action(m_help, "Guida…", window, lambda: HelpDialog(window).exec())
    _action(m_help, "Sostieni il progetto…", window,
            lambda: SponsorDialog(window).exec())
    m_help.addSeparator()
    _action(m_help, "Informazioni…", window, lambda: AboutDialog(window).exec())
