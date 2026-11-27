"""Ricerca CVE su NVD (National Vulnerability Database) per NetSweeper.

Usa l'API pubblica 2.0 di NVD (``services.nvd.nist.gov``), che non richiede
chiavi per un uso occasionale (rate limit ~5 richieste / 30 s).
"""

import json
import urllib.parse
import urllib.request

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QDialog, QHBoxLayout, QHeaderView, QLineEdit, QPushButton, QTableWidget,
    QTableWidgetItem, QVBoxLayout,
)

from lang.language_manager import tr
from version import VERSION

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def parse_nvd(payload: dict) -> list[dict]:
    """Estrae le CVE da una risposta dell'API NVD 2.0.

    Restituisce una lista di dict ``{id, severity, score, published,
    description}`` ordinati per score decrescente (mancanti in coda).
    """
    out = []
    for v in payload.get("vulnerabilities", []):
        c = v.get("cve", {})
        desc = next((d["value"] for d in c.get("descriptions", [])
                     if d.get("lang") == "en"), "")
        metrics = c.get("metrics", {})
        score = severity = ""
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                m = metrics[key][0]
                data = m.get("cvssData", {})
                score = str(data.get("baseScore", ""))
                severity = m.get("baseSeverity") or data.get("baseSeverity", "")
                break
        out.append({"id": c.get("id", ""), "severity": severity,
                    "score": score, "published": c.get("published", "")[:10],
                    "description": desc})
    out.sort(key=lambda c: float(c["score"] or 0), reverse=True)
    return out


def search(keyword: str, limit: int = 8, timeout: float = 20) -> list[dict]:
    """Cerca CVE per parola chiave sull'API NVD.

    Solleva eccezioni di rete/JSON al chiamante.
    """
    params = urllib.parse.urlencode({"keywordSearch": keyword,
                                     "resultsPerPage": int(limit)})
    req = urllib.request.Request(f"{NVD_API}?{params}",
                                 headers={"User-Agent": f"NetSweeper/{VERSION}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return parse_nvd(json.loads(resp.read().decode("utf-8")))


class CveDialog(QDialog):
    """Dialog per cercare CVE per parola chiave (es. nome servizio/versione)."""

    def __init__(self, parent=None, keyword: str = ""):
        """Costruisce il dialog; ``keyword`` precompila la ricerca."""
        super().__init__(parent)
        self.setWindowTitle(tr("Ricerca CVE (NVD)"))
        self.resize(780, 520)
        lay = QVBoxLayout(self)

        top = QHBoxLayout()
        self.kw = QLineEdit(keyword)
        self.kw.setPlaceholderText(tr("es. Apache 2.4.49, OpenSSH 7.4…"))
        self.kw.returnPressed.connect(self._do_search)
        top.addWidget(self.kw, 1)
        btn = QPushButton(tr("Cerca"))
        btn.clicked.connect(self._do_search)
        top.addWidget(btn)
        lay.addLayout(top)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(
            [tr("CVE"), tr("Severità"), tr("Score"), tr("Descrizione")])
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.Stretch)
        self.table.itemDoubleClicked.connect(self._open)
        lay.addWidget(self.table, 1)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        close = QPushButton(tr("Chiudi"))
        close.setStyleSheet("background:#c00;color:white;font-weight:bold;")
        close.clicked.connect(self.reject)
        btn_row.addWidget(close)
        lay.addLayout(btn_row)

        if keyword:
            self._do_search()

    def _do_search(self):
        """Esegue la ricerca e popola la tabella."""
        kw = self.kw.text().strip()
        if not kw:
            return
        self.table.setRowCount(0)
        try:
            results = search(kw)
        except Exception as e:  # noqa: BLE001
            self.table.setRowCount(1)
            self.table.setItem(0, 0, QTableWidgetItem(tr("Errore")))
            self.table.setItem(0, 3, QTableWidgetItem(str(e)))
            return
        self.table.setRowCount(len(results))
        for r, c in enumerate(results):
            self.table.setItem(r, 0, QTableWidgetItem(c["id"]))
            self.table.setItem(r, 1, QTableWidgetItem(c["severity"]))
            self.table.setItem(r, 2, QTableWidgetItem(c["score"]))
            self.table.setItem(r, 3, QTableWidgetItem(c["description"]))
        if not results:
            self.table.setRowCount(1)
            self.table.setItem(0, 0, QTableWidgetItem(tr("Nessun risultato")))

    def _open(self, item):
        """Apre la pagina NVD della CVE della riga selezionata."""
        cve = self.table.item(item.row(), 0)
        if cve and cve.text().startswith("CVE-"):
            QDesktopServices.openUrl(
                QUrl(f"https://nvd.nist.gov/vuln/detail/{cve.text()}"))
