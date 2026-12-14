"""Ricerca CVE su NVD (National Vulnerability Database) per NetSweeper.

Usa l'API pubblica 2.0 di NVD (``services.nvd.nist.gov``), che non richiede
chiavi per un uso occasionale (rate limit ~5 richieste / 30 s). Con la
chiave ``nvd_api_key`` in ``config.json`` il limite sale a ~50/30 s.
"""

import json
import re
import urllib.parse
import urllib.request

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QDialog, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QPushButton,
    QTableWidget, QTableWidgetItem, QVBoxLayout,
)

import config
from lang.language_manager import tr
from version import VERSION

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# regex sul banner (primo gruppo = versione, se presente) -> (parte, vendor,
# product) del CPE 2.3. Ordinata per specificità: i pattern più precisi vanno
# in testa perché il primo che corrisponde vince.
BANNER_CPE = [
    (re.compile(p, re.I), part, vendor, product)
    for p, part, vendor, product in (
        (r"Microsoft-IIS/(\d[\w.-]*)", "a", "microsoft",
         "internet_information_services"),
        (r"Apache-Coyote(?:/(\d[\w.-]*))?", "a", "apache", "tomcat"),
        (r"Apache(?:\s*httpd)?/(\d[\w.-]*)", "a", "apache", "http_server"),
        (r"nginx/(\d[\w.-]*)", "a", "nginx", "nginx"),
        (r"lighttpd/(\d[\w.-]*)", "a", "lighttpd", "lighttpd"),
        (r"mini_httpd/(\d[\w.-]*)", "a", "acme", "mini_httpd"),
        (r"thttpd/(\d[\w.-]*)", "a", "acme", "thttpd"),
        (r"Jetty\((\d[\w.-]*)", "a", "eclipse", "jetty"),
        (r"Tomcat/(\d[\w.-]*)", "a", "apache", "tomcat"),
        (r"LiteSpeed", "a", "litespeed_technologies",
         "litespeed_web_server"),
        (r"WebLogic", "a", "oracle", "weblogic_server"),
        (r"GlassFish", "a", "oracle", "glassfish_server"),
        (r"WildFly[/ ](\d[\w.-]*)", "a", "redhat", "wildfly"),
        (r"JBoss", "a", "redhat", "jboss_enterprise_application_platform"),
        (r"Werkzeug/(\d[\w.-]*)", "a", "palletsprojects", "werkzeug"),
        (r"CherryPy/(\d[\w.-]*)", "a", "cherrypy", "cherrypy"),
        (r"node(?:\.js)?/v?(\d[\w.-]*)", "a", "nodejs", "node.js"),
        (r"OpenSSL/(\d[\w.-]*)", "a", "openssl", "openssl"),
        (r"PHP/(\d[\w.-]*)", "a", "php", "php"),
        (r"OpenSSH[_ ](\d[\w.-]*)", "a", "openbsd", "openssh"),
        (r"[Dd]ropbear[_ ](\d[\w.-]*)", "a", "matt_johnston", "dropbear_ssh"),
        (r"vsftpd (\d[\w.-]*)", "a", "vsftpd_project", "vsftpd"),
        (r"ProFTPD (\d[\w.-]*)", "a", "proftpd_project", "proftpd"),
        (r"Pure-?FTPd", "a", "pureftpd", "pure-ftpd"),
        (r"FileZilla Server[/ ](\d[\w.-]*)", "a", "filezilla-project",
         "filezilla_server"),
        (r"Exim (\d[\w.-]*)", "a", "exim", "exim"),
        (r"Dovecot", "a", "dovecot", "dovecot"),
        (r"Postfix", "a", "postfix", "postfix"),
        (r"squid/(\d[\w.-]*)", "a", "squid-cache", "squid"),
        (r"HAProxy[/ ](\d[\w.-]*)", "a", "haproxy", "haproxy"),
        (r"[Vv]arnish(?:/(\d[\w.-]*))?", "a", "varnish-software",
         "varnish_cache"),
        (r"MySQL[/ ](\d[\w.-]*)", "a", "mysql", "mysql"),
        (r"MariaDB[/ ](\d[\w.-]*)", "a", "mariadb", "mariadb"),
        (r"PostgreSQL[/ ](\d[\w.-]*)", "a", "postgresql", "postgresql"),
        (r"Microsoft SQL Server[/ ](\d[\w.-]*)", "a", "microsoft",
         "sql_server"),
        (r"Redis[/ ]v?(\d[\w.-]*)", "a", "redis", "redis"),
        (r"MongoDB[/ ](\d[\w.-]*)", "a", "mongodb", "mongodb"),
        (r"Elasticsearch[/ ](\d[\w.-]*)", "a", "elastic", "elasticsearch"),
        (r"Kibana[/ ](\d[\w.-]*)", "a", "elastic", "kibana"),
        (r"memcached[/ ](\d[\w.-]*)", "a", "memcached", "memcached"),
        (r"Zookeeper version: (\d[\w.-]*)", "a", "apache", "zookeeper"),
        (r"Kafka[/ ](\d[\w.-]*)", "a", "apache", "kafka"),
        (r"CouchDB[/ ](\d[\w.-]*)", "a", "apache", "couchdb"),
        (r"RabbitMQ[/ ](\d[\w.-]*)", "a", "pivotal_software", "rabbitmq"),
        (r"Asterisk", "a", "digium", "asterisk"),
        (r"dnsmasq-?(\d[\w.-]*)", "a", "thekelleys", "dnsmasq"),
        (r"(?:BIND|named)[/ ](\d[\w.-]*)", "a", "isc", "bind"),
        (r"Mosquitto[/ ](\d[\w.-]*)", "a", "eclipse", "mosquitto"),
        (r"OpenVPN[/ ](\d[\w.-]*)", "a", "openvpn", "openvpn"),
        (r"Samba[/ ](\d[\w.-]*)", "a", "samba", "samba"),
        (r"Grafana[/ ](\d[\w.-]*)", "a", "grafana", "grafana"),
        (r"Jenkins[/ ](\d[\w.-]*)", "a", "jenkins", "jenkins"),
        (r"MiniUPnPd?[/ ](\d[\w.-]*)", "a", "miniupnp_project", "miniupnpd"),
        (r"OpenWrt[/ ](\d[\w.-]*)", "o", "openwrt", "openwrt"),
        (r"RouterOS[/ ](\d[\w.-]*)", "o", "mikrotik", "routeros"),
        (r"Cisco IOS", "o", "cisco", "ios"),
    )
]


def cpe_from_banner(banner: str) -> str | None:
    """Ricava un CPE 2.3 dal banner di un servizio noto.

    Restituisce il primo prodotto riconosciuto in ``BANNER_CPE`` nella forma
    ``cpe:2.3:<part>:<vendor>:<product>:<version>:*:*:*:*:*:*:*`` (versione
    ``*`` se il banner non la riporta), oppure ``None``.
    """
    for rx, part, vendor, product in BANNER_CPE:
        m = rx.search(banner)
        if m:
            version = (m.group(1) if m.lastindex else "") or "*"
            return (f"cpe:2.3:{part}:{vendor}:{product}:{version}"
                    ":*:*:*:*:*:*:*")
    return None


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


def _query(params: dict, timeout: float) -> list[dict]:
    """Interroga l'API NVD e restituisce le CVE normalizzate."""
    qs = urllib.parse.urlencode(params)
    headers = {"User-Agent": f"NetSweeper/{VERSION}"}
    api_key = str(config.get("nvd_api_key", "")).strip()
    if api_key:  # chiave opzionale: estende il rate limit dell'API
        headers["apiKey"] = api_key
    req = urllib.request.Request(f"{NVD_API}?{qs}", headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return parse_nvd(json.loads(resp.read().decode("utf-8")))


def search(keyword: str, limit: int = 8, timeout: float = 20) -> list[dict]:
    """Cerca CVE per parola chiave sull'API NVD.

    Solleva eccezioni di rete/JSON al chiamante.
    """
    return _query({"keywordSearch": keyword, "resultsPerPage": int(limit)},
                  timeout)


def search_cpe(cpe: str, limit: int = 8, timeout: float = 20) -> list[dict]:
    """Cerca CVE per CPE 2.3 sull'API NVD (corrispondenza esatta).

    Solleva eccezioni di rete/JSON al chiamante.
    """
    return _query({"cpeName": cpe, "resultsPerPage": int(limit)}, timeout)


class CveDialog(QDialog):
    """Dialog per cercare CVE per parola chiave o per CPE dal banner."""

    def __init__(self, parent=None, keyword: str = "", banner: str = ""):
        """Costruisce il dialog.

        ``keyword`` precompila la ricerca per parola chiave; da ``banner``
        si prova a ricavare un CPE 2.3 (``cpe_from_banner``) per una ricerca
        più precisa, con ripiego automatico sulla parola chiave se il CPE
        non produce risultati.
        """
        super().__init__(parent)
        self.setWindowTitle(tr("Ricerca CVE (NVD)"))
        self.resize(780, 520)
        self._cpe = cpe_from_banner(banner) if banner else None
        lay = QVBoxLayout(self)

        top = QHBoxLayout()
        self.kw = QLineEdit(keyword)
        self.kw.setPlaceholderText(tr("es. Apache 2.4.49, OpenSSH 7.4…"))
        self.kw.returnPressed.connect(self._do_search)
        top.addWidget(self.kw, 1)
        btn = QPushButton(tr("Cerca"))
        btn.clicked.connect(self._do_search)
        top.addWidget(btn)
        if self._cpe:
            btn_cpe = QPushButton(tr("Cerca per CPE"))
            btn_cpe.setToolTip(self._cpe)
            btn_cpe.clicked.connect(self._search_cpe)
            top.addWidget(btn_cpe)
        lay.addLayout(top)

        self.note = QLabel()
        self.note.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lay.addWidget(self.note)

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

        if self._cpe:
            self._search_cpe()
        elif keyword:
            self._do_search()

    def _fill(self, results: list[dict]):
        """Popola la tabella con i risultati della ricerca."""
        self.table.setRowCount(len(results))
        for r, c in enumerate(results):
            self.table.setItem(r, 0, QTableWidgetItem(c["id"]))
            self.table.setItem(r, 1, QTableWidgetItem(c["severity"]))
            self.table.setItem(r, 2, QTableWidgetItem(c["score"]))
            self.table.setItem(r, 3, QTableWidgetItem(c["description"]))
        if not results:
            self.table.setRowCount(1)
            self.table.setItem(0, 0, QTableWidgetItem(tr("Nessun risultato")))

    def _search_cpe(self):
        """Cerca le CVE del CPE rilevato dal banner; ripiego su keyword."""
        self.table.setRowCount(0)
        try:
            results = search_cpe(self._cpe)
        except Exception as e:  # noqa: BLE001
            self.table.setRowCount(1)
            self.table.setItem(0, 0, QTableWidgetItem(tr("Errore")))
            self.table.setItem(0, 3, QTableWidgetItem(str(e)))
            return
        if not results and self.kw.text().strip():
            # vendor/prodotto nel dizionario NVD può differire: ripiego
            self.note.setText(f"{tr('Nessun risultato per il CPE')} "
                              f"{self._cpe} — {tr('ripiego su parola chiave')}")
            self._do_search()
            return
        self.note.setText(f"{tr('Risultati per CPE')} {self._cpe}")
        self._fill(results)

    def _do_search(self):
        """Esegue la ricerca per parola chiave e popola la tabella."""
        kw = self.kw.text().strip()
        if not kw:
            return
        self.table.setRowCount(0)
        self.note.setText(f"{tr('Ricerca per parola chiave')}: {kw}")
        try:
            results = search(kw)
        except Exception as e:  # noqa: BLE001
            self.table.setRowCount(1)
            self.table.setItem(0, 0, QTableWidgetItem(tr("Errore")))
            self.table.setItem(0, 3, QTableWidgetItem(str(e)))
            return
        self._fill(results)

    def _open(self, item):
        """Apre la pagina NVD della CVE della riga selezionata."""
        cve = self.table.item(item.row(), 0)
        if cve and cve.text().startswith("CVE-"):
            QDesktopServices.openUrl(
                QUrl(f"https://nvd.nist.gov/vuln/detail/{cve.text()}"))
