#!/usr/bin/env python3
"""
NetSweeper - sweeper di rete con interfaccia PySide6.

Funzioni:
  * discovery host (ping + fallback TCP)
  * scansione porte TCP e UDP multi-thread
  * identificazione servizi / banner grabbing
  * rilevamento di esposizioni rischiose e versioni note come vulnerabili/obsolete
  * regole di rilevamento personalizzabili: editor integrato e import/export da file JSON
  * esportazione dati (JSON / CSV) e report professionale (HTML / PDF)

USARE SOLO SU RETI E SISTEMI PER CUI SI HA UN'AUTORIZZAZIONE ESPLICITA.

Requisiti:  pip install PySide6

Formato del file JSON delle regole (vedi anche "Regole… > Esporta regole"):
{
  "port_rules": [
    {"protocol": "tcp", "port": 8080, "severity": "MEDIA",
     "title": "Pannello di gestione esposto",
     "description": "...", "remediation": "..."}
  ],
  "version_rules": [
    {"protocol": "any", "pattern": "nginx/1\\.1[0-5]\\.", "severity": "ALTA",
     "title": "nginx obsoleto", "description": "...", "remediation": "..."}
  ]
}
severity: CRITICA | ALTA | MEDIA | BASSA | INFO (accettati anche critical/high/medium/low).
protocol: tcp | udp | any.  "pattern" è una regex (case-insensitive) applicata al banner.
"""
import argparse
import json
import os
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from PySide6.QtCore import QMarginsF, Qt, QThread, QTimer, QUrl, Signal
from PySide6.QtGui import (
    QColor, QDesktopServices, QIcon, QPageLayout, QPageSize, QPdfWriter,
    QTextDocument,
)
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog,
    QDoubleSpinBox, QFileDialog, QFormLayout, QGroupBox,
    QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow, QMessageBox,
    QPlainTextEdit, QProgressBar, QPushButton, QSpinBox, QTableWidget,
    QInputDialog, QTableWidgetItem, QTabWidget, QTreeWidget, QTreeWidgetItem,
    QVBoxLayout, QWidget,
)

import config
import db
import ed25519
from engine import *  # noqa: F401,F403  (motore di scansione)
from engine import (  # noqa: F401
    _cert_meta, _checksum, _decode_cert_der, _recv, _snmp_sysdescr,
)
from lang.language_manager import set_language, tr
from logger import get_logger
from menu import build_menu
from version import VERSION

def write_pdf(html_text: str, path: str):
    doc = QTextDocument()
    doc.setHtml(html_text)
    writer = QPdfWriter(path)
    writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    writer.setPageMargins(QMarginsF(15, 15, 15, 15), QPageLayout.Unit.Millimeter)
    writer.setTitle(tr("Report NetSweeper"))
    print_fn = getattr(doc, "print_", None) or getattr(doc, "print")
    print_fn(writer)


# --------------------------------------------------------------------------
# Worker di scansione
# --------------------------------------------------------------------------
class ScanWorker(QThread):
    log = Signal(str)
    progress = Signal(int, int, str)
    host_up = Signal(str, str, str)                 # host, nome_dns, os_guess
    port_open = Signal(str, str, int, str, str)     # host, protocollo, porta, servizio, banner
    finding = Signal(dict)
    finished_scan = Signal(bool)

    def __init__(self, cfg: ScanConfig):
        super().__init__()
        self.cfg = cfg
        self._stop = threading.Event()
        self._syn_failed = False
        self._syn_v6_warned = False

    def stop(self):
        self._stop.set()

    def _map(self, fn, items, label):
        total, done = len(items), 0
        ex = ThreadPoolExecutor(max_workers=self.cfg.threads)
        futs = [ex.submit(fn, i) for i in items]
        try:
            for f in as_completed(futs):
                done += 1
                if done % 5 == 0 or done == total:
                    self.progress.emit(done, total, label)
                if self._stop.is_set():
                    break
                try:
                    yield f.result()
                except Exception as e:  # noqa: BLE001
                    self.log.emit(f"Errore: {e}")
        finally:
            # stop reattivo: non attende i probe in volo, annulla i pendenti
            ex.shutdown(wait=False, cancel_futures=True)

    # -- discovery ----------------------------------------------------------
    def _check_host(self, host):
        if self._stop.is_set():
            return None
        res = check_host_alive(host, self.cfg.timeout)
        if res:
            self.host_up.emit(*res)
            return res[0]
        return None

    # -- scansione ------------------------------------------------------------
    def _scan_port(self, item):
        host, port = item
        if self._stop.is_set():
            return False
        open_ = None
        if self.cfg.syn:
            if ":" in host:
                if not self._syn_v6_warned:
                    self._syn_v6_warned = True
                    self.log.emit(tr("SYN scan non supportata su IPv6: uso la connect scan"))
            else:
                try:
                    open_ = syn_scan_port(host, port, self.cfg.timeout)
                except (OSError, PermissionError):
                    if not self._syn_failed:
                        self._syn_failed = True
                        self.log.emit(tr("SYN scan non disponibile su questo sistema "
                                         "(privilegi/driver richiesti): uso la connect scan"))
        if open_ is False:
            return False
        # SYN confermato: porta aperta senza rifare il connect check
        scan = tcp_probe_item if open_ else tcp_scan_item
        res = scan(host, port, self.cfg.timeout, self.cfg.rules)
        if res is None:
            return False
        op, findings = res
        self.port_open.emit(op["host"], "tcp", op["port"], op["service"], op["banner"])
        for f in findings:
            self.finding.emit(f)
        return True

    def _scan_udp_port(self, item):
        host, port = item
        if self._stop.is_set():
            return False
        res = udp_scan_item(host, port, self.cfg.timeout, self.cfg.rules)
        if res is None:
            return False
        op, findings = res
        self.port_open.emit(op["host"], "udp", op["port"], op["service"], op["banner"])
        for f in findings:
            self.finding.emit(f)
        return True

    def run(self):
        try:
            self._run()
        except Exception as e:  # noqa: BLE001
            self.log.emit(tr("Errore fatale: {e}").format(e=e))
        finally:
            self.finished_scan.emit(self._stop.is_set())

    def _run(self):
        hosts = self.cfg.hosts
        if self.cfg.discovery:
            self.log.emit(tr("Discovery su {n} host...").format(n=len(hosts)))
            alive = [h for h in self._map(self._check_host, hosts, "Discovery") if h]
            self.log.emit(tr("Host attivi: {n}").format(n=len(alive)))
        else:
            alive = list(hosts)
        if self._stop.is_set() or not alive:
            return
        tcp_items = [(h, p) for h in alive for p in self.cfg.ports]
        udp_items = [(h, p) for h in alive for p in self.cfg.udp_ports]
        self.log.emit(tr("Scansione: {t} combinazioni TCP, {u} UDP...")
                      .format(t=len(tcp_items), u=len(udp_items)))
        n_tcp = n_udp = 0
        if tcp_items:
            n_tcp = sum(1 for r in self._map(self._scan_port, tcp_items,
                                             tr("Scansione TCP")) if r)
        if udp_items and not self._stop.is_set():
            n_udp = sum(1 for r in self._map(self._scan_udp_port, udp_items,
                                             tr("Scansione UDP")) if r)
        self.log.emit(tr("Servizi trovati: {t} TCP, {u} UDP "
                         "(UDP: solo porte con risposta confermata)")
                      .format(t=n_tcp, u=n_udp))


# --------------------------------------------------------------------------
# Interfaccia grafica
# --------------------------------------------------------------------------
class SortItem(QTableWidgetItem):
    """Item ordinabile in base a un valore numerico memorizzato in UserRole."""
    def __lt__(self, other):
        return self.data(Qt.UserRole) < other.data(Qt.UserRole)


class RuleEditDialog(QDialog):
    """Editor grafico di una singola regola di rilevamento.

    Passare una regola esistente (formato interno di ``make_rule``) per
    modificarla, oppure None per crearne una nuova. Dopo ``exec()`` usare
    ``rule()`` per ottenere la regola validata, oppure None se l'utente
    ha annullato.
    """

    def __init__(self, rule: dict | None = None, parent=None):
        super().__init__(parent)
        self._rule: dict | None = None
        self.setWindowTitle(tr("Modifica regola") if rule else tr("Nuova regola"))
        self.setModal(True)
        lay = QVBoxLayout(self)

        form = QFormLayout()
        self.kind = QComboBox()
        self.kind.addItem(tr("Porta"), "port")
        self.kind.addItem(tr("Versione / banner"), "version")
        self.proto = QComboBox()
        self.proto.addItems(["tcp", "udp", "any"])
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.pattern = QLineEdit()
        self.pattern.setPlaceholderText(
            tr(r"Regex applicata al banner, es. nginx/1\.1[0-5]\."))
        self.sev = QComboBox()
        self.sev.addItems(list(SEV_RANK))
        self.sev.setCurrentText("MEDIA")
        self.title = QLineEdit()
        self.title.setMaxLength(200)
        self.desc = QPlainTextEdit()
        self.desc.setFixedHeight(56)
        self.fix = QPlainTextEdit()
        self.fix.setFixedHeight(56)
        form.addRow(tr("Tipo:"), self.kind)
        form.addRow(tr("Protocollo:"), self.proto)
        form.addRow(tr("Porta:"), self.port)
        form.addRow(tr("Pattern:"), self.pattern)
        form.addRow(tr("Severità:"), self.sev)
        form.addRow(tr("Titolo:"), self.title)
        form.addRow(tr("Descrizione:"), self.desc)
        form.addRow(tr("Rimedio:"), self.fix)
        lay.addLayout(form)

        row = QHBoxLayout()
        row.addStretch()
        b_save = QPushButton(tr("Salva"))
        b_close = QPushButton(tr("Chiudi"))
        b_close.setStyleSheet("background-color:#d32f2f; color:#ffffff;")
        row.addWidget(b_save)
        row.addWidget(b_close)
        lay.addLayout(row)

        self.kind.currentIndexChanged.connect(self._toggle_fields)
        b_save.clicked.connect(self._save)
        b_close.clicked.connect(self.reject)

        if rule:
            self.kind.setCurrentIndex(0 if rule["kind"] == "port" else 1)
            self.proto.setCurrentText(rule["proto"])
            if rule["port"] is not None:
                self.port.setValue(rule["port"])
            if rule["pattern"]:
                self.pattern.setText(rule["pattern"])
            self.sev.setCurrentText(rule["severity"])
            self.title.setText(rule["title"])
            self.desc.setPlainText(rule["description"])
            self.fix.setPlainText(rule["remediation"])
        self._toggle_fields()

    def _toggle_fields(self):
        """Abilita il campo pertinente (porta o pattern) in base al tipo."""
        is_port = self.kind.currentData() == "port"
        self.port.setEnabled(is_port)
        self.pattern.setEnabled(not is_port)
        if not is_port:
            self.proto.setCurrentText("any")

    def _save(self):
        """Valida il contenuto del form tramite make_rule e chiude il dialog."""
        kind = self.kind.currentData()
        d = {
            "protocol": self.proto.currentText(),
            "severity": self.sev.currentText(),
            "title": self.title.text(),
            "description": self.desc.toPlainText(),
            "remediation": self.fix.toPlainText(),
        }
        if kind == "port":
            d["port"] = self.port.value()
        else:
            d["pattern"] = self.pattern.text()
        try:
            self._rule = make_rule(d, kind, "personalizzata")
        except ValueError as e:
            QMessageBox.warning(self, tr("Regola non valida"), str(e))
            return
        self.accept()

    def rule(self) -> dict | None:
        """Restituisce la regola validata, o None se il dialog è stato annullato."""
        return self._rule


class RulesDialog(QDialog):
    COLS = ["Origine", "Tipo", "Protocollo", "Porta / pattern", "Severità", "Titolo"]

    def __init__(self, ruleset: RuleSet, parent=None):
        super().__init__(parent)
        self.ruleset = ruleset
        self.setWindowTitle(tr("Regole di rilevamento"))
        self.resize(950, 560)
        lay = QVBoxLayout(self)

        self.info = QLabel()
        lay.addWidget(self.info)

        self.table = QTableWidget(0, len(self.COLS))
        self.table.setHorizontalHeaderLabels([tr(c) for c in self.COLS])
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSortingEnabled(True)
        lay.addWidget(self.table, 1)

        self.replace_chk = QCheckBox(tr("Sostituisci tutte le regole esistenti con quelle importate "
                                      "(altrimenti vengono aggiunte)"))
        lay.addWidget(self.replace_chk)

        row = QHBoxLayout()
        b_new = QPushButton(tr("Nuova…"))
        b_edit = QPushButton(tr("Modifica…"))
        b_del = QPushButton(tr("Elimina"))
        b_imp = QPushButton(tr("Importa JSON…"))
        b_exp = QPushButton(tr("Esporta regole…"))
        b_rm = QPushButton(tr("Rimuovi personalizzate"))
        b_reset = QPushButton(tr("Ripristina predefinite"))
        b_close = QPushButton(tr("Chiudi"))
        b_close.setStyleSheet("background-color:#d32f2f; color:#ffffff;")
        for b in (b_new, b_edit, b_del, b_imp, b_exp, b_rm, b_reset):
            row.addWidget(b)
        row.addStretch()
        row.addWidget(b_close)
        lay.addLayout(row)

        help_lbl = QLabel(
            "<small>" + tr("Formato") + ": <code>{\"port_rules\": [{\"protocol\":\"tcp\",\"port\":8080,"
            "\"severity\":\"MEDIA\",\"title\":\"…\",\"description\":\"…\",\"remediation\":\"…\"}], "
            "\"version_rules\": [{\"pattern\":\"nginx/1\\\\.1[0-5]\\\\.\",\"severity\":\"ALTA\","
            "\"title\":\"…\"}]}</code>. "
            + tr("Usa «Esporta regole…» per ottenere un modello completo da modificare.")
            + "</small>")
        help_lbl.setWordWrap(True)
        help_lbl.setTextFormat(Qt.RichText)
        lay.addWidget(help_lbl)

        b_new.clicked.connect(self.do_new)
        b_edit.clicked.connect(self.do_edit)
        b_del.clicked.connect(self.do_delete)
        b_imp.clicked.connect(self.do_import)
        b_exp.clicked.connect(self.do_export)
        b_rm.clicked.connect(self.do_remove_custom)
        b_reset.clicked.connect(self.do_reset)
        b_close.clicked.connect(self.accept)
        self.refresh()

    def refresh(self):
        rules = self.ruleset.rules
        self.info.setText(f"{tr('Regole attive')}: {len(rules)} "f"({self.ruleset.custom_count()} {tr('personalizzate')})")
        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)
        for r in rules:
            i = self.table.rowCount()
            self.table.insertRow(i)
            it0 = QTableWidgetItem(r["origin"])
            it0.setData(Qt.UserRole, r)  # riferimento alla regola per modifica/elimina
            self.table.setItem(i, 0, it0)
            self.table.setItem(i, 1, QTableWidgetItem(tr("porta") if r["kind"] == "port" else tr("versione/banner")))
            self.table.setItem(i, 2, QTableWidgetItem(r["proto"]))
            self.table.setItem(i, 3, QTableWidgetItem(str(r["port"] if r["kind"] == "port" else r["pattern"])))
            sev = SortItem(r["severity"])
            sev.setData(Qt.UserRole, SEV_RANK[r["severity"]])
            sev.setBackground(QColor(SEV_COLOR[r["severity"]]))
            sev.setForeground(QColor("black"))
            self.table.setItem(i, 4, sev)
            self.table.setItem(i, 5, QTableWidgetItem(r["title"]))
        self.table.setSortingEnabled(True)
        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setStretchLastSection(True)

    def _selected_rules(self) -> list[dict]:
        """Regole delle righe selezionate (supporta la multi-selezione)."""
        rows = {idx.row() for idx in self.table.selectedIndexes()}
        return [self.table.item(r, 0).data(Qt.UserRole)
                for r in sorted(rows) if self.table.item(r, 0)]

    def _selected_rule(self) -> dict | None:
        """Restituisce la regola della prima riga selezionata, o None."""
        rules = self._selected_rules()
        return rules[0] if rules else None

    def _dup_exists(self, rule: dict, exclude: dict | None = None) -> bool:
        """True se esiste già una regola con la stessa chiave (escluso `exclude`)."""
        k = RuleSet._key(rule)
        return any(r is not exclude and RuleSet._key(r) == k for r in self.ruleset.rules)

    def do_new(self):
        """Crea una nuova regola personalizzata tramite l'editor."""
        dlg = RuleEditDialog(None, self)
        if dlg.exec() != QDialog.Accepted:
            return
        rule = dlg.rule()
        if self._dup_exists(rule):
            QMessageBox.information(self, tr("Duplicata"), tr("Esiste già una regola identica."))
            return
        self.ruleset.rules.append(rule)
        self.refresh()

    def do_edit(self):
        """Modifica la regola selezionata tramite l'editor."""
        rule = self._selected_rule()
        if rule is None:
            QMessageBox.information(self, tr("Nessuna selezione"), tr("Seleziona una regola da modificare."))
            return
        dlg = RuleEditDialog(rule, self)
        if dlg.exec() != QDialog.Accepted:
            return
        new = dlg.rule()
        new["origin"] = rule["origin"]
        if self._dup_exists(new, exclude=rule):
            QMessageBox.information(self, tr("Duplicata"), tr("Esiste già una regola identica."))
            return
        for i, r in enumerate(self.ruleset.rules):
            if r is rule:
                self.ruleset.rules[i] = new
                break
        self.refresh()

    def do_delete(self):
        """Elimina le regole selezionate (le predefinite si ripristinano con «Ripristina»)."""
        rules = self._selected_rules()
        if not rules:
            QMessageBox.information(self, tr("Nessuna selezione"), tr("Seleziona una regola da eliminare."))
            return
        if len(rules) == 1:
            msg = f"{tr('Eliminare la regola')} «{rules[0]['title']}»?"
        else:
            msg = f"{tr('Eliminare le regole selezionate')} ({len(rules)})?"
        if QMessageBox.question(self, tr("Elimina regola"), msg) == QMessageBox.Yes:
            sel = {id(r) for r in rules}
            self.ruleset.rules = [r for r in self.ruleset.rules if id(r) not in sel]
            self.refresh()

    def do_import(self):
        path, _ = QFileDialog.getOpenFileName(
            self, tr("Importa regole"), "",
            f"JSON (*.json);;{tr('Tutti i file (*)')}")
        if not path:
            return
        try:
            added, skipped, errors = self.ruleset.import_file(path, self.replace_chk.isChecked())
        except (OSError, ValueError) as e:
            QMessageBox.critical(self, tr("Importazione fallita"), str(e))
            return
        self.refresh()
        msg = QMessageBox(self)
        msg.setWindowTitle(tr("Importazione regole"))
        msg.setIcon(QMessageBox.Warning if errors else QMessageBox.Information)
        text = tr("Regole importate:") + f" {added}."
        if skipped:
            text += f"\n{tr('Duplicate ignorate:')} {skipped}."
        if errors:
            text += (f"\n{tr('Regole scartate perché non valide:')} "
                     f"{len(errors)} ({tr('vedi dettagli')}).")
            msg.setDetailedText("\n".join(errors))
        msg.setText(text)
        msg.exec()

    def do_export(self):
        path, _ = QFileDialog.getSaveFileName(self, tr("Esporta regole"), "regole.json", "JSON (*.json)")
        if not path:
            return
        try:
            self.ruleset.export_file(path)
        except OSError as e:
            QMessageBox.critical(self, tr("Errore"), str(e))

    def do_remove_custom(self):
        n = self.ruleset.remove_custom()
        self.refresh()
        QMessageBox.information(self, tr("Regole"),
                                tr("Rimosse {n} regole personalizzate.").format(n=n))

    def do_reset(self):
        if QMessageBox.question(self, tr("Ripristina"), tr("Ripristinare le sole regole predefinite? "
                                "Le regole importate andranno perse.")) == QMessageBox.Yes:
            self.ruleset.reset()
            self.refresh()


class MainWindow(QMainWindow):
    COLS = ["Severità", "Host", "Porta", "Servizio", "Problema", "Descrizione", "Rimedio"]

    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"NetSweeper {VERSION} – "
                            + tr("scanner di rete e vulnerabilità"))
        self.resize(1250, 800)
        self._logger = get_logger()
        self.worker: ScanWorker | None = None
        self._repeat_timer: QTimer | None = None
        self.ruleset = RuleSet()
        self.findings: list[dict] = []
        self.open_ports: list[dict] = []
        self.host_items: dict[str, QTreeWidgetItem] = {}
        self.scan_meta: dict = {}

        root = QWidget()
        self.setCentralWidget(root)
        lay = QVBoxLayout(root)

        # configurazione
        self.box = QGroupBox(tr("Configurazione"))
        form = QFormLayout(self.box)
        self.target = QLineEdit("192.168.1.0/24")
        self.target.setPlaceholderText(
            tr("IP, CIDR, range (192.168.1.1-50), hostname; separati da virgola"))

        self.tcp_chk = QCheckBox(tr("Scansione TCP"))
        self.tcp_chk.setChecked(True)
        self.ports = QLineEdit("top")
        self.ports.setPlaceholderText(tr("'top' oppure es. 1-1024,3306,8080"))
        tcp_row = QHBoxLayout()
        tcp_row.addWidget(self.tcp_chk)
        tcp_row.addWidget(self.ports, 1)

        self.udp_chk = QCheckBox(tr("Scansione UDP"))
        self.udp_ports = QLineEdit("top")
        self.udp_ports.setPlaceholderText("'top' = " + ",".join(map(str, UDP_PORTS)))
        self.udp_ports.setToolTip(
            tr("Vengono riportate solo le porte UDP che rispondono al probe.\n"
               "Per porte non standard il probe generico raramente ottiene risposta."))
        udp_row = QHBoxLayout()
        udp_row.addWidget(self.udp_chk)
        udp_row.addWidget(self.udp_ports, 1)

        self.threads = QSpinBox()
        self.threads.setRange(1, 500)
        self.threads.setValue(100)
        self.timeout = QDoubleSpinBox()
        self.timeout.setRange(0.2, 10)
        self.timeout.setSingleStep(0.2)
        self.timeout.setValue(1.0)
        self.syn_chk = QCheckBox(tr("Scansione SYN (raw socket, richiede privilegi)"))
        self.discovery = QCheckBox(tr("Esegui prima la discovery degli host (ping/TCP) – "
                                      "disattivala per host che non rispondono a ping"))
        self.discovery.setChecked(True)
        self.auth = QCheckBox(tr("Confermo di avere l'autorizzazione a scansionare questi bersagli"))
        self.repeat_chk = QCheckBox(tr("Ripeti la scansione ogni"))
        self.repeat_min = QSpinBox()
        self.repeat_min.setRange(1, 1440)
        self.repeat_min.setValue(30)
        self.lbl_repeat_unit = QLabel(tr("minuti"))

        self.lbl_threads = QLabel(tr("Thread:"))
        self.lbl_timeout = QLabel(tr("Timeout (s):"))
        row = QHBoxLayout()
        row.addWidget(self.lbl_threads)
        row.addWidget(self.threads)
        row.addWidget(self.lbl_timeout)
        row.addWidget(self.timeout)
        row.addWidget(self.syn_chk)
        row.addStretch()
        self.lbl_targets = QLabel(tr("Bersagli:"))
        form.addRow(self.lbl_targets, self.target)
        form.addRow("TCP:", tcp_row)
        form.addRow("UDP:", udp_row)
        form.addRow("", row)
        form.addRow("", self.discovery)
        rep_row = QHBoxLayout()
        rep_row.addWidget(self.repeat_chk)
        rep_row.addWidget(self.repeat_min)
        rep_row.addWidget(self.lbl_repeat_unit)
        rep_row.addStretch()
        form.addRow("", rep_row)
        form.addRow("", self.auth)
        lay.addWidget(self.box)

        # pulsanti
        btns = QHBoxLayout()
        self.btn_start = QPushButton(tr("▶ Avvia scansione"))
        self.btn_stop = QPushButton(tr("■ Ferma"))
        self.btn_stop.setEnabled(False)
        self.btn_rules = QPushButton(tr("Regole…"))
        self.btn_export = QPushButton(tr("Esporta dati…"))
        self.btn_report = QPushButton(tr("Report HTML/PDF…"))
        self.btn_clear = QPushButton(tr("Pulisci"))
        for b in (self.btn_start, self.btn_stop, self.btn_rules, self.btn_export,
                  self.btn_report, self.btn_clear):
            btns.addWidget(b)
        btns.addStretch()
        self.rules_label = QLabel()
        btns.addWidget(self.rules_label)
        lay.addLayout(btns)

        self.bar = QProgressBar()
        self.bar.setFormat("%v / %m")
        self.status = QLabel(tr("Pronto."))
        lay.addWidget(self.bar)
        lay.addWidget(self.status)

        # tab risultati
        self.tabs = QTabWidget()
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([tr("Host / Porta"), tr("Servizio"), tr("Banner")])
        self.tree.header().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.tree.header().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.tabs.addTab(self.tree, tr("Host e porte"))

        self.table = QTableWidget(0, len(self.COLS))
        self.table.setHorizontalHeaderLabels([tr(c) for c in self.COLS])
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSortingEnabled(True)
        self.table.setWordWrap(True)
        self.tabs.addTab(self.table, tr("Vulnerabilità"))

        self.logbox = QPlainTextEdit()
        self.logbox.setReadOnly(True)
        self.tabs.addTab(self.logbox, tr("Log"))
        lay.addWidget(self.tabs, 1)

        # barra inferiore con tasto Chiudi in basso a destra
        bottom = QHBoxLayout()
        bottom.addStretch()
        self.btn_close = QPushButton(tr("Chiudi"))
        self.btn_close.setStyleSheet("background-color:#d32f2f; color:#ffffff;")
        self.btn_close.clicked.connect(self.close)
        bottom.addWidget(self.btn_close)
        lay.addLayout(bottom)

        self.btn_start.clicked.connect(self.start_scan)
        self.btn_stop.clicked.connect(self.stop_scan)
        self.btn_rules.clicked.connect(self.open_rules)
        self.btn_export.clicked.connect(self.export)
        self.btn_report.clicked.connect(self.save_report)
        self.btn_clear.clicked.connect(self.clear)
        build_menu(self)
        self._restore_last_scan()
        self.update_rules_label()

    # -- helpers ------------------------------------------------------------
    def log(self, msg):
        self.logbox.appendPlainText(f"[{datetime.now():%H:%M:%S}] {msg}")
        self._logger.info(msg)

    def rules_summary(self) -> str:
        return (f"{len(self.ruleset.rules)} {tr('attive')} "
                f"({self.ruleset.custom_count()} {tr('personalizzate')})")

    def update_rules_label(self):
        self.rules_label.setText(tr("Regole:") + " " + self.rules_summary())

    def update_status(self):
        counts = {s: 0 for s in SEV_RANK}
        for f in self.findings:
            counts[f["severity"]] += 1
        n_tcp = sum(1 for p in self.open_ports if p["protocol"] == "tcp")
        n_udp = len(self.open_ports) - n_tcp
        self.status.setText(
            f"Host: {len(self.host_items)}  |  {tr('Porte aperte')}: {n_tcp} TCP, {n_udp} UDP  |  "
            f"{tr('Problemi')}: {len(self.findings)} ({tr('critici')} {counts['CRITICA']}, "
            f"{tr('alti')} {counts['ALTA']}, {tr('medi')} {counts['MEDIA']}, "
            f"{tr('bassi')} {counts['BASSA']}, {tr('info')} {counts['INFO']})")

    def clear(self):
        if self.worker and self.worker.isRunning():
            return
        self._cancel_repeat()
        self.tree.clear()
        self.table.setRowCount(0)
        self.logbox.clear()
        self.findings.clear()
        self.open_ports.clear()
        self.host_items.clear()
        self.scan_meta = {}
        self.bar.setValue(0)
        self.status.setText(tr("Pronto."))

    def open_rules(self):
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, tr("Regole"),
                                    tr("Attendi la fine della scansione per modificare le regole."))
            return
        RulesDialog(self.ruleset, self).exec()
        self.update_rules_label()

    # -- lingua / i18n --------------------------------------------------------
    def switch_language(self, code: str):
        """Cambia la lingua dell'interfaccia e la salva nella configurazione."""
        if not set_language(code):
            return
        config.set("language", code)
        self.retranslate()
        self.menuBar().clear()
        build_menu(self)

    def switch_theme(self, mode: str):
        """Applica il tema chiaro/scuro e lo salva nella configurazione."""
        import theme
        theme.set_theme(QApplication.instance(), mode)

    def retranslate(self):
        """Aggiorna i testi dei widget principali alla lingua attiva."""
        self.setWindowTitle(f"NetSweeper {VERSION} – "
                            + tr("scanner di rete e vulnerabilità"))
        self.box.setTitle(tr("Configurazione"))
        self.lbl_targets.setText(tr("Bersagli:"))
        self.lbl_threads.setText(tr("Thread:"))
        self.lbl_timeout.setText(tr("Timeout (s):"))
        self.lbl_repeat_unit.setText(tr("minuti"))
        self.tcp_chk.setText(tr("Scansione TCP"))
        self.udp_chk.setText(tr("Scansione UDP"))
        self.syn_chk.setText(tr("Scansione SYN (raw socket, richiede privilegi)"))
        self.discovery.setText(tr("Esegui prima la discovery degli host (ping/TCP) – "
                                  "disattivala per host che non rispondono a ping"))
        self.auth.setText(tr("Confermo di avere l'autorizzazione a scansionare questi bersagli"))
        self.repeat_chk.setText(tr("Ripeti la scansione ogni"))
        self.btn_start.setText(tr("▶ Avvia scansione"))
        self.btn_stop.setText(tr("■ Ferma"))
        self.btn_rules.setText(tr("Regole…"))
        self.btn_export.setText(tr("Esporta dati…"))
        self.btn_report.setText(tr("Report HTML/PDF…"))
        self.btn_clear.setText(tr("Pulisci"))
        self.btn_close.setText(tr("Chiudi"))
        self.tree.setHeaderLabels([tr("Host / Porta"), tr("Servizio"), tr("Banner")])
        self.table.setHorizontalHeaderLabels([tr(c) for c in self.COLS])
        self.tabs.setTabText(0, tr("Host e porte"))
        self.tabs.setTabText(1, tr("Vulnerabilità"))
        self.tabs.setTabText(2, tr("Log"))
        self.update_rules_label()

    # -- profili di scansione -------------------------------------------------
    def _profile(self) -> dict:
        """Raccolta della configurazione corrente come profilo serializzabile."""
        return {"targets": self.target.text(), "tcp": self.tcp_chk.isChecked(),
                "tcp_ports": self.ports.text(), "udp": self.udp_chk.isChecked(),
                "udp_ports": self.udp_ports.text(), "threads": self.threads.value(),
                "timeout": self.timeout.value(), "syn": self.syn_chk.isChecked(),
                "discovery": self.discovery.isChecked(),
                "repeat": self.repeat_chk.isChecked(),
                "repeat_min": self.repeat_min.value()}

    def _apply_profile(self, p: dict):
        """Applica un profilo (dict) ai campi della configurazione."""
        self.target.setText(str(p.get("targets", self.target.text())))
        self.tcp_chk.setChecked(bool(p.get("tcp", True)))
        self.ports.setText(str(p.get("tcp_ports", self.ports.text())))
        self.udp_chk.setChecked(bool(p.get("udp", False)))
        self.udp_ports.setText(str(p.get("udp_ports", self.udp_ports.text())))
        self.threads.setValue(int(p.get("threads", 100)))
        self.timeout.setValue(float(p.get("timeout", 1.0)))
        self.syn_chk.setChecked(bool(p.get("syn", False)))
        self.discovery.setChecked(bool(p.get("discovery", True)))
        if "repeat" in p:
            self.repeat_chk.setChecked(bool(p["repeat"]))
        if "repeat_min" in p:
            self.repeat_min.setValue(int(p["repeat_min"]))

    def _restore_last_scan(self):
        """Ripristina nei campi l'ultima configurazione di scansione usata."""
        try:
            saved = config.get("last_scan")
            if isinstance(saved, dict):
                self._apply_profile(saved)
        except (ValueError, TypeError):
            pass

    def save_profile(self):
        """Salva la configurazione corrente in un file JSON."""
        path, _ = QFileDialog.getSaveFileName(self, tr("Salva profilo…"),
                                              "profilo.json", "JSON (*.json)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(self._profile(), fh, indent=2, ensure_ascii=False)
            self.log(tr("Profilo salvato in {p}").format(p=path))
        except OSError as e:
            QMessageBox.critical(self, tr("Errore"), str(e))

    def load_profile(self):
        """Carica una configurazione da un file JSON e la applica ai campi."""
        path, _ = QFileDialog.getOpenFileName(
            self, tr("Carica profilo…"), "",
            f"JSON (*.json);;{tr('Tutti i file (*)')}")
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as fh:
                p = json.load(fh)
            if not isinstance(p, dict):
                raise ValueError("formato non valido")
            self._apply_profile(p)
            self.log(tr("Profilo caricato da {p}").format(p=path))
        except (OSError, ValueError, json.JSONDecodeError) as e:
            QMessageBox.critical(self, tr("Profilo non valido"), str(e))

    # -- scansione ------------------------------------------------------------
    def start_scan(self):
        if not self.auth.isChecked():
            QMessageBox.warning(self, tr("Autorizzazione richiesta"),
                                tr("Conferma di avere l'autorizzazione a scansionare i bersagli indicati."))
            return
        use_tcp, use_udp = self.tcp_chk.isChecked(), self.udp_chk.isChecked()
        if not (use_tcp or use_udp):
            QMessageBox.warning(self, tr("Nessun protocollo"), tr("Seleziona almeno TCP o UDP."))
            return
        try:
            hosts = expand_targets(self.target.text())
            tcp_ports = parse_ports(self.ports.text(), TOP_PORTS) if use_tcp else []
            udp_ports = parse_ports(self.udp_ports.text(), UDP_PORTS) if use_udp else []
        except Exception as e:  # noqa: BLE001
            QMessageBox.critical(self, tr("Input non valido"), str(e))
            return
        if not hosts or not (tcp_ports or udp_ports):
            QMessageBox.warning(self, tr("Input vuoto"), tr("Nessun bersaglio o nessuna porta."))
            return
        if len(hosts) * (len(tcp_ports) + len(udp_ports)) > 2_000_000:
            QMessageBox.warning(self, tr("Scansione troppo grande"),
                                tr("Riduci il numero di host o di porte."))
            return
        config.set("last_scan", self._profile())
        self.clear()
        cfg = ScanConfig(hosts, tcp_ports, udp_ports, self.threads.value(), self.timeout.value(),
                         self.discovery.isChecked(), list(self.ruleset.rules),
                         self.syn_chk.isChecked())
        self.scan_meta = dict(started=datetime.now(), ended=None, stopped=False,
                              targets=self.target.text().strip(), n_hosts=len(hosts),
                              tcp_count=len(tcp_ports), udp_count=len(udp_ports),
                              discovery=cfg.discovery)
        self.worker = ScanWorker(cfg)
        w = self.worker
        w.log.connect(self.log)
        w.progress.connect(self.on_progress)
        w.host_up.connect(self.on_host_up)
        w.port_open.connect(self.on_port_open)
        w.finding.connect(self.on_finding)
        w.finished_scan.connect(self.on_finished)
        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self.log(tr("Avvio: {h} host, {t} porte TCP, {u} porte UDP, "
                    "{th} thread, {r} regole.")
                 .format(h=len(hosts), t=len(tcp_ports), u=len(udp_ports),
                         th=cfg.threads, r=len(cfg.rules)))
        w.start()

    def stop_scan(self):
        self._cancel_repeat()
        if self.worker:
            self.log(tr("Interruzione richiesta..."))
            self.worker.stop()
            self.btn_stop.setEnabled(False)

    # -- schedulazione --------------------------------------------------------
    def _cancel_repeat(self):
        """Annulla l'eventuale ripetizione programmata della scansione."""
        if self._repeat_timer is not None:
            self._repeat_timer.stop()
            self._repeat_timer = None

    def _schedule_repeat(self):
        """Programma la scansione successiva se la ripetizione è abilitata."""
        if not self.repeat_chk.isChecked():
            return
        self._repeat_timer = QTimer(self)
        self._repeat_timer.setSingleShot(True)
        self._repeat_timer.timeout.connect(self._auto_rescan)
        self._repeat_timer.start(self.repeat_min.value() * 60_000)
        self.log(f"{tr('Prossima scansione tra')} {self.repeat_min.value()} {tr('minuti')}")

    def _auto_rescan(self):
        """Riesegue la scansione programmata se non ce n'è una in corso."""
        self._repeat_timer = None
        if self.worker and self.worker.isRunning():
            return
        self.log(tr("Avvio scansione programmata."))
        self.start_scan()

    def on_progress(self, done, total, label):
        self.bar.setMaximum(total)
        self.bar.setValue(done)
        self.bar.setFormat(f"{label}: %v / %m")

    def _host_item(self, host, name="", os_hint=""):
        item = self.host_items.get(host)
        if item is None:
            item = QTreeWidgetItem([host, "", ""])
            font = item.font(0)
            font.setBold(True)
            item.setFont(0, font)
            self.tree.addTopLevelItem(item)
            self.host_items[host] = item
        label = host + (f"  ({name})" if name else "") + (f"  [{os_hint}]" if os_hint else "")
        item.setText(0, label)
        return item

    def on_host_up(self, host, name, os_hint=""):
        self._host_item(host, name, os_hint)
        self.update_status()

    def on_port_open(self, host, proto, port, svc, banner):
        item = self._host_item(host)
        QTreeWidgetItem(item, [f"{port}/{proto}", svc, banner])
        item.setExpanded(True)
        self.open_ports.append(dict(host=host, protocol=proto, port=port, service=svc, banner=banner))
        self.update_status()

    def on_finding(self, f):
        self.findings.append(f)
        self.table.setSortingEnabled(False)
        r = self.table.rowCount()
        self.table.insertRow(r)
        sev = SortItem(f["severity"])
        sev.setData(Qt.UserRole, SEV_RANK[f["severity"]])
        sev.setBackground(QColor(SEV_COLOR[f["severity"]]))
        sev.setForeground(QColor("black"))
        self.table.setItem(r, 0, sev)
        host = SortItem(f["host"])
        host.setData(Qt.UserRole, host_key(f["host"]))
        self.table.setItem(r, 1, host)
        port = SortItem(f"{f['port']}/{f['protocol']}")
        port.setData(Qt.UserRole, f["port"] * 2 + (1 if f["protocol"] == "udp" else 0))
        self.table.setItem(r, 2, port)
        self.table.setItem(r, 3, QTableWidgetItem(f["service"]))
        title = f["title"] + (" *" if f.get("origin") == "personalizzata" else "")
        self.table.setItem(r, 4, QTableWidgetItem(title))
        self.table.setItem(r, 5, QTableWidgetItem(f["description"]))
        self.table.setItem(r, 6, QTableWidgetItem(f["remediation"]))
        self.table.setSortingEnabled(True)
        self.table.sortItems(0, Qt.DescendingOrder)
        self.update_status()

    def on_finished(self, stopped):
        self.scan_meta["ended"] = datetime.now()
        self.scan_meta["stopped"] = bool(stopped)
        self.log(tr("Scansione interrotta.") if stopped else tr("Scansione completata."))
        try:
            sid = db.save_scan(self.scan_meta, self.open_ports, self.findings)
            self.log(tr("Scansione salvata nello storico (id={sid})").format(sid=sid))
        except Exception as e:  # noqa: BLE001
            self._logger.warning("salvataggio storico fallito: %s", e)
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setStretchLastSection(True)
        self.update_status()
        if not stopped:
            self._schedule_repeat()

    # -- storico / diff -------------------------------------------------------
    def load_scan(self, scan: dict):
        """Carica nelle viste i risultati di una scansione dello storico."""
        if self.worker and self.worker.isRunning():
            return
        self.clear()
        self.scan_meta = dict(scan["meta"])
        for p in scan["open_ports"]:
            self._host_item(p["host"])
            self.open_ports.append(p)
            item = self._host_item(p["host"])
            QTreeWidgetItem(item, [f"{p['port']}/{p['protocol']}",
                                   p["service"], p["banner"]])
        for f in scan["findings"]:
            self.on_finding(f)
        for item in self.host_items.values():
            item.setExpanded(True)
        self.log(tr("Scansione {t} caricata dallo storico")
                 .format(t="#" + scan['meta'].get('targets', '')))
        self.update_status()

    def show_history(self):
        """Apre il dialog dello storico scansioni."""
        from history import HistoryDialog
        HistoryDialog(self, on_load=self.load_scan).exec()

    def _row_banner(self, row: int) -> str:
        """Banner della porta mostrata nella riga ``row`` della tabella."""
        try:
            host = self.table.item(row, 1).text()
            port_s, proto = self.table.item(row, 2).text().split("/")
            port = int(port_s)
        except (AttributeError, ValueError):
            return ""
        for p in self.open_ports:
            if (p["host"] == host and p["port"] == port
                    and p["protocol"] == proto):
                return p["banner"]
        return ""

    def show_cve_search(self):
        """Apre la ricerca CVE su NVD, precompilata col servizio/banner
        della riga selezionata nella tabella dei problemi."""
        from cve import CveDialog
        kw = banner = ""
        sel = self.table.selectionModel().selectedRows()
        if sel:
            row = sel[0].row()
            svc = self.table.item(row, 3)
            if svc:
                kw = svc.text()
            banner = self._row_banner(row)
        CveDialog(self, keyword=kw, banner=banner).exec()

    def compare_export(self):
        """Confronta i risultati attuali con un precedente export JSON."""
        if not self._has_results():
            return
        path, _ = QFileDialog.getOpenFileName(
            self, tr("Confronta con export JSON…"), "",
            f"JSON (*.json);;{tr('Tutti i file (*)')}")
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as fh:
                old = json.load(fh)
        except (OSError, ValueError) as e:
            QMessageBox.critical(self, tr("Errore"), str(e))
            return
        d = diff_scans(old, self.open_ports, self.findings)
        lines = []
        for key, label, fmt in (
                ("ports_added", tr("Porte aperte nuove"),
                 lambda p: f"  + {p['host']}:{p['port']}/{p['protocol']} ({p['service']})"),
                ("ports_removed", tr("Porte aperte non più presenti"),
                 lambda p: f"  - {p['host']}:{p['port']}/{p['protocol']} ({p['service']})"),
                ("findings_added", tr("Problemi nuovi"),
                 lambda f: f"  + [{f['severity']}] {f['host']}:{f['port']} {f['title']}"),
                ("findings_removed", tr("Problemi risolti/assenti"),
                 lambda f: f"  - [{f['severity']}] {f['host']}:{f['port']} {f['title']}")):
            lines.append(f"{label}: {len(d[key])}")
            lines += [fmt(x) for x in d[key]]
            lines.append("")
        dlg = QDialog(self)
        dlg.setWindowTitle(tr("Confronto scansioni"))
        dlg.resize(700, 480)
        lay = QVBoxLayout(dlg)
        text = QPlainTextEdit("\n".join(lines) if any(d.values())
                              else tr("Nessuna differenza"))
        text.setReadOnly(True)
        lay.addWidget(text, 1)
        row = QHBoxLayout()
        row.addStretch()
        b_close = QPushButton(tr("Chiudi"))
        b_close.setStyleSheet("background-color:#d32f2f; color:#ffffff;")
        b_close.clicked.connect(dlg.accept)
        row.addWidget(b_close)
        lay.addLayout(row)
        dlg.exec()

    # -- aggiornamento regole online ------------------------------------------
    def update_rules_online(self):
        """Scarica regole da URL https e le importa nel ruleset.

        Verifica (in ordine): firma Ed25519 se è configurata una chiave
        pubblica (``rules_pubkey`` in config.json o file ``rules_pubkey.hex``),
        altrimenti checksum SHA-256 dal sidecar ``<url>.sha256``, altrimenti
        chiede conferma all'utente.
        """
        if self.worker and self.worker.isRunning():
            return
        url, ok = QInputDialog.getText(
            self, tr("Aggiornamento regole online"),
            tr("URL del file regole (https):"), text=str(config.get("rules_url", "")))
        if not ok or not url.strip():
            return
        url = url.strip()
        config.set("rules_url", url)
        try:
            data = fetch_rules(url)
        except Exception as e:  # noqa: BLE001
            QMessageBox.critical(self, tr("Scaricamento fallito"), str(e))
            return
        sig_ok = self._verify_rules_signature(url, data)
        if sig_ok is False:
            return
        try:
            digest = fetch_rules(url + ".sha256", timeout=10).decode("ascii", "replace")
            expected = digest.split()[0].strip().lower()
        except Exception:  # noqa: BLE001
            expected = ""
        if expected:
            if sha256_hex(data) != expected:
                QMessageBox.critical(self, tr("Checksum NON corrispondente"),
                                     f"SHA-256 atteso: {expected}\n"
                                     f"SHA-256 ottenuto: {sha256_hex(data)}")
                return
        elif not sig_ok and QMessageBox.question(
                self, tr("Aggiornamento regole online"),
                tr("Nessun checksum disponibile: importare comunque?")
                ) != QMessageBox.Yes:
            return
        try:
            fd, tmp = tempfile.mkstemp(suffix=".json")
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            added, skipped, errors = self.ruleset.import_file(tmp)
        except (OSError, ValueError) as e:
            QMessageBox.critical(self, tr("Importazione fallita"), str(e))
            return
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        self.update_rules_label()
        self.log(tr("Regole aggiornate da {url}: +{a} (dup {s}, errori {e})")
                 .format(url=url, a=added, s=skipped, e=len(errors)))
        QMessageBox.information(self, tr("Aggiornamento regole online"),
                                tr("Regole importate:") + f" {added}."
                                + (f"\n{tr('Firma Ed25519 verificata')}." if sig_ok else "")
                                + (f"\n{tr('Checksum verificato')}." if expected else "")
                                + (f"\n{tr('Errori')}: {len(errors)}" if errors else ""))

    def _rules_pubkey(self) -> bytes | None:
        """Chiave pubblica Ed25519 configurata (config ``rules_pubkey`` o
        file ``rules_pubkey.hex`` accanto all'app); None se assente."""
        hex_key = str(config.get("rules_pubkey", "")).strip()
        if not hex_key:
            try:
                key_file = os.path.join(
                    os.path.dirname(os.path.abspath(__file__)), "rules_pubkey.hex")
                if os.path.exists(key_file):
                    with open(key_file, encoding="ascii") as fh:
                        hex_key = fh.read().strip()
            except OSError:
                pass
        try:
            return bytes.fromhex(hex_key) if hex_key else None
        except ValueError:
            return None

    def _verify_rules_signature(self, url: str, data: bytes) -> bool | None:
        """Verifica la firma Ed25519 del sidecar ``<url>.sig``.

        Restituisce ``True`` se verificata, ``None`` se nessuna chiave
        pubblica è configurata (verifica non richiesta), ``False`` se la
        verifica fallisce (e mostra l'errore all'utente).
        """
        pubkey = self._rules_pubkey()
        if pubkey is None:
            return None
        try:
            sig = bytes.fromhex(
                fetch_rules(url + ".sig", timeout=10).decode("ascii").strip())
        except Exception as e:  # noqa: BLE001
            QMessageBox.critical(
                self, tr("Firma mancante"),
                tr("Chiave pubblica configurata ma firma non scaricabile:") + f"\n{e}")
            return False
        if not ed25519.verify(sig, data, pubkey):
            QMessageBox.critical(
                self, tr("Firma NON valida"),
                tr("La firma Ed25519 del file regole non corrisponde "
                   "alla chiave pubblica configurata. Importazione annullata."))
            return False
        return True

    # -- export dati ---------------------------------------------------------
    def _has_results(self):
        if not self.findings and not self.open_ports:
            QMessageBox.information(self, tr("Nessun risultato"), tr("Non ci sono ancora risultati."))
            return False
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, tr("Scansione in corso"),
                                    tr("Ferma o attendi la fine della scansione."))
            return False
        return True

    def export(self):
        if not self._has_results():
            return
        path, flt = QFileDialog.getSaveFileName(
            self, tr("Esporta dati"), "scan_results.json",
            "JSON (*.json);;CSV (*.csv);;XML (*.xml);;Markdown (*.md)")
        if not path:
            return
        if not path.lower().endswith((".json", ".csv", ".xml", ".md")):
            for ext in (".json", ".csv", ".xml", ".md"):
                if ext.strip(".").upper() in flt.upper() or ext.strip(".") in flt:
                    path += ext
                    break
            else:
                path += ".json"
        meta = dict(self.scan_meta)
        meta.setdefault("ended", datetime.now())
        if meta.get("ended") is None:
            meta["ended"] = datetime.now()
        try:
            write_output(path, meta, self.open_ports, self.findings)
            self.log(tr("Dati esportati in {p}").format(p=path))
        except OSError as e:
            QMessageBox.critical(self, tr("Errore"), str(e))

    # -- report ----------------------------------------------------------------
    def save_report(self):
        if not self._has_results():
            return
        path, flt = QFileDialog.getSaveFileName(
            self, tr("Salva report"), "report_scansione.html",
            f"{tr('Report HTML')} (*.html);;{tr('Report PDF')} (*.pdf)")
        if not path:
            return
        if not path.lower().endswith((".html", ".htm", ".pdf")):
            path += ".pdf" if "PDF" in flt else ".html"
        meta = dict(self.scan_meta)
        meta.setdefault("ended", datetime.now())
        if meta.get("ended") is None:
            meta["ended"] = datetime.now()
        try:
            doc_html = build_report_html(meta, self.open_ports, self.findings, self.rules_summary())
            if path.lower().endswith(".pdf"):
                write_pdf(doc_html, path)
            else:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(doc_html)
        except Exception as e:  # noqa: BLE001
            QMessageBox.critical(self, tr("Errore nella creazione del report"), str(e))
            return
        self.log(tr("Report salvato in {p}").format(p=path))
        if QMessageBox.question(self, tr("Report salvato"),
                                tr("Report salvato in:") + f"\n{path}\n\n{tr('Aprirlo ora?')}") \
                == QMessageBox.Yes:
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def closeEvent(self, event):
        self._cancel_repeat()
        if self.worker and self.worker.isRunning():
            self.worker.stop()
            self.worker.wait(5000)
        event.accept()


def main():
    set_language(str(config.get("language", "it")))
    parser = argparse.ArgumentParser(
        prog="net_sweeper",
        description=tr("NetSweeper — scanner di rete e vulnerabilità. "
                       "Usare solo su sistemi autorizzati. Senza argomenti avvia la GUI."))
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {VERSION}")
    parser.add_argument("--cli", action="store_true",
                        help=tr("modalità headless senza interfaccia grafica"))
    parser.add_argument("--targets", metavar=tr("BERSAGLI"),
                        help=tr("IP, CIDR, range o hostname (separati da virgola)"))
    parser.add_argument("--ports", default="top", metavar=tr("PORTE"),
                        help=tr("porte TCP: 'top' oppure es. 1-1024,3306 (default: top)"))
    parser.add_argument("--udp", dest="udp_ports", default="", metavar=tr("PORTE"),
                        help=tr("porte UDP: 'top' oppure elenco (default: nessuna)"))
    parser.add_argument("--no-tcp", dest="tcp", action="store_false", default=True,
                        help=tr("disattiva la scansione TCP"))
    parser.add_argument("--threads", type=int, default=100, metavar="N")
    parser.add_argument("--timeout", type=float, default=1.0, metavar="SEC")
    parser.add_argument("--no-discovery", dest="discovery", action="store_false",
                        default=True,
                        help=tr("scansiona tutti i bersagli senza discovery"))
    parser.add_argument("--rules", action="append", metavar="FILE",
                        help=tr("file JSON di regole extra (ripetibile)"))
    parser.add_argument("--replace-rules", action="store_true",
                        help=tr("sostituisci tutte le regole con quelle importate"))
    parser.add_argument("--out", action="append", metavar="FILE",
                        help=tr("file di output .json/.csv/.html/.xml/.md (ripetibile)"))
    parser.add_argument("--syn", action="store_true",
                        help=tr("scansione TCP SYN (raw socket, richiede privilegi)"))
    parser.add_argument("--db", action="store_true",
                        help=tr("salva la scansione nello storico SQLite"))
    opts = parser.parse_args()
    if opts.cli or opts.targets:
        if not opts.targets:
            parser.error("--cli richiede --targets")
        sys.exit(run_headless(opts))

    log = get_logger()
    log.info("NetSweeper %s avviato", VERSION)
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    icon_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "assets", "icon.png")
    if os.path.exists(icon_path):
        app.setWindowIcon(QIcon(icon_path))
    import theme
    theme.apply(app, str(config.get("theme", "light")))
    win = MainWindow()
    win.show()
    rc = app.exec()
    log.info("NetSweeper terminato (rc=%s)", rc)
    sys.exit(rc)


if __name__ == "__main__":
    main()
