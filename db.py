"""Storico delle scansioni di NetSweeper su database SQLite.

Ogni scansione viene salvata con metadati, porte aperte e findings in
``logs/scans.db`` (JSON serializzato, senza dipendenze esterne).
"""

import json
import sqlite3
from datetime import datetime
from pathlib import Path

DB_FILE = Path(__file__).resolve().parent / "logs" / "scans.db"

_SCHEMA = """CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started TEXT NOT NULL,
    targets TEXT NOT NULL,
    n_hosts INTEGER,
    tcp_count INTEGER,
    udp_count INTEGER,
    stopped INTEGER,
    open_json TEXT NOT NULL,
    findings_json TEXT NOT NULL
)"""


def _conn() -> sqlite3.Connection:
    """Apre la connessione al DB creando schema e directory se necessario."""
    DB_FILE.parent.mkdir(exist_ok=True)
    conn = sqlite3.connect(DB_FILE)
    conn.execute(_SCHEMA)
    return conn


def save_scan(meta: dict, open_ports: list, findings: list) -> int:
    """Salva una scansione e restituisce l'id assegnato."""
    started = meta.get("started")
    if isinstance(started, datetime):
        started = started.isoformat(timespec="seconds")
    with _conn() as conn:
        cur = conn.execute(
            "INSERT INTO scans (started, targets, n_hosts, tcp_count, udp_count,"
            " stopped, open_json, findings_json) VALUES (?,?,?,?,?,?,?,?)",
            (started or datetime.now().isoformat(timespec="seconds"),
             str(meta.get("targets", "")),
             int(meta.get("n_hosts", 0)),
             int(meta.get("tcp_count", 0)),
             int(meta.get("udp_count", 0)),
             1 if meta.get("stopped") else 0,
             json.dumps(open_ports, ensure_ascii=False),
             json.dumps(findings, ensure_ascii=False)))
        return cur.lastrowid


def list_scans(limit: int = 200) -> list[dict]:
    """Restituisce le scansioni più recenti (id, data, bersagli, conteggi)."""
    if not DB_FILE.exists():
        return []
    out = []
    with _conn() as conn:
        rows = conn.execute(
            "SELECT id, started, targets, n_hosts, open_json, findings_json"
            " FROM scans ORDER BY id DESC LIMIT ?", (limit,))
        for sid, started, targets, n_hosts, oj, fj in rows:
            out.append(dict(
                id=sid, started=started, targets=targets, n_hosts=n_hosts,
                n_ports=len(json.loads(oj)), n_findings=len(json.loads(fj))))
    return out


def get_scan(scan_id: int) -> dict | None:
    """Restituisce ``{"meta":…, "open_ports":…, "findings":…}`` della scansione."""
    with _conn() as conn:
        row = conn.execute(
            "SELECT started, targets, n_hosts, tcp_count, udp_count, stopped,"
            " open_json, findings_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if row is None:
        return None
    started, targets, n_hosts, tcp_count, udp_count, stopped, oj, fj = row
    meta = dict(started=started, ended=None, stopped=bool(stopped), targets=targets,
                n_hosts=n_hosts, tcp_count=tcp_count, udp_count=udp_count,
                discovery=True)
    return dict(meta=meta, open_ports=json.loads(oj), findings=json.loads(fj))


def delete_scan(scan_id: int) -> None:
    """Elimina una scansione dallo storico."""
    with _conn() as conn:
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
