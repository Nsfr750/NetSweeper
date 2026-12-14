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
    meta_json TEXT,
    open_json TEXT NOT NULL,
    findings_json TEXT NOT NULL
)"""


def parse_dt(v) -> datetime | None:
    """Datetime da un valore ``datetime`` o stringa ISO; ``None`` altrimenti."""
    if isinstance(v, datetime):
        return v
    if isinstance(v, str):
        try:
            return datetime.fromisoformat(v)
        except ValueError:
            pass
    return None


def _conn() -> sqlite3.Connection:
    """Apre la connessione al DB creando schema e directory se necessario."""
    DB_FILE.parent.mkdir(exist_ok=True)
    conn = sqlite3.connect(DB_FILE)
    conn.execute(_SCHEMA)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)")}
    if "meta_json" not in cols:  # migrazione da DB precedenti
        conn.execute("ALTER TABLE scans ADD COLUMN meta_json TEXT")
    return conn


def save_scan(meta: dict, open_ports: list, findings: list) -> int:
    """Salva una scansione e restituisce l'id assegnato."""
    meta_out = {k: (v.isoformat(timespec="seconds")
                    if isinstance(v, datetime) else v)
                for k, v in meta.items()}
    with _conn() as conn:
        cur = conn.execute(
            "INSERT INTO scans (started, targets, n_hosts, tcp_count, udp_count,"
            " stopped, meta_json, open_json, findings_json)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (str(meta_out.get("started")
                 or datetime.now().isoformat(timespec="seconds")),
             str(meta.get("targets", "")),
             int(meta.get("n_hosts", 0)),
             int(meta.get("tcp_count", 0)),
             int(meta.get("udp_count", 0)),
             1 if meta.get("stopped") else 0,
             json.dumps(meta_out, ensure_ascii=False),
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
            "SELECT id, started, targets, n_hosts,"
            " json_array_length(open_json), json_array_length(findings_json)"
            " FROM scans ORDER BY id DESC LIMIT ?", (limit,))
        for sid, started, targets, n_hosts, n_ports, n_findings in rows:
            out.append(dict(
                id=sid, started=started, targets=targets, n_hosts=n_hosts,
                n_ports=n_ports, n_findings=n_findings))
    return out


def get_scan(scan_id: int) -> dict | None:
    """Restituisce ``{"meta":…, "open_ports":…, "findings":…}`` della scansione.

    ``started`` e ``ended`` nel meta sono riportati come ``datetime``
    (parse delle stringhe ISO salvate), come nel formato usato dalla GUI.
    """
    with _conn() as conn:
        row = conn.execute(
            "SELECT started, targets, n_hosts, tcp_count, udp_count, stopped,"
            " meta_json, open_json, findings_json FROM scans WHERE id = ?",
            (scan_id,)).fetchone()
    if row is None:
        return None
    started, targets, n_hosts, tcp_count, udp_count, stopped, mj, oj, fj = row
    if mj:
        meta = json.loads(mj)
    else:  # righe salvate prima della colonna meta_json
        meta = dict(started=started, ended=None, stopped=bool(stopped),
                    targets=targets, n_hosts=n_hosts, tcp_count=tcp_count,
                    udp_count=udp_count, discovery=True)
    for k in ("started", "ended"):
        meta[k] = parse_dt(meta.get(k))
    return dict(meta=meta, open_ports=json.loads(oj), findings=json.loads(fj))


def delete_scan(scan_id: int) -> None:
    """Elimina una scansione dallo storico."""
    with _conn() as conn:
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
