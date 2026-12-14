# Struttura del progetto NetSweeper

Descrizione dell'organizzazione del codice e delle directory del repository.

```text
NetSweeper/
├── main.py                 # Entry point: delega a net_sweeper.main()
├── net_sweeper.py          # GUI PySide6 e avvio (riusa il motore di engine.py)
├── engine.py               # Motore di scansione: bersagli, probe, regole, export, CLI
├── config.py               # Preferenze persistenti (config.json): lingua, tema, chiavi
├── cve.py                  # Ricerca CVE sull'API pubblica NVD 2.0
├── db.py                   # Storico delle scansioni su SQLite (logs/scans.db)
├── ed25519.py              # Firme Ed25519 in puro Python (RFC 8032) + CLI per i publisher
├── history.py              # Dialog dello storico delle scansioni
├── theme.py                # Tema interfaccia chiaro/scuro
├── menu.py                 # Costruzione della barra dei menu
├── logger.py               # Logging centralizzato con rotazione (logs/net_sweeper.log)
├── view_log.py             # Visualizzatore del file di log
├── help.py                 # Dialog «Guida»
├── about.py                # Dialog «Informazioni»
├── sponsor.py              # Dialog «Sponsor» con QR code (senza PIL/pillow)
├── version.py              # Versione dell'applicazione (Semantic Versioning 2.0.0)
│
├── lang/                   # Sistema di localizzazione
│   ├── __init__.py
│   ├── language_manager.py # Gestore lingua: tr(), set_language(), language()
│   └── translations.py     # Dizionari delle traduzioni (it, en)
│
├── assets/                 # Risorse grafiche
│   ├── icon.ico
│   └── icon.png
│
├── docs/                   # Documentazione
│   ├── API.md              # API del motore per uso programmatico
│   ├── SIGNING.md          # Flusso di firma Ed25519 per chi pubblica regole
│   └── STRUCT.md           # Questo file

├── examples/               # Artefatti di esempio per la firma delle regole
│   ├── rules_seckey.hex    # Chiave privata di esempio (non usare per pubblicare)
│   ├── rules_pubkey.hex    # Chiave pubblica di esempio
│   ├── example.sig         # Firma Ed25519 di regole_esempio.json
│   └── example.sha256      # Checksum SHA-256 di regole_esempio.json
│
├── tests/                  # Test (pytest)
│   └── test_net_sweeper.py # Test del motore (componenti non-GUI)
│
├── INST/                   # Installazione e compilazione
│   ├── compile.py          # Compilazione standalone con Nuitka (+ firma post-build)
│   ├── sign_build.py       # Firma/verifica del build (Ed25519 e Authenticode via env)
│   ├── sign.py             # Firma Authenticode interattiva (PFX/getpass — vedi sign.md)
│   ├── sign.md             # Istruzioni per sign.py e compile.py --sign
│   ├── installer.nsi       # Installer NSIS per-utente (makensis → dist/*-Setup.exe)
│   ├── clean_pycache.py    # Pulizia delle cartelle __pycache__
│   ├── pyproject.toml
│   └── requirements-build.txt  # Dipendenze di build
│
├── logs/                   # File generati a runtime
│   ├── scans.db            # Database SQLite dello storico scansioni
│   └── net_sweeper.log     # File di log (rotazione automatica)
│
├── regole_esempio.json     # File di esempio di regole personalizzate
├── requirements.txt        # Dipendenze runtime e di sviluppo
├── README.md               # Documentazione principale
├── CHANGELOG.md            # Storico delle versioni
├── TO_DO.md                # Attività pianificate
├── SECURITY.md             # Politica di sicurezza
├── LICENSE                 # Licenza GPLv3
└── config.json             # Preferenze utente (generato a runtime)
```

## Moduli principali

### Nucleo applicativo

| File | Ruolo |
| ------ | ------ |
| `main.py` | Entry point minimale: invoca `net_sweeper.main()`. |
| `net_sweeper.py` | GUI PySide6 (finestra principale, dialog regole, worker `QThread`) e avvio dell'applicazione; riusa il motore di `engine.py`. |
| `engine.py` | Motore di scansione senza dipendenze Qt: parsing bersagli/porte, discovery host, probe TCP/UDP/SYN, regole di rilevamento, export (JSON/CSV/XML/Markdown), report HTML e modalità CLI headless. Usabile come libreria (vedi `docs/API.md`). |
| `config.py` | Lettura/scrittura delle preferenze in `config.json` accanto all'app. Tollera errori di I/O usando i default. |
| `version.py` | Costante `VERSION` secondo Semantic Versioning 2.0.0. |

### Supporto e sicurezza

| File | Ruolo |
| ------ | ------ |
| `cve.py` | Dialog di ricerca CVE tramite API NVD (rate limit ~5 req/30 s senza chiave), con mappa banner → CPE per ricerche precise. |
| `db.py` | Persistenza dello storico scansioni in `logs/scans.db` (SQLite, JSON serializzato). |
| `history.py` | Dialog per consultare, caricare ed eliminare scansioni salvate. |
| `ed25519.py` | Verifica e firma Ed25519 per i file di regole; include una CLI (`genkey`, `sign`, `verify`, `pubkey`) per chi pubblica regole. |

### Interfaccia

| File | Ruolo |
| ------ | ------ |
| `menu.py` | Costruisce la barra dei menu e collega le azioni ai dialog. |
| `theme.py` | Palette chiaro/scuro (stile Fusion), persistita via `config`. |
| `help.py` | Dialog «Guida» con contenuto in `QTextBrowser`. |
| `about.py` | Dialog «Informazioni» con versione e copyright. |
| `sponsor.py` | Dialog «Sponsor» con QR code disegnati via `QPainter` (matrice `qrcode`, nessun PIL). |
| `view_log.py` | Visualizzatore del file di log in `QPlainTextEdit`. |

### Infrastruttura

| File | Ruolo |
| ------ | ------ |
| `logger.py` | `RotatingFileHandler` su `logs/net_sweeper.log` (max 1 MB, 3 backup); console solo da WARNING. |
| `lang/language_manager.py` | `tr()` per le traduzioni; la chiave è il testo sorgente in italiano. |
| `lang/translations.py` | Dizionari `TRANSLATIONS` e codici `LANGUAGES` (nessun file JSON per le stringhe). |

## Directory

- **`lang/`** — pacchetto di localizzazione; aggiungere una lingua significa aggiungere un dizionario a `TRANSLATIONS` e il codice a `LANGUAGES`.
- **`assets/`** — icone dell'applicazione.
- **`docs/`** — documentazione in Markdown.
- **`tests/`** — test pytest dei componenti non-GUI; esecuzione con `pytest` dalla radice.
- **`examples/`** — chiavi e firme di esempio per il flusso di pubblicazione
  regole; la chiave privata inclusa è solo dimostrativa (vedi `docs/SIGNING.md`).
- **`INST/`** — strumenti di build: `compile.py` produce l'eseguibile standalone con Nuitka (`dist/NetSweeper.exe`), usando Wand per la conversione dell'icona PNG→ICO; `sign_build.py` firma (Ed25519 e Authenticode) e verifica il build.
- **`logs/`** — file generati a runtime (database dello storico e log). Non versionare i contenuti.

## File generati a runtime

I seguenti file sono creati dall'applicazione e non vanno modificati a mano:

- `config.json` — preferenze utente (lingua, tema, chiave pubblica Ed25519).
- `logs/scans.db` — storico delle scansioni.
- `logs/net_sweeper.log` — log applicativo.
- `dist/` — output della compilazione Nuitka.
