# NetSweeper project structure

Description of the code and directory organization of the repository.

```text
NetSweeper/
├── main.py                 # Entry point: delegates to net_sweeper.main()
├── net_sweeper.py          # PySide6 GUI and startup (reuses the engine.py engine)
├── engine.py               # Scan engine: targets, probes, rules, export, CLI
├── config.py               # Persistent preferences (config.json): language, theme, keys
├── cve.py                  # CVE search on the public NVD 2.0 API
├── db.py                   # Scan history on SQLite (logs/scans.db)
├── ed25519.py              # Pure-Python Ed25519 signatures (RFC 8032) + publisher CLI
├── history.py              # Scan history dialog
├── theme.py                # Light/dark UI theme
├── menu.py                 # Menu bar construction
├── logger.py               # Centralized logging with rotation (logs/net_sweeper.log)
├── view_log.py             # Log file viewer
├── help.py                 # "Help" dialog
├── about.py                # "About" dialog
├── sponsor.py              # "Sponsor" dialog with QR codes (no PIL/pillow)
├── version.py              # Application version (Semantic Versioning 2.0.0)
│
├── lang/                   # Localization system
│   ├── __init__.py
│   ├── language_manager.py # Language manager: tr(), set_language(), language()
│   └── translations.py     # Translation dictionaries (it, en)
│
├── assets/                 # Graphical resources
│   ├── icon.ico
│   └── icon.png
│
├── docs/                   # Documentation
│   ├── API.md              # Engine API for programmatic use
│   ├── SECURITY.md         # Security policy (read by GitHub from docs/)
│   ├── SIGNING.md          # Ed25519 signing flow for rule publishers
│   └── STRUCT.md           # This file
│
├── examples/               # Sample artifacts for rule signing
│   ├── rules_seckey.hex    # Sample private key (do not use for publishing)
│   ├── rules_pubkey.hex    # Sample public key
│   ├── example.sig         # Ed25519 signature of regole_esempio.json
│   └── example.sha256      # SHA-256 checksum of regole_esempio.json
│
├── tests/                  # Tests (pytest)
│   └── test_net_sweeper.py # Engine tests (non-GUI components)
│
├── INST/                   # Installation and compilation
│   ├── compile.py          # Standalone compilation with Nuitka (+ post-build signing)
│   ├── sign_build.py       # Build signing/verification (Ed25519 and Authenticode via env)
│   ├── sign.py             # Interactive Authenticode signing (PFX/getpass — see sign.md)
│   ├── sign.md             # Instructions for sign.py and compile.py --sign
│   ├── installer.nsi       # Per-user NSIS installer (makensis → dist/*-Setup.exe)
│   ├── clean_pycache.py    # __pycache__ folder cleanup
│   ├── pyproject.toml
│   └── requirements-build.txt  # Build dependencies
│
├── logs/                   # Files generated at runtime
│   ├── scans.db            # SQLite database of the scan history
│   └── net_sweeper.log     # Log file (automatic rotation)
│
├── regole_esempio.json     # Sample custom rules file
├── requirements.txt        # Runtime and development dependencies
├── README.md               # Main documentation
├── CHANGELOG.md            # Version history
├── TO_DO.md                # Planned tasks
├── LICENSE                 # GPLv3 license
└── config.json             # User preferences (generated at runtime)
```

## Main modules

### Application core

| File | Role |
| ---- | ---- |
| `main.py` | Minimal entry point: invokes `net_sweeper.main()`. |
| `net_sweeper.py` | PySide6 GUI (main window, rules dialog, `QThread` worker) and application startup; reuses the `engine.py` engine. |
| `engine.py` | Scan engine with no Qt dependencies: target/port parsing, host discovery, TCP/UDP/SYN probes, detection rules, export (JSON/CSV/XML/Markdown), HTML report and headless CLI mode. Usable as a library (see `docs/API.md`). |
| `config.py` | Read/write of preferences in `config.json` next to the app. Tolerates I/O errors by falling back to defaults. |
| `version.py` | `VERSION` constant per Semantic Versioning 2.0.0. |

### Support and security

| File | Role |
| ---- | ---- |
| `cve.py` | CVE search dialog via the NVD API (rate limit ~5 req/30 s without a key), with a banner → CPE map for precise searches. |
| `db.py` | Scan history persistence in `logs/scans.db` (SQLite, JSON serialized). |
| `history.py` | Dialog to browse, load and delete saved scans. |
| `ed25519.py` | Ed25519 verification and signing for rule files; includes a CLI (`genkey`, `sign`, `verify`, `pubkey`) for rule publishers. |

### Interface

| File | Role |
| ---- | ---- |
| `menu.py` | Builds the menu bar and connects actions to dialogs. |
| `theme.py` | Light/dark palette (Fusion style), persisted via `config`. |
| `help.py` | "Help" dialog with content in `QTextBrowser`. |
| `about.py` | "About" dialog with version and copyright. |
| `sponsor.py` | "Sponsor" dialog with QR codes drawn via `QPainter` (`qrcode` matrix, no PIL). |
| `view_log.py` | Log file viewer in `QPlainTextEdit`. |

### Infrastructure

| File | Role |
| ---- | ---- |
| `logger.py` | `RotatingFileHandler` on `logs/net_sweeper.log` (max 1 MB, 3 backups); console only from WARNING up. |
| `lang/language_manager.py` | `tr()` for translations; the key is the Italian source text. |
| `lang/translations.py` | `TRANSLATIONS` dictionaries and `LANGUAGES` codes (no JSON files for strings). |

## Directories

- **`lang/`** — localization package; adding a language means adding a dictionary to `TRANSLATIONS` and the code to `LANGUAGES`.
- **`assets/`** — application icons.
- **`docs/`** — Markdown documentation.
- **`tests/`** — pytest tests of non-GUI components; run with `pytest` from the root.
- **`examples/`** — sample keys and signatures for the rule publishing
  flow; the included private key is for demonstration only (see `docs/SIGNING.md`).
- **`INST/`** — build tools: `compile.py` produces the standalone executable with Nuitka (`dist/NetSweeper.exe`), using Wand for the PNG→ICO icon conversion; `sign_build.py` signs (Ed25519 and Authenticode) and verifies the build.
- **`logs/`** — files generated at runtime (history database and log). Do not version their contents.

## Files generated at runtime

The following files are created by the application and must not be edited by hand:

- `config.json` — user preferences (language, theme, Ed25519 public key).
- `logs/scans.db` — scan history.
- `logs/net_sweeper.log` — application log.
- `dist/` — Nuitka compilation output.
