<!-- markdownlint-disable MD024 — section names (Added, Changed, …) repeat for each version per Keep a Changelog convention -->
# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/).

## [1.2.0] - 2026-12-14

### Added

- Banner → CPE map (`cve.py`, `BANNER_CPE`, ~50 products): the "CVE search"
  dialog derives a CPE 2.3 from the selected port's banner and queries
  NVD by `cpeName`, with automatic fallback to keyword search.
- Ed25519 signing in `ed25519.py` (`publickey`, `sign`) and a CLI for rule
  publishers: `genkey`, `pubkey`, `sign`, `verify`.
- `docs/SIGNING.md`: documented flow for publishing signed rules
  (keys, signing, `.sig`/`.sha256` sidecars, user-side configuration).
- `examples/`: sample private/public key (`rules_seckey.hex`,
  `rules_pubkey.hex`), `example.sig` signature and `example.sha256`
  checksum of `regole_esempio.json`, reproducible from a documented seed.
- Persistence of the last scan configuration (`last_scan` in
  `config.json`): targets, ports, protocols, threads, timeout, SYN,
  discovery and repeat restored at startup; also includes saving the
  repeat timer in JSON profiles.
- Compiled-build signing (`INST/sign_build.py`, invoked by
  `compile.py`): Ed25519 signature with dedicated `build_seckey.hex`
  key (`.sig` + `.sha256` sidecars) and optional Authenticode signature
  via `signtool.exe` (certificate in `NS_SIGN_PFX`/`NS_SIGN_THUMBPRINT`,
  RFC 3161 timestamp). `--verify` checks both signatures.
- `INST/sign.py` (instructions in `INST/sign.md`): interactive
  Authenticode signing with default `tuxxle.pfx` certificate, password
  from `SIGN_PASSWORD` or `getpass`, `--thumbprint`/`--auto` for the cert
  store, `--verify-only`. `compile.py --sign [--sign-args "..."]`
  signs the exe with Authenticode BEFORE the Ed25519 sidecar; the flag is
  ignored outside Windows.
- Full English translation coverage: all UI `tr()` strings (215) have
  an EN translation — placeholders, tooltips, file dialog filters,
  scanner log/status messages, About/Sponsor/Log/history dialogs,
  scan comparison, CLI help (`--help` translated based on
  `config.language`). The help text is now bilingual
  (`help.HELP_HTML` per language).
- `INST/installer.nsi`: per-user NSIS installer (`%LOCALAPPDATA%`,
  no admin required — the app writes `config.json`/`logs/` next to
  the exe) packaging `dist/NetSweeper.exe` plus the signature sidecars
  when present. `makensis INST/installer.nsi` → `dist/*-Setup.exe`,
  itself signable with `sign.py --exe`.
- `main.py` entry point delegating to `net_sweeper.main()`.
- CLI: `--version` and `--syn` flags (SYN scan in headless mode too).
- Optional NVD API key (`nvd_api_key` in `config.json`) for the extended
  rate limit of the CVE search.
- TLS detection on HTTP-alt ports: if the cleartext response is not HTTP
  (e.g. a binary TLS alert) the probe retries with TLS.
- Multi-select deletion in `RulesDialog` and `HistoryDialog`.
- Last rule-update URL remembered in `config.json`
  (`rules_url`, used as dialog prefill).

### Changed

- Scan engine separated from the GUI into the new `engine.py` module
  (probes, rules, export, HTML report, headless CLI — no Qt
  dependencies); `net_sweeper.py` keeps the GUI and startup and
  re-exports the engine.
- `_cert_meta` no longer uses the private `ssl._ssl._test_decode_cert`
  API: own X.509 DER certificate decoding (minimal ASN.1 parser).
- More responsive scan stop: `ScanWorker._map` closes the pool with
  `shutdown(wait=False, cancel_futures=True)` instead of waiting for
  in-flight probes.
- `ScanWorker._scan_port` reuses `tcp_scan_item`/`tcp_probe_item`
  (probe + analyze duplication removed).
- Numeric host sorting in the issues table
  (`host_key` instead of alphabetical order).
- `db.list_scans` counts ports/issues with `json_array_length` without
  deserializing the JSON.
- Memcached UDP banner: the 8-byte binary header no longer shows up in
  the reported banner.
- Repository hygiene: `test_out.*` and `logs/scans.db` removed from
  version control; `INST/` now tracked (versioned build tools).
- Removed the unused `language` import from `net_sweeper.py`.

### Fixed

- HTML/PDF report crash on scans loaded from history
  (`started` serialized as a string); history now persists the complete
  meta (`meta_json` with `ended` and `discovery`, automatic migration).
- `history.py`: wrong message when loading without a selection and
  untranslated table headers.
- Malformed HTTP `Host:` header for literal IPv6 targets.
- SYN scan on IPv6: misleading log message replaced with an explicit
  connect-scan fallback.

## [1.1.0] - 2026-11-27

### Added

- New UDP probes with response parsing: SIP (5060), IKE/ISAKMP (500) and
  IPsec NAT-T (4500), mDNS (5353), CLDAP/Active Directory (389), QUIC/HTTP3 (443),
  STUN/TURN (3478), OpenVPN (1194), CoAP (5683), XDMCP (177) and A2S/Source engine (27015).
- Dedicated detection rules for all the new UDP ports.
- Rule editor integrated in the UI: create, edit and delete rules from
  the "Rules…" dialog with immediate validation.
- `version.py` with the application version (Semantic Versioning 2.0.0).
- `requirements.txt` with dependencies (PySide6, qrcode, pytest).
- `logger.py`: file logging with rotation in `logs/net_sweeper.log`.
- `view_log.py`: log file viewer from the UI.
- Menu bar (`menu.py`): File (Export, Report, Exit), Tools
  (Rules, View log), Help (Guide, Sponsor, About).
- "About" dialog (`about.py`), "Help" (`help.py`) and "Sponsor"
  (`sponsor.py`) with donation QR codes generated without PIL.
- Red Close button with white text at the bottom right of every window.
- pytest test suite in `tests/` (82 tests on the non-GUI engine).
- IPv6 support: literal and CIDR targets, `-6` ping, v6-only resolvable hostnames.
- Heuristic OS detection from the ping response TTL.
- TCP SYN scan via raw socket (experimental, with automatic fallback to
  connect scan when privileges/drivers are unavailable).
- Auth-safe probes: VNC (security type None), MQTT (anonymous CONNECT),
  Zookeeper (`srvr` command), MongoDB (`isMaster`), Kibana console.
- TLS fingerprinting: certificate subject/issuer, self-signed, days to
  expiry, weak cipher — with dedicated detection rules.
- `top` TCP ports extended with MQTT (1883) and Zookeeper (2181).
- Headless CLI mode: `--cli --targets … --ports … --out file.[json|csv|html|xml|md]`.
- `<nmaprun>`-style XML export and Markdown report (also from the GUI).
- Scan history on SQLite (`logs/scans.db`): automatic save at end of
  scan and "Scan history…" dialog to load/delete.
- Scan comparison: diff of ports/issues against a previous JSON export.
- Scan profiles: save/load the configuration as JSON.
- Scheduling: automatic scan repetition every N minutes.
- Online rule update from an https URL with optional SHA-256 verification.
- UI internationalization (`lang/`): Italian and English with
  live language switch from the Tools menu.
- Dark/light theme selectable from Tools → Theme (Fusion palette).
- Persistent preferences in `config.json`: language and theme remembered
  between runs.
- SYN scan on Windows via Scapy + Npcap driver (TCP raw sockets are
  blocked by the system); Scapy is an optional dependency.
- Ed25519 signature verification for remotely downloaded rule files:
  pure-Python `ed25519.py` module (RFC 8032, no dependencies), public key
  configurable via `rules_pubkey` in config.json or a `rules_pubkey.hex`
  file; signature expected in the `<url>.sig` sidecar.
- CVE search on NVD (API 2.0) from Tools → CVE search, prefilled
  from the selected finding's service and opening the NVD page.
- pip package: `pyproject.toml` with `netsweeper` console entry point.
- Standalone compilation script `compile.py` (Nuitka one-file/standalone).
- Application icon (`assets/icon.png`) on the window and dialogs,
  included as a data file in the Nuitka build.
- `compile.py` converts `assets/icon.png` to `assets/icon.ico`
  (multi-resolution, via Wand/ImageMagick) and uses it as the executable icon.
- `docs/STRUCT.md`: documented project structure.

### Changed

- Documentation moved to `docs/` (`API.md`, `SECURITY.md`).
- Build files moved to `INST/` (`compile.py`, `pyproject.toml`,
  `requirements-build.txt`, `clean_pycache.py`): commands must be run
  from the repository root.

## [1.0.0] - 2026-11-27

### Added

- PySide6 GUI with guided scan configuration.
- Host discovery: ICMP ping with fallback on common TCP ports.
- Multi-threaded TCP port scan (1–500 threads) with service identification and banner grabbing.
- UDP port scan with dedicated probes for DNS, NTP, SNMP, NetBIOS, SSDP, TFTP, IPMI,
  MSSQL Browser, Memcached, chargen and rpcbind.
- Detection engine with 30+ predefined rules:
  - port rules (TCP and UDP) for risky exposures,
  - banner/version rules for vulnerable or end-of-life software,
  - built-in checks: Redis/Memcached/Elasticsearch/FTP without authentication,
    `public` SNMP community, open DNS resolvers, obsolete TLS, missing HTTP headers.
- Customizable detection rules: JSON import/export with validation,
  deduplication and the option to replace or merge with existing rules.
- Results export in JSON and CSV.
- Professional HTML and PDF (A4) report generation with per-severity
  summary, per-host summary, issue details and the service list.
- 5-level severity: CRITICA, ALTA, MEDIA, BASSA, INFO.
- Mandatory authorization confirmation before every scan.
- Scan interruption preserving partial results.

[1.2.0]: https://github.com/Nsfr750/NetSweeper/releases/tag/v1.2.0
[1.1.0]: https://github.com/Nsfr750/NetSweeper/releases/tag/v1.1.0
[1.0.0]: https://github.com/Nsfr750/NetSweeper/releases/tag/v1.0.0
