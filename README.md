# NetSweeper

Network scanner and risky-exposure detector with a **PySide6** GUI.

> ⚠️ **Use only on networks and systems you are explicitly authorized to scan.**
> Port scanning and banner grabbing on third-party systems without consent may
> be illegal. The application requires an authorization confirmation before
> every scan.

## Features

- **Host discovery** — ICMP ping with fallback on common TCP ports (detects hosts that do not answer ping).
  The response **TTL** feeds a heuristic OS guess.
- **IPv6** — literal and CIDR v6 targets, `-6` ping and v6-only hostnames.
- **TCP port scan** multi-threaded with service identification and **banner grabbing**.
  Optional **SYN scan** via raw socket (experimental, with connect-scan fallback).
- **UDP port scan** with dedicated probes for DNS, NTP, SNMP, NetBIOS, SSDP, TFTP, IPMI,
  MSSQL Browser, Memcached, SIP, IKE/ISAKMP (and NAT-T), mDNS, CLDAP/Active Directory,
  QUIC/HTTP3, STUN/TURN, OpenVPN, CoAP, XDMCP and A2S (Source engine).
- **Risky-exposure detection** — 30+ predefined rules for ports (TCP and UDP) and banners:
  - versions known to be vulnerable (e.g. vsFTPd 2.3.4, Apache 2.4.49/50),
  - end-of-life software (Apache 2.2, IIS ≤ 7, PHP 5/7.0-7.3, OpenSSL ≤ 1.0, OpenSSH < 8.5),
  - unauthenticated services (Redis, Memcached, Elasticsearch, anonymous FTP, `public` SNMP),
  - open DNS resolvers, obsolete TLS, missing HTTP security headers.
- **Auth-safe checks** — passwordless VNC, anonymous MQTT, open Zookeeper and MongoDB,
  exposed Kibana console.
- **TLS fingerprinting** — certificate (subject, issuer, self-signed, days to expiry)
  and weak cipher suite.
- **Customizable rules** — graphical editor, JSON import/export and
  **online update** from an https URL with SHA-256 verification and, when a public
  key is configured, **Ed25519 signature** (`<url>.sig` sidecar; signing flow
  for publishers in [docs/SIGNING.md](docs/SIGNING.md)).
- **CVE search** — NVD API lookup from the Tools menu, prefilled
  from the selected finding and **CPE** search derived from the banner.
- **Dark/light theme** and **persistent preferences** in `config.json`
  (language, theme and last scan configuration remembered between runs).
- **Data export** in JSON, CSV, XML (Nmap style) and Markdown.
- **Professional report** in HTML and PDF (A4), with per-severity and per-host
  summaries plus issue details.
- **Scan history** on SQLite (`logs/scans.db`) with a browse/load dialog.
- **Scan comparison** — diff of ports and issues against a previous JSON export.
- **Scan profiles** and **scheduling** (repeat every N minutes).
- **Multilingual UI** — Italian and English, live switch from the Tools menu.
- **Headless CLI** — `--cli` for scripted use without the GUI.
- **Severity** on 5 levels: `CRITICA`, `ALTA`, `MEDIA`, `BASSA`, `INFO`.
- **Menu bar** — File (Profiles, Export, Report, Exit), Tools (Rules, Online update,
  History, Compare, Log, Language), Help (Guide, Sponsor, About).
- **File logging** — `logs/net_sweeper.log` with rotation, browsable from
  *Tools → View log*.

## Requirements

- Python 3.10+
- [PySide6](https://pypi.org/project/PySide6/)
- [qrcode](https://pypi.org/project/qrcode/) (Sponsor dialog QR — no PIL)
- [pytest](https://pypi.org/project/pytest/) (tests only)

```bash
pip install -r requirements.txt
```

## Installation

```bash
git clone https://github.com/Nsfr750/NetSweeper.git
cd NetSweeper
pip install -r requirements.txt
```

## Usage

```bash
python main.py
```

1. **Targets** — accepts several formats, separated by comma, space or semicolon:
   - Single IP: `192.168.1.10` (IPv6 too: `::1`, `fe80::1`, `2001:db8::/126`)
   - CIDR: `192.168.1.0/24` (max 65536 hosts)
   - Range: `192.168.1.1-50` or `192.168.1.1-192.168.1.50` (IPv4 only)
   - Hostname: `server.local`
2. **TCP ports** — `top` (about 50 common ports) or lists and ranges: `1-1024,3306,8080`.
3. **UDP ports** — `top` for ports with a dedicated probe, or custom lists.
4. Tune **threads** (1–500) and **timeout** (0.2–10 s) for your network.
5. Optional: **SYN scan** (experimental), **Repeat every N min** (scheduling).
6. Tick the **authorization confirmation** and press **▶ Start scan**.

### Headless CLI

```bash
python main.py --cli --targets 192.168.1.0/24 --ports top \
    --out scan.json scan.csv report.html report.xml report.md
```

Main options: `--tcp/--no-tcp`, `--udp-ports`, `--no-discovery`, `--threads`,
`--timeout`, `--syn` (SYN scan), `--rules file.json`, `--replace-rules`,
`--db/--no-db` (save to the SQLite history, on by default),
`--version`.

Results are organized in three tabs: *Hosts and ports*, *Vulnerabilities* and *Log*.

### Custom detection rules

From the **Rules…** button you can manage rules directly in the UI:

- **New… / Edit… / Delete** — graphical editor with validation
  (port or version/banner type, protocol, severity, title, description, remediation);
- **Import JSON… / Export rules…** — share rules via file;
- **Remove custom / Restore defaults** — manage the active set.

A sample file is included: [`regole_esempio.json`](regole_esempio.json).

```json
{
  "port_rules": [
    {"protocol": "tcp", "port": 8080, "severity": "MEDIA",
     "title": "Exposed management panel",
     "description": "...", "remediation": "..."}
  ],
  "version_rules": [
    {"protocol": "any", "pattern": "nginx/1\\.1[0-5]\\.", "severity": "ALTA",
     "title": "obsolete nginx", "description": "...", "remediation": "..."}
  ]
}
```

- `severity`: `CRITICA` | `ALTA` | `MEDIA` | `BASSA` | `INFO` (`critical`/`high`/`medium`/`low` also accepted)
- `protocol`: `tcp` | `udp` | `any`
- `pattern`: (case-insensitive) regex applied to the banner

### Export and reports

- **Export data…** → JSON (`scan`, `open_ports`, `findings`), CSV of findings,
  Nmap-style XML or Markdown report.
- **HTML/PDF report…** → formatted report with executive summary, per-host
  summary, issue details with description and remediation, and the list of
  detected services.

### History, comparison and profiles

- **Tools → Scan history…** — list of scans saved on SQLite
  (automatic at end of scan), loadable or deletable.
- **Tools → Compare with JSON export…** — diff of ports and issues against
  a previous scan.
- **File → Save/Load profile…** — complete scan configuration
  as JSON; the last used configuration is restored at every startup anyway.
- **Tools → Update rules online…** — download rules from an https URL. If an
  Ed25519 public key is configured (`rules_pubkey` in `config.json` or a
  `rules_pubkey.hex` file), the signature in the `<url>.sig` sidecar is verified
  and the import is refused when invalid; otherwise the SHA-256 checksum in the
  `<url>.sha256` sidecar is used. To publish signed rules see
  [docs/SIGNING.md](docs/SIGNING.md) and the sample artifacts in `examples/`.
- **Tools → CVE search (NVD)…** — NVD API search; if a finding is selected,
  the search starts from the service and, when the banner is recognized,
  from the corresponding CPE (e.g. `Apache/2.4.49` → `apache:http_server`).
- **Tools → Language / Lingua** — Italian or English, applied live
  and remembered in `config.json`.
- **Tools → Theme / Tema** — light or dark, persistent.

## Limits and notes

- Banner-based findings are heuristics: false positives/negatives are possible
  (e.g. backported patches without a version change). Verify every result manually.
- For UDP only ports answering the probe are reported: no response may mean
  a closed port, a filtered port or a service that ignores the probe.

## Install as a package and standalone build

Build files live in `INST/`:

```bash
copy INST\pyproject.toml .   # Linux/macOS: cp INST/pyproject.toml .
pip install .                # installs the `netsweeper` command
pip install .[dev,syn]       # with tests and scapy (SYN scan on Windows)

pip install -r INST/requirements-build.txt
python INST/compile.py            # one-file executable in dist/ (Nuitka)
python INST/compile.py --no-onefile   # standalone folder
```

Commands must be run from the repository root.
`INST/compile.py` automatically regenerates `assets/icon.ico` (multi-resolution
256→16 px) from `assets/icon.png` via Wand/ImageMagick and uses it as the
executable's icon.

Note: SYN scan on Windows requires `scapy` and the
[Npcap](https://npcap.com) driver installed.

## Tests

```bash
pytest
```

The suite in `tests/` covers the non-GUI engine: target and port parsing
(including IPv6), rule validation and import/export, UDP response parsing,
auth-safe and TLS checks, diff, export in all formats, SQLite history,
headless CLI and i18n.

## Documentation

- [API.md](docs/API.md) — module API for programmatic use
- [SECURITY.md](docs/SECURITY.md) — vulnerability reporting
- [TO_DO.md](TO_DO.md) — roadmap
- [STRUCT.md](docs/STRUCT.md) — project structure
- [CHANGELOG.md](CHANGELOG.md) — version history

## License

Distributed under the **GPLv3** license — see [LICENSE](LICENSE) for the summary
and the link to the full text.

© Copyright 2024-2026 Nsfr750 - All rights reserved.

## Author

**Nsfr750** — [Tuxxle](https://www.tuxxle.org)

- GitHub: [Nsfr750](https://github.com/Nsfr750)
- Email: [nsfr750@yandex.com](mailto:nsfr750@yandex.com)

## Support the project

- PayPal: [paypal.me/3dmega](https://paypal.me/3dmega)
- Monero: `47Jc6MC47WJVFhiQFYwHyBNQP5BEsjUPG6tc8R37FwcTY8K5Y3LvFzveSXoGiaDQSxDrnCUBJ5WBj6Fgmsfix8VPD4w3gXF`
