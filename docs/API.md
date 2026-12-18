# NetSweeper API

Documentation of the `engine.py` engine API for programmatic use.
The module can be imported to reuse the scan engine, the detection rules
and report generation without starting the GUI. The same functions remain
accessible as attributes of `net_sweeper` too.

```python
import engine as ns          # engine only, no PySide6
# or: import net_sweeper as ns   # re-exports engine + GUI
```

> **Note:** `import net_sweeper` requires PySide6; `import engine` does not.
> Use the API only on networks and systems you are authorized to scan.

---

## Index

- [Constants](#constants)
- [Rules management](#rules-management)
  - [`RuleSet`](#ruleset)
  - [`make_rule()`](#make_rule)
  - [`default_rules()`](#default_rules)
- [Input parsing](#input-parsing)
  - [`expand_targets()`](#expand_targets)
  - [`parse_ports()`](#parse_ports)
  - [`host_key()`](#host_key)
- [Discovery and OS guess](#discovery-and-os-guess)
  - [`ping_host()`](#ping_host)
  - [`tcp_alive()`](#tcp_alive)
  - [`check_host_alive()`](#check_host_alive)
  - [`guess_os()`](#guess_os)
- [Probing](#probing)
  - [`probe_service()`](#probe_service)
  - [`http_probe()`](#http_probe)
  - [`udp_probe()`](#udp_probe)
  - [`udp_service_info()`](#udp_service_info)
- [Analysis](#analysis)
  - [`analyze()`](#analyze)
- [Shared scan items and SYN scan](#shared-scan-items-and-syn-scan)
  - [`tcp_scan_item()`](#tcp_scan_item)
  - [`udp_scan_item()`](#udp_scan_item)
  - [`syn_scan_port()`](#syn_scan_port)
- [Comparison and online rules](#comparison-and-online-rules)
  - [`diff_scans()`](#diff_scans)
  - [`fetch_rules()`](#fetch_rules)
  - [`sha256_hex()`](#sha256_hex)
- [Export](#export)
  - [`export_xml()`](#export_xml)
  - [`export_markdown()`](#export_markdown)
  - [`write_output()`](#write_output)
- [Reports](#reports)
  - [`build_report_html()`](#build_report_html)
  - [`write_pdf()`](#write_pdf)
- [Asynchronous scan](#asynchronous-scan)
  - [`ScanConfig`](#scanconfig)
  - [`ScanWorker`](#scanworker)
- [Headless CLI](#headless-cli)
  - [`run_headless()`](#run_headless)
- [Module `db`](#module-db)
- [Module `lang`](#module-lang)
- [Module `config`](#module-config)
- [Module `theme`](#module-theme)
- [Module `ed25519`](#module-ed25519)
- [Module `cve`](#module-cve)
- [Data structures](#data-structures)
- [Full example](#full-example)

---

## Constants

| Name | Type | Description |
| ---- | ---- | ----------- |
| `MAX_HOSTS` | `int` | Maximum number of hosts expandable from a target (65536). |
| `TOP_PORTS` | `list[int]` | ~50 common TCP ports used by the `top` profile. |
| `UDP_PORTS` | `list[int]` | UDP ports with a dedicated probe: 19, 53, 69, 111, 123, 137, 161, 177, 389, 443, 500, 623, 1194, 1434, 1900, 3478, 4500, 5060, 5353, 5683, 11211, 27015. |
| `SERVICES` | `dict[int, str]` | TCP port → service name map. |
| `UDP_SERVICES` | `dict[int, str]` | UDP port → service name map. |
| `HTTP_PORTS` | `set[int]` | Ports treated as HTTP for probing. |
| `TLS_PORTS` | `set[int]` | Ports where a TLS probe is tried first (443, 8443). |
| `DISCOVERY_PORTS` | `list[int]` | Ports used by the discovery TCP fallback. |
| `PORT_RULES` | `dict[int, tuple]` | Predefined TCP rules: `port → (severity, title, description, remediation)`. |
| `UDP_PORT_RULES` | `dict[int, tuple]` | Predefined UDP rules (only fire on a confirmed response). |
| `VERSION_RULES` | `list[tuple]` | Banner rules: `(regex, severity, title, description, remediation)`. |
| `SEV_RANK` | `dict[str, int]` | Severity order: `CRITICA=4, ALTA=3, MEDIA=2, BASSA=1, INFO=0`. |
| `RANK_SEV` | `dict[int, str]` | Inverse map of `SEV_RANK`. |
| `SEV_COLOR` | `dict[str, str]` | Hex color per severity (UI and report). |
| `UDP_PROBES` | `dict[int, bytes]` | UDP probe payloads per port. Covered protocols: chargen, DNS, TFTP, rpcbind, NTP, NetBIOS-NS, SNMP, XDMCP, CLDAP, QUIC (version negotiation), IKE/ISAKMP and NAT-T, IPMI/RMCP, OpenVPN, MSSQL Browser, SSDP, STUN/TURN, SIP, mDNS, CoAP, Memcached, A2S. |

---

## Rules management

### `RuleSet`

Container of the active rules (predefined + custom).

```python
rs = ns.RuleSet()
added, skipped, errors = rs.import_file("regole_esempio.json")
rs.export_file("exported_rules.json")
```

#### Methods

| Method | Signature | Description |
| ------ | --------- | ----------- |
| `custom_count()` | `() -> int` | Number of rules with origin `personalizzata`. |
| `reset()` | `() -> None` | Restores only the predefined rules. |
| `remove_custom()` | `() -> int` | Removes the custom rules; returns how many were removed. |
| `import_file(path, replace=False)` | `(str, bool) -> (int, int, list[str])` | Imports rules from JSON. Returns `(added, skipped_duplicates, errors)`. Raises `ValueError`/`OSError` on an invalid file. |
| `export_file(path)` | `(str) -> None` | Exports all active rules to JSON. |

#### Attributes

- `rules: list[dict]` — list of internal rules (see [Data structures](#data-structures)).

### `make_rule()`

```python
make_rule(d: dict, kind: str, origin: str) -> dict
```

Validates a dictionary coming from JSON and converts it to an internal rule.
Raises `ValueError` if the rule is invalid.

- `kind`: `"port"` (requires `port` 1–65535) or `"version"` (requires a `pattern` regex ≤ 300 chars).
- `origin`: free label, e.g. `"predefinita"` or `"personalizzata"`.

### `default_rules()`

```python
default_rules() -> list[dict]
```

Returns the list of predefined rules (TCP ports, UDP ports, banners).

---

## Input parsing

### `expand_targets()`

```python
expand_targets(text: str) -> list[str]
```

Expands a target spec into a list of IPs (deduplicated, max `MAX_HOSTS`).
Accepts, separated by comma/space/`;`:

- Single IPs (`192.168.1.10`, IPv6 too `::1` with or without brackets)
- CIDR (`10.0.0.0/24`, `2001:db8::/126`; networks ≤ 2 addresses include network and broadcast)
- Ranges (`192.168.1.1-50` or `192.168.1.1-192.168.1.50` — IPv4 only)
- Hostnames (resolved via DNS, both IPv4 and IPv6)

Raises `ValueError` on invalid input or too-large networks.

### `parse_ports()`

```python
parse_ports(text: str, default=None) -> list[int]
```

Converts a port spec into a sorted list of integers.

- `"top"`, `"comuni"` or an empty string → `default` (defaults to `TOP_PORTS`)
- Lists and ranges: `"1-1024,3306,8080"`

Raises `ValueError` for ports outside 1–65535.

### `host_key()`

```python
host_key(h: str) -> tuple
```

Sorting key: valid IPs sort numerically before everything else.

---

## Discovery and OS guess

### `ping_host()`

```python
ping_host(host: str, timeout: float) -> tuple[bool, int | None]
```

Sends an ICMP echo via the system `ping` command (`-6` for IPv6).
Returns `(answered, ttl)`; the TTL may be `None` if it cannot be parsed
from the command output.

### `tcp_alive()`

```python
tcp_alive(host: str, timeout: float) -> bool
```

Discovery fallback: `True` if at least one of the `DISCOVERY_PORTS` accepts
a TCP connection.

### `check_host_alive()`

```python
check_host_alive(host: str, timeout: float) -> tuple[str, str, str] | None
```

Combines ping and the TCP fallback. If the host is up returns
`(host, dns_name, os_guess)`, otherwise `None`.

### `guess_os()`

```python
guess_os(ttl: int | None) -> str
```

Heuristic OS guess from the TTL: `≤64` → Linux/Unix/macOS,
`≤128` → Windows, `>128` → router/appliance, `None` → empty string.

---

## Probing

### `probe_service()`

```python
probe_service(host: str, port: int, timeout: float) -> tuple[str, str, dict]
```

TCP probe on a port already known to be open. Returns `(service, banner, meta)`.

- On `HTTP_PORTS`/`TLS_PORTS` runs `http_probe` (on 443/8443 tries TLS first then plaintext).
- Dedicated probes for Redis (`PING`), Memcached (`version`), FTP (anonymous login).
- Auth-safe probes: VNC (`RFB`, security type None → `vnc_noauth`), MQTT
  (anonymous `CONNECT` → `mqtt_anon`), Zookeeper (`srvr` → `zk_open`),
  MongoDB (`isMaster` → `mongo_noauth`).
- `meta` may contain: `redis_noauth`, `memcached_open`, `ftp_anon`,
  `vnc_noauth`, `mqtt_anon`, `zk_open`, `mongo_noauth`, `headers`, `body`,
  `status`, `tls`, `https`, plus the TLS fingerprint fields (see `http_probe`).

### `http_probe()`

```python
http_probe(host: str, port: int, timeout: float, tls: bool) -> tuple[str, dict]
```

Performs an HTTP request (`HEAD`, or `GET /` on Elasticsearch / `GET /version` on Docker API).
Returns `(banner, meta)` where `meta` includes `status`, `headers`, `body` (max 2000 chars), `https`, `tls`.

On a TLS connection it also collects the fingerprint: `cert_cn` (subject
common name), `cert_issuer`, `cert_expiry`, `cert_days` (days to expiry,
negative if expired), `cert_selfsigned` and `cipher` (cipher suite name).

### `udp_probe()`

```python
udp_probe(host: str, port: int, timeout: float) -> bytes | None
```

Sends the port-specific UDP probe (or a null byte) with one retry.
Returns the received bytes, or `None` (closed port, filtered or no response).

### `udp_service_info()`

```python
udp_service_info(port: int, data: bytes) -> tuple[str, dict]
```

Interprets the UDP response. Returns `(banner, meta)`; `meta` may contain
`dns_open_resolver`, `snmp_public`, `xdmcp`, `cldap`, `quic`, `ike`, `openvpn`,
`stun`, `sip`, `mdns`, `coap`, `a2s` (boolean detection flags).

---

## Analysis

### `analyze()`

```python
analyze(host, port, svc, banner, meta, rules, proto="tcp") -> list[dict]
```

Applies rules and built-in checks to a detected service.
Returns a list of findings (see [Data structures](#data-structures)).

Built-in checks beyond the rules:

- TCP: Redis without auth, open Memcached, anonymous FTP, Elasticsearch without auth,
  OpenSSH < 8.5, missing HTTP security headers, exposed Server version, TLS ≤ 1.1.
- Auth-safe: passwordless VNC (`vnc_noauth`), anonymous MQTT (`mqtt_anon`),
  open Zookeeper (`zk_open`), MongoDB without auth (`mongo_noauth`),
  exposed Kibana console (`kbn-name` header).
- TLS: expired certificate (`cert_days` < 0), expiring (< 30 days),
  self-signed (`cert_selfsigned`), weak cipher (`cipher` with RC4/DES/3DES/NULL).
- UDP: SNMP `public` community, open DNS resolver.

---

## Shared scan items and SYN scan

The following functions encapsulate the work on a single port and are used
by both `ScanWorker` and the headless CLI. They return `None` if the port
is not active, otherwise `(open_port_dict, findings_list)`.

### `tcp_scan_item()`

```python
tcp_scan_item(host, port, timeout, rules) -> tuple[dict, list] | None
```

TCP connect scan: if the port accepts it runs `probe_service` + `analyze`.

### `tcp_probe_item()`

```python
tcp_probe_item(host, port, timeout, rules) -> tuple[dict, list]
```

Like `tcp_scan_item` but without the initial connect check: used when the
port being open is already confirmed (e.g. by `syn_scan_port`).

### `udp_scan_item()`

```python
udp_scan_item(host, port, timeout, rules) -> tuple[dict, list] | None
```

UDP probe: if a response arrives it runs `udp_service_info` + `analyze`.

### `syn_scan_port()`

```python
syn_scan_port(host: str, port: int, timeout: float,
              source_port: int = 0) -> bool
```

TCP SYN scan (IPv4 only): on Linux/macOS builds the SYN packet by hand via
raw socket; on Windows it uses Scapy (`_syn_scapy`), because TCP raw
sockets are blocked by the system — requires `pip install scapy` and the
[Npcap](https://npcap.com) driver. `npcap_available()` detects the driver's
presence.
Raises `PermissionError` if the medium is unavailable; `ScanWorker` falls
back to the connect scan in that case.

---

## Comparison and online rules

### `diff_scans()`

```python
diff_scans(old: dict, new_ports: list, new_findings: list) -> dict
```

Compares a previous JSON export (`{"open_ports": [...], "findings": [...]}`)
with the current results. Returns `{"ports_added", "ports_removed",
"findings_added", "findings_removed"}`; ports identified by
`(host, protocol, port)` and findings by `(host, protocol, port, title)`.

### `fetch_rules()`

```python
fetch_rules(url: str, timeout: float = 15) -> bytes
```

Downloads a rules file over **HTTPS** (`http://` URLs raise `ValueError`).
The downloaded bytes must be verified before being applied: Ed25519 signature
of the `<url>.sig` sidecar if a public key is configured (see
[Module `ed25519`](#module-ed25519)), otherwise SHA-256 of the `<url>.sha256`
sidecar.

### `sha256_hex()`

```python
sha256_hex(data: bytes) -> str
```

Hex SHA-256 digest, used for the optional integrity check of downloaded rules.

---

## Export

### `export_xml()`

```python
export_xml(path: str, meta: dict, open_ports: list, findings: list) -> None
```

Writes an `<nmaprun>`-style XML: hosts, open ports with service/banner and
findings as `hostscript` (id, output with severity and remediation).

### `export_markdown()`

```python
export_markdown(path: str, meta: dict, open_ports: list, findings: list) -> None
```

Writes a Markdown report: header with meta, findings table by
severity and open ports table.

### `write_output()`

```python
write_output(path: str, meta: dict, open_ports: list, findings: list) -> None
```

Dispatcher by extension: `.json` (full export), `.csv` (findings),
`.xml`, `.md`, `.html`/`.htm` (HTML report). Raises `ValueError` on an
unsupported extension.

---

## Reports

### `build_report_html()`

```python
build_report_html(meta: dict, open_ports: list, findings: list,
                  rules_summary: str = "") -> str
```

Generates the HTML report (also compatible with Qt's rich text engine for the PDF).
See [Data structures](#data-structures) for `meta`.

### `write_pdf()`

```python
write_pdf(html_text: str, path: str) -> None
```

Renders the HTML into an A4 PDF via `QPdfWriter`. Requires a running
`QApplication` (or `QGuiApplication`).

---

## Asynchronous scan

### `ScanConfig`

```python
@dataclass
class ScanConfig:
    hosts: list = field(default_factory=list)
    ports: list = field(default_factory=list)       # TCP
    udp_ports: list = field(default_factory=list)   # UDP
    threads: int = 100
    timeout: float = 1.0
    discovery: bool = True
    rules: list = field(default_factory=list)
    syn: bool = False                               # SYN scan via raw socket
```

### `ScanWorker`

`QThread` that runs discovery + TCP/UDP scan with a `ThreadPoolExecutor`.

#### Qt signals

| Signal | Arguments | Emitted when |
| ------ | --------- | ------------ |
| `log` | `str` | Log message |
| `progress` | `int, int, str` | `(done, total, phase label)` |
| `host_up` | `str, str, str` | Host up `(ip, hostname, os_guess)` |
| `port_open` | `str, str, int, str, str` | `(host, protocol, port, service, banner)` |
| `finding` | `dict` | Issue detected |
| `finished_scan` | `bool` | Scan finished; `True` if stopped |

#### Start and stop

- `start()` — starts the thread (inherits from `QThread`).
- `stop()` — requests (cooperative) interruption.

If `cfg.syn` is enabled, before the TCP scan the worker tries `syn_scan_port`
on a test port: on insufficient privileges it emits a log and uses the
standard connect scan.

---

## Headless CLI

```bash
python main.py --cli --targets <spec> --ports <spec> [--udp-ports <spec>]
    [--threads N] [--timeout S] [--no-discovery] [--syn] [--rules file.json]
    [--replace-rules] [--no-db] --out file.json [file.csv file.xml file.md file.html]
```

`--version` prints the version and exits; `--syn` enables the TCP SYN scan.

### `run_headless()`

```python
run_headless(opts: argparse.Namespace) -> int
```

Runs discovery + TCP/UDP scans without GUI using the same functions as
`ScanWorker`. Main `opts` options: `targets`, `ports`, `udp_ports`,
`threads`, `timeout`, `discovery`, `syn`, `rules`, `replace_rules`, `out` (list of
files for `write_output`), `db` (save to the SQLite history).
Returns the exit code (0 ok, 1 input error, 130 Ctrl+C).

---

## Module `db`

Scan history on SQLite (`logs/scans.db`, two tables: `scans` for
meta, `results` for ports/findings serialized as JSON).

```python
save_scan(meta: dict, open_ports: list, findings: list) -> int   # → row id
list_scans(limit: int = 200) -> list[dict]  # meta + counts, newest first
get_scan(scan_id: int) -> dict | None       # {"scan": meta, "open_ports", "findings"}
delete_scan(scan_id: int) -> None
```

The `started`/`ended` meta keys are serialized in ISO 8601.

---

## Module `lang`

`lang/language_manager.py` exposes internationalization:

```python
language() -> str                  # current code ("it" | "en")
set_language(code: str) -> bool    # False if the code is unsupported
tr(text: str) -> str               # translates from the Italian source to the active language
```

Dictionaries live in `lang/translations.py` (`TRANSLATIONS["en"]` maps the
Italian source strings). Untranslated strings stay in Italian.
The long help text is per-document: `help.HELP_HTML` contains one
HTML per language selected by `help.help_html()` via `language()`.

---

## Module `config`

Persistent preferences in `config.json` next to the application (best-effort:
I/O errors are tolerated).

```python
load() -> dict
save() -> None
get(key: str, default=None) -> Any
set(key: str, value) -> None          # saves to disk immediately
```

Keys used: `language` ("it"|"en"), `theme` ("light"|"dark"),
`rules_pubkey` (hex Ed25519 public key for remote rule verification),
`last_scan` (dict with the last scan configuration:
targets, ports, threads, timeout, TCP/UDP/SYN/discovery flags, repeat).

---

## Module `theme`

UI themes in Fusion style.

```python
apply(app, mode: str) -> bool    # "light" restores the standard palette
set_theme(app, mode) -> None     # applies + persists to config
```

The dark theme is a hand-built dark `QPalette`; widgets with inline
`setStyleSheet` (e.g. the red Close button) are unaffected.

---

## Module `ed25519`

Pure-Python Ed25519 signatures (RFC 8032, no dependencies).

```python
verify(signature: bytes, message: bytes, public_key: bytes) -> bool
publickey(seed: bytes) -> bytes                     # 32 bytes -> 32 bytes
sign(seed: bytes, message: bytes) -> bytes          # 64-byte signature
```

`verify` is used by `MainWindow.update_rules_online`: if a public key is
configured (`rules_pubkey` in config or a `rules_pubkey.hex` file), the
signature is read from the `<url>.sig` sidecar and the import is refused
when invalid or not downloadable.

`publickey` and `sign` serve rule publishers; the included CLI manages
keys and signatures (see [SIGNING.md](SIGNING.md)):

```bash
python ed25519.py genkey            # rules_seckey.hex + rules_pubkey.hex
python ed25519.py sign regole.json  # writes regole.json.sig
python ed25519.py verify regole.json
```

---

## Module `cve`

CVE search on the public NVD 2.0 API (no key, rate limit ~5 req/30 s).

```python
parse_nvd(payload: dict) -> list[dict]         # {id,severity,score,published,description}
search(keyword, limit=8, timeout=20) -> list[dict]
search_cpe(cpe, limit=8, timeout=20) -> list[dict]
cpe_from_banner(banner: str) -> str | None
class CveDialog(QDialog)                        # search with prefill + NVD link
```

`cpe_from_banner` maps the banners of the most common services (`BANNER_CPE`,
~50 products) to a CPE 2.3 (e.g. `Apache/2.4.49` →
`cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*`); `search_cpe` uses the
NVD API `cpeName` parameter for exact matches.

`CveDialog(parent, keyword, banner)` prefills the search: if a CPE emerges
from the banner the search starts from it (with automatic fallback to the
keyword when no results); double-clicking a row opens the
`nvd.nist.gov` page for that CVE.

## Data structures

### Rule (internal)

```python
{
    "origin": "predefinita" | "personalizzata",
    "kind": "port" | "version",
    "severity": "CRITICA" | "ALTA" | "MEDIA" | "BASSA" | "INFO",
    "title": str,            # max 200 chars
    "description": str,      # max 1000 chars
    "remediation": str,      # max 1000 chars
    "proto": "tcp" | "udp" | "any",
    "port": int | None,      # kind == "port"
    "pattern": str | None,   # kind == "version"
    "regex": Pattern | None, # compiled regex (IGNORECASE)
}
```

### Finding

```python
{
    "host": str, "port": int, "protocol": "tcp" | "udp",
    "service": str, "severity": str, "title": str,
    "description": str, "remediation": str, "origin": str,
}
```

### Open port

```python
{"host": str, "protocol": "tcp" | "udp", "port": int,
 "service": str, "banner": str}
```

### Scan meta (`scan_meta`)

```python
{"started": datetime, "ended": datetime | None, "stopped": bool,
 "targets": str, "n_hosts": int, "tcp_count": int, "udp_count": int,
 "discovery": bool}
```

### JSON export

```json
{"scan": {<meta with datetime in ISO 8601>},
 "open_ports": [...], "findings": [...]}
```

---

## Full example

Programmatic scan and HTML report generation with no interactive UI:

```python
import sys
from datetime import datetime
from PySide6.QtWidgets import QApplication
import net_sweeper as ns

app = QApplication(sys.argv)

hosts = ns.expand_targets("192.168.1.0/24")
rules = ns.RuleSet()
rules.import_file("regole_esempio.json")

open_ports, findings = [], []
cfg = ns.ScanConfig(hosts=hosts, ports=ns.TOP_PORTS,
                    udp_ports=ns.UDP_PORTS, threads=100,
                    timeout=1.0, discovery=True, rules=rules.rules)

worker = ns.ScanWorker(cfg)
worker.port_open.connect(
    lambda h, proto, p, svc, b: open_ports.append(
        dict(host=h, protocol=proto, port=p, service=svc, banner=b)))
worker.finding.connect(findings.append)

worker.start()
worker.wait()

meta = dict(started=datetime.now(), ended=datetime.now(), stopped=False,
            targets="192.168.1.0/24", n_hosts=len(hosts),
            tcp_count=len(cfg.ports), udp_count=len(cfg.udp_ports),
            discovery=cfg.discovery)

with open("report.html", "w", encoding="utf-8") as fh:
    fh.write(ns.build_report_html(meta, open_ports, findings,
                                  f"{len(rules.rules)} attive"))
```

---

© Copyright 2024-2026 Nsfr750 - All rights reserved.
