# API di NetSweeper

Documentazione dell'API del motore `engine.py` per uso programmatico.
Il modulo può essere importato per riutilizzare il motore di scansione, le regole
di rilevamento e la generazione dei report senza avviare la GUI. Le stesse
funzioni restano accessibili anche come attributi di `net_sweeper`.

```python
import engine as ns          # solo motore, senza PySide6
# oppure: import net_sweeper as ns   # ri-esporta il motore + GUI
```

> **Nota:** `import net_sweeper` richiede PySide6; `import engine` no.
> Usare le API solo su reti e sistemi autorizzati.

---

## Indice

- [Costanti](#costanti)
- [Gestione delle regole](#gestione-delle-regole)
  - [`RuleSet`](#ruleset)
  - [`make_rule()`](#make_rule)
  - [`default_rules()`](#default_rules)
- [Parsing dell'input](#parsing-dellinput)
  - [`expand_targets()`](#expand_targets)
  - [`parse_ports()`](#parse_ports)
  - [`host_key()`](#host_key)
- [Discovery e stima OS](#discovery-e-stima-os)
  - [`ping_host()`](#ping_host)
  - [`tcp_alive()`](#tcp_alive)
  - [`check_host_alive()`](#check_host_alive)
  - [`guess_os()`](#guess_os)
- [Probing](#probing)
  - [`probe_service()`](#probe_service)
  - [`http_probe()`](#http_probe)
  - [`udp_probe()`](#udp_probe)
  - [`udp_service_info()`](#udp_service_info)
- [Analisi](#analisi)
  - [`analyze()`](#analyze)
- [Scan item condivisi e SYN scan](#scan-item-condivisi-e-syn-scan)
  - [`tcp_scan_item()`](#tcp_scan_item)
  - [`udp_scan_item()`](#udp_scan_item)
  - [`syn_scan_port()`](#syn_scan_port)
- [Confronto e regole online](#confronto-e-regole-online)
  - [`diff_scans()`](#diff_scans)
  - [`fetch_rules()`](#fetch_rules)
  - [`sha256_hex()`](#sha256_hex)
- [Export](#export)
  - [`export_xml()`](#export_xml)
  - [`export_markdown()`](#export_markdown)
  - [`write_output()`](#write_output)
- [Report](#report)
  - [`build_report_html()`](#build_report_html)
  - [`write_pdf()`](#write_pdf)
- [Scansione asincrona](#scansione-asincrona)
  - [`ScanConfig`](#scanconfig)
  - [`ScanWorker`](#scanworker)
- [CLI headless](#cli-headless)
  - [`run_headless()`](#run_headless)
- [Modulo `db`](#modulo-db)
- [Modulo `lang`](#modulo-lang)
- [Modulo `config`](#modulo-config)
- [Modulo `theme`](#modulo-theme)
- [Modulo `ed25519`](#modulo-ed25519)
- [Modulo `cve`](#modulo-cve)
- [Strutture dati](#strutture-dati)
- [Esempio completo](#esempio-completo)

---

## Costanti

| Nome | Tipo | Descrizione |
| ---- | ---- | ----------- |
| `MAX_HOSTS` | `int` | Numero massimo di host espandibili da un bersaglio (65536). |
| `TOP_PORTS` | `list[int]` | ~50 porte TCP comuni usate dal profilo `top`. |
| `UDP_PORTS` | `list[int]` | Porte UDP con probe dedicato: 19, 53, 69, 111, 123, 137, 161, 177, 389, 443, 500, 623, 1194, 1434, 1900, 3478, 4500, 5060, 5353, 5683, 11211, 27015. |
| `SERVICES` | `dict[int, str]` | Mappa porta TCP → nome servizio. |
| `UDP_SERVICES` | `dict[int, str]` | Mappa porta UDP → nome servizio. |
| `HTTP_PORTS` | `set[int]` | Porte trattate come HTTP per il probing. |
| `TLS_PORTS` | `set[int]` | Porte su cui viene tentato prima un probe TLS (443, 8443). |
| `DISCOVERY_PORTS` | `list[int]` | Porte usate dal fallback TCP della discovery. |
| `PORT_RULES` | `dict[int, tuple]` | Regole TCP predefinite: `porta → (severità, titolo, descrizione, rimedio)`. |
| `UDP_PORT_RULES` | `dict[int, tuple]` | Regole UDP predefinite (scattano solo a risposta confermata). |
| `VERSION_RULES` | `list[tuple]` | Regole su banner: `(regex, severità, titolo, descrizione, rimedio)`. |
| `SEV_RANK` | `dict[str, int]` | Ordine severità: `CRITICA=4, ALTA=3, MEDIA=2, BASSA=1, INFO=0`. |
| `RANK_SEV` | `dict[int, str]` | Mappa inversa di `SEV_RANK`. |
| `SEV_COLOR` | `dict[str, str]` | Colore esadecimale per severità (UI e report). |
| `UDP_PROBES` | `dict[int, bytes]` | Payload dei probe UDP per porta. Protocolli coperti: chargen, DNS, TFTP, rpcbind, NTP, NetBIOS-NS, SNMP, XDMCP, CLDAP, QUIC (version negotiation), IKE/ISAKMP e NAT-T, IPMI/RMCP, OpenVPN, MSSQL Browser, SSDP, STUN/TURN, SIP, mDNS, CoAP, Memcached, A2S. |

---

## Gestione delle regole

### `RuleSet`

Contenitore delle regole attive (predefinite + personalizzate).

```python
rs = ns.RuleSet()
added, skipped, errors = rs.import_file("regole_esempio.json")
rs.export_file("regole_esportate.json")
```

#### Metodi

| Metodo | Firma | Descrizione |
| ------ | ----- | ----------- |
| `custom_count()` | `() -> int` | Numero di regole con origine `personalizzata`. |
| `reset()` | `() -> None` | Ripristina le sole regole predefinite. |
| `remove_custom()` | `() -> int` | Rimuove le regole personalizzate; restituisce quante ne ha rimosse. |
| `import_file(path, replace=False)` | `(str, bool) -> (int, int, list[str])` | Importa regole da JSON. Restituisce `(aggiunte, duplicate_saltate, errori)`. Solleva `ValueError`/`OSError` su file non valido. |
| `export_file(path)` | `(str) -> None` | Esporta tutte le regole attive in JSON. |

#### Attributi

- `rules: list[dict]` — elenco delle regole interne (vedi [Strutture dati](#strutture-dati)).

### `make_rule()`

```python
make_rule(d: dict, kind: str, origin: str) -> dict
```

Valida un dizionario proveniente da JSON e lo converte in una regola interna.
Solleva `ValueError` se la regola non è valida.

- `kind`: `"port"` (richiede `port` 1–65535) o `"version"` (richiede `pattern` regex ≤ 300 caratteri).
- `origin`: etichetta libera, es. `"predefinita"` o `"personalizzata"`.

### `default_rules()`

```python
default_rules() -> list[dict]
```

Restituisce la lista delle regole predefinite (porte TCP, porte UDP, banner).

---

## Parsing dell'input

### `expand_targets()`

```python
expand_targets(text: str) -> list[str]
```

Espande una specifica di bersagli in una lista di IP (deduplicati, max `MAX_HOSTS`).
Accetta, separati da virgola/spazio/`;`:

- IP singoli (`192.168.1.10`, anche IPv6 `::1` con o senza parentesi quadre)
- CIDR (`10.0.0.0/24`, `2001:db8::/126`; reti ≤ 2 indirizzi includono network e broadcast)
- Range (`192.168.1.1-50` o `192.168.1.1-192.168.1.50` — solo IPv4)
- Hostname (risolti via DNS, sia IPv4 sia IPv6)

Solleva `ValueError` su input non valido o reti troppo ampie.

### `parse_ports()`

```python
parse_ports(text: str, default=None) -> list[int]
```

Converte una specifica di porte in lista ordinata di interi.

- `"top"`, `"comuni"` o stringa vuota → `default` (di default `TOP_PORTS`)
- Elenchi e intervalli: `"1-1024,3306,8080"`

Solleva `ValueError` per porte fuori da 1–65535.

### `host_key()`

```python
host_key(h: str) -> tuple
```

Chiave di ordinamento: gli IP validi si ordinano numericamente prima degli altri.

---

## Discovery e stima OS

### `ping_host()`

```python
ping_host(host: str, timeout: float) -> tuple[bool, int | None]
```

Invia un ICMP echo tramite il comando `ping` di sistema (`-6` per gli IPv6).
Restituisce `(risposto, ttl)`; il TTL può essere `None` se non ricavabile
dall'output del comando.

### `tcp_alive()`

```python
tcp_alive(host: str, timeout: float) -> bool
```

Fallback della discovery: `True` se almeno una delle `DISCOVERY_PORTS` accetta
una connessione TCP.

### `check_host_alive()`

```python
check_host_alive(host: str, timeout: float) -> tuple[str, str, str] | None
```

Combina ping e fallback TCP. Se l'host è attivo restituisce
`(host, nome_dns, stima_os)`, altrimenti `None`.

### `guess_os()`

```python
guess_os(ttl: int | None) -> str
```

Stima euristica del sistema operativo dal TTL: `≤64` → Linux/Unix/macOS,
`≤128` → Windows, `>128` → router/appliance, `None` → stringa vuota.

---

## Probing

### `probe_service()`

```python
probe_service(host: str, port: int, timeout: float) -> tuple[str, str, dict]
```

Probe TCP su una porta già nota come aperta. Restituisce `(servizio, banner, meta)`.

- Su `HTTP_PORTS`/`TLS_PORTS` esegue `http_probe` (su 443/8443 tenta prima TLS poi plaintext).
- Probe specifici per Redis (`PING`), Memcached (`version`), FTP (login anonimo).
- Probe auth-safe: VNC (`RFB`, security type None → `vnc_noauth`), MQTT
  (`CONNECT` anonimo → `mqtt_anon`), Zookeeper (`srvr` → `zk_open`),
  MongoDB (`isMaster` → `mongo_noauth`).
- `meta` può contenere: `redis_noauth`, `memcached_open`, `ftp_anon`,
  `vnc_noauth`, `mqtt_anon`, `zk_open`, `mongo_noauth`, `headers`, `body`,
  `status`, `tls`, `https`, più i campi del fingerprint TLS (vedi `http_probe`).

### `http_probe()`

```python
http_probe(host: str, port: int, timeout: float, tls: bool) -> tuple[str, dict]
```

Esegue una richiesta HTTP (`HEAD`, oppure `GET /` su Elasticsearch / `GET /version` su Docker API).
Restituisce `(banner, meta)` dove `meta` include `status`, `headers`, `body` (max 2000 car.), `https`, `tls`.

Su connessione TLS raccoglie anche il fingerprint: `cert_cn` (common name del
soggetto), `cert_issuer`, `cert_expiry`, `cert_days` (giorni alla scadenza,
negativi se scaduto), `cert_selfsigned` e `cipher` (nome della cipher suite).

### `udp_probe()`

```python
udp_probe(host: str, port: int, timeout: float) -> bytes | None
```

Invia il probe UDP specifico della porta (o un byte nullo) con un retry.
Restituisce i byte ricevuti, oppure `None` (porta chiusa, filtrata o senza risposta).

### `udp_service_info()`

```python
udp_service_info(port: int, data: bytes) -> tuple[str, dict]
```

Interpreta la risposta UDP. Restituisce `(banner, meta)`; `meta` può contenere
`dns_open_resolver`, `snmp_public`, `xdmcp`, `cldap`, `quic`, `ike`, `openvpn`,
`stun`, `sip`, `mdns`, `coap`, `a2s` (flag booleani di rilevamento).

---

## Analisi

### `analyze()`

```python
analyze(host, port, svc, banner, meta, rules, proto="tcp") -> list[dict]
```

Applica le regole e i controlli integrati a un servizio rilevato.
Restituisce una lista di finding (vedi [Strutture dati](#strutture-dati)).

Controlli integrati oltre alle regole:

- TCP: Redis senza auth, Memcached aperto, FTP anonimo, Elasticsearch senza auth,
  OpenSSH < 8.5, header di sicurezza HTTP mancanti, versione Server esposta, TLS ≤ 1.1.
- Auth-safe: VNC senza password (`vnc_noauth`), MQTT anonimo (`mqtt_anon`),
  Zookeeper aperto (`zk_open`), MongoDB senza auth (`mongo_noauth`),
  console Kibana esposta (header `kbn-name`).
- TLS: certificato scaduto (`cert_days` < 0), in scadenza (< 30 gg),
  autofirmato (`cert_selfsigned`), cipher debole (`cipher` con RC4/DES/3DES/NULL).
- UDP: SNMP community `public`, resolver DNS aperto.

---

## Scan item condivisi e SYN scan

Le funzioni seguenti incapsulano il lavoro su una singola porta e sono usate
sia da `ScanWorker` sia dalla CLI headless. Restituiscono `None` se la porta
non è attiva, altrimenti `(open_port_dict, findings_list)`.

### `tcp_scan_item()`

```python
tcp_scan_item(host, port, timeout, rules) -> tuple[dict, list] | None
```

Connect scan TCP: se la porta accetta esegue `probe_service` + `analyze`.

### `tcp_probe_item()`

```python
tcp_probe_item(host, port, timeout, rules) -> tuple[dict, list]
```

Come `tcp_scan_item` ma senza il connect check iniziale: usata quando
l'apertura della porta è già confermata (es. da `syn_scan_port`).

### `udp_scan_item()`

```python
udp_scan_item(host, port, timeout, rules) -> tuple[dict, list] | None
```

Probe UDP: se arriva una risposta esegue `udp_service_info` + `analyze`.

### `syn_scan_port()`

```python
syn_scan_port(host: str, port: int, timeout: float,
              source_port: int = 0) -> bool
```

Scansione TCP SYN (solo IPv4): su Linux/macOS costruisce il pacchetto SYN a
mano via raw socket; su Windows usa Scapy (`_syn_scapy`), perché i raw socket
TCP sono bloccati dal sistema — richiede `pip install scapy` e il driver
[Npcap](https://npcap.com). `npcap_available()` rileva la presenza del driver.
Solleva `PermissionError` se il mezzo non è disponibile; `ScanWorker` ricade
in quel caso sulla connect scan.

---

## Confronto e regole online

### `diff_scans()`

```python
diff_scans(old: dict, new_ports: list, new_findings: list) -> dict
```

Confronta un export JSON precedente (`{"open_ports": [...], "findings": [...]}`)
con i risultati correnti. Restituisce `{"ports_added", "ports_removed",
"findings_added", "findings_removed"}`; porte identificate da
`(host, protocollo, porta)` e finding da `(host, protocollo, porta, titolo)`.

### `fetch_rules()`

```python
fetch_rules(url: str, timeout: float = 15) -> bytes
```

Scarica un file di regole via **HTTPS** (le URL `http://` sollevano `ValueError`).
I byte scaricati vanno verificati prima di applicarli: firma Ed25519 del
sidecar `<url>.sig` se è configurata una chiave pubblica (vedi
[Modulo `ed25519`](#modulo-ed25519)), altrimenti SHA-256 del sidecar
`<url>.sha256`.

### `sha256_hex()`

```python
sha256_hex(data: bytes) -> str
```

Digest SHA-256 esadecimale, usato per la verifica opzionale dell'integrità
delle regole scaricate.

---

## Export

### `export_xml()`

```python
export_xml(path: str, meta: dict, open_ports: list, findings: list) -> None
```

Scrive un XML in stile `<nmaprun>`: host, porte aperte con servizio/banner e
finding come `hostscript` (id, output con severità e rimedio).

### `export_markdown()`

```python
export_markdown(path: str, meta: dict, open_ports: list, findings: list) -> None
```

Scrive un report Markdown: intestazione con meta, tabella dei findings per
severità e tabella delle porte aperte.

### `write_output()`

```python
write_output(path: str, meta: dict, open_ports: list, findings: list) -> None
```

Dispatcher per estensione: `.json` (export completo), `.csv` (findings),
`.xml`, `.md`, `.html`/`.htm` (report HTML). Solleva `ValueError` su
estensione non supportata.

---

## Report

### `build_report_html()`

```python
build_report_html(meta: dict, open_ports: list, findings: list,
                  rules_summary: str = "") -> str
```

Genera il report HTML (compatibile anche con il rich text engine di Qt per il PDF).
`meta` vedi [Strutture dati](#strutture-dati).

### `write_pdf()`

```python
write_pdf(html_text: str, path: str) -> None
```

Renderizza l'HTML in un PDF A4 tramite `QPdfWriter`. Richiede una `QApplication`
(o `QGuiApplication`) attiva.

---

## Scansione asincrona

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

`QThread` che esegue discovery + scansione TCP/UDP con `ThreadPoolExecutor`.

#### Segnali Qt

| Segnale | Argomenti | Emesso quando |
| ------- | --------- | ------------- |
| `log` | `str` | Messaggio di log |
| `progress` | `int, int, str` | `(completati, totali, etichetta fase)` |
| `host_up` | `str, str, str` | Host attivo `(ip, hostname, stima_os)` |
| `port_open` | `str, str, int, str, str` | `(host, protocollo, porta, servizio, banner)` |
| `finding` | `dict` | Problema rilevato |
| `finished_scan` | `bool` | Fine scansione; `True` se interrotta |

#### Avvio e interruzione

- `start()` — avvia il thread (eredita da `QThread`).
- `stop()` — richiede l'interruzione (cooperativa).

Se `cfg.syn` è attivo, prima della scansione TCP il worker prova `syn_scan_port`
su una porta di test: in caso di permessi insufficienti emette un log e usa la
connect scan standard.

---

## CLI headless

```bash
python main.py --cli --targets <spec> --ports <spec> [--udp-ports <spec>]
    [--threads N] [--timeout S] [--no-discovery] [--syn] [--rules file.json]
    [--replace-rules] [--no-db] --out file.json [file.csv file.xml file.md file.html]
```

`--version` stampa la versione ed esce; `--syn` abilita la scansione TCP SYN.

### `run_headless()`

```python
run_headless(opts: argparse.Namespace) -> int
```

Esegue discovery + scansioni TCP/UDP senza GUI usando le stesse funzioni di
`ScanWorker`. Opzioni principali di `opts`: `targets`, `ports`, `udp_ports`,
`threads`, `timeout`, `discovery`, `syn`, `rules`, `replace_rules`, `out` (lista di
file per `write_output`), `db` (salvataggio nello storico SQLite).
Restituisce il codice di uscita (0 ok, 1 errore di input, 130 Ctrl+C).

---

## Modulo `db`

Storico delle scansioni su SQLite (`logs/scans.db`, due tabelle: `scans` per
il meta, `results` per porte/finding serializzati in JSON).

```python
save_scan(meta: dict, open_ports: list, findings: list) -> int   # → id riga
list_scans(limit: int = 200) -> list[dict]  # meta + conteggi, più recenti prima
get_scan(scan_id: int) -> dict | None       # {"scan": meta, "open_ports", "findings"}
delete_scan(scan_id: int) -> None
```

Le chiavi `started`/`ended` del meta sono serializzate in ISO 8601.

---

## Modulo `lang`

`lang/language_manager.py` espone l'internazionalizzazione:

```python
language() -> str                  # codice corrente ("it" | "en")
set_language(code: str) -> bool    # False se il codice non è supportato
tr(text: str) -> str               # traduce dal dizionario italiano all'attiva
```

I dizionari stanno in `lang/translations.py` (`TRANSLATIONS["en"]` mappa le
stringhe sorgente italiane). Le stringhe non tradotte restano in italiano.
Il testo lungo della guida è per-documento: `help.HELP_HTML` contiene un
HTML per lingua selezionato da `help.help_html()` secondo `language()`.

---

## Modulo `config`

Preferenze persistenti in `config.json` accanto all'applicazione (best-effort:
gli errori di I/O sono tollerati).

```python
load() -> dict
save() -> None
get(key: str, default=None) -> Any
set(key: str, value) -> None          # salva subito su disco
```

Chiavi usate: `language` ("it"|"en"), `theme` ("light"|"dark"),
`rules_pubkey` (chiave pubblica Ed25519 esadecimale per la verifica delle
regole remote), `last_scan` (dict con l'ultima configurazione di scansione:
bersagli, porte, thread, timeout, flag TCP/UDP/SYN/discovery, ripetizione).

---

## Modulo `theme`

Temi dell'interfaccia sullo stile Fusion.

```python
apply(app, mode: str) -> bool    # "light" ripristina la palette standard
set_theme(app, mode) -> None     # applica + persiste in config
```

Il tema scuro è una `QPalette` scura costruita a mano; i widget con
`setStyleSheet` inline (es. pulsante Chiudi rosso) non sono influenzati.

---

## Modulo `ed25519`

Firme Ed25519 in puro Python (RFC 8032, nessuna dipendenza).

```python
verify(signature: bytes, message: bytes, public_key: bytes) -> bool
publickey(seed: bytes) -> bytes                     # 32 byte -> 32 byte
sign(seed: bytes, message: bytes) -> bytes          # firma di 64 byte
```

`verify` è usata da `MainWindow.update_rules_online`: se è configurata una
chiave pubblica (`rules_pubkey` in config o file `rules_pubkey.hex`), la
firma è letta dal sidecar `<url>.sig` e l'importazione è rifiutata se non
valida o non scaricabile.

`publickey` e `sign` servono a chi pubblica regole; la CLI inclusa gestisce
chiavi e firme (vedi [SIGNING.md](SIGNING.md)):

```bash
python ed25519.py genkey            # rules_seckey.hex + rules_pubkey.hex
python ed25519.py sign regole.json  # scrive regole.json.sig
python ed25519.py verify regole.json
```

---

## Modulo `cve`

Ricerca CVE sull'API pubblica NVD 2.0 (senza chiave, rate limit ~5 req/30 s).

```python
parse_nvd(payload: dict) -> list[dict]         # {id,severity,score,published,description}
search(keyword, limit=8, timeout=20) -> list[dict]
search_cpe(cpe, limit=8, timeout=20) -> list[dict]
cpe_from_banner(banner: str) -> str | None
class CveDialog(QDialog)                        # ricerca con prefill + link NVD
```

`cpe_from_banner` mappa i banner dei servizi più comuni (`BANNER_CPE`,
~50 prodotti) su un CPE 2.3 (es. `Apache/2.4.49` →
`cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*`); `search_cpe` usa il
parametro `cpeName` dell'API NVD per corrispondenze precise.

`CveDialog(parent, keyword, banner)` precompila la ricerca: se dal banner
emerge un CPE la ricerca parte da quello (con ripiego automatico sulla
parola chiave se senza risultati); doppio clic su una riga apre la pagina
`nvd.nist.gov` della CVE.

## Strutture dati

### Regola (interna)

```python
{
    "origin": "predefinita" | "personalizzata",
    "kind": "port" | "version",
    "severity": "CRITICA" | "ALTA" | "MEDIA" | "BASSA" | "INFO",
    "title": str,            # max 200 car.
    "description": str,      # max 1000 car.
    "remediation": str,      # max 1000 car.
    "proto": "tcp" | "udp" | "any",
    "port": int | None,      # kind == "port"
    "pattern": str | None,   # kind == "version"
    "regex": Pattern | None, # regex compilata (IGNORECASE)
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

### Porta aperta

```python
{"host": str, "protocol": "tcp" | "udp", "port": int,
 "service": str, "banner": str}
```

### Meta scansione (`scan_meta`)

```python
{"started": datetime, "ended": datetime | None, "stopped": bool,
 "targets": str, "n_hosts": int, "tcp_count": int, "udp_count": int,
 "discovery": bool}
```

### Export JSON

```json
{"scan": {<meta con datetime in ISO 8601>},
 "open_ports": [...], "findings": [...]}
```

---

## Esempio completo

Scansione programmatica e generazione di un report HTML senza UI interattiva:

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
