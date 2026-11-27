# NetSweeper

Scanner di rete e rilevatore di esposizioni rischiose con interfaccia grafica **PySide6**.

> ⚠️ **Usare solo su reti e sistemi per cui si dispone di un'autorizzazione esplicita.**
> La scansione di porte e il banner grabbing su sistemi di terzi senza consenso possono
> essere illegali. L'applicazione richiede una conferma di autorizzazione prima di ogni
> scansione.

## Funzionalità

- **Discovery host** — ping ICMP con fallback su porte TCP comuni (rileva anche host che non rispondono al ping).
  Il **TTL** della risposta alimenta una stima euristica del sistema operativo.
- **IPv6** — bersagli letterali e CIDR v6, ping `-6` e hostname solo-v6.
- **Scansione porte TCP** multi-thread con identificazione del servizio e **banner grabbing**.
  Opzionale **SYN scan** via raw socket (sperimentale, con fallback alla connect scan).
- **Scansione porte UDP** con probe specifici per DNS, NTP, SNMP, NetBIOS, SSDP, TFTP, IPMI,
  MSSQL Browser, Memcached, SIP, IKE/ISAKMP (e NAT-T), mDNS, CLDAP/Active Directory,
  QUIC/HTTP3, STUN/TURN, OpenVPN, CoAP, XDMCP e A2S (Source engine).
- **Rilevamento di esposizioni rischiose** — oltre 30 regole predefinite per porte (TCP e UDP) e banner:
  - versioni note come vulnerabili (es. vsFTPd 2.3.4, Apache 2.4.49/50),
  - software a fine vita (Apache 2.2, IIS ≤ 7, PHP 5/7.0-7.3, OpenSSL ≤ 1.0, OpenSSH < 8.5),
  - servizi senza autenticazione (Redis, Memcached, Elasticsearch, FTP anonimo, SNMP `public`),
  - resolver DNS aperti, TLS obsoleti, header di sicurezza HTTP mancanti.
- **Controlli auth-safe** — VNC senza password, MQTT anonimo, Zookeeper e MongoDB aperti,
  console Kibana esposta.
- **Fingerprinting TLS** — certificato (soggetto, emittente, autofirma, giorni alla scadenza)
  e cipher suite debole.
- **Regole personalizzabili** — editor grafico, import/export JSON e
  **aggiornamento online** da URL https con verifica SHA-256 e, se configurata
  una chiave pubblica, **firma Ed25519** (sidecar `<url>.sig`).
- **Ricerca CVE** — interrogazione dell'API NVD dal menu Strumenti, con prefill
  dal finding selezionato.
- **Tema scuro/chiaro** e **preferenze persistenti** in `config.json`
  (lingua e tema ricordati tra gli avvii).
- **Esportazione dati** in JSON, CSV, XML (stile Nmap) e Markdown.
- **Report professionale** in HTML e PDF (A4), con riepilogo per severità, per host e dettaglio dei problemi.
- **Storico scansioni** su SQLite (`logs/scans.db`) con dialog di consultazione e caricamento.
- **Confronto scansioni** — diff di porte e problemi rispetto a un export JSON precedente.
- **Profili di scansione** e **schedulazione** (ripetizione ogni N minuti).
- **Interfaccia multilingua** — italiano e inglese, cambio live dal menu Strumenti.
- **CLI headless** — `--cli` per l'uso da script senza GUI.
- **Severità** a 5 livelli: `CRITICA`, `ALTA`, `MEDIA`, `BASSA`, `INFO`.
- **Barra dei menu** — File (Profili, Esporta, Report, Esci), Strumenti (Regole, Aggiornamento online,
  Storico, Confronta, Log, Lingua), Aiuto (Guida, Sponsor, Informazioni).
- **Logging su file** — `logs/net_sweeper.log` con rotazione, consultabile da
  *Strumenti → Visualizza log*.

## Requisiti

- Python 3.10+
- [PySide6](https://pypi.org/project/PySide6/)
- [qrcode](https://pypi.org/project/qrcode/) (QR del dialog Sponsor — senza PIL)
- [pytest](https://pypi.org/project/pytest/) (solo per i test)

```bash
pip install -r requirements.txt
```

## Installazione

```bash
git clone https://github.com/Nsfr750/Sweeper.git
cd Sweeper
pip install -r requirements.txt
```

## Uso

```bash
python net_sweeper.py
```

1. **Bersagli** — accetta più formati, separati da virgola, spazio o punto e virgola:
   - IP singolo: `192.168.1.10` (anche IPv6: `::1`, `fe80::1`, `2001:db8::/126`)
   - CIDR: `192.168.1.0/24` (max 65536 host)
   - Range: `192.168.1.1-50` oppure `192.168.1.1-192.168.1.50` (solo IPv4)
   - Hostname: `server.local`
2. **Porte TCP** — `top` (circa 50 porte comuni) oppure elenchi e intervalli: `1-1024,3306,8080`.
3. **Porte UDP** — `top` per le porte con probe dedicato, oppure elenchi personalizzati.
4. Regola **thread** (1–500) e **timeout** (0,2–10 s) in base alla rete.
5. Opzionale: **SYN scan** (sperimentale), **Ripeti ogni N min** (schedulazione).
6. Spunta la **conferma di autorizzazione** e premi **▶ Avvia scansione**.

### CLI headless

```bash
python net_sweeper.py --cli --targets 192.168.1.0/24 --ports top \
    --out scan.json scan.csv report.html report.xml report.md
```

Opzioni principali: `--tcp/--no-tcp`, `--udp-ports`, `--no-discovery`, `--threads`,
`--timeout`, `--rules file.json`, `--replace-rules`, `--db/--no-db`
(salvataggio nello storico SQLite, attivo di default).

I risultati sono organizzati in tre schede: *Host e porte*, *Vulnerabilità* e *Log*.

### Regole di rilevamento personalizzate

Dal pulsante **Regole…** è possibile gestire le regole direttamente dall'interfaccia:

- **Nuova… / Modifica… / Elimina** — editor grafico con validazione
  (tipo porta o versione/banner, protocollo, severità, titolo, descrizione, rimedio);
- **Importa JSON… / Esporta regole…** — condivisione delle regole via file;
- **Rimuovi personalizzate / Ripristina predefinite** — gestione dell'insieme attivo.

Un file di esempio è incluso: [`regole_esempio.json`](regole_esempio.json).

```json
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
```

- `severity`: `CRITICA` | `ALTA` | `MEDIA` | `BASSA` | `INFO` (accettati anche `critical`/`high`/`medium`/`low`)
- `protocol`: `tcp` | `udp` | `any`
- `pattern`: regex (case-insensitive) applicata al banner

### Export e report

- **Esporta dati…** → JSON (`scan`, `open_ports`, `findings`), CSV dei findings,
  XML in stile Nmap o Markdown del report.
- **Report HTML/PDF…** → report formattato con riepilogo esecutivo, riepilogo per host,
  dettaglio dei problemi con descrizione e rimedio, ed elenco dei servizi rilevati.

### Storico, confronto e profili

- **Strumenti → Storico scansioni…** — elenco delle scansioni salvate su SQLite
  (automatico a fine scansione), caricabili o eliminabili.
- **Strumenti → Confronta con export JSON…** — diff di porte e problemi rispetto
  a una scansione precedente.
- **File → Salva/Carica profilo…** — configurazione completa della scansione in JSON.
- **Strumenti → Aggiorna regole online…** — scarica regole da URL https. Se è
  configurata una chiave pubblica Ed25519 (`rules_pubkey` in `config.json` o
  file `rules_pubkey.hex`), viene verificata la firma nel sidecar `<url>.sig`
  e l'importazione è rifiutata se non valida; altrimenti si usa il checksum
  SHA-256 del sidecar `<url>.sha256`.
- **Strumenti → Cerca CVE (NVD)…** — ricerca per parola chiave sull'API NVD;
  se è selezionato un finding, la ricerca parte dal suo servizio.
- **Strumenti → Lingua / Language** — italiano o inglese, applicato a caldo
  e ricordato in `config.json`.
- **Strumenti → Tema / Theme** — chiaro o scuro, persistente.

## Limiti e note

- I rilevamenti basati sui banner sono euristici: possibili falsi positivi/negativi
  (es. patch retroportate senza cambio di versione). Verificare manualmente ogni risultato.
- Per UDP vengono riportate solo le porte che rispondono al probe: l'assenza di risposta
  può indicare porta chiusa, filtrata o servizio che ignora il probe.

## Struttura del progetto

```text
Sweeper/
├── net_sweeper.py        # applicazione completa (UI + motore di scansione + CLI)
├── version.py            # versione SemVer 2.0.0
├── config.py             # preferenze persistenti (config.json)
├── theme.py              # tema chiaro/scuro
├── ed25519.py            # verifica firme Ed25519 (pure-Python, RFC 8032)
├── cve.py                # ricerca CVE su NVD + dialog
├── logger.py             # logging su file con rotazione (logs/)
├── db.py                 # storico scansioni su SQLite (logs/scans.db)
├── history.py            # dialog «Storico scansioni»
├── view_log.py           # visualizzatore del log
├── menu.py               # barra dei menu (File / Strumenti / Aiuto)
├── about.py              # dialog «Informazioni»
├── help.py               # dialog «Guida»
├── sponsor.py            # dialog «Sponsor» con QR code
├── lang/
│   ├── language_manager.py  # funzione tr() e cambio lingua
│   └── translations.py      # dizionari italiano/inglese
├── requirements.txt      # dipendenze runtime + test
├── requirements-build.txt# dipendenze di compilazione (Nuitka)
├── pyproject.toml        # pacchetto pip (entry point: netsweeper)
├── compile.py            # compilazione standalone con Nuitka
├── tests/                # suite pytest
│   └── test_net_sweeper.py
├── assets/
│   ├── icon.png          # icona dell'applicazione
│   └── icon.ico          # icona multi-risoluzione per l'eseguibile (generata da compile.py)
├── regole_esempio.json   # esempio di regole personalizzate
├── report_scansione.html # esempio di report generato
├── README.md
├── CHANGELOG.md
├── TO_DO.md
├── SECURITY.md
├── LICENSE               # GPLv3 (forma semplificata)
└── API.md
```

## Installazione come pacchetto e build standalone

```bash
pip install .                # installa il comando `netsweeper`
pip install .[dev,syn]       # con test e scapy (SYN scan su Windows)

pip install -r requirements-build.txt
python compile.py            # eseguibile one-file in dist/ (Nuitka)
python compile.py --no-onefile   # cartella standalone
```

`compile.py` rigenera automaticamente `assets/icon.ico` (multi-risoluzione
256→16 px) da `assets/icon.png` con Wand/ImageMagick e lo usa come icona
dell'eseguibile.

Nota: il SYN scan su Windows richiede `scapy` e il driver
[Npcap](https://npcap.com) installato.

## Test

```bash
pytest
```

La suite in `tests/` copre il motore non-GUI: parsing di bersagli e porte
(anche IPv6), validazione e import/export delle regole, parsing delle risposte
UDP, controlli auth-safe e TLS, diff, export in tutti i formati, storico SQLite,
CLI headless e i18n.

## Documentazione

- [API.md](API.md) — API del modulo per uso programmatico
- [SECURITY.md](SECURITY.md) — segnalazione vulnerabilità
- [TO_DO.md](TO_DO.md) — roadmap
- [CHANGELOG.md](CHANGELOG.md) — cronologia delle versioni

## Licenza

Distribuito sotto licenza **GPLv3** — vedi [LICENSE](LICENSE) per il riepilogo
e il link al testo completo.

© Copyright 2024-2026 Nsfr750 - All rights reserved.

## Autore

**Nsfr750** — [Tuxxle](https://www.tuxxle.org)

- GitHub: [Nsfr750](https://github.com/Nsfr750)
- Email: [nsfr750@yandex.com](mailto:nsfr750@yandex.com)

## Supporta il progetto

- PayPal: [paypal.me/3dmega](https://paypal.me/3dmega)
- Monero: `47Jc6MC47WJVFhiQFYwHyBNQP5BEsjUPG6tc8R37FwcTY8K5Y3LvFzveSXoGiaDQSxDrnCUBJ5WBj6Fgmsfix8VPD4w3gXF`
