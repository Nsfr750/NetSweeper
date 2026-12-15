<!-- markdownlint-disable MD024 — i nomi di sezione (Aggiunto, Modificato, …) si ripetono per ogni versione per convenzione Keep a Changelog -->
# Changelog

Tutte le modifiche rilevanti a questo progetto saranno documentate in questo file.

Il formato è basato su [Keep a Changelog](https://keepachangelog.com/it/1.1.0/),
e il progetto aderisce al [Semantic Versioning 2.0.0](https://semver.org/lang/it/).

## [1.2.0] - 2026-12-14

### Aggiunto

- Mappa banner → CPE (`cve.py`, `BANNER_CPE`, ~50 prodotti): il dialog
  «Cerca CVE» ricava un CPE 2.3 dal banner della porta selezionata e cerca
  su NVD per `cpeName`, con ripiego automatico sulla parola chiave.
- Firma Ed25519 in `ed25519.py` (`publickey`, `sign`) e CLI per chi
  pubblica regole: `genkey`, `pubkey`, `sign`, `verify`.
- `docs/SIGNING.md`: flusso documentato per pubblicare regole firmate
  (chiavi, firma, sidecar `.sig`/`.sha256`, configurazione lato utente).
- `examples/`: chiave privata/pubblica di esempio (`rules_seckey.hex`,
  `rules_pubkey.hex`), firma `example.sig` e checksum `example.sha256`
  di `regole_esempio.json`, riproducibili da un seed documentato.
- Persistenza dell'ultima configurazione di scansione (`last_scan` in
  `config.json`): bersagli, porte, protocolli, thread, timeout, SYN,
  discovery e ripetizione ripristinati all'avvio; include anche il
  salvataggio del timer di ripetizione nei profili JSON.
- Firma del build compilato (`INST/sign_build.py`, invocato da
  `compile.py`): firma Ed25519 con chiave dedicata `build_seckey.hex`
  (sidecar `.sig` + `.sha256`) e firma Authenticode opzionale via
  `signtool.exe` (certificato in `NS_SIGN_PFX`/`NS_SIGN_THUMBPRINT`,
  timestamp RFC 3161). `--verify` verifica entrambe le firme.
- `INST/sign.py` (istruzioni `INST/sign.md`): firma Authenticode
  interattiva con certificato predefinito `tuxxle.pfx`, password da
  `SIGN_PASSWORD` o `getpass`, `--thumbprint`/`--auto` per il cert
  store, `--verify-only`. `compile.py --sign [--sign-args "..."]`
  firma l'exe con Authenticode PRIMA del sidecar Ed25519; il flag è
  ignorato fuori Windows.
- Copertura completa della traduzione inglese: tutte le stringhe `tr()`
  dell'interfaccia (215) hanno la traduzione EN — placeholder, tooltip,
  filtri dei file dialog, messaggi di log/stato dello scanner, dialog
  Informazioni/Sponsor/Log/storico, confronto scansioni, aiuto CLI
  (`--help` tradotto in base a `config.language`). Il testo della guida è
  ora bilingue (`help.HELP_HTML` per lingua).
- `INST/installer.nsi`: installer NSIS per-utente (`%LOCALAPPDATA%`,
  nessun admin richiesto — l'app scrive `config.json`/`logs/` accanto
  all'exe) che impacchetta `dist/NetSweeper.exe` più i sidecar di firma
  se presenti. `makensis INST/installer.nsi` → `dist/*-Setup.exe`,
  firmabile a sua volta con `sign.py --exe`.
- Entry point `main.py` che delega a `net_sweeper.main()`.
- CLI: flag `--version` e `--syn` (scansione SYN anche in headless).
- Chiave API NVD opzionale (`nvd_api_key` in `config.json`) per il rate
  limit esteso della ricerca CVE.
- Rilevamento TLS sulle porte HTTP alternative: se la risposta in chiaro
  non è HTTP (es. alert TLS binario) si riprova con TLS.
- Eliminazione multi-selezione in `RulesDialog` e `HistoryDialog`.
- Ultimo URL di aggiornamento regole ricordato in `config.json`
  (`rules_url`, usato come prefill del dialog).

### Cambiato

- Motore di scansione separato dalla GUI nel nuovo modulo `engine.py`
  (probe, regole, export, report HTML, CLI headless — nessuna dipendenza
  Qt); `net_sweeper.py` mantiene GUI e avvio e ri-esporta il motore.
- `_cert_meta` non usa più l'API privata `ssl._ssl._test_decode_cert`:
  decodifica propria del certificato X.509 DER (parser ASN.1 minimo).
- Stop della scansione più reattivo: `ScanWorker._map` chiude il pool con
  `shutdown(wait=False, cancel_futures=True)` invece di attendere i probe
  in volo.
- `ScanWorker._scan_port` riusa `tcp_scan_item`/`tcp_probe_item`
  (eliminata la duplicazione probe + analyze).
- Ordinamento numerico degli host nella tabella dei problemi
  (chiave `host_key` invece di ordine alfabetico).
- `db.list_scans` conta porte/problemi con `json_array_length` senza
  deserializzare i JSON.
- Banner memcached UDP: l'header binario di 8 byte non compare più nel
  banner riportato.
- Igiene repository: `test_out.*` e `logs/scans.db` rimossi dal
  versionamento; `INST/` ora tracciato (strumenti di build versionati).
- Rimosso l'import inutilizzato `language` da `net_sweeper.py`.

### Corretto

- Report HTML/PDF in crash sulle scansioni caricate dallo storico
  (`started` serializzato come stringa); lo storico ora persiste il meta
  completo (`meta_json` con `ended` e `discovery`, migrazione automatica).
- `history.py`: messaggio errato al caricamento senza selezione e
  intestazioni della tabella non tradotte.
- Header HTTP `Host:` malformato per bersagli IPv6 letterali.
- SYN scan su IPv6: messaggio di log fuorviante sostituito da fallback
  esplicito a connect scan.

## [1.1.0] - 2026-11-27

### Aggiunto

- Nuovi probe UDP con parsing delle risposte: SIP (5060), IKE/ISAKMP (500) e
  IPsec NAT-T (4500), mDNS (5353), CLDAP/Active Directory (389), QUIC/HTTP3 (443),
  STUN/TURN (3478), OpenVPN (1194), CoAP (5683), XDMCP (177) e A2S/Source engine (27015).
- Regole di rilevamento dedicate per tutte le nuove porte UDP.
- Editor delle regole integrato nell'interfaccia: creazione, modifica ed eliminazione
  delle regole dal dialog «Regole…» con validazione immediata.
- `version.py` con la versione dell'applicazione (Semantic Versioning 2.0.0).
- `requirements.txt` con le dipendenze (PySide6, qrcode, pytest).
- `logger.py`: logging su file con rotazione in `logs/net_sweeper.log`.
- `view_log.py`: visualizzatore del file di log dall'interfaccia.
- Barra dei menu (`menu.py`): File (Esporta, Report, Esci), Strumenti
  (Regole, Visualizza log), Aiuto (Guida, Sponsor, Informazioni).
- Dialog «Informazioni» (`about.py`), «Guida» (`help.py`) e «Sponsor»
  (`sponsor.py`) con QR code per le donazioni generati senza PIL.
- Tasto Chiudi rosso con testo bianco in basso a destra in tutte le finestre.
- Suite di test pytest in `tests/` (82 test sul motore non-GUI).
- Supporto IPv6: bersagli letterali e CIDR, ping `-6`, hostname risolvibili solo in v6.
- Rilevamento euristico del sistema operativo dal TTL della risposta ping.
- Scansione TCP SYN via raw socket (sperimentale, con fallback automatico alla
  connect scan quando i privilegi/driver non sono disponibili).
- Probe auth-safe: VNC (security type None), MQTT (CONNECT anonimo),
  Zookeeper (comando `srvr`), MongoDB (`isMaster`), console Kibana.
- Fingerprinting TLS: soggetto/emittente del certificato, autofirma, giorni
  alla scadenza, cipher debole — con regole di rilevamento dedicate.
- Porte TCP `top` ampliate con MQTT (1883) e Zookeeper (2181).
- Modalità CLI headless: `--cli --targets … --ports … --out file.[json|csv|html|xml|md]`.
- Export XML in stile `<nmaprun>` e report Markdown (anche da GUI).
- Storico delle scansioni su SQLite (`logs/scans.db`): salvataggio automatico
  a fine scansione e dialog «Storico scansioni…» per caricare/ eliminare.
- Confronto tra scansioni: diff porte/problemi contro un export JSON precedente.
- Profili di scansione: salvataggio/caricamento della configurazione in JSON.
- Schedulazione: ripetizione automatica della scansione ogni N minuti.
- Aggiornamento delle regole online da URL https con verifica SHA-256 opzionale.
- Internazionalizzazione dell'interfaccia (`lang/`): italiano e inglese con
  cambio lingua live dal menu Strumenti.
- Tema scuro/chiaro selezionabile dal menu Strumenti → Tema (palette Fusion).
- Preferenze persistenti in `config.json`: lingua e tema ricordati tra gli avvii.
- SYN scan su Windows tramite Scapy + driver Npcap (i raw socket TCP sono
  bloccati dal sistema); Scapy è una dipendenza opzionale.
- Verifica della firma Ed25519 dei file regole scaricati da remoto: modulo
  `ed25519.py` in puro Python (RFC 8032, senza dipendenze), chiave pubblica
  configurabile via `rules_pubkey` in config.json o file `rules_pubkey.hex`;
  firma attesa nel sidecar `<url>.sig`.
- Ricerca CVE su NVD (API 2.0) dal menu Strumenti → Cerca CVE, con prefill
  dal servizio del finding selezionato e apertura della pagina NVD.
- Pacchetto pip: `pyproject.toml` con entry point console `netsweeper`.
- Script di compilazione standalone `compile.py` (Nuitka one-file/standalone).
- Icona dell'applicazione (`assets/icon.png`) sulla finestra e sui dialog,
  inclusa come data file nella build Nuitka.
- `compile.py` converte `assets/icon.png` in `assets/icon.ico`
  (multi-risoluzione, via Wand/ImageMagick) e la usa come icona dell'eseguibile.
- `docs/STRUCT.md`: struttura del progetto documentata.

### Modificato

- Documentazione spostata in `docs/` (`API.md`, `SECURITY.md`).
- File di build spostati in `INST/` (`compile.py`, `pyproject.toml`,
  `requirements-build.txt`, `clean_pycache.py`): i comandi vanno eseguiti
  dalla radice del repository.

## [1.0.0] - 2026-11-27

### Aggiunto

- Interfaccia grafica PySide6 con configurazione guidata della scansione.
- Discovery host: ping ICMP con fallback su porte TCP comuni.
- Scansione porte TCP multi-thread (1–500 thread) con identificazione servizio e banner grabbing.
- Scansione porte UDP con probe dedicati per DNS, NTP, SNMP, NetBIOS, SSDP, TFTP, IPMI,
  MSSQL Browser, Memcached, chargen e rpcbind.
- Motore di rilevamento con oltre 30 regole predefinite:
  - regole su porta (TCP e UDP) per esposizioni rischiose,
  - regole su banner/versione per software vulnerabile o a fine vita,
  - controlli integrati: Redis/Memcached/Elasticsearch/FTP senza autenticazione,
    SNMP community `public`, resolver DNS aperti, TLS obsoleti, header HTTP mancanti.
- Regole di rilevamento personalizzabili: import/export da JSON con validazione,
  deduplicazione e possibilità di sostituire o aggiungere alle regole esistenti.
- Esportazione dei risultati in JSON e CSV.
- Generazione di report professionale in HTML e PDF (A4) con riepilogo per severità,
  riepilogo per host, dettaglio dei problemi ed elenco dei servizi.
- Severità a 5 livelli: CRITICA, ALTA, MEDIA, BASSA, INFO.
- Conferma obbligatoria dell'autorizzazione prima di ogni scansione.
- Interruzione della scansione con conservazione dei risultati parziali.

[1.2.0]: https://github.com/Nsfr750/NetSweeper/releases/tag/v1.2.0
[1.1.0]: https://github.com/Nsfr750/NetSweeper/releases/tag/v1.1.0
[1.0.0]: https://github.com/Nsfr750/NetSweeper/releases/tag/v1.0.0
