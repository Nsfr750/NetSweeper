# TO-DO

## In corso

Nessun compito in corso.

## Pianificato

### Miglioramenti

- [ ] Stop scansione più reattivo: `ScanWorker._map` attende la fine dei probe
      in volo (`ThreadPoolExecutor` esce con `shutdown(wait=True)`); usare
      `shutdown(wait=False, cancel_futures=True)`
- [ ] Deduplicare `_scan_port` e `tcp_scan_item` (probe + analyze ripetuti)
- [ ] Ordinamento numerico degli host nelle tabelle (chiave `host_key`
      invece di ordinamento alfabetico)
- [ ] Chiave API NVD opzionale (`nvd_api_key` in `config.json`) per il
      rate limit esteso della ricerca CVE
- [ ] Rilevamento TLS anche sulle porte HTTP alternative (riprovare con TLS
      se la risposta è un alert binario)
- [ ] `db.list_scans`: conteggio porte/problemi senza deserializzare i JSON
      (`json_array_length` o colonne dedicate)
- [ ] Eliminazione multi-selezione in `RulesDialog` e `HistoryDialog`
      (oggi `_selected_rule`/`_selected_id` prendono una riga sola)
- [ ] CLI: flag `--version` e `--syn` (scansione SYN anche in headless)
- [ ] Entry point `main.py` che invoca `net_sweeper.main()`
- [ ] `_cert_meta` usa `ssl._ssl._test_decode_cert` (API privata fragile):
      decodifica propria del certificato DER
- [ ] Ultimo URL di aggiornamento regole ricordato in `config.json`
      (prefill del dialog)
- [ ] Banner memcached UDP: togliere l'header binario di 8 byte dal banner
- [ ] Pulizia repository: rimuovere `test_out.json/.md/.xml` e
      `logs/scans.db` dal versionamento; decidere se `INST/` deve restare
      in `.gitignore` (oggi `pyproject.toml`/`compile.py` non sono tracciati)
- [ ] Refactoring: `net_sweeper.py` ~2900 righe — valutare la separazione
      del motore di scansione (probe/analyze/export) dalla GUI
- [ ] Rimuovere l'import inutilizzato `language` in `net_sweeper.py`

## Da fare

Nessun compito da fare.

## Fatto

- [x] Firma del progetto compilato (`INST/sign_build.py`): Ed25519 con
      `build_seckey.hex` (`.sig` + `.sha256`) e Authenticode opzionale
      via `signtool` (env `NS_SIGN_*`); invocata da `compile.py`
      (saltabile con `--no-sign`)
- [x] Verifica della firma del progetto compilato
      (`sign_build.py --verify`): Ed25519 + `signtool verify /pa`
      (presenza per certificati autofirmati)
- [x] Report HTML/PDF su scansioni dallo storico non più in crash;
      meta completo persistito nel DB (`meta_json` con `ended`/`discovery`,
      `datetime` ripristinati via `db.parse_dt`)
- [x] `history.py`: messaggio corretto in `do_load` e intestazioni tradotte
- [x] `http_probe`: header `Host:` con parentesi quadre per IPv6 letterali
- [x] SYN scan su IPv6: `ValueError` esplicito e log dedicato
      ("non supportata su IPv6") invece del messaggio generico
- [x] File `example.sig`/`rules_pubkey.hex` di esempio (in `examples/`) e
      flusso di firma documentato (`docs/SIGNING.md`, CLI `ed25519.py`)
- [x] Mappa banner → CPE per ricerche CVE più precise (`BANNER_CPE` in
      `cve.py`, ricerca NVD per `cpeName` con ripiego su parola chiave)
- [x] Persistenza completa dell'ultima configurazione di scansione
      (`last_scan` in `config.json`, ripristinata all'avvio)

- [x] Tema scuro/chiaro per l'interfaccia (menu Strumenti → Tema, palette Fusion)
- [x] Preferenze persistenti in `config.json` (lingua e tema)
- [x] SYN scan su Windows via Scapy + driver Npcap (dipendenza opzionale)
- [x] Verifica Ed25519 delle regole remote (`ed25519.py` pure-Python RFC 8032,
      chiave pubblica in config `rules_pubkey` o `rules_pubkey.hex`)
- [x] Ricerca CVE su NVD (`cve.py`, Strumenti → Cerca CVE, prefill dal finding selezionato)
- [x] Pacchetto pip (`pyproject.toml`, entry point `netsweeper`) e script Nuitka (`compile.py`)

- [x] Supporto IPv6 (bersagli, CIDR, ping `-6`, hostname solo-v6)
- [x] Rilevamento OS euristico dal TTL del ping (Linux/Windows/appliance)
- [x] Scansione TCP SYN via raw socket (sperimentale, fallback a connect scan)
- [x] Schedulazione: ripetizione della scansione ogni N minuti
- [x] Confronto tra scansioni (diff vs export JSON precedente)
- [x] Profili di scansione salvabili/caricabili in JSON
- [x] Internazionalizzazione (`lang/`): italiano e inglese con cambio live
- [x] Aggiornamento delle regole da URL https con verifica SHA-256
- [x] Esportazione XML stile Nmap e Markdown
- [x] Modalità CLI headless (`--cli --targets … --out …`)
- [x] Storico delle scansioni su SQLite con dialog dedicato
- [x] Fingerprinting TLS: certificato (CN, emittente, scadenza, autofirma) e cipher
- [x] Controlli auth-safe: VNC, MQTT, Zookeeper, MongoDB, Kibana
- [x] `version.py` con versione SemVer 2.0.0
- [x] `requirements.txt` con le dipendenze
- [x] `logger.py` per la gestione dei log (file con rotazione in `logs/`)
- [x] `view_log.py` per visualizzare i log dall'interfaccia
- [x] Dialog About, Help, Sponsor e menu File/Strumenti/Aiuto (`menu.py`)
- [x] Suite di test con pytest in `tests/` (50 test)
- [x] Tasto Chiudi rosso con testo bianco in basso a destra
- [x] Discovery host (ping + fallback TCP)
- [x] Scansione TCP/UDP multi-thread
- [x] Regole personalizzabili import/export JSON
- [x] Editor delle regole integrato nell'interfaccia (Nuova / Modifica / Elimina)
- [x] Probe UDP aggiuntivi: SIP, IKE/NAT-T, mDNS, CLDAP, QUIC, STUN/TURN,
      OpenVPN, CoAP, XDMCP, A2S
- [x] Report HTML e PDF
- [x] Esportazione JSON e CSV
