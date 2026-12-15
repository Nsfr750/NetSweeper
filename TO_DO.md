# TO-DO

## In corso

Nessun compito in corso.

## Pianificato

Nessun compito pianificato.

## Da fare

Nessun compito da fare.

## Fatto

- [x] Stop scansione più reattivo (`shutdown(wait=False, cancel_futures=True)`)
- [x] Deduplicati `_scan_port`/`tcp_scan_item` via `tcp_probe_item`
- [x] Ordinamento numerico degli host nelle tabelle (`host_key`)
- [x] Chiave API NVD opzionale (`nvd_api_key` in `config.json`)
- [x] Rilevamento TLS sulle porte HTTP alternative (retry su risposta non HTTP)
- [x] `db.list_scans` con `json_array_length` (senza deserializzare i JSON)
- [x] Eliminazione multi-selezione in `RulesDialog` e `HistoryDialog`
- [x] CLI: flag `--version` e `--syn` (scansione SYN anche in headless)
- [x] Entry point `main.py` che invoca `net_sweeper.main()`
- [x] `_cert_meta` senza API privata: parser DER ASN.1 interno (`_decode_cert_der`)
- [x] Ultimo URL di aggiornamento regole in `config.json` (`rules_url`, prefill)
- [x] Banner memcached UDP: saltato l'header binario di 8 byte
- [x] Pulizia repository: `test_out.*` e `logs/scans.db` fuori dal versionamento;
      `INST/` tolto da `.gitignore` (strumenti di build versionati)
- [x] Refactoring: motore separato in `engine.py`; `net_sweeper.py` solo GUI
      (~1290 righe) e ri-esporta il motore
- [x] Rimosso l'import inutilizzato `language` in `net_sweeper.py`
- [x] Firma del progetto compilato (`INST/sign_build.py`): Ed25519 con
      `build_seckey.hex` (`.sig` + `.sha256`) e Authenticode opzionale
      via `signtool` (env `NS_SIGN_*`); invocata da `compile.py`
      (saltabile con `--no-sign`)
- [x] Firma Authenticode interattiva (`INST/sign.py` + `sign.md`):
      PFX predefinito `tuxxle.pfx` (password via `SIGN_PASSWORD`/`getpass`),
      `--thumbprint`/`--auto`, `--verify-only`; integrata in
      `compile.py --sign [--sign-args "..."]` (prima del sidecar Ed25519)
- [x] Lingua inglese completa: tradotte tutte le 215 stringhe `tr()`
      (GUI, log scansione, dialoghi, confronto, filtri file, `--help`);
      guida bilingue (`help.HELP_HTML` IT/EN)
- [x] Installer NSIS per-utente (`INST/installer.nsi`): impacchetta il
      onefile `dist/NetSweeper.exe` + sidecar di firma in
      `dist/NetSweeper-vX.Y.Z.0-Setup.exe`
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
