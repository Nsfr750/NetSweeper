# TO-DO

## In corso

Nessun compito in corso.

## Pianificato

Nessun compito pianificato.

## Fatto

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
