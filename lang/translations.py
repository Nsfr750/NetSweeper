"""Traduzioni dell'interfaccia di NetSweeper.

La chiave è il testo sorgente in italiano. Aggiungere una nuova lingua =
aggiungere un dizionario a ``TRANSLATIONS`` e il codice a ``LANGUAGES``.
"""

LANGUAGES = ("it", "en")

TRANSLATIONS = {
    "it": {},  # l'italiano è la lingua sorgente
    "en": {
        # finestra principale
        "scanner di rete e vulnerabilità": "network and vulnerability scanner",
        "Configurazione": "Configuration",
        "Bersagli:": "Targets:",
        "TCP:": "TCP:",
        "UDP:": "UDP:",
        "Thread:": "Threads:",
        "Timeout (s):": "Timeout (s):",
        "Scansione TCP": "TCP scan",
        "Scansione UDP": "UDP scan",
        "Scansione SYN (raw socket, richiede privilegi)":
            "SYN scan (raw socket, requires privileges)",
        "Esegui prima la discovery degli host (ping/TCP) – "
        "disattivala per host che non rispondono a ping":
            "Run host discovery first (ping/TCP) – "
            "disable it for hosts that do not answer ping",
        "Confermo di avere l'autorizzazione a scansionare questi bersagli":
            "I confirm I am authorized to scan these targets",
        "Ripeti la scansione ogni": "Repeat scan every",
        "minuti": "minutes",
        "▶ Avvia scansione": "▶ Start scan",
        "■ Ferma": "■ Stop",
        "Regole…": "Rules…",
        "Esporta dati…": "Export data…",
        "Report HTML/PDF…": "HTML/PDF report…",
        "Pulisci": "Clear",
        "Chiudi": "Close",
        "Pronto.": "Ready.",
        "Host e porte": "Hosts and ports",
        "Vulnerabilità": "Vulnerabilities",
        "Host / Porta": "Host / Port",
        "Servizio": "Service",
        "Banner": "Banner",
        "Severità": "Severity",
        "Host": "Host",
        "Porta": "Port",
        "Problema": "Issue",
        "Descrizione": "Description",
        "Rimedio": "Remediation",
        "Regole:": "Rules:",
        "attive": "active",
        "personalizzate": "custom",
        # messaggi / dialoghi della finestra
        "Autorizzazione richiesta": "Authorization required",
        "Conferma di avere l'autorizzazione a scansionare i bersagli indicati.":
            "Confirm you are authorized to scan the given targets.",
        "Nessun protocollo": "No protocol",
        "Seleziona almeno TCP o UDP.": "Select at least TCP or UDP.",
        "Input non valido": "Invalid input",
        "Input vuoto": "Empty input",
        "Nessun bersaglio o nessuna porta.": "No targets or no ports.",
        "Scansione troppo grande": "Scan too large",
        "Riduci il numero di host o di porte.":
            "Reduce the number of hosts or ports.",
        "Nessun risultato": "No results",
        "Non ci sono ancora risultati.": "There are no results yet.",
        "Scansione in corso": "Scan running",
        "Ferma o attendi la fine della scansione.":
            "Stop or wait for the scan to finish.",
        "Interruzione richiesta...": "Stop requested...",
        "Scansione interrotta.": "Scan stopped.",
        "Scansione completata.": "Scan completed.",
        "Regole": "Rules",
        "Attendi la fine della scansione per modificare le regole.":
            "Wait for the scan to finish before editing rules.",
        "Errore": "Error",
        "Esporta dati": "Export data",
        "Salva report": "Save report",
        "Report salvato": "Report saved",
        "Errore nella creazione del report": "Error creating the report",
        "Aprirlo ora?": "Open it now?",
        "Prossima scansione tra": "Next scan in",
        # dialog regole
        "Regole di rilevamento": "Detection rules",
        "Origine": "Origin",
        "Tipo": "Type",
        "Protocollo": "Protocol",
        "Porta / pattern": "Port / pattern",
        "Titolo": "Title",
        "Nuova…": "New…",
        "Modifica…": "Edit…",
        "Elimina": "Delete",
        "Importa JSON…": "Import JSON…",
        "Esporta regole…": "Export rules…",
        "Rimuovi personalizzate": "Remove custom",
        "Ripristina predefinite": "Restore defaults",
        "Sostituisci tutte le regole esistenti con quelle importate "
        "(altrimenti vengono aggiunte)":
            "Replace all existing rules with imported ones "
            "(otherwise they are added)",
        "Regole attive": "Active rules",
        "Importazione fallita": "Import failed",
        "Importazione regole": "Rule import",
        "Importa regole": "Import rules",
        "Esporta regole": "Export rules",
        "Ripristina": "Restore",
        "Ripristinare le sole regole predefinite? "
        "Le regole importate andranno perse.":
            "Restore only the default rules? Imported rules will be lost.",
        "Nessuna selezione": "No selection",
        "Seleziona una regola da modificare.": "Select a rule to edit.",
        "Seleziona una regola da eliminare.": "Select a rule to delete.",
        "Duplicata": "Duplicate",
        "Esiste già una regola identica.": "An identical rule already exists.",
        "Elimina regola": "Delete rule",
        "Eliminare la regola": "Delete rule",
        "Eliminare le regole selezionate": "Delete the selected rules",
        "Eliminare le scansioni selezionate": "Delete the selected scans",
        "porta": "port",
        "versione/banner": "version/banner",
        # editor regole
        "Modifica regola": "Edit rule",
        "Nuova regola": "New rule",
        "Tipo:": "Type:",
        "Protocollo:": "Protocol:",
        "Porta:": "Port:",
        "Pattern:": "Pattern:",
        "Severità:": "Severity:",
        "Titolo:": "Title:",
        "Descrizione:": "Description:",
        "Rimedio:": "Remediation:",
        "Salva": "Save",
        "Porta": "Port",
        "Versione / banner": "Version / banner",
        "Regola non valida": "Invalid rule",
        # menu
        "&File": "&File",
        "Esci": "Exit",
        "&Strumenti": "&Tools",
        "Regole di rilevamento…": "Detection rules…",
        "Visualizza log…": "View log…",
        "Storico scansioni…": "Scan history…",
        "Confronta con export JSON…": "Compare with JSON export…",
        "Aggiorna regole online…": "Update rules online…",
        "Salva profilo…": "Save profile…",
        "Carica profilo…": "Load profile…",
        "&Aiuto": "&Help",
        "Guida…": "Help…",
        "Sostieni il progetto…": "Support the project…",
        "Informazioni…": "About…",
        "Lingua / Language": "Language / Lingua",
        # dialog vari
        "Informazioni su": "About",
        "Guida di NetSweeper": "NetSweeper help",
        "Supporta NetSweeper": "Support NetSweeper",
        "Log dell'applicazione": "Application log",
        "Aggiorna": "Reload",
        "Storico scansioni": "Scan history",
        "Carica": "Load",
        "Data": "Date",
        "Bersagli": "Targets",
        "Porte": "Ports",
        "Seleziona una scansione da caricare.": "Select a scan to load.",
        "Porte aperte": "Open ports",
        "Problemi": "Issues",
        "Profilo salvato": "Profile saved",
        "Profilo caricato": "Profile loaded",
        "Profilo non valido": "Invalid profile",
        "Confronto scansioni": "Scan comparison",
        "Nessuna differenza": "No differences",
        "Aggiornamento regole online": "Online rule update",
        "URL del file regole (https):": "Rules file URL (https):",
        "Scaricamento fallito": "Download failed",
        "Checksum verificato": "Checksum verified",
        "Nessun checksum disponibile: importare comunque?":
            "No checksum available: import anyway?",
        "Checksum NON corrispondente": "Checksum mismatch",
        "Firma mancante": "Missing signature",
        "Chiave pubblica configurata ma firma non scaricabile:":
            "Public key configured but signature could not be downloaded:",
        "Firma NON valida": "Invalid signature",
        "La firma Ed25519 del file regole non corrisponde "
        "alla chiave pubblica configurata. Importazione annullata.":
            "The Ed25519 signature of the rules file does not match "
            "the configured public key. Import aborted.",
        "Firma Ed25519 verificata": "Ed25519 signature verified",
        "Chiaro / Light": "Light",
        "Scuro / Dark": "Dark",
        "Tema / Theme": "Theme",
        "Cerca CVE (NVD)…": "CVE search (NVD)…",
        "Ricerca CVE (NVD)": "CVE search (NVD)",
        "es. Apache 2.4.49, OpenSSH 7.4…": "e.g. Apache 2.4.49, OpenSSH 7.4…",
        "Cerca": "Search",
        "CVE": "CVE",
        "Score": "Score",
        "Errore": "Error",
        "Nessun risultato": "No results",
        "Cerca per CPE": "Search by CPE",
        "Risultati per CPE": "Results for CPE",
        "Nessun risultato per il CPE": "No results for CPE",
        "ripiego su parola chiave": "falling back to keyword search",
        "Ricerca per parola chiave": "Keyword search",
        # report / log / stato
        "Report NetSweeper": "NetSweeper report",
        "Errore fatale: {e}": "Fatal error: {e}",
        "Discovery su {n} host...": "Discovery on {n} hosts...",
        "Host attivi: {n}": "Live hosts: {n}",
        "Host attivi: {a}/{n}": "Live hosts: {a}/{n}",
        "Scansione: {t} combinazioni TCP, {u} UDP...":
            "Scan: {t} TCP combinations, {u} UDP...",
        "Servizi trovati: {t} TCP, {u} UDP "
        "(UDP: solo porte con risposta confermata)":
            "Services found: {t} TCP, {u} UDP "
            "(UDP: only ports with confirmed response)",
        "Servizi aperti: {op} — problemi: {f}":
            "Open services: {op} — issues: {f}",
        "Scritto {out}": "Wrote {out}",
        "Impossibile scrivere {out}: {e}": "Cannot write {out}: {e}",
        "Scansione salvata nello storico (id={sid})":
            "Scan saved to history (id={sid})",
        "Scansione {t} caricata dallo storico": "Scan {t} loaded from history",
        "Avvio: {h} host, {t} porte TCP, {u} porte UDP, "
        "{th} thread, {r} regole.":
            "Start: {h} hosts, {t} TCP ports, {u} UDP ports, "
            "{th} threads, {r} rules.",
        "Avvio scansione programmata.": "Starting scheduled scan.",
        "SYN scan non supportata su IPv6: uso la connect scan":
            "SYN scan not supported on IPv6: falling back to connect scan",
        "SYN scan non disponibile su questo sistema "
        "(privilegi/driver richiesti): uso la connect scan":
            "SYN scan not available on this system "
            "(privileges/driver required): falling back to connect scan",
        "Nessun host attivo.": "No live host.",
        "critici": "critical",
        "alti": "high",
        "medi": "medium",
        "bassi": "low",
        "info": "info",
        "Log": "Log",
        # placeholder / tooltip / filtri file
        "IP, CIDR, range (192.168.1.1-50), hostname; separati da virgola":
            "IP, CIDR, range (192.168.1.1-50), hostname; comma-separated",
        "'top' oppure es. 1-1024,3306,8080": "'top' or e.g. 1-1024,3306,8080",
        "Vengono riportate solo le porte UDP che rispondono al probe.\n"
        "Per porte non standard il probe generico raramente ottiene risposta.":
            "Only UDP ports that answer the probe are reported.\n"
            "For non-standard ports the generic probe rarely gets a response.",
        r"Regex applicata al banner, es. nginx/1\.1[0-5]\.":
            r"Regex applied to the banner, e.g. nginx/1\.1[0-5]\.",
        "Formato": "Format",
        "Usa «Esporta regole…» per ottenere un modello completo da modificare.":
            "Use «Export rules…» to get a complete template to edit.",
        "Tutti i file (*)": "All files (*)",
        "Regole importate:": "Imported rules:",
        "Duplicate ignorate:": "Duplicates ignored:",
        "Regole scartate perché non valide:": "Rules discarded as invalid:",
        "vedi dettagli": "see details",
        "Rimosse {n} regole personalizzate.": "Removed {n} custom rules.",
        "Errori": "Errors",
        "Profilo salvato in {p}": "Profile saved to {p}",
        "Profilo caricato da {p}": "Profile loaded from {p}",
        "Dati esportati in {p}": "Data exported to {p}",
        "Report HTML": "HTML report",
        "Report PDF": "PDF report",
        "Report salvato in {p}": "Report saved to {p}",
        "Report salvato in:": "Report saved to:",
        "Porte aperte nuove": "New open ports",
        "Porte aperte non più presenti": "Open ports no longer present",
        "Problemi nuovi": "New issues",
        "Problemi risolti/assenti": "Issues resolved/absent",
        "Regole aggiornate da {url}: +{a} (dup {s}, errori {e})":
            "Rules updated from {url}: +{a} (dup {s}, errors {e})",
        "Regole da {f}: +{a} (dup {s}, errori {e})":
            "Rules from {f}: +{a} (dup {s}, errors {e})",
        "Regole non importate da {f}: {e}": "Rules not imported from {f}: {e}",
        # storico
        "Eliminare la scansione #{sid}?": "Delete scan #{sid}?",
        # dialog informazioni / sponsor / log
        "Versione": "Version",
        "Scanner di rete e rilevatore di esposizioni rischiose.":
            "Network scanner and risky-exposure detector.",
        "Sviluppato da": "Developed by",
        "Licenza": "License",
        "Usare solo su reti e sistemi per cui si ha "
        "un'autorizzazione esplicita.":
            "Use only on networks and systems you are explicitly "
            "authorized for.",
        "NetSweeper è software libero. Se lo trovi utile, "
        "puoi sostenere lo sviluppo con una donazione:":
            "NetSweeper is free software. If you find it useful, "
            "you can support development with a donation:",
        "Inquadra il QR per aprire la pagina di donazione.":
            "Scan the QR code to open the donation page.",
        "Inquadra il QR con un wallet compatibile URI monero:.":
            "Scan the QR code with a wallet supporting monero: URIs.",
        "(log vuoto)": "(empty log)",
        "Nessun file di log trovato in:": "No log file found in:",
        # CLI
        "NetSweeper — scanner di rete e vulnerabilità. "
        "Usare solo su sistemi autorizzati. Senza argomenti avvia la GUI.":
            "NetSweeper — network and vulnerability scanner. "
            "Use only on authorized systems. With no arguments starts the GUI.",
        "modalità headless senza interfaccia grafica":
            "headless mode without graphical interface",
        "BERSAGLI": "TARGETS",
        "IP, CIDR, range o hostname (separati da virgola)":
            "IP, CIDR, range or hostname (comma-separated)",
        "PORTE": "PORTS",
        "porte TCP: 'top' oppure es. 1-1024,3306 (default: top)":
            "TCP ports: 'top' or e.g. 1-1024,3306 (default: top)",
        "porte UDP: 'top' oppure elenco (default: nessuna)":
            "UDP ports: 'top' or a list (default: none)",
        "disattiva la scansione TCP": "disable the TCP scan",
        "scansiona tutti i bersagli senza discovery":
            "scan all targets without discovery",
        "file JSON di regole extra (ripetibile)":
            "extra rules JSON file (repeatable)",
        "sostituisci tutte le regole con quelle importate":
            "replace all rules with the imported ones",
        "file di output .json/.csv/.html/.xml/.md (ripetibile)":
            "output file .json/.csv/.html/.xml/.md (repeatable)",
        "scansione TCP SYN (raw socket, richiede privilegi)":
            "TCP SYN scan (raw socket, requires privileges)",
        "salva la scansione nello storico SQLite":
            "save the scan to the SQLite history",
    },
}
