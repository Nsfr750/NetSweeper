# Politica di sicurezza

## Uso responsabile

NetSweeper è uno strumento di **valutazione della sicurezza difensiva**. Deve essere
utilizzato **esclusivamente su reti e sistemi per cui si dispone di autorizzazione
esplicita e documentata**. La scansione non autorizzata di sistemi di terzi può
violare leggi nazionali e internazionali.

L'applicazione richiede una conferma esplicita dell'autorizzazione prima di ogni
scansione. Tale conferma è un controllo di promemoria: la responsabilità legale
dell'uso resta dell'operatore.

## Versioni supportate

| Versione | Supportata          |
| -------- | ------------------- |
| 1.1.x    | :white_check_mark:  |
| 1.0.x    | :x:                 |

## Segnalazione di una vulnerabilità

Se scopri una vulnerabilità di sicurezza in NetSweeper (ad esempio nel parsing dei
file di regole, nella gestione dei report o nell'elaborazione dei banner), ti
preghiamo di segnalarla **in modo riservato**:

- **Email:** [info@tuxxle.org](mailto:info@tuxxle.org)
- **Oggetto consigliato:** `[SECURITY] NetSweeper — <breve descrizione>`

Per favore **non aprire issue pubbliche** per vulnerabilità di sicurezza.

### Cosa includere nella segnalazione

- Descrizione della vulnerabilità e del suo impatto potenziale
- Versione di NetSweeper, sistema operativo e versione di Python/PySide6
- Passi per riprodurre il problema (proof of concept se possibile)
- Eventuali suggerimenti di mitigazione

### Cosa aspettarsi

- Conferma di ricezione entro pochi giorni lavorativi
- Valutazione della segnalazione e comunicazione dell'esito
- Se confermata, una patch e un avviso nel [CHANGELOG](CHANGELOG.md)
- Riconoscimento del segnalatore (salvo richiesta di anonimato)

## Note sulla sicurezza dello strumento

- I probe UDP inviati sono richieste di sola lettura / "presence ping" dei rispettivi
  protocolli (es. SNMPv1 GetRequest di `sysDescr` con community `public`, query DNS,
  NTP, RMCP/ASF ping). Non vengono tentate operazioni di scrittura.
- Le connessioni TLS di probing disabilitano la verifica del certificato
  (`CERT_NONE`) intenzionalmente: serve per leggere il banner di servizi con
  certificati autofirmati. I dati raccolti non vengono validati come attendibili.
- I file JSON delle regole sono validati (dimensione ≤ 1 MB, ≤ 1000 regole per
  sezione, regex compilate in sicurezza, limiti di lunghezza sui campi).
- I risultati esportati (JSON/CSV/HTML) contengono banner e metadati dei sistemi
  scansionati: trattarli come informazioni sensibili e conservarli in modo sicuro.
