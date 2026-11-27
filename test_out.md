# Report NetSweeper

| Campo | Valore |
|---|---|
| Data | 27/11/2026 22:46:59 |
| Bersagli | 127.0.0.1 |
| Host scansionati | 1 |
| Porte TCP | 7 |
| Porte UDP | 0 |
| Stato | completata |

## Riepilogo severità

| CRITICA | ALTA | MEDIA | BASSA | INFO |
|---|---|---|---|---|
| 0 | 0 | 2 | 0 | 0 |

## Problemi

| Severità | Host | Porta | Problema | Rimedio |
|---|---|---|---|---|
| MEDIA | 127.0.0.1 | 135/tcp | MSRPC esposto | Limitare l'accesso alla rete interna. |
| MEDIA | 127.0.0.1 | 445/tcp | SMB esposto | Disabilitare SMBv1, applicare patch, filtrare dall'esterno. |

## Servizi rilevati

| Host | Porta | Servizio | Banner |
|---|---|---|---|
| 127.0.0.1 | 135/tcp | msrpc |  |
| 127.0.0.1 | 445/tcp | smb |  |
