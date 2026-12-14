# Firma dei file di regole (Ed25519)

NetSweeper può verificare l'autenticità dei file di regole scaricati da
«Strumenti → Aggiorna regole online…». Se l'utente ha configurato una chiave
pubblica Ed25519, il file scaricato è accettato solo se accompagnato da una
firma valida nel sidecar `<url>.sig`.

Questo documento descrive il flusso completo per **chi pubblica regole** e
per gli **utenti** che vogliono attivare la verifica.

## Per chi pubblica regole

### 1. Generare la coppia di chiavi

Il modulo `ed25519.py` (puro Python, RFC 8032, senza dipendenze) include una
piccola CLI:

```bash
python ed25519.py genkey
```

produce nella directory corrente:

| File | Contenuto | Distribuzione |
| ------ | ------ | ------ |
| `rules_seckey.hex` | chiave privata (32 byte, hex) | **mai distribuita**: custodirla con cura |
| `rules_pubkey.hex` | chiave pubblica (32 byte, hex) | da dare agli utenti |

`python ed25519.py pubkey` ristampa la chiave pubblica derivata dal seckey.

### 2. Firmare il file di regole

```bash
python ed25519.py sign regole.json
# oppure con un seckey in un altro percorso:
python ed25519.py sign regole.json --seckey /percorso/rules_seckey.hex
```

Scrive `regole.json.sig`: la firma Ed25519 (64 byte) in esadecimale.

### 3. Pubblicare

Servire via **https** tre file:

- `regole.json` — il file delle regole;
- `regole.json.sig` — la firma (obbligatoria se gli utenti configurano la
  chiave pubblica);
- `regole.json.sha256` — checksum in formato `sha256sum`
  (`<digest>  regole.json`), usato come verifica di ripiego quando l'utente
  non ha configurato una chiave pubblica.

Per generare il checksum:

```bash
sha256sum regole.json > regole.json.sha256   # Linux / Git Bash
certutil -hashfile regole.json SHA256        # Windows (copiare il digest)
```

### 4. Verificare prima della pubblicazione

```bash
python ed25519.py verify regole.json
# oppure con percorsi espliciti:
python ed25519.py verify regole.json --pubkey rules_pubkey.hex --sig regole.json.sig
```

## Per gli utenti (attivare la verifica)

La chiave pubblica del publisher va fornita a NetSweeper in uno di questi
modi:

- file **`rules_pubkey.hex`** nella stessa cartella di `net_sweeper.py`
  (contenuto: i 64 caratteri hex della chiave pubblica), oppure
- chiave **`"rules_pubkey"`** in `config.json`.

Da quel momento ogni aggiornamento online richiede che `<url>.sig` esista e
sia valido; in caso contrario l'importazione è rifiutata. Senza chiave
configurata, il comportamento resta quello precedente (checksum SHA-256 se
presente, altrimenti conferma manuale).

## File di esempio

La cartella [`examples/`](../examples/) contiene artefatti reali generati
con un seed deterministico e documentato (`sha256("NetSweeper example rules
signing seed")`), utili per provare il flusso:

| File | Contenuto |
| ------ | ------ |
| `examples/rules_seckey.hex` | chiave privata di esempio — **solo per test, non usarla per pubblicare** |
| `examples/rules_pubkey.hex` | chiave pubblica corrispondente |
| `examples/example.sig` | firma Ed25519 di `regole_esempio.json` |
| `examples/example.sha256` | checksum SHA-256 di `regole_esempio.json` |

Prova rapida:

```bash
python ed25519.py verify regole_esempio.json \
    --pubkey examples/rules_pubkey.hex --sig examples/example.sig
# -> Firma valida
```

Per provare la verifica in-app copiare `examples/rules_pubkey.hex` nella
radice del progetto e servire `regole_esempio.json` insieme a
`examples/example.sig` rinominato `regole_esempio.json.sig`.

> **Attenzione**: la chiave privata di esempio è pubblica per definizione.
> Chiunque può produrre firme valide con essa: generare sempre una coppia di
> chiavi propria con `python ed25519.py genkey` prima di pubblicare regole.
