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

## Firma del build compilato

`INST/sign_build.py` firma e verifica l'eseguibile prodotto da
`INST/compile.py` con due meccanismi indipendenti, entrambi opzionali: il
build può essere firmato con l'uno, con l'altro o con entrambi.

### Firma Ed25519 del build

Stessa tecnologia delle regole, con una coppia di chiavi dedicata:

```bash
python INST/sign_build.py --genkey
```

produce nella radice del progetto `build_seckey.hex` (privata, già in
`.gitignore`) e `build_pubkey.hex` (pubblica, da distribuire col build).

```bash
python INST/sign_build.py                    # firma dist/NetSweeper.exe
python INST/sign_build.py --exe percorso.exe # firma un file specifico
```

crea accanto all'eseguibile `<exe>.sig` e `<exe>.sha256`, e copia
`build_pubkey.hex` in `dist/` da allegare al rilascio.

### Firma Authenticode (Windows)

Due percorsi, entrambi basati su `signtool.exe` (Windows SDK — su questa
macchina in `C:\Firma\signtool.EXE`):

**a) `INST/sign.py`** — lo strumento interattivo/manuale (istruzioni:
`INST/sign.md`). Certificato predefinito `X:\Certificati\tuxxle.pfx`,
password da `SIGN_PASSWORD` o inserimento via `getpass`:

```bash
python INST/sign.py                    # firma dist/NetSweeper.exe
python INST/sign.py --verify-only      # solo verifica
python INST/compile.py --sign          # build + firma in un passo
python INST/compile.py --sign --sign-args "--thumbprint A1B2…"
```

**b) via ambiente** — integrata in `sign_build.py` (non interattiva,
adatta a CI):

| Variabile | Contenuto |
| ------ | ------ |
| `NS_SIGN_PFX` | percorso del file `.pfx` |
| `NS_SIGN_PASSWORD` | password del `.pfx` (facoltativa) |
| `NS_SIGN_THUMBPRINT` | alternativa al `.pfx`: certificato nel cert store |
| `NS_SIGN_TIMESTAMP` | server RFC 3161 (default `http://timestamp.digicert.com`) |

Se nessuna variabile è impostata il passo Authenticode è saltato.
L'ordine è sempre: **Authenticode prima, sidecar Ed25519 dopo** — il
`.sig`/`.sha256` copre i byte finali dell'eseguibile già firmato.

### Verifica

```bash
python INST/sign_build.py --verify
```

verifica la firma Ed25519 (`.sig` + `build_pubkey.hex`) e, su Windows con
signtool disponibile, la firma Authenticode (`signtool verify /pa`; per i
certificati autofirmati la verifica è solo di presenza). Codice di uscita
`0` se ogni firma presente è valida, `1` in caso di firma invalida, `2` se
l'eseguibile non esiste.

`INST/compile.py` lancia automaticamente `sign_build.py` a build riuscito;
usare `python INST/compile.py --no-sign` per compilarlo senza firmarlo.
