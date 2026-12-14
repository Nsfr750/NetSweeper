# Firma dell'eseguibile (INST/sign.py)

`sign.py` firma `dist/NetSweeper.exe` con la firma Authenticode usando
`signtool.exe` del Windows SDK: digest SHA-256 e timestamp RFC3161.

## Requisiti

- **Windows** — la firma Authenticode richiede `signtool.exe`.
- **`signtool.exe`** — lo script lo cerca prima nel `PATH`, poi nelle
  cartelle standard del Windows SDK
  (`C:\Program Files (x86)\Windows Kits\10\bin\<versione>\x64\`).
  Su questa macchina è già disponibile in `C:\Firma\signtool.EXE`.
  Altrimenti: installare il *Windows SDK* selezionando il componente
  *Windows SDK Signing Tools for Desktop Apps*.
- **Certificato** — quello predefinito è `X:\Certificati\tuxxle.pfx`
  (certificato Tuxxle con chiave privata).

## Uso rapido

```bash
# firma con il certificato predefinito (X:\Certificati\tuxxle.pfx)
python INST/sign.py

# firma direttamente dopo la build Nuitka
python INST/compile.py --sign
```

Al primo comando viene chiesta la password del PFX.

## Password del certificato

La password non si passa mai sulla riga di comando. In ordine:

1. variabile d'ambiente **`SIGN_PASSWORD`** — se impostata, non viene
   chiesto nulla (comodo per build automatizzate):

   ```powershell
   $env:SIGN_PASSWORD = "la-tua-password"
   python INST/sign.py
   ```

   ```cmd
   set SIGN_PASSWORD=la-tua-password
   python INST/sign.py
   ```

2. **inserimento interattivo** — `getpass` (l'input non è mostrato).

## Opzioni

| Opzione | Descrizione |
| ------ | ------ |
| `--pfx FILE` | altro file certificato `.pfx`/`.p12` |
| `--thumbprint SHA1` | certificato nello store Windows (thumbprint SHA-1) |
| `--auto` | miglior certificato disponibile nello store (`signtool /a`) |
| `--exe FILE` | file da firmare (default `dist\NetSweeper.exe`) |
| `--timestamp URL` | server timestamp RFC3161 (default `http://timestamp.digicert.com`) |
| `--no-timestamp` | firma senza timestamp (non consigliato) |
| `--verify-only` | verifica la firma esistente senza firmare |
| `-h`, `--help` | mostra l'aiuto completo |

Le tre opzioni `--pfx` / `--thumbprint` / `--auto` si escludono a vicenda;
senza nessuna di esse viene usato il PFX predefinito.

## Esempi

```bash
# firmare un altro eseguibile
python INST/sign.py --exe dist\altro.exe

# firmare con un certificato importato nello store
python INST/sign.py --thumbprint A1B2C3D4E5F6...

# verificare la firma
python INST/sign.py --verify-only

# timestamp server alternativo
python INST/sign.py --timestamp http://timestamp.sectigo.com

# build + firma in un passo solo
python INST/compile.py --sign --sign-args "--pfx X:\Certificati\tuxxle.pfx"
```

## Integrazione con compile.py

| Comando | Effetto |
| ------ | ------ |
| `python INST/compile.py --sign` | build e firma col certificato predefinito |
| `python INST/compile.py --sign --sign-args "--thumbprint A1B2…"` | build e firma con opzioni personalizzate |

`--sign` viene ignorato su Linux (Authenticode è solo per Windows).

## Verifica manuale

```bash
signtool verify /pa dist\NetSweeper.exe
```

oppure in Esplora risorse: tasto destro su `NetSweeper.exe` →
*Proprietà → Firme digitali*.

## Risoluzione dei problemi

| Problema | Causa e rimedio |
| ------ | ------ |
| `signtool.exe non trovato` | Windows SDK non installato o non nel PATH → installare *Signing Tools* o aggiungere la cartella `bin\x64` al PATH |
| `file non trovato: dist\NetSweeper.exe` | compilare prima con `python INST/compile.py` |
| `certificato non trovato` | verificare che `X:\Certificati\tuxxle.pfx` esista o usare `--pfx`/`--thumbprint` |
| errore `0x8007000B` / password errata | password PFX sbagliata in `SIGN_PASSWORD` o all'inserimento |
| `No signature found` alla verifica | il file non è firmato (atteso dopo una build senza `--sign`) |
| firma valida ma SmartScreen avvisa | normale con certificati self-signed o nuovi: la reputazione si costruisce nel tempo |

## Nota sul certificato

La cartella `X:\Certificati` contiene anche `tuxxle.crt` (certificato
pubblico) e `tuxxle.key` (chiave). Per distribuire il certificato pubblico
agli utenti si può allegare `tuxxle.crt`/`cert.p7b`: chi lo importa in
*Autorità di certificazione radice attendibili* considererà la firma
attendibile anche con un certificato self-signed.

**Mai** committare il `.pfx` o la chiave privata nel repository.
