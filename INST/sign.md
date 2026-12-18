# Signing the executable (INST/sign.py)

`sign.py` signs `dist/NetSweeper.exe` with an Authenticode signature using
`signtool.exe` from the Windows SDK: SHA-256 digest and RFC3161 timestamp.

## Requirements

- **Windows** — Authenticode signing requires `signtool.exe`.
- **`signtool.exe`** — the script looks for it first in `PATH`, then in the
  standard Windows SDK folders
  (`C:\Program Files (x86)\Windows Kits\10\bin\<version>\x64\`).
  On this machine it is already available at `C:\Firma\signtool.EXE`.
  Otherwise: install the *Windows SDK* selecting the component
  *Windows SDK Signing Tools for Desktop Apps*.
- **Certificate** — the default one is `X:\Certificati\tuxxle.pfx`
  (Tuxxle certificate with private key).

## Quick start

```bash
# sign with the default certificate (X:\Certificati\tuxxle.pfx)
python INST/sign.py

# sign right after the Nuitka build
python INST/compile.py --sign
```

With the first command you are asked for the PFX password.

## Certificate password

The password is never passed on the command line. In order:

1. environment variable **`SIGN_PASSWORD`** — if set, nothing is asked
   (handy for automated builds):

   ```powershell
   $env:SIGN_PASSWORD = "your-password"
   python INST/sign.py
   ```

   ```cmd
   set SIGN_PASSWORD=your-password
   python INST/sign.py
   ```

2. **interactive entry** — `getpass` (input is not echoed).

## Options

| Option | Description |
| ------ | ----------- |
| `--pfx FILE` | another `.pfx`/`.p12` certificate file |
| `--thumbprint SHA1` | certificate in the Windows store (SHA-1 thumbprint) |
| `--auto` | best available certificate in the store (`signtool /a`) |
| `--exe FILE` | file to sign (default `dist\NetSweeper.exe`) |
| `--timestamp URL` | RFC3161 timestamp server (default `http://timestamp.digicert.com`) |
| `--no-timestamp` | sign without timestamp (not recommended) |
| `--verify-only` | verify the existing signature without signing |
| `-h`, `--help` | show full help |

The three options `--pfx` / `--thumbprint` / `--auto` are mutually exclusive;
with none of them the default PFX is used.

## Examples

```bash
# sign another executable
python INST/sign.py --exe dist\other.exe

# sign with a certificate imported into the store
python INST/sign.py --thumbprint A1B2C3D4E5F6...

# verify the signature
python INST/sign.py --verify-only

# alternative timestamp server
python INST/sign.py --timestamp http://timestamp.sectigo.com

# build + sign in one step
python INST/compile.py --sign --sign-args "--pfx X:\Certificati\tuxxle.pfx"
```

## Integration with compile.py

| Command | Effect |
| ------- | ------ |
| `python INST/compile.py --sign` | build and sign with the default certificate |
| `python INST/compile.py --sign --sign-args "--thumbprint A1B2…"` | build and sign with custom options |

`--sign` is ignored on Linux (Authenticode is Windows-only).

## Manual verification

```bash
signtool verify /pa dist\NetSweeper.exe
```

or in File Explorer: right-click on `NetSweeper.exe` →
*Properties → Digital Signatures*.

## Troubleshooting

| Problem | Cause and fix |
| ------- | ------------- |
| `signtool.exe not found` | Windows SDK not installed or not in PATH → install *Signing Tools* or add the `bin\x64` folder to PATH |
| `file not found: dist\NetSweeper.exe` | compile first with `python INST/compile.py` |
| `certificate not found` | check that `X:\Certificati\tuxxle.pfx` exists or use `--pfx`/`--thumbprint` |
| `0x8007000B` error / wrong password | wrong PFX password in `SIGN_PASSWORD` or at the prompt |
| `No signature found` at verification | the file is not signed (expected after a build without `--sign`) |
| valid signature but SmartScreen warns | normal with self-signed or new certificates: reputation builds over time |

## Note about the certificate

The `X:\Certificati` folder also contains `tuxxle.crt` (public
certificate) and `tuxxle.key` (key). To distribute the public certificate
to users you can ship `tuxxle.crt`/`cert.p7b`: whoever imports it into
*Trusted Root Certification Authorities* will consider the signature
trusted even with a self-signed certificate.

**Never** commit the `.pfx` or the private key to the repository.
