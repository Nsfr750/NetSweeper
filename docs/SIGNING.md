# Signing rule files (Ed25519)

NetSweeper can verify the authenticity of rule files downloaded via
"Tools → Update rules online…". If the user has configured an Ed25519 public
key, the downloaded file is accepted only if accompanied by a valid
signature in the `<url>.sig` sidecar.

This document describes the full flow for **rule publishers** and for
**users** who want to enable verification.

## For rule publishers

### 1. Generate the key pair

The `ed25519.py` module (pure Python, RFC 8032, no dependencies) includes a
small CLI:

```bash
python ed25519.py genkey
```

produces in the current directory:

| File | Content | Distribution |
| ---- | ------- | ------------ |
| `rules_seckey.hex` | private key (32 bytes, hex) | **never distributed**: keep it safe |
| `rules_pubkey.hex` | public key (32 bytes, hex) | give it to users |

`python ed25519.py pubkey` re-prints the public key derived from the seckey.

### 2. Sign the rules file

```bash
python ed25519.py sign regole.json
# or with a seckey at another path:
python ed25519.py sign regole.json --seckey /path/to/rules_seckey.hex
```

Writes `regole.json.sig`: the Ed25519 signature (64 bytes) in hex.

### 3. Publish

Serve over **https** three files:

- `regole.json` — the rules file;
- `regole.json.sig` — the signature (mandatory if users configure the
  public key);
- `regole.json.sha256` — checksum in `sha256sum` format
  (`<digest>  regole.json`), used as a fallback check when the user has
  not configured a public key.

To generate the checksum:

```bash
sha256sum regole.json > regole.json.sha256   # Linux / Git Bash
certutil -hashfile regole.json SHA256        # Windows (copy the digest)
```

### 4. Verify before publishing

```bash
python ed25519.py verify regole.json
# or with explicit paths:
python ed25519.py verify regole.json --pubkey rules_pubkey.hex --sig regole.json.sig
```

## For users (enable verification)

The publisher's public key must be given to NetSweeper in one of these
ways:

- a **`rules_pubkey.hex`** file in the same folder as `net_sweeper.py`
  (content: the 64 hex characters of the public key), or
- a **`"rules_pubkey"`** key in `config.json`.

From then on every online update requires `<url>.sig` to exist and be
valid; otherwise the import is refused. With no key configured, the
behavior stays as before (SHA-256 checksum if present, otherwise manual
confirmation).

## Sample files

The [`examples/`](../examples/) folder contains real artifacts generated
with a documented deterministic seed (`sha256("NetSweeper example rules
signing seed")`), useful for trying the flow:

| File | Content |
| ---- | ------- |
| `examples/rules_seckey.hex` | sample private key — **for tests only, do not use it to publish** |
| `examples/rules_pubkey.hex` | corresponding public key |
| `examples/example.sig` | Ed25519 signature of `regole_esempio.json` |
| `examples/example.sha256` | SHA-256 checksum of `regole_esempio.json` |

Quick test:

```bash
python ed25519.py verify regole_esempio.json \
    --pubkey examples/rules_pubkey.hex --sig examples/example.sig
# -> Valid signature
```

To try the in-app verification copy `examples/rules_pubkey.hex` to the
project root and serve `regole_esempio.json` together with
`examples/example.sig` renamed to `regole_esempio.json.sig`.

> **Warning**: the sample private key is public by definition.
> Anyone can produce valid signatures with it: always generate your own key
> pair with `python ed25519.py genkey` before publishing rules.

## Signing the compiled build

`INST/sign_build.py` signs and verifies the executable produced by
`INST/compile.py` with two independent mechanisms, both optional: the
build can be signed with one, the other, or both.

### Ed25519 build signature

Same technology as rules, with a dedicated key pair:

```bash
python INST/sign_build.py --genkey
```

produces in the project root `build_seckey.hex` (private, already in
`.gitignore`) and `build_pubkey.hex` (public, to distribute with the build).

```bash
python INST/sign_build.py                    # signs dist/NetSweeper.exe
python INST/sign_build.py --exe path/to.exe  # signs a specific file
```

creates `<exe>.sig` and `<exe>.sha256` next to the executable, and copies
`build_pubkey.hex` into `dist/` to ship with the release.

### Authenticode signing (Windows)

Two paths, both based on `signtool.exe` (Windows SDK — on this
machine at `C:\Firma\signtool.EXE`):

**a) `INST/sign.py`** — the interactive/manual tool (instructions:
`INST/sign.md`). Default certificate `X:\Certificati\tuxxle.pfx`,
password from `SIGN_PASSWORD` or entered via `getpass`:

```bash
python INST/sign.py                    # signs dist/NetSweeper.exe
python INST/sign.py --verify-only      # verify only
python INST/compile.py --sign          # build + sign in one step
python INST/compile.py --sign --sign-args "--thumbprint A1B2…"
```

**b) via environment** — integrated in `sign_build.py` (non-interactive,
suitable for CI):

| Variable | Content |
| -------- | ------- |
| `NS_SIGN_PFX` | path of the `.pfx` file |
| `NS_SIGN_PASSWORD` | `.pfx` password (optional) |
| `NS_SIGN_THUMBPRINT` | alternative to the `.pfx`: certificate in the cert store |
| `NS_SIGN_TIMESTAMP` | RFC 3161 server (default `http://timestamp.digicert.com`) |

If no variable is set the Authenticode step is skipped.
The order is always: **Authenticode first, Ed25519 sidecar after** — the
`.sig`/`.sha256` covers the final bytes of the already signed executable.

### Verification

```bash
python INST/sign_build.py --verify
```

verifies the Ed25519 signature (`.sig` + `build_pubkey.hex`) and, on
Windows with signtool available, the Authenticode signature (`signtool
verify /pa`; for self-signed certificates the check is presence-only).
Exit code `0` if every present signature is valid, `1` on an invalid
signature, `2` if the executable does not exist.

`INST/compile.py` automatically runs `sign_build.py` on a successful
build; use `python INST/compile.py --no-sign` to compile without signing.
