"""Firma e verifica del build compilato di NetSweeper.

Due meccanismi complementari:

* **Authenticode** (Windows): firma del PE con ``signtool.exe`` usando un
  certificato configurato via ambiente — ``NS_SIGN_PFX`` + ``NS_SIGN_PASSWORD``
  oppure ``NS_SIGN_THUMBPRINT`` (certificato nel cert store utente).
  Timestamp RFC 3161 con ``NS_SIGN_TIMESTAMP`` (default DigiCert).
* **Firma Ed25519** con la chiave di build ``build_seckey.hex`` nella radice
  del progetto: produce ``<exe>.sig`` e ``<exe>.sha256`` accanto
  all'eseguibile e copia ``build_pubkey.hex`` in ``dist/`` per la
  distribuzione (lo stesso schema dei file di regole, vedi docs/SIGNING.md).

Uso::

    python INST/sign_build.py --genkey   # crea build_seckey.hex + build_pubkey.hex
    python INST/sign_build.py            # firma dist/NetSweeper.exe
    python INST/sign_build.py --verify   # verifica firma Ed25519 e Authenticode
"""

import argparse
import glob
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import ed25519  # noqa: E402

DIST = ROOT / "dist"
SECKEY = ROOT / "build_seckey.hex"
PUBKEY = ROOT / "build_pubkey.hex"
TIMESTAMP_URL = "http://timestamp.digicert.com"


def find_exe() -> Path | None:
    """Localizza l'eseguibile prodotto (one-file o cartella standalone)."""
    for p in (DIST / "NetSweeper.exe", DIST / "NetSweeper.bin",
              DIST / "net_sweeper.dist" / "NetSweeper.exe",
              DIST / "net_sweeper.dist" / "NetSweeper.bin"):
        if p.exists():
            return p
    return None


def find_signtool() -> str | None:
    """Percorso di ``signtool.exe`` (PATH o Windows SDK), None se assente."""
    if os.name != "nt":
        return None
    tool = shutil.which("signtool")
    if tool:
        return tool
    kits = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    found = glob.glob(os.path.join(kits, "Windows Kits", "10", "bin",
                                   "*", "x64", "signtool.exe"))
    return sorted(found)[-1] if found else None


def genkey() -> int:
    """Genera la coppia di chiavi Ed25519 per la firma del build."""
    for path in (SECKEY, PUBKEY):
        if path.exists():
            print(f"{path.name} esiste già: rimuoverlo per rigenerare")
            return 2
    seed = os.urandom(32)
    SECKEY.write_text(seed.hex() + "\n", encoding="ascii")
    PUBKEY.write_text(ed25519.publickey(seed).hex() + "\n", encoding="ascii")
    print("Chiavi di build generate:")
    print(f"  {SECKEY.name}  (privata — NON distribuire né committare)")
    print(f"  {PUBKEY.name}  (pubblica — da distribuire col build)")
    return 0


def sign_ed25519(exe: Path) -> bool | None:
    """Firma Ed25519 + checksum SHA-256 accanto all'eseguibile.

    Restituisce True/False, oppure None se ``build_seckey.hex`` non esiste.
    """
    if not SECKEY.exists():
        print("Nessuna build_seckey.hex: salto la firma Ed25519 "
              "(crearla con --genkey).")
        return None
    data = exe.read_bytes()
    seed = bytes.fromhex(SECKEY.read_text(encoding="ascii").strip())
    Path(str(exe) + ".sig").write_text(
        ed25519.sign(seed, data).hex() + "\n", encoding="ascii")
    Path(str(exe) + ".sha256").write_text(
        f"{hashlib.sha256(data).hexdigest()}  {exe.name}\n", encoding="ascii")
    if PUBKEY.exists():
        shutil.copy(PUBKEY, DIST / "build_pubkey.hex")
    print(f"Firma Ed25519: {exe.name}.sig + .sha256")
    return True


def sign_authenticode(exe: Path) -> bool | None:
    """Firma Authenticode con signtool se un certificato è configurato.

    Restituisce True/False, oppure None se nessun certificato è configurato
    (``NS_SIGN_PFX``/``NS_SIGN_THUMBPRINT`` assenti).
    """
    pfx = os.environ.get("NS_SIGN_PFX")
    thumb = os.environ.get("NS_SIGN_THUMBPRINT")
    if not (pfx or thumb):
        print("Nessun certificato configurato (NS_SIGN_PFX o "
              "NS_SIGN_THUMBPRINT): salto la firma Authenticode.")
        return None
    tool = find_signtool()
    if not tool:
        print("signtool.exe non trovato (serve il Windows SDK).")
        return False
    ts = os.environ.get("NS_SIGN_TIMESTAMP", TIMESTAMP_URL)
    cmd = [tool, "sign", "/fd", "sha256", "/td", "sha256", "/tr", ts]
    if pfx:
        cmd += ["/f", pfx]
        pwd = os.environ.get("NS_SIGN_PASSWORD")
        if pwd:
            cmd += ["/p", pwd]
    else:
        cmd += ["/sha1", thumb]
    cmd.append(str(exe))
    ok = subprocess.call(cmd) == 0
    print("Firma Authenticode:", "OK" if ok else "FALLITA")
    return ok


def verify_ed25519(exe: Path) -> bool | None:
    """Verifica il sidecar ``<exe>.sig`` con la chiave pubblica del build."""
    sig_path = Path(str(exe) + ".sig")
    pub_path = DIST / "build_pubkey.hex"
    if not pub_path.exists():
        pub_path = PUBKEY
    if not (sig_path.exists() and pub_path.exists()):
        print("Nessuna firma Ed25519 trovata (manca .sig o build_pubkey.hex).")
        return None
    sig = bytes.fromhex(sig_path.read_text(encoding="ascii").strip())
    pub = bytes.fromhex(pub_path.read_text(encoding="ascii").strip())
    ok = ed25519.verify(sig, exe.read_bytes(), pub)
    print("Firma Ed25519:", "valida" if ok else "NON valida")
    return ok


def _signtool_verify(tool: str, args: list, exe: Path) -> tuple[int, str]:
    """Esegue ``signtool verify`` catturando rc e output combinato."""
    p = subprocess.run([tool, "verify", *args, str(exe)],
                       capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr)


def verify_authenticode(exe: Path) -> bool | None:
    """Verifica Authenticode; None se il file non è firmato Authenticode."""
    tool = find_signtool()
    if not tool:
        return None
    rc, out = _signtool_verify(tool, ["/pa"], exe)
    if ("no signature found" in out.lower()
            or "cannot be verified" in out.lower()):
        print("Authenticode: non firmato")
        return None
    if rc == 0:
        print("Authenticode: firma valida")
        return True
    # /pa fallisce anche con certificati self-signed: controllo solo firma
    rc2, _ = _signtool_verify(tool, [], exe)
    if rc2 == 0:
        print("Authenticode: firmato ma non verificabile con /pa "
              "(certificato autofirmato o CA non attendibile)")
        return True
    print("Authenticode: firma NON valida")
    return False


def _resolve_exe(opts_exe: str | None) -> Path | None:
    """Percorso dell'eseguibile: esplicito (--exe) oppure auto-rileva in dist/."""
    if opts_exe:
        p = Path(opts_exe)
        return p if p.exists() else None
    return find_exe()


def sign(opts_exe: str | None = None, authenticode: bool = True) -> int:
    """Firma l'eseguibile con tutti i meccanismi disponibili."""
    exe = _resolve_exe(opts_exe)
    if exe is None:
        print("Nessun eseguibile trovato (eseguire prima INST/compile.py "
              "o indicare il file con --exe).")
        return 2
    print(f"Firma di {exe}")
    results = [sign_ed25519(exe),
               sign_authenticode(exe) if authenticode else None]
    done = [r for r in results if r is not None]
    if not done:
        print("Nessun meccanismo di firma disponibile.")
        return 1
    return 0 if all(done) else 1


def verify(opts_exe: str | None = None) -> int:
    """Verifica le firme presenti sull'eseguibile."""
    exe = _resolve_exe(opts_exe)
    if exe is None:
        print("Nessun eseguibile trovato (eseguire prima INST/compile.py "
              "o indicare il file con --exe).")
        return 2
    print(f"Verifica di {exe}")
    results = [verify_ed25519(exe), verify_authenticode(exe)]
    done = [r for r in results if r is not None]
    if not done:
        print("Nessuna firma da verificare.")
        return 1
    return 0 if all(done) else 1


def _main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="sign_build",
        description="Firma e verifica del build compilato di NetSweeper.")
    parser.add_argument("--genkey", action="store_true",
                        help="genera build_seckey.hex e build_pubkey.hex")
    parser.add_argument("--verify", action="store_true",
                        help="verifica le firme invece di firmare")
    parser.add_argument("--exe", metavar="FILE",
                        help="percorso dell'eseguibile (default: auto in dist/)")
    parser.add_argument("--no-authenticode", action="store_true",
                        help="firma solo il sidecar Ed25519 (Authenticode "
                             "gestita altrove, es. INST/sign.py)")
    opts = parser.parse_args(argv)
    if opts.genkey:
        return genkey()
    if opts.verify:
        return verify(opts.exe)
    return sign(opts.exe, authenticode=not opts.no_authenticode)


if __name__ == "__main__":
    sys.exit(_main())
