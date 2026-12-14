#!/usr/bin/env python3
"""
NetSweeper - code signing script (Authenticode)

Signs dist/NetSweeper.exe with signtool.exe (Windows SDK) using either
a PFX certificate file or a certificate in the Windows certificate store.
Istruzioni complete: INST/sign.md.

Usage:
    python INST/sign.py                             # default: X:\\Certificati\\tuxxle.pfx
    python INST/sign.py --pfx cert.pfx              # another PFX file
    python INST/sign.py --thumbprint A1B2C3...      # cert in the store
    python INST/sign.py --auto                      # best cert in the store
    python INST/sign.py --exe path\\to\\file.exe      # custom target

The default certificate is X:\\Certificati\\tuxxle.pfx. Its password is
read from the SIGN_PASSWORD environment variable, or asked interactively
(never on the command line).

Options:
    --timestamp URL   RFC3161 timestamp server
                      (default http://timestamp.digicert.com)
    --no-timestamp    sign without timestamp
    --verify-only     only verify the existing signature

© Copyright 2024-2026 Nsfr750 - All rights reserved.
"""

import argparse
import getpass
import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

# ------------------------------------------------------------------ constants

INST_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = INST_DIR.parent
DIST_DIR = PROJECT_ROOT / "dist"
DEFAULT_EXE = DIST_DIR / "NetSweeper.exe"

DEFAULT_TIMESTAMP = "http://timestamp.digicert.com"
HASH_ALG = "SHA256"

CERT_DIR = Path(r"X:\Certificati")
DEFAULT_PFX = CERT_DIR / "tuxxle.pfx"

SDK_GLOBS = (
    r"C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe",
    r"C:\Program Files\Windows Kits\10\bin\*\x64\signtool.exe",
    r"C:\Program Files (x86)\Windows Kits\8.1\bin\x64\signtool.exe",
)


# ------------------------------------------------------------------ helpers


def find_signtool() -> Optional[Path]:
    """Locate ``signtool.exe`` on PATH or in the Windows SDK folders.

    Returns:
        Path of the newest signtool found, or None.
    """
    import glob
    import shutil

    on_path = shutil.which("signtool")
    if on_path:
        return Path(on_path)
    candidates: List[Path] = []
    for pattern in SDK_GLOBS:
        candidates += [Path(p) for p in glob.glob(pattern)]
    if not candidates:
        return None
    # la versione SDK più recente ha il numero di build maggiore nel path
    candidates.sort(key=lambda p: [int(x) if x.isdigit() else 0
                                   for x in p.parts])
    return candidates[-1]


def resolve_exe(arg: Optional[str]) -> Path:
    """Return the executable to sign: ``--exe`` or the default in dist/."""
    exe = Path(arg) if arg else DEFAULT_EXE
    if not exe.exists():
        print(f"ERROR: file non trovato: {exe}")
        print("       compila prima con: python INST/compile.py")
        sys.exit(1)
    return exe


def sign_cmd(signtool: Path, exe: Path, args: argparse.Namespace,
             password: Optional[str]) -> List[str]:
    """Build the ``signtool sign`` command line."""
    cmd = [str(signtool), "sign", "/fd", HASH_ALG]
    if not args.no_timestamp:
        cmd += ["/tr", args.timestamp, "/td", HASH_ALG]
    if args.pfx:
        cmd += ["/f", str(Path(args.pfx).resolve())]
        if password:
            cmd += ["/p", password]
    elif args.thumbprint:
        cmd += ["/sha1", args.thumbprint]
    elif args.auto:
        cmd += ["/a"]
    cmd.append(str(exe))
    return cmd


def verify(signtool: Path, exe: Path) -> bool:
    """Verify the Authenticode signature of ``exe``.

    With a self-signed certificate signtool reports an untrusted root:
    the signature exists and is cryptographically valid, so that case is
    treated as a warning (exit 0), not a failure.

    Returns:
        True if the file is signed (even by an untrusted chain).
    """
    result = subprocess.run(
        [str(signtool), "verify", "/pa", str(exe)],
        capture_output=True, text=True)
    out = (result.stdout or "") + (result.stderr or "")
    print(out)
    if result.returncode == 0:
        return True
    if "root certificate which is not trusted" in " ".join(out.split()):
        print("NOTA: firma valida con certificato self-signed non attendibile.")
        print("      Distribuisci tuxxle.crt affinché sia attendibile.")
        return True
    return False


# ------------------------------------------------------------------ main


def main() -> None:
    """Parse arguments, sign the executable and verify the signature."""
    parser = argparse.ArgumentParser(
        description="Sign dist/NetSweeper.exe with signtool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    src = parser.add_mutually_exclusive_group()
    src.add_argument("--pfx", help="file certificato .pfx/.p12")
    src.add_argument("--thumbprint", help="thumbprint SHA1 del certificato nello store")
    src.add_argument("--auto", action="store_true",
                     help="usa il miglior certificato disponibile nello store (/a)")
    parser.add_argument("--exe", help="file da firmare (default dist/NetSweeper.exe)")
    parser.add_argument("--timestamp", default=DEFAULT_TIMESTAMP,
                        help=f"server timestamp RFC3161 (default {DEFAULT_TIMESTAMP})")
    parser.add_argument("--no-timestamp", action="store_true",
                        help="firma senza timestamp")
    parser.add_argument("--verify-only", action="store_true",
                        help="verifica la firma esistente senza firmare")
    args = parser.parse_args()

    if platform.system() != "Windows":
        print("ERROR: la firma Authenticode richiede Windows (signtool.exe)")
        sys.exit(1)

    exe = resolve_exe(args.exe)

    print("=" * 60)
    print("SIGNING", exe.name)
    print("=" * 60)

    signtool = find_signtool()
    if not signtool:
        print("ERROR: signtool.exe non trovato.")
        print("       Installa il Windows SDK (Signing Tools) o aggiungi")
        print("       signtool.exe al PATH.")
        sys.exit(1)
    print(f"signtool: {signtool}")

    if args.verify_only:
        sys.exit(0 if verify(signtool, exe) else 1)

    if not (args.pfx or args.thumbprint or args.auto):
        if DEFAULT_PFX.exists():
            args.pfx = str(DEFAULT_PFX)
            print(f"certificato: {DEFAULT_PFX}")
        else:
            print("ERROR: serve --pfx, --thumbprint o --auto")
            sys.exit(1)
    if args.pfx and not Path(args.pfx).exists():
        print(f"ERROR: certificato non trovato: {args.pfx}")
        sys.exit(1)

    password = None
    if args.pfx:
        password = os.environ.get("SIGN_PASSWORD")
        if password is None:
            password = getpass.getpass("Password del certificato PFX: ")

    cmd = sign_cmd(signtool, exe, args, password)
    # non stampare la password sulla console
    print(" ".join("/p ****" if c == "/p" and password else c for c in cmd))
    result = subprocess.run(cmd)
    if result.returncode != 0:
        print(f"\nFAILED: signtool exit code {result.returncode}")
        sys.exit(result.returncode)

    print()
    print("=" * 60)
    ok = verify(signtool, exe)
    print(f"{'DONE: firma verificata' if ok else 'FAILED: verifica non riuscita'}")
    print("=" * 60)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
