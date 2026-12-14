"""Compila NetSweeper in un eseguibile standalone con Nuitka.

Uso::

    pip install -r INST/requirements-build.txt
    python INST/compile.py            # eseguibile one-file + firma
    python INST/compile.py --no-onefile   # cartella standalone + firma
    python INST/compile.py --sign     # build + firma Authenticode (sign.py)
    python INST/compile.py --sign --sign-args "--thumbprint A1B2..."
    python INST/compile.py --no-sign  # compila senza firmare

Produce ``dist/NetSweeper.exe`` (Windows) o ``dist/NetSweeper.bin``.
Il flag ``--windows-console-mode=attach`` mantiene l'uso da GUI senza
console e permette comunque ``--cli`` da terminale.

A build riuscito, se non passato ``--no-sign``:

1. con ``--sign`` viene eseguito ``INST/sign.py`` (firma Authenticode col
   certificato — vedi INST/sign.md; su Linux il flag è ignorato);
2. ``INST/sign_build.py`` appone la firma Ed25519 sui byte FINALI
   (sidecar ``.sig`` + ``.sha256``); con ``--sign`` la sua fase
   Authenticode è saltata per non firmare due volte.
"""

import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from version import VERSION

COPYRIGHT = "Copyright 2024-2026 Tuxxle - All rights reserved."

ICON_PNG = os.path.join("assets", "icon.png")
ICON_ICO = os.path.join("assets", "icon.ico")
ICON_SIZES = (256, 128, 64, 48, 32, 16)


def ensure_ico() -> str | None:
    """Genera ``assets/icon.ico`` da ``icon.png`` con Wand (ImageMagick).

    Rigenera l'ICO se manca o è più vecchio del PNG. Restituisce il percorso
    dell'ICO o ``None`` se la conversione non è possibile.
    """
    if not os.path.exists(ICON_PNG):
        return None
    if (os.path.exists(ICON_ICO)
            and os.path.getmtime(ICON_ICO) >= os.path.getmtime(ICON_PNG)):
        return ICON_ICO
    try:
        from wand.image import Image
        with Image(filename=ICON_PNG) as base, Image() as ico:
            for size in ICON_SIZES:
                with base.clone() as frame:
                    frame.resize(size, size)
                    ico.sequence.append(frame)
            ico.format = "ico"
            ico.save(filename=ICON_ICO)
        return ICON_ICO
    except Exception as e:  # noqa: BLE001
        print(f"icona .ico non generata ({e}); continuo senza")
        return None


def build(onefile: bool = True) -> int:
    """Lancia la compilazione Nuitka e restituisce il codice di uscita."""
    cmd = [
        sys.executable, "-m", "nuitka",
        "--standalone",
        "--assume-yes-for-downloads",
        "--enable-plugin=pyside6",
        "--windows-console-mode=attach",
        "--output-dir=dist",
        "--output-filename=NetSweeper",
        f"--company-name=Tuxxle",
        f"--product-name=NetSweeper",
        f"--file-version={VERSION}",
        f"--product-version={VERSION}",
        "--file-description=NetSweeper - network and vulnerability scanner",
        f"--copyright={COPYRIGHT}",
        "--include-package=lang",
        "--include-package=qrcode",
        "--include-data-files=regole_esempio.json=regole_esempio.json",
        "--include-data-files=assets/icon.png=assets/icon.png",
        "net_sweeper.py",
    ]
    ico = ensure_ico()
    if ico:
        cmd.insert(-1, f"--windows-icon-from-ico={ico}")
    if onefile:
        cmd.insert(4, "--onefile")
    print(" ".join(cmd))
    return subprocess.call(cmd)


def _signer(script: str, extra: list) -> int:
    """Lancia uno script di firma in INST/ sul build appena prodotto."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), script)
    return subprocess.call([sys.executable, path, *extra])


def _sign_args() -> list:
    """Argomenti per ``sign.py`` passati con ``--sign-args "..."``."""
    import shlex
    for i, a in enumerate(sys.argv):
        if a == "--sign-args" and i + 1 < len(sys.argv):
            return shlex.split(sys.argv[i + 1])
        if a.startswith("--sign-args="):
            return shlex.split(a.split("=", 1)[1])
    return []


if __name__ == "__main__":
    want_authenticode = "--sign" in sys.argv
    rc = build("--no-onefile" not in sys.argv)
    if rc == 0 and "--no-sign" not in sys.argv:
        if want_authenticode:
            if os.name == "nt":
                # Authenticode PRIMA: il sidecar Ed25519 firma i byte finali
                _signer("sign.py", _sign_args())
            else:
                print("--sign ignorato: la firma Authenticode è solo per Windows")
        sign_rc = _signer("sign_build.py",
                          ["--no-authenticode"] if want_authenticode else [])
        if sign_rc:
            print(f"firma del build non riuscita o non configurata "
                  f"(exit {sign_rc}); il build resta valido")
    sys.exit(rc)
