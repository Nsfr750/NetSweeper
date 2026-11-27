"""Compila NetSweeper in un eseguibile standalone con Nuitka.

Uso::

    pip install -r requirements-build.txt
    python compile.py            # eseguibile one-file
    python compile.py --no-onefile   # cartella standalone

Produce ``dist/net_sweeper.exe`` (Windows) o ``dist/net_sweeper.bin``.
Il flag ``--windows-console-mode=attach`` mantiene l'uso da GUI senza
console e permette comunque ``--cli`` da terminale.
"""

import os
import subprocess
import sys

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
        "--include-module=qrcode",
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


if __name__ == "__main__":
    sys.exit(build("--no-onefile" not in sys.argv))
