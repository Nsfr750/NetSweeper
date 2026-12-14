"""Firme Ed25519 in puro Python (RFC 8032).

Implementa verifica e firma senza dipendenze esterne, basandosi
sull'implementazione di riferimento dell'RFC 8032. La verifica serve
all'applicazione per controllare l'autenticità dei file di regole scaricati
da remoto; firma e generazione delle chiavi sono pensate per chi pubblica
regole (vedi ``docs/SIGNING.md``).

Uso da riga di comando::

    python ed25519.py genkey                     # rules_seckey.hex + rules_pubkey.hex
    python ed25519.py pubkey                     # stampa la chiave pubblica dal seckey
    python ed25519.py sign rules.json            # crea rules.json.sig
    python ed25519.py verify rules.json          # verifica rules.json.sig
"""

import argparse
import hashlib
import os
import sys

_Q = 2 ** 255 - 19                       # primo del campo
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _Q - 2, _Q) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)
_BY = 4 * pow(5, _Q - 2, _Q) % _Q
_BX = None
_B = None


def _xrecover(y: int) -> int:
    """Ricava x dalla coordinata y del punto sulla curva."""
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = x * _I % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BX = _xrecover(_BY)
_B = (_BX % _Q, _BY % _Q)


def _edwards_add(p, q):
    """Somma di due punti sulla curva di Edwards."""
    x1, y1 = p
    x2, y2 = q
    den = _D * x1 * x2 * y1 * y2 % _Q
    x3 = (x1 * y2 + x2 * y1) * pow(1 + den, _Q - 2, _Q) % _Q
    y3 = (y1 * y2 + x1 * x2) * pow(1 - den, _Q - 2, _Q) % _Q
    return x3, y3


def _scalarmult(p, e):
    """Moltiplicazione scalare di un punto (doppio-e-somma)."""
    if e == 0:
        return (0, 1)
    q = _scalarmult(p, e // 2)
    q = _edwards_add(q, q)
    if e & 1:
        q = _edwards_add(q, p)
    return q


def _int(s: bytes) -> int:
    return int.from_bytes(s, "little")


def _decodepoint(s: bytes):
    """Decodifica un punto compresso; solleva ValueError se non sulla curva."""
    if len(s) != 32:
        raise ValueError("punto non di 32 byte")
    y = _int(s) & ((1 << 255) - 1)
    x = _xrecover(y)
    if bool(x & 1) != bool(s[31] & 0x80):
        x = _Q - x
    p = (x, y)
    if not _isoncurve(p):
        raise ValueError("punto non sulla curva")
    return p


def _isoncurve(p) -> bool:
    """Verifica che il punto appartenga alla curva."""
    x, y = p
    return (-x * x + y * y - 1 - _D * x * x * y * y) % _Q == 0


def verify(signature: bytes, message: bytes, public_key: bytes) -> bool:
    """Verifica una firma Ed25519.

    ``signature``, ``message`` e ``public_key`` sono byte string (firma e
    chiave di 32+32 e 32 byte). Restituisce ``True`` se la firma è valida.
    """
    try:
        if len(signature) != 64 or len(public_key) != 32:
            return False
        r = _decodepoint(signature[:32])
        a = _decodepoint(public_key)
        s = _int(signature[32:])
        if s >= _L:
            return False
        h = _int(hashlib.sha512(signature[:32] + public_key + message).digest()) % _L
        return _scalarmult(_B, s) == _edwards_add(r, _scalarmult(a, h))
    except (ValueError, IndexError, TypeError):
        return False


def _encodeint(y: int) -> bytes:
    """Codifica un intero come 32 byte little-endian."""
    return y.to_bytes(32, "little")


def _encodepoint(p) -> bytes:
    """Codifica compressa di un punto: y con il segno di x nel bit alto."""
    x, y = p
    return _encodeint(y | ((x & 1) << 255))


def _secret_expand(seed: bytes) -> tuple[int, bytes]:
    """Espande il seed di 32 byte in (scalare a, prefisso) secondo RFC 8032."""
    if len(seed) != 32:
        raise ValueError("seed non di 32 byte")
    h = hashlib.sha512(seed).digest()
    a = _int(h[:32])
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def publickey(seed: bytes) -> bytes:
    """Derivazione della chiave pubblica (32 byte) dal seed privato (32 byte)."""
    a, _ = _secret_expand(seed)
    return _encodepoint(_scalarmult(_B, a))


def sign(seed: bytes, message: bytes) -> bytes:
    """Firma ``message`` col seed privato di 32 byte; firma di 64 byte."""
    a, prefix = _secret_expand(seed)
    pub = _encodepoint(_scalarmult(_B, a))
    r = _int(hashlib.sha512(prefix + message).digest()) % _L
    r_enc = _encodepoint(_scalarmult(_B, r))
    h = _int(hashlib.sha512(r_enc + pub + message).digest()) % _L
    return r_enc + _encodeint((r + h * a) % _L)


def _read_hex(path: str) -> bytes:
    """Legge un file di testo contenente un valore esadecimale."""
    with open(path, encoding="ascii") as fh:
        return bytes.fromhex(fh.read().strip())


def _main(argv: list[str] | None = None) -> int:
    """CLI per la gestione delle chiavi e la firma dei file di regole."""
    parser = argparse.ArgumentParser(
        prog="ed25519",
        description="Utilità Ed25519 per chi pubblica file di regole NetSweeper.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("genkey", help="genera una coppia di chiavi e salva "
                                  "rules_seckey.hex e rules_pubkey.hex")
    p_pub = sub.add_parser("pubkey", help="stampa la chiave pubblica derivata dal seckey")
    p_pub.add_argument("--seckey", default="rules_seckey.hex",
                       help="file hex con la chiave privata (32 byte)")
    p_sign = sub.add_parser("sign", help="firma un file (scrive <file>.sig in hex)")
    p_sign.add_argument("file", help="file da firmare")
    p_sign.add_argument("--seckey", default="rules_seckey.hex",
                        help="file hex con la chiave privata (32 byte)")
    p_ver = sub.add_parser("verify", help="verifica <file>.sig con la chiave pubblica")
    p_ver.add_argument("file", help="file da verificare")
    p_ver.add_argument("--pubkey", default="rules_pubkey.hex",
                       help="file hex con la chiave pubblica (32 byte)")
    p_ver.add_argument("--sig", default=None,
                       help="file hex con la firma (default: <file>.sig)")
    opts = parser.parse_args(argv)

    if opts.cmd == "genkey":
        for path in ("rules_seckey.hex", "rules_pubkey.hex"):
            if os.path.exists(path):
                parser.error(f"{path} esiste già: rimuoverlo per rigenerare")
        seed = os.urandom(32)
        with open("rules_seckey.hex", "w", encoding="ascii") as fh:
            fh.write(seed.hex() + "\n")
        with open("rules_pubkey.hex", "w", encoding="ascii") as fh:
            fh.write(publickey(seed).hex() + "\n")
        print("Chiavi generate: rules_seckey.hex (privata, da NON distribuire),")
        print("rules_pubkey.hex (pubblica, da distribuire agli utenti).")
        return 0
    if opts.cmd == "pubkey":
        print(publickey(_read_hex(opts.seckey)).hex())
        return 0
    if opts.cmd == "sign":
        with open(opts.file, "rb") as fh:
            data = fh.read()
        sig = sign(_read_hex(opts.seckey), data)
        out = opts.file + ".sig"
        with open(out, "w", encoding="ascii") as fh:
            fh.write(sig.hex() + "\n")
        print(f"Firma scritta in {out}")
        return 0
    with open(opts.file, "rb") as fh:
        data = fh.read()
    ok = verify(_read_hex(opts.sig or opts.file + ".sig"), data,
                _read_hex(opts.pubkey))
    print("Firma valida" if ok else "Firma NON valida")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(_main())
