"""Verifica di firme Ed25519 in puro Python (RFC 8032).

Implementa solo la verifica (non la firma), sufficiente per controllare
l'autenticità dei file di regole scaricati da remoto senza dipendenze
esterne. Basata sull'implementazione di riferimento dell'RFC 8032.
"""

import hashlib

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
