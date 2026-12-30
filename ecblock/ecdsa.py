"""ECDSA avec SHA-256 et nonce déterministe (RFC 6979)."""
import hashlib
import hmac
import secrets

from .field import inverse
from .weierstrass import SECP256K1


def hash_to_int(msg: bytes, curve) -> int:
    h = hashlib.sha256(msg).digest()
    z = int.from_bytes(h, "big")
    excess = len(h) * 8 - curve.n.bit_length()
    return z >> excess if excess > 0 else z


def rfc6979_nonce(d: int, msg: bytes, curve) -> int:
    """k dérivé de la clé privée et du message : aucun aléa requis à la signature."""
    size = (curve.n.bit_length() + 7) // 8
    x = d.to_bytes(size, "big")
    h = (hash_to_int(msg, curve) % curve.n).to_bytes(size, "big")
    mac = lambda key, data: hmac.new(key, data, hashlib.sha256).digest()
    V, K = b"\x01" * 32, b"\x00" * 32
    for sep in (b"\x00", b"\x01"):
        K = mac(K, V + sep + x + h)
        V = mac(K, V)
    while True:
        T = b""
        while len(T) < size:
            V = mac(K, V)
            T += V
        k = int.from_bytes(T[:size], "big") >> (size * 8 - curve.n.bit_length())
        if 1 <= k < curve.n:
            return k
        K = mac(K, V + b"\x00")
        V = mac(K, V)


def keygen(curve=SECP256K1):
    d = secrets.randbelow(curve.n - 1) + 1
    return d, curve.mul(d, curve.G)


def sign(d: int, msg: bytes, curve=SECP256K1, k: int = None, low_s: bool = True):
    """Retourne (r, s). Le paramètre k n'existe QUE pour démontrer les attaques."""
    n = curve.n
    if k is None:
        k = rfc6979_nonce(d, msg, curve)
    r = curve.mul(k, curve.G)[0] % n
    s = inverse(k, n) * (hash_to_int(msg, curve) + r * d) % n
    if r == 0 or s == 0:
        raise ValueError("nonce inutilisable")
    if low_s and s > n // 2:
        s = n - s
    return r, s


def verify(Q, msg: bytes, sig, curve=SECP256K1, require_low_s: bool = False) -> bool:
    n = curve.n
    r, s = sig
    if Q is None or not curve.is_on_curve(Q):
        return False
    if not (1 <= r < n and 1 <= s < n):
        return False
    if require_low_s and s > n // 2:
        return False
    w = inverse(s, n)
    u1 = hash_to_int(msg, curve) * w % n
    u2 = r * w % n
    X = curve.add(curve.mul(u1, curve.G), curve.mul(u2, Q))
    return X is not None and X[0] % n == r


def encode_public(Q) -> bytes:
    """Format compressé SEC1 : 33 octets."""
    return bytes([2 + (Q[1] & 1)]) + Q[0].to_bytes(32, "big")


def decode_public(data: bytes, curve=SECP256K1):
    if len(data) != 33 or data[0] not in (2, 3):
        raise ValueError("clé publique invalide")
    x = int.from_bytes(data[1:], "big")
    if x >= curve.p:
        raise ValueError("abscisse hors du corps")
    y2 = (x**3 + curve.a * x + curve.b) % curve.p
    y = pow(y2, (curve.p + 1) // 4, curve.p)          # valable car p = 3 mod 4
    if y * y % curve.p != y2:
        raise ValueError("point hors courbe")
    if y & 1 != data[0] & 1:
        y = curve.p - y
    return (x, y)
