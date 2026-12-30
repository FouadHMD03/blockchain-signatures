"""Ed25519 (RFC 8032) sur la courbe d'Edwards tordue -x^2 + y^2 = 1 + d x^2 y^2.

Points en coordonnées étendues (X, Y, Z, T) : x = X/Z, y = Y/Z, xy = T/Z.
ATTENTION : code pédagogique, non protégé contre les canaux auxiliaires.
"""
import hashlib
import secrets

from .field import inverse

p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493    # ordre du point de base
d = -121665 * inverse(121666, p) % p
SQRT_M1 = pow(2, (p - 1) // 4, p)                       # racine carrée de -1
IDENTITY = (0, 1, 1, 0)


def add(P, Q):
    """Addition unifiée et complète : la même formule sert au doublement."""
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = (Y1 - X1) * (Y2 - X2) % p
    B = (Y1 + X1) * (Y2 + X2) % p
    C = 2 * d * T1 * T2 % p
    D = 2 * Z1 * Z2 % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % p, G * H % p, F * G % p, E * H % p)


def mul(k: int, P):
    R = IDENTITY
    while k:
        if k & 1:
            R = add(R, P)
        P = add(P, P)
        k >>= 1
    return R


def equal(P, Q) -> bool:
    return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0


def recover_x(y: int, sign_bit: int) -> int:
    if y >= p:
        raise ValueError("ordonnée non canonique")
    x2 = (y * y - 1) * inverse(d * y * y + 1, p) % p
    x = pow(x2, (p + 3) // 8, p)                        # p = 5 mod 8
    if (x * x - x2) % p:
        x = x * SQRT_M1 % p
    if (x * x - x2) % p:
        raise ValueError("point hors courbe")
    if x == 0 and sign_bit:
        raise ValueError("encodage non canonique")
    return p - x if x & 1 != sign_bit else x


def encode_point(P) -> bytes:
    zi = inverse(P[2], p)
    x, y = P[0] * zi % p, P[1] * zi % p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def decode_point(data: bytes):
    if len(data) != 32:
        raise ValueError("un point fait 32 octets")
    v = int.from_bytes(data, "little")
    y = v & ((1 << 255) - 1)
    x = recover_x(y, v >> 255)
    return (x, y, 1, x * y % p)


_By = 4 * inverse(5, p) % p
_Bx = recover_x(_By, 0)
B = (_Bx, _By, 1, _Bx * _By % p)


def is_small_order(P) -> bool:
    """Vrai si P est dans le sous-groupe de petit ordre (cofacteur 8)."""
    return equal(mul(8, P), IDENTITY)


def _hash_int(data: bytes) -> int:
    return int.from_bytes(hashlib.sha512(data).digest(), "little")


def expand(seed: bytes):
    """Dérive le scalaire secret (avec « clamping ») et le préfixe du nonce."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(seed: bytes) -> bytes:
    return encode_point(mul(expand(seed)[0], B))


def keygen():
    seed = secrets.token_bytes(32)
    return seed, public_key(seed)


def sign(seed: bytes, msg: bytes) -> bytes:
    a, prefix = expand(seed)
    A = encode_point(mul(a, B))
    r = _hash_int(prefix + msg) % L                     # nonce déterministe
    R = encode_point(mul(r, B))
    k = _hash_int(R + A + msg) % L                      # défi
    S = (r + k * a) % L
    return R + S.to_bytes(32, "little")


def verify(public: bytes, msg: bytes, sig: bytes) -> bool:
    """Vérifie [S]B = R + [k]A (équation sans cofacteur)."""
    if len(sig) != 64:
        return False
    try:
        A, R = decode_point(public), decode_point(sig[:32])
    except ValueError:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= L:                                          # bloque la malléabilité
        return False
    k = _hash_int(sig[:32] + public + msg) % L
    return equal(mul(S, B), add(R, mul(k, A)))
