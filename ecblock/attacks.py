"""Attaques pédagogiques, à exécuter uniquement sur nos propres clés de test."""
from math import isqrt

from .ecdsa import hash_to_int
from .field import inverse
from .weierstrass import SECP256K1


def recover_from_reuse(msg1, sig1, msg2, sig2, public, curve=SECP256K1) -> int:
    """Même nonce k pour deux messages => clé privée.

    s1 = k^-1 (z1 + r d), s2 = k^-1 (z2 + r d)  =>  k = (z1 - z2) / (s1 - s2).
    Avec la forme low-s, s peut avoir été remplacé par -s : on teste les deux signes.
    """
    n = curve.n
    (r, s1), (r2, s2) = sig1, sig2
    if r != r2:
        raise ValueError("les nonces sont différents")
    z1, z2 = hash_to_int(msg1, curve), hash_to_int(msg2, curve)
    for t2 in (s2, n - s2):
        if (s1 - t2) % n == 0:
            continue
        k = (z1 - z2) * inverse(s1 - t2, n) % n
        d = (s1 * k - z1) * inverse(r, n) % n
        if curve.mul(d, curve.G) == public:
            return d
    raise ValueError("échec de la récupération")


def bsgs(target, base, bound: int, curve=SECP256K1) -> int:
    """Baby-Step Giant-Step : trouve k < bound tel que [k]base = target, en O(racine de bound)."""
    m = isqrt(bound) + 1
    table, P = {}, None
    for j in range(m):                      # pas de bébé : j.base
        table[P] = j
        P = curve.add(P, base)
    step = curve.neg(curve.mul(m, base))
    Q = target
    for i in range(m):                      # pas de géant : target - i.m.base
        if Q in table:
            return i * m + table[Q]
        Q = curve.add(Q, step)
    raise ValueError("aucune solution sous la borne")


def recover_from_small_nonce(msg, sig, public, bound, curve=SECP256K1) -> int:
    """Nonce biaisé (k < bound) : une seule signature suffit."""
    n = curve.n
    r, s = sig
    R = None
    # r est l'abscisse de [k]G : on reconstruit le point (le signe de y donne k ou -k)
    y2 = (r**3 + curve.a * r + curve.b) % curve.p
    y = pow(y2, (curve.p + 1) // 4, curve.p)
    z = hash_to_int(msg, curve)
    for R in ((r, y), (r, curve.p - y)):
        try:
            k = bsgs(R, curve.G, bound, curve)
        except ValueError:
            continue
        for kk in (k, n - k):
            d = (s * kk - z) * inverse(r, n) % n
            if curve.mul(d, curve.G) == public:
                return d
    raise ValueError("échec de la récupération")


def malleate(sig, curve=SECP256K1):
    """(r, s) -> (r, n - s) : seconde signature valide sans connaître la clé privée."""
    r, s = sig
    return r, curve.n - s
