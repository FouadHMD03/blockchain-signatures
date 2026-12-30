"""Courbes de Weierstrass y^2 = x^3 + ax + b sur F_p.

Un point est un tuple (x, y). Le point à l'infini (neutre) est None.
ATTENTION : code pédagogique, non protégé contre les canaux auxiliaires.
"""
from dataclasses import dataclass

from .field import inverse


@dataclass(frozen=True)
class Curve:
    p: int          # caractéristique du corps
    a: int
    b: int
    G: tuple        # point de base
    n: int          # ordre de G (premier)

    def is_on_curve(self, P) -> bool:
        if P is None:
            return True
        x, y = P
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def neg(self, P):
        return None if P is None else (P[0], -P[1] % self.p)

    def add(self, P, Q):
        """Loi de groupe (corde et tangente)."""
        if P is None:
            return Q
        if Q is None:
            return P
        p = self.p
        x1, y1 = P
        x2, y2 = Q
        if x1 == x2:
            if (y1 + y2) % p == 0:                    # Q = -P
                return None
            lam = (3 * x1 * x1 + self.a) * inverse(2 * y1, p) % p   # tangente
        else:
            lam = (y2 - y1) * inverse(x2 - x1, p) % p               # corde
        x3 = (lam * lam - x1 - x2) % p
        y3 = (lam * (x1 - x3) - y1) % p
        return (x3, y3)

    def mul(self, k: int, P):
        """Multiplication scalaire [k]P par double-and-add."""
        R = None
        while k:
            if k & 1:
                R = self.add(R, P)
            P = self.add(P, P)
            k >>= 1
        return R


SECP256K1 = Curve(
    p=2**256 - 2**32 - 977,
    a=0,
    b=7,
    G=(0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
       0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8),
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
)

# P-256 ne sert qu'aux tests : le RFC 6979 ne publie aucun vecteur pour secp256k1.
P256 = Curve(
    p=2**256 - 2**224 + 2**192 + 2**96 - 1,
    a=-3,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    G=(0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
       0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
)
