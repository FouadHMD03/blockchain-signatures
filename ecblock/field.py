"""Arithmétique modulaire dans le corps fini F_p (p premier)."""


def inverse(a: int, m: int) -> int:
    """Inverse de a modulo m, par l'algorithme d'Euclide étendu."""
    a %= m
    if a == 0:
        raise ZeroDivisionError("0 n'a pas d'inverse")
    r0, r1, t0, t1 = m, a, 0, 1
    while r1:
        q = r0 // r1
        r0, r1 = r1, r0 - q * r1          # reste d'Euclide
        t0, t1 = t1, t0 - q * t1          # coefficient de Bézout de a
    if r0 != 1:
        raise ZeroDivisionError("a et m ne sont pas premiers entre eux")
    return t0 % m
