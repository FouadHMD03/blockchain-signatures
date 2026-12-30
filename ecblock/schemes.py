"""Interface commune : le champ « scheme » d'une transaction choisit l'algorithme."""
from . import ecdsa, eddsa


class Ecdsa:
    name = "ecdsa-secp256k1"

    def keygen(self):
        d, Q = ecdsa.keygen()
        return d.to_bytes(32, "big"), ecdsa.encode_public(Q)

    def sign(self, private: bytes, msg: bytes) -> bytes:
        r, s = ecdsa.sign(int.from_bytes(private, "big"), msg)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def verify(self, public: bytes, msg: bytes, sig: bytes) -> bool:
        if len(sig) != 64:
            return False
        try:
            Q = ecdsa.decode_public(public)
        except ValueError:
            return False
        rs = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
        return ecdsa.verify(Q, msg, rs, require_low_s=True)


class Ed25519:
    name = "ed25519"

    def keygen(self):
        return eddsa.keygen()

    def sign(self, private: bytes, msg: bytes) -> bytes:
        return eddsa.sign(private, msg)

    def verify(self, public: bytes, msg: bytes, sig: bytes) -> bool:
        try:
            if eddsa.is_small_order(eddsa.decode_point(public)):
                return False
        except ValueError:
            return False
        return eddsa.verify(public, msg, sig)


SCHEMES = {s.name: s for s in (Ecdsa(), Ed25519())}
