"""Comparaison croisée avec la bibliothèque de référence « cryptography »."""
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils

from ecblock import ecdsa, eddsa


def test_ed25519_identique_a_la_bibliotheque():
    for i in range(10):
        seed, msg = os.urandom(32), os.urandom(i * 7)
        ref = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        raw = ref.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        assert raw == eddsa.public_key(seed)
        assert ref.sign(msg) == eddsa.sign(seed, msg)


def test_ecdsa_interoperable():
    for _ in range(5):
        msg = os.urandom(40)
        d, Q = ecdsa.keygen()
        ref = ec.derive_private_key(d, ec.SECP256K1())
        nums = ref.public_key().public_numbers()
        assert (nums.x, nums.y) == Q
        # notre signature vérifiée par la bibliothèque
        der = utils.encode_dss_signature(*ecdsa.sign(d, msg))
        ref.public_key().verify(der, msg, ec.ECDSA(hashes.SHA256()))
        # la signature de la bibliothèque vérifiée par nous
        rs = utils.decode_dss_signature(ref.sign(msg, ec.ECDSA(hashes.SHA256())))
        assert ecdsa.verify(Q, msg, rs)
