import secrets
from dataclasses import replace

import pytest

from ecblock import attacks, ecdsa, eddsa
from ecblock.blockchain import Blockchain, InvalidChain, Wallet, merkle_root
from ecblock.weierstrass import SECP256K1 as C

SCHEMES = ["ecdsa-secp256k1", "ed25519"]


def funded(scheme):
    w, chain = Wallet(scheme), Blockchain(difficulty=2)
    chain.add_block([], w.address)
    return w, chain


@pytest.mark.parametrize("scheme", SCHEMES)
def test_paiement_rejeu_et_solde(scheme):
    a, chain = funded(scheme)
    b = Wallet(scheme)
    tx = a.pay(b.address, 10, 0)
    chain.add_block([tx], a.address)
    assert chain.validate()[b.address] == (10, 0)
    for bad in (tx,                                   # rejeu
                a.pay(b.address, 10_000, 1),          # solde insuffisant
                a.pay(b.address, -5, 1),              # montant négatif
                replace(a.pay(b.address, 1, 1), recipient=a.address),
                replace(a.pay(b.address, 1, 1), scheme="inconnu")):
        with pytest.raises(InvalidChain):
            chain.add_block([bad], a.address)


def test_alteration_detectee():
    a, chain = funded("ed25519")
    chain.add_block([a.pay(Wallet("ed25519").address, 10, 0)], a.address)
    chain.blocks[2].transactions = []
    with pytest.raises(InvalidChain):
        chain.validate()


def test_merkle_depend_de_l_ordre_et_des_doublons():
    a, b, c = ("11" * 32, "22" * 32, "33" * 32)
    assert merkle_root([a, b]) != merkle_root([b, a])
    assert merkle_root([a, b, c]) != merkle_root([a, b, c, c])


def test_attaques():
    d, Q = ecdsa.keygen()
    k = secrets.randbelow(C.n - 1) + 1
    s1, s2 = ecdsa.sign(d, b"m1", k=k), ecdsa.sign(d, b"m2", k=k)
    assert attacks.recover_from_reuse(b"m1", s1, b"m2", s2, Q) == d
    s3 = ecdsa.sign(d, b"m3", k=54321)
    assert attacks.recover_from_small_nonce(b"m3", s3, Q, 2**16) == d
    twin = attacks.malleate(s1)
    assert ecdsa.verify(Q, b"m1", twin)
    assert not ecdsa.verify(Q, b"m1", twin, require_low_s=True)


def test_ed25519_rejette_s_plus_L():
    seed, pub = eddsa.keygen()
    sig = eddsa.sign(seed, b"m")
    s = int.from_bytes(sig[32:], "little") + eddsa.L
    assert not eddsa.verify(pub, b"m", sig[:32] + s.to_bytes(32, "little"))
