"""Démonstration pour la soutenance : python demo.py"""
import secrets
from dataclasses import replace

from ecblock import attacks, ecdsa
from ecblock.blockchain import Blockchain, InvalidChain, Wallet
from ecblock.weierstrass import SECP256K1 as C


def expect_rejection(label, action):
    try:
        action()
    except InvalidChain as e:
        print(f"  {label} -> REJETÉ ({e})")
    else:
        raise SystemExit(f"  {label} -> ACCEPTÉ : bug !")


def main():
    print("1. Blockchain à deux schémas")
    alice, bob = Wallet("ecdsa-secp256k1"), Wallet("ed25519")
    chain = Blockchain(difficulty=4)
    chain.add_block([], alice.address)                      # Alice mine : +50
    tx1 = alice.pay(bob.address, 20, nonce=0)
    chain.add_block([tx1], bob.address)                     # Bob reçoit 20 + 50
    chain.add_block([bob.pay(alice.address, 5, nonce=0)], alice.address)
    state = chain.validate()
    print(f"  chaîne valide, {len(chain.blocks)} blocs")
    print(f"  Alice (ECDSA) = {state[alice.address][0]}, Bob (Ed25519) = {state[bob.address][0]}")

    print("\n2. Falsification et rejeu")
    expect_rejection("rejeu de la même transaction", lambda: chain.add_block([tx1], bob.address))
    fake = replace(alice.pay(bob.address, 1, nonce=1), amount=60)
    expect_rejection("montant modifié après signature", lambda: chain.add_block([fake], bob.address))
    old = chain.blocks[2].transactions
    chain.blocks[2].transactions = [replace(tx1, amount=1)]
    expect_rejection("modification d'un ancien bloc", chain.validate)
    chain.blocks[2].transactions = old

    print("\n3. ECDSA : réutilisation du nonce")
    d, Q = ecdsa.keygen()
    k = secrets.randbelow(C.n - 1) + 1
    s1, s2 = ecdsa.sign(d, b"message 1", k=k), ecdsa.sign(d, b"message 2", k=k)
    found = attacks.recover_from_reuse(b"message 1", s1, b"message 2", s2, Q)
    print(f"  clé privée récupérée : {found == d}")

    print("\n4. ECDSA : nonce biaisé (k < 2^32, une seule signature)")
    sig = ecdsa.sign(d, b"message 3", k=secrets.randbelow(2**32 - 1) + 1)
    found = attacks.recover_from_small_nonce(b"message 3", sig, Q, 2**32)
    print(f"  clé privée récupérée : {found == d}")

    print("\n5. Malléabilité")
    sig = ecdsa.sign(d, b"tx")
    twin = attacks.malleate(sig)
    print(f"  (r, n-s) valide sans la règle low-s : {ecdsa.verify(Q, b'tx', twin)}")
    print(f"  (r, n-s) valide avec la règle low-s : {ecdsa.verify(Q, b'tx', twin, require_low_s=True)}")


if __name__ == "__main__":
    main()
