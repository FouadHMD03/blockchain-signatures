"""Évaluation expérimentale (étape e) : python benchmark.py"""
import os
import platform
import statistics
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from ecblock.schemes import SCHEMES
from ecblock.blockchain import Blockchain, Wallet, Block


def median_ms(fn, runs):
    times = []
    for _ in range(runs):
        t = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t) * 1000)
    return statistics.median(times)


def main():
    msg = os.urandom(200)
    print(f"Python {platform.python_version()}, {platform.machine()} - médianes en ms\n")
    print(f"{'implémentation':30}{'clés':>9}{'signer':>9}{'vérifier':>10}{'pub (o)':>9}{'sig (o)':>9}")
    for name, s in SCHEMES.items():
        priv, pub = s.keygen()
        sig = s.sign(priv, msg)
        print(f"{name + ' (maison)':30}{median_ms(s.keygen, 100):9.3f}"
              f"{median_ms(lambda: s.sign(priv, msg), 100):9.3f}"
              f"{median_ms(lambda: s.verify(pub, msg, sig), 100):10.3f}{len(pub):9}{len(sig):9}")

    ecdsa_alg = ec.ECDSA(hashes.SHA256())
    k = ec.generate_private_key(ec.SECP256K1())
    sg = k.sign(msg, ecdsa_alg)
    e = ed25519.Ed25519PrivateKey.generate()
    se = e.sign(msg)
    for label, gen, sign, verify in (
        ("ecdsa-secp256k1 (biblio)", lambda: ec.generate_private_key(ec.SECP256K1()).public_key(),
         lambda: k.sign(msg, ecdsa_alg), lambda: k.public_key().verify(sg, msg, ecdsa_alg)),
        ("ed25519 (biblio)", lambda: ed25519.Ed25519PrivateKey.generate().public_key(),
         lambda: e.sign(msg), lambda: e.public_key().verify(se, msg)),
    ):
        print(f"{label:30}{median_ms(gen, 500):9.3f}{median_ms(sign, 500):9.3f}{median_ms(verify, 500):10.3f}")

    print("\nValidation d'un bloc de 100 transactions (signatures + état)")
    for name in SCHEMES:
        a, b = Wallet(name), Wallet(name)
        txs = [a.pay(b.address, 1, i) for i in range(100)]
        chain = Blockchain(difficulty=1)
        block = Block(1, chain.blocks[0].hash(), a.address, 1, txs)
        ms = median_ms(lambda: chain.apply_block(block, {a.address: (1000, 0)}), 5)
        print(f"  {name:18} {ms:8.1f} ms  soit {100 / ms * 1000:6.0f} tx/s")


if __name__ == "__main__":
    main()
