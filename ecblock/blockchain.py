"""Blockchain minimale : modèle à comptes, arbre de Merkle, preuve de travail."""
import hashlib
import json
import time
from dataclasses import asdict, dataclass, field, replace

from .schemes import SCHEMES

CHAIN_ID = "armo-m1ssi"     # évite le rejeu d'une transaction sur une autre chaîne
REWARD = 50


class InvalidChain(Exception):
    pass


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def canonical(obj) -> bytes:
    """Sérialisation unique : mêmes données => mêmes octets => même hachage."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


@dataclass(frozen=True)
class Transaction:
    scheme: str
    sender: str             # clé publique (hexadécimal)
    recipient: str          # clé publique (hexadécimal)
    amount: int
    nonce: int              # compteur du compte : protège contre le rejeu
    timestamp: int
    signature: str = ""

    def payload(self) -> bytes:
        """Octets signés : tout sauf la signature."""
        data = asdict(self)
        del data["signature"]
        data["chain_id"] = CHAIN_ID
        return canonical(data)

    def txid(self) -> str:
        return sha256(canonical(asdict(self))).hex()

    def verify_signature(self) -> bool:
        scheme = SCHEMES.get(self.scheme)
        if scheme is None:
            return False
        try:
            pub, sig = bytes.fromhex(self.sender), bytes.fromhex(self.signature)
        except ValueError:
            return False
        return scheme.verify(pub, self.payload(), sig)


class Wallet:
    def __init__(self, scheme: str):
        self.scheme = SCHEMES[scheme]
        self.private, public = self.scheme.keygen()
        self.address = public.hex()

    def pay(self, recipient: str, amount: int, nonce: int) -> Transaction:
        tx = Transaction(self.scheme.name, self.address, recipient, amount, nonce, int(time.time()))
        return replace(tx, signature=self.scheme.sign(self.private, tx.payload()).hex())


def merkle_root(txids) -> str:
    """Préfixes 0x00 (feuille) / 0x01 (nœud) ; un nœud impair est remonté tel quel
    (on évite la duplication de Bitcoin, cf. CVE-2012-2459)."""
    level = [sha256(b"\x00" + bytes.fromhex(t)) for t in txids]
    if not level:
        return sha256(b"").hex()
    while len(level) > 1:
        nxt = [sha256(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()


@dataclass
class Block:
    index: int
    prev_hash: str
    miner: str
    difficulty: int                     # nombre de zéros hexadécimaux exigés
    transactions: list = field(default_factory=list)
    timestamp: int = 0
    root: str = ""
    pow_nonce: int = 0

    def hash(self) -> str:
        header = [self.index, self.prev_hash, self.miner, self.difficulty,
                  self.timestamp, self.root, self.pow_nonce]
        return sha256(canonical(header)).hex()

    def mine(self):
        self.root = merkle_root([t.txid() for t in self.transactions])
        while not self.hash().startswith("0" * self.difficulty):
            self.pow_nonce += 1


class Blockchain:
    def __init__(self, difficulty: int = 4):
        self.difficulty = difficulty
        genesis = Block(0, "0" * 64, "", difficulty)
        genesis.mine()
        self.blocks = [genesis]

    def apply_block(self, block: Block, state: dict):
        """Valide un bloc et met à jour state = {adresse: (solde, prochain_nonce)}."""
        for tx in block.transactions:
            if not tx.verify_signature():
                raise InvalidChain("signature invalide")
            balance, nonce = state.get(tx.sender, (0, 0))
            if tx.nonce != nonce:
                raise InvalidChain("nonce de compte incorrect (rejeu ?)")
            if type(tx.amount) is not int or tx.amount <= 0 or tx.amount > balance:
                raise InvalidChain("montant invalide ou solde insuffisant")
            state[tx.sender] = (balance - tx.amount, nonce + 1)
            bal_r, nonce_r = state.get(tx.recipient, (0, 0))
            state[tx.recipient] = (bal_r + tx.amount, nonce_r)
        balance, nonce = state.get(block.miner, (0, 0))
        state[block.miner] = (balance + REWARD, nonce)

    def validate(self) -> dict:
        """Rejoue toute la chaîne depuis le bloc genèse et retourne l'état final."""
        state, prev = {}, "0" * 64
        for i, block in enumerate(self.blocks):
            if block.index != i or block.prev_hash != prev:
                raise InvalidChain("chaînage rompu")
            if block.difficulty != self.difficulty or not block.hash().startswith("0" * self.difficulty):
                raise InvalidChain("preuve de travail invalide")
            if block.root != merkle_root([t.txid() for t in block.transactions]):
                raise InvalidChain("racine de Merkle incorrecte")
            if i:
                self.apply_block(block, state)
            prev = block.hash()
        return state

    def add_block(self, transactions, miner: str) -> Block:
        state = self.validate()
        block = Block(len(self.blocks), self.blocks[-1].hash(), miner, self.difficulty,
                      list(transactions), int(time.time()))
        self.apply_block(block, dict(state))        # refuse avant de miner
        block.mine()
        self.blocks.append(block)
        return block
