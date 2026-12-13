"""Decode Bitcoin wire transactions and inspect standard wallet spends."""

from dataclasses import dataclass

from wallet import DerivedScript, LEGACY, NATIVE, NESTED, P2PK, TAPROOT, hash160, hash256


class Reader:
    def __init__(self, data):
        self.data = data
        self.offset = 0

    def take(self, count):
        if count > len(self.data) - self.offset:
            raise ValueError("The node returned truncated Bitcoin data.")
        start = self.offset
        self.offset += count
        return self.data[start:self.offset]

    def number(self, size):
        return int.from_bytes(self.take(size), "little")

    def compact(self):
        lead = self.number(1)
        if lead < 253:
            return lead
        return self.number({253: 2, 254: 4, 255: 8}[lead])

    def varbytes(self):
        return self.take(self.compact())


@dataclass
class TxInput:
    prev_txid: bytes
    prev_index: int
    script: bytes
    witness: tuple = ()


@dataclass
class Transaction:
    txid: bytes
    inputs: list
    outputs: list


def decode_transaction(reader):
    version = reader.take(4)
    body_start = reader.offset
    num_inputs = reader.compact()
    has_witness = num_inputs == 0
    if has_witness:
        if reader.number(1) != 1:
            raise ValueError("The node returned an unsupported transaction format.")
        body_start = reader.offset
        num_inputs = reader.compact()
    inputs = []
    for _ in range(num_inputs):
        inputs.append(TxInput(reader.take(32), reader.number(4), reader.varbytes()))
        reader.take(4)  # sequence
    outputs = []
    for _ in range(reader.compact()):
        reader.take(8)  # value
        outputs.append(reader.varbytes())
    body_end = reader.offset
    if has_witness:
        for entry in inputs:
            entry.witness = tuple(reader.varbytes() for _ in range(reader.compact()))
    locktime = reader.take(4)
    txid = hash256(version + reader.data[body_start:body_end] + locktime)
    return Transaction(txid, inputs, outputs)


def script_pushes(script):
    reader = Reader(script)
    while reader.offset < len(script):
        opcode = reader.number(1)
        if 1 <= opcode <= 75:
            yield reader.take(opcode)
        elif 76 <= opcode <= 78:
            yield reader.take(reader.number(1 << (opcode - 76)))


def revealed_address_key(funding, spending):
    """Match the revealed key to a listed address when no extended key is available."""
    if funding.profile == LEGACY and not spending.witness:
        try:
            items = tuple(script_pushes(spending.script))
        except ValueError:
            return None
    elif funding.profile in (NATIVE, NESTED):
        items = spending.witness
    else:
        return None
    if len(items) != 2 or not items[1]:
        return None
    key = items[1]
    compressed = len(key) == 33 and key[0] in (2, 3)
    if not compressed and not (funding.profile == LEGACY and len(key) == 65 and key[0] == 4):
        return None
    key_hash = hash160(key)
    if funding.profile == LEGACY:
        return key if key_hash == funding.script[3:23] else None
    redeem = b"\x00\x14" + key_hash
    if funding.profile == NATIVE:
        return key if not spending.script and redeem == funding.script else None
    return key if spending.script == b"\x16" + redeem and hash160(redeem) == funding.script[2:22] else None


@dataclass(frozen=True)
class Exposure:
    height: int
    txid: str
    location: str
    path: str
    profile: str
    evidence: str
    public_key: str


@dataclass(frozen=True)
class FundingOutput:
    txid: str
    index: int
    height: int
    coinbase: bool
    entry: DerivedScript

    @property
    def outpoint(self):
        return f"{self.txid}:{self.index}"


@dataclass(frozen=True)
class UnspentOutput:
    funding: FundingOutput
    sats: int


@dataclass(frozen=True)
class PendingSpend:
    funding: FundingOutput


def exposure_key(path, profile):
    # Taproot reveals a tweaked output key. Legacy and SegWit scripts for the
    # same child share its untweaked public key.
    return path, profile == TAPROOT


class ExposureScan:
    def __init__(self, scripts):
        self.scripts = scripts
        self.keys = {entry.key for entry in scripts.values() if entry.profile in (LEGACY, NESTED, NATIVE)}
        self.outputs = {}
        self.confirmed_spends = set()
        self.spends = []
        self.exposures = []

    def accept(self, height, tx):
        txid = tx.txid[::-1].hex()
        coinbase = len(tx.inputs) == 1 and tx.inputs[0].prev_txid == bytes(32) and tx.inputs[0].prev_index == 0xffffffff
        relevant = False
        for index, script in enumerate(tx.outputs):
            entry = self.scripts.get(script)
            if entry is None:
                continue
            relevant = True
            self.outputs[(tx.txid, index)] = FundingOutput(txid, index, height, coinbase, entry)
            if entry.profile == TAPROOT:
                self.exposures.append(Exposure(
                    height, txid, f"Output {index}", entry.path, entry.profile,
                    "Tweaked x-only key in output", script[2:].hex(),
                ))
            elif entry.profile == P2PK:
                self.exposures.append(Exposure(
                    height, txid, f"Output {index}", entry.path, entry.profile,
                    "Public key in output script", entry.key.hex(),
                ))
        for index, entry in enumerate(tx.inputs):
            prevout = entry.prev_txid, entry.prev_index
            output = self.outputs.get(prevout)
            if output is not None:
                relevant = True
                self.confirmed_spends.add(prevout)
            if output is not None and not output.entry.key:
                key = revealed_address_key(output.entry, entry)
                candidates = {key} if key else set()
            else:
                candidates = {key for key in entry.witness if key in self.keys}
                if self.keys and entry.script and not entry.witness and entry.prev_txid != bytes(32):
                    try:
                        candidates.update(key for key in script_pushes(entry.script) if key in self.keys)
                    except ValueError:
                        continue  # An unrelated input may contain a malformed push.
            if candidates:
                self.spends.append((
                    prevout, height, txid, index,
                    bool(entry.witness), candidates,
                ))
        return relevant

    def finish(self):
        for prevout, height, txid, index, witness, candidates in self.spends:
            output = self.outputs.get(prevout)
            if output is None:
                continue
            entry = output.entry
            if entry.profile not in (LEGACY, NESTED, NATIVE):
                continue
            key = entry.key or next(iter(candidates))
            if key not in candidates or witness != (entry.profile != LEGACY):
                continue
            self.confirmed_spends.add(prevout)
            self.exposures.append(Exposure(
                height, txid, f"Input {index}", entry.path, entry.profile,
                "Public key in witness" if witness else "Public key in scriptSig", key.hex(),
            ))
        return sorted(self.exposures, key=lambda row: (row.height, row.txid, row.location))

    def unspent_candidates(self, exposures):
        exposed = {exposure_key(row.path, row.profile) for row in exposures}
        return [
            output for prevout, output in self.outputs.items()
            if prevout not in self.confirmed_spends
            and exposure_key(output.entry.path, output.entry.profile) in exposed
        ]
