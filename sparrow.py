"""Read the public address lists exported by Sparrow's Addresses screen."""

import csv
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from wallet import BASE58, BECH32, LEGACY, NATIVE, NESTED, TAPROOT, DerivedScript, base58check, segwit_address

TEST_CHAINS = frozenset(("testnet3", "testnet4", "signet"))
WITNESS_CHAINS = {"bc": frozenset(("main",)), "tb": TEST_CHAINS, "bcrt": frozenset(("regtest",))}
BASE58_VERSIONS = {0: LEGACY, 5: NESTED, 111: LEGACY, 196: NESTED}


@dataclass(frozen=True)
class SparrowAddresses:
    entries: tuple
    chains: frozenset
    fingerprint: str

    @property
    def counts(self):
        receive = sum(entry.path.startswith("0/") for entry in self.entries)
        return receive, len(self.entries) - receive


def address_script(address):
    if not 14 <= len(address) <= 90:
        raise ValueError("Invalid Bitcoin address.")
    hrp, _, encoded = address.lower().rpartition("1")
    if hrp in WITNESS_CHAINS:
        if address != address.lower() and address != address.upper():
            raise ValueError("Invalid mixed-case Bitcoin address.")
        version = BECH32.find(encoded[0]) if len(encoded) > 6 else -1
        if version not in (0, 1):
            raise ValueError("Use a native SegWit or Taproot address.")
        accumulator = bits = 0
        data = bytearray()
        for char in encoded[1:-6]:
            digit = BECH32.find(char)
            if digit < 0:
                raise ValueError("Invalid Bitcoin address.")
            accumulator = (accumulator << 5) | digit
            bits += 5
            if bits >= 8:
                bits -= 8
                data.append(accumulator >> bits)
                accumulator &= (1 << bits) - 1
        program = bytes(data)
        if len(program) != (20 if version == 0 else 32):
            raise ValueError("Use an address from a single-signature wallet.")
        if segwit_address(hrp, version, program) != address.lower():
            raise ValueError("The Bitcoin address checksum is invalid.")
        prefix, profile = (b"\x00\x14", NATIVE) if version == 0 else (b"\x51\x20", TAPROOT)
        return prefix + program, profile, WITNESS_CHAINS[hrp]

    value = 0
    for char in address:
        digit = BASE58.find(char)
        if digit < 0:
            raise ValueError("Invalid Bitcoin address.")
        value = value * 58 + digit
    raw = b"\x00" * (len(address) - len(address.lstrip("1"))) + value.to_bytes((value.bit_length() + 7) // 8, "big")
    if len(raw) != 25 or raw[0] not in BASE58_VERSIONS or base58check(raw[:-4]) != address:
        raise ValueError("Invalid Bitcoin address or checksum.")
    profile = BASE58_VERSIONS[raw[0]]
    payload = raw[1:21]
    script = b"\x76\xa9\x14" + payload + b"\x88\xac" if profile == LEGACY else b"\xa9\x14" + payload + b"\x87"
    chains = WITNESS_CHAINS["bc"] if raw[0] in (0, 5) else TEST_CHAINS | {"regtest"}
    return script, profile, chains


def read_addresses(files):
    by_path = {}
    by_script = {}
    chains = set().union(*WITNESS_CHAINS.values())
    account_scope = None
    for file in files:
        with Path(file).open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle, strict=True)
            if not {"Index", "Payment Address", "Derivation"}.issubset(reader.fieldnames or ()):
                raise ValueError("Choose an address CSV exported from Sparrow’s Addresses screen.")
            for row in reader:
                try:
                    branch_path, branch, index = (row["Derivation"] or "").strip().rsplit("/", 2)
                    if ((branch_path != "m" and not branch_path.startswith("m/")) or branch not in ("0", "1")
                            or not index.isascii() or not index.isdecimal() or not 0 <= int(index) < 2**31
                            or int(row["Index"] or "") != int(index)):
                        raise ValueError
                except ValueError:
                    raise ValueError(f"CSV line {reader.line_num:,} needs a Sparrow receive or change derivation.") from None
                try:
                    script, profile, networks = address_script((row["Payment Address"] or "").strip())
                except ValueError as error:
                    raise ValueError(f"CSV line {reader.line_num:,}. {error}") from None
                scope = branch_path, profile
                if account_scope is not None and scope != account_scope:
                    raise ValueError("Choose receive and change CSVs from the same single-signature Sparrow account.")
                account_scope = scope
                chains.intersection_update(networks)
                if not chains:
                    raise ValueError("The Sparrow CSVs contain addresses for different Bitcoin networks.")
                path = f"{branch}/{int(index)}"
                if by_path.get(path, script) != script or by_script.get(script, path) != path:
                    raise ValueError("The Sparrow CSVs disagree about an address or its derivation.")
                by_path[path] = script
                by_script[script] = path
    if not by_path:
        raise ValueError("The Sparrow CSVs contain no addresses.")
    profile = account_scope[1]
    records = [(path, script.hex()) for path, script in sorted(by_path.items())]
    identity = json.dumps([records, sorted(chains)], separators=(",", ":")).encode()
    entries = tuple(DerivedScript(script, b"", path, profile) for script, path in by_script.items())
    return SparrowAddresses(entries, frozenset(chains), hashlib.sha256(identity).hexdigest())
