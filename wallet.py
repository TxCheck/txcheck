"""Public-only BIP32 derivation and supported Bitcoin output scripts."""

import hashlib
import hmac
from dataclasses import dataclass

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
LEGACY = "Legacy (P2PKH)"
NESTED = "Nested SegWit (P2SH-P2WPKH)"
NATIVE = "Native SegWit (P2WPKH)"
TAPROOT = "Taproot (BIP86)"
P2PK = "Pay to public key (P2PK)"
AUTO = "From prefix (xpub scans legacy and SegWit)"
PROFILES = (AUTO, LEGACY, NESTED, NATIVE, TAPROOT)
VERSIONS = {
    0x0488B21E: (True, None),  # xpub
    0x049D7CB2: (True, NESTED),  # ypub
    0x04B24746: (True, NATIVE),  # zpub
    0x043587CF: (False, None),  # tpub
    0x044A5262: (False, NESTED),  # upub
    0x045F1CF6: (False, NATIVE),  # vpub
}
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_GENERATORS = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def hash256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def hash160(data):
    try:
        return hashlib.new("ripemd160", hashlib.sha256(data).digest()).digest()
    except ValueError:
        raise ValueError("This Python build needs OpenSSL with RIPEMD-160 support.") from None


def add(left, right):
    if left is None or right is None:
        return right if left is None else left
    x, y = left
    u, v = right
    if x == u and (y + v) % P == 0:
        return None
    if x == u:
        slope = 3 * x * x * pow(2 * y, -1, P) % P
    else:
        slope = (v - y) * pow(u - x, -1, P) % P
    x_out = (slope * slope - x - u) % P
    return x_out, (slope * (x - x_out) - y) % P


def multiply(number):
    result, point = None, G
    while number:
        if number & 1:
            result = add(result, point)
        number >>= 1
        point = add(point, point)
    return result


def compress(point):
    x, y = point
    return bytes((2 + y % 2,)) + x.to_bytes(32, "big")


def decompress(key):
    x = int.from_bytes(key[1:], "big")
    if len(key) != 33 or key[0] not in (2, 3) or x >= P:
        raise ValueError("The extended key does not contain a compressed public key.")
    rhs = (x**3 + 7) % P
    y = pow(rhs, (P + 1) // 4, P)
    if y * y % P != rhs:
        raise ValueError("The extended key has an invalid public key.")
    return x, y if y % 2 == key[0] % 2 else P - y


@dataclass(frozen=True)
class PublicKey:
    point: tuple
    chain_code: bytes

    def child(self, index):
        digest = hmac.digest(
            self.chain_code, compress(self.point) + index.to_bytes(4, "big"), "sha512"
        )
        scalar = int.from_bytes(digest[:32], "big")
        if scalar >= N:
            return None
        point = add(multiply(scalar), self.point)
        return PublicKey(point, digest[32:]) if point else None


def read_account(encoded):
    encoded = encoded.strip()
    if not 100 <= len(encoded) <= 120:
        raise ValueError("Enter an account extended public key, such as xpub or zpub.")
    value = 0
    for char in encoded:
        digit = BASE58.find(char)
        if digit == -1:
            raise ValueError("The extended key contains a character outside Base58.")
        value = value * 58 + digit
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if len(raw) != 82 or hash256(raw[:-4])[:4] != raw[-4:]:
        raise ValueError("The extended key checksum is invalid.")
    version = VERSIONS.get(int.from_bytes(raw[:4], "big"))
    if version is None:
        raise ValueError("Use a supported single-key extended public key.")
    if raw[4] != 3 or int.from_bytes(raw[9:13], "big") < 2**31:
        raise ValueError("Use an account-level export, for example m/84'/0'/0'.")
    return PublicKey(decompress(raw[45:78]), raw[13:45]), version


def select_profiles(version, requested):
    hint = version[1]
    if requested == AUTO:
        return (hint,) if hint else (LEGACY, NESTED, NATIVE)
    if hint and requested != hint:
        raise ValueError(f"This extended key prefix identifies {hint}.")
    return (requested,)


def taproot_script(point):
    x, y = point
    tag = hashlib.sha256(b"TapTweak").digest()
    tweak = int.from_bytes(hashlib.sha256(tag + tag + x.to_bytes(32, "big")).digest(), "big")
    output = add((x, y if y % 2 == 0 else P - y), multiply(tweak)) if tweak < N else None
    if output is None:
        raise ValueError("A derived Taproot output key is invalid.")
    return b"\x51\x20" + output[0].to_bytes(32, "big")


@dataclass(frozen=True)
class DerivedScript:
    script: bytes
    key: bytes
    path: str
    profile: str


def base58check(payload):
    raw = payload + hash256(payload)[:4]
    number = int.from_bytes(raw, "big")
    digits = []
    while number:
        number, digit = divmod(number, 58)
        digits.append(BASE58[digit])
    zeros = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * zeros + "".join(reversed(digits))


def segwit_address(hrp, version, program):
    digits = [version]
    accumulator = bits = 0
    for byte in program:
        accumulator = (accumulator << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            digits.append((accumulator >> bits) & 31)
    if bits:
        digits.append((accumulator << (5 - bits)) & 31)
    expanded = [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]
    checksum = 1
    for digit in expanded + digits + [0] * 6:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ digit
        for index, generator in enumerate(BECH32_GENERATORS):
            if (top >> index) & 1:
                checksum ^= generator
    checksum ^= 1 if version == 0 else 0x2BC830A3
    digits.extend((checksum >> shift) & 31 for shift in range(25, -1, -5))
    return hrp + "1" + "".join(BECH32[digit] for digit in digits)


def address_for(entry, chain):
    script = entry.script
    if entry.profile == LEGACY:
        return base58check(bytes((0 if chain == "main" else 111,)) + script[3:23])
    if entry.profile == NESTED:
        return base58check(bytes((5 if chain == "main" else 196,)) + script[2:22])
    if entry.profile in (NATIVE, TAPROOT):
        hrp = {"main": "bc", "regtest": "bcrt"}.get(chain, "tb")
        return segwit_address(hrp, int(entry.profile == TAPROOT), script[2:])
    return ""  # A bare P2PK script has no address that reproduces that script.


def derive_scripts(account, profiles, first, last, check):
    for branch in (0, 1):
        branch_key = account.child(branch)
        if branch_key is None:
            raise ValueError(f"Unable to derive account branch {branch}.")
        for index in range(first, last + 1):
            check()
            child = branch_key.child(index)
            if child is None:
                continue  # BIP32 skips invalid child indices.
            path = f"{branch}/{index}"
            key = compress(child.point)
            key_hash = hash160(key)
            witness_program = b"\x00\x14" + key_hash
            for profile in profiles:
                if profile == TAPROOT:
                    script = taproot_script(child.point)
                elif profile == LEGACY:
                    script = b"\x76\xa9\x14" + key_hash + b"\x88\xac"
                elif profile == NESTED:
                    script = b"\xa9\x14" + hash160(witness_program) + b"\x87"
                else:
                    script = witness_program
                yield DerivedScript(script, key, path, profile)
            uncompressed = b"\x04" + b"".join(n.to_bytes(32, "big") for n in child.point)
            for public_key in (key, uncompressed):
                script = bytes((len(public_key),)) + public_key + b"\xac"
                yield DerivedScript(script, public_key, path, P2PK)
