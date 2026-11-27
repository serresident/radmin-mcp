"""Research SRP arithmetic for the observed Radmin/OpenSSL code paths.

No network, password storage, or login claims. A returned key is NOT authorized
for use until a peer's proof is validated. Public group validation/pinning for a
production client is separate; bit length checks here are not a primality test.
The 40-byte SHA-1 counter expansion was identified at Viewer RVA 0xc8900.
"""

import hashlib
from dataclasses import dataclass

from radmin_auth import derive_password_exponent


# Public group from the Synacktiv Radmin 3 research; not an account parameter or
# extracted secret. The diagnostic login pins this group instead of accepting
# arbitrary peer-supplied parameters before processing a password.
RADMIN_MODULUS = int(
    "9847fc7e0f891dfd5d02f19d587d8f77aec0b980d4304b0113b406f23e2cec58cafca04a53e36fb68e0c3bff92cf335786b0dbe60dfe4178ef2fcd2a4dd09947ffd8df96fd0f9e2981a32da95503342eca9f08062cbdd4ac2d7cdf810db4db96db70102266261cd3f8bdd56a102fc6ceedbba5eae99e6127bdd952f7a0d18a79021c881ae63ec4b3590387f548598f2cb8f90dea36fc4f80c5473fdb6b0c6bdb0fdbaf4601f560dd149167ea125db8ad34fd0fd45350dec72cfb3b528ba2332d6091acea89dfd06c9c4d18f697245bd2ac9278b92bfe7dbafaa0c43b40a71f1930ebc4fd24c9e5a2e5a4ccf5d7f51544d70b2bca4af5b8d37b379fd7740a682f", 16)


@dataclass(repr=False)
class SrpSecrets:
    client_proof: bytes
    server_proof: bytes
    key: bytes


def _hash(*parts):
    return hashlib.sha1(b"".join(parts)).digest()


def _number(value):
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def expand_key(seed, length=40):
    if not isinstance(seed, bytes):
        raise TypeError("Key expansion seed must be bytes")
    if not isinstance(length, int) or isinstance(length, bool) or not 1 <= length <= 1024:
        raise ValueError("Key expansion length must be from 1 to 1024 bytes")
    return b"".join(_hash(seed, counter.to_bytes(4, "big"))
                    for counter in range((length + 19) // 20))[:length]


def _group(modulus, generator, salt, private, variant):
    if (not isinstance(modulus, int) or isinstance(modulus, bool) or modulus.bit_length() != 2048
            or modulus % 2 != 1 or generator != 5):
        raise ValueError("Unsupported research group")
    if not isinstance(salt, bytes) or len(salt) != 32:
        raise ValueError("Expected a 32-byte salt")
    if not isinstance(private, int) or isinstance(private, bool) or private <= 0:
        raise ValueError("A positive private exponent is required")
    if variant == "6":
        return 3
    if variant == "6a":
        return int.from_bytes(_hash(_number(modulus), generator.to_bytes(256, "big")), "big")
    raise ValueError("Research variant must be 6 or 6a")


def _public(value, modulus):
    if not isinstance(value, int) or isinstance(value, bool) or not 0 < value < modulus:
        raise ValueError("Invalid SRP public value")


def _scrambling(a_public, b_public, variant):
    encode = (lambda value: value.to_bytes(256, "big")) if variant == "6a" else _number
    value = int.from_bytes(_hash(encode(a_public), encode(b_public)), "big")
    if not value:
        raise ValueError("Invalid zero scrambling parameter")
    return value


def _proofs(modulus, generator, salt, username, a_public, b_public, shared):
    if not shared:
        raise ValueError("Invalid zero shared secret")
    key = expand_key(_number(shared))
    h_group = bytes(a ^ b for a, b in zip(_hash(_number(modulus)), _hash(_number(generator))))
    proof = _hash(h_group, _hash(username.encode("utf-16le")), salt,
                  _number(a_public), _number(b_public), key)
    return SrpSecrets(proof, _hash(_number(a_public), proof, key), key)


def client_secrets(modulus, generator, salt, username, password, private, b_public, variant="6a"):
    multiplier = _group(modulus, generator, salt, private, variant)
    _public(b_public, modulus)
    a_public = pow(generator, private, modulus)
    _public(a_public, modulus)
    exponent = derive_password_exponent(username, password, salt)
    scramble = _scrambling(a_public, b_public, variant)
    base = (b_public - multiplier * pow(generator, exponent, modulus)) % modulus
    shared = pow(base, private + scramble * exponent, modulus)
    return _proofs(modulus, generator, salt, username, a_public, b_public, shared)


def lab_server_secrets(modulus, generator, salt, username, password, a_public, private, variant="6a"):
    """Fake-server counterpart, for a PUBLIC placeholder password only."""
    multiplier = _group(modulus, generator, salt, private, variant)
    _public(a_public, modulus)
    exponent = derive_password_exponent(username, password, salt)
    verifier = pow(generator, exponent, modulus)
    b_public = (multiplier * verifier + pow(generator, private, modulus)) % modulus
    _public(b_public, modulus)
    scramble = _scrambling(a_public, b_public, variant)
    shared = pow((a_public * pow(verifier, scramble, modulus)) % modulus, private, modulus)
    return b_public, _proofs(modulus, generator, salt, username, a_public, b_public, shared)
