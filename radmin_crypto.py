"""Observed AES-256-CBC primitive, NOT an authenticated application transport.

Use only after validating the SRP peer proof. The first 32 bytes of the 40-byte
SRP key feed both AES directions. The 0x2e reply contains client receive IV then
client transmit IV. CBC state continues across updates. No padding, framing, or
integrity mechanism is assumed here; arbitrary decrypted data is not trusted.
Evidence: Viewer RVAs 0x4d58c, 0x95550, 0x955a0, 0x955f0, 0x95630.
"""

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class CbcChannel:
    def __init__(self, srp_key, iv_pair):
        if not isinstance(srp_key, bytes) or len(srp_key) != 40:
            raise ValueError("Expected a 40-byte SRP key")
        if not isinstance(iv_pair, bytes) or len(iv_pair) != 32:
            raise ValueError("Expected two 16-byte IVs")
        self._receive = Cipher(algorithms.AES(srp_key[:32]), modes.CBC(iv_pair[:16])).decryptor()
        self._transmit = Cipher(algorithms.AES(srp_key[:32]), modes.CBC(iv_pair[16:])).encryptor()

    @staticmethod
    def _validate(data):
        if not isinstance(data, bytes) or not data or len(data) % 16:
            raise ValueError("CBC input must be nonempty bytes aligned to 16-byte blocks")

    def encrypt(self, plaintext):
        self._validate(plaintext)
        return self._transmit.update(plaintext)

    def decrypt(self, ciphertext):
        self._validate(ciphertext)
        return self._receive.update(ciphertext)
