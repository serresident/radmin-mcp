"""Password-dependent SRP primitive from the published Radmin 3 research.

This does not implement network authentication, proofs, or session encryption.
It performs no I/O, persists no credentials, and has no password CLI argument.
Returned exponents are secrets: do not log, serialize, or include them in errors.
Python strings and hash objects cannot be guaranteed to be erased from memory.

Reference (includes a public username/password/salt/verifier test vector):
https://www.synacktiv.com/en/publications/cracking-radmin-server-3-passwords.html
"""

import hashlib


def derive_password_exponent(username, password, salt):
    """x = integer_be(SHA1(salt || SHA1(UTF16LE(user) || ':' || UTF16LE(password)))).

    The separator is one ASCII byte, not a UTF-16 colon. Inputs are not normalized
    or case-folded. This published derivation alone does not establish compatibility
    with a particular server's complete handshake or wire encoding.
    """
    if not isinstance(username, str) or not isinstance(password, str):
        raise TypeError("Username and password must be strings")
    if not isinstance(salt, bytes):
        raise TypeError("Salt must be bytes")
    if not salt:
        raise ValueError("Salt must not be empty")
    inner = hashlib.sha1()
    try:
        inner.update(username.encode("utf-16le"))
        inner.update(b":")
        inner.update(password.encode("utf-16le"))
    except UnicodeError:
        raise ValueError("Credentials contain unsupported Unicode") from None
    outer = hashlib.sha1(salt + inner.digest()).digest()
    return int.from_bytes(outer, "big")
