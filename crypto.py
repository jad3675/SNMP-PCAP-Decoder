"""
SNMPv3 key derivation and decryption helpers.
"""

import struct
import hashlib
from typing import Optional


def _password_to_key_md5(password: str, engine_id: bytes) -> bytes:
    """RFC 3414 password-to-key using MD5."""
    pwd = password.encode("utf-8")
    h = hashlib.md5()
    count = 0
    pwd_idx = 0
    pwd_len = len(pwd)
    buf = bytearray(64)
    while count < 1048576:
        for i in range(64):
            buf[i] = pwd[pwd_idx % pwd_len]
            pwd_idx += 1
        h.update(buf)
        count += 64
    key = h.digest()
    return hashlib.md5(key + engine_id + key).digest()


def _password_to_key_sha(password: str, engine_id: bytes) -> bytes:
    """RFC 3414 password-to-key using SHA-1."""
    pwd = password.encode("utf-8")
    h = hashlib.sha1()
    count = 0
    pwd_idx = 0
    pwd_len = len(pwd)
    buf = bytearray(64)
    while count < 1048576:
        for i in range(64):
            buf[i] = pwd[pwd_idx % pwd_len]
            pwd_idx += 1
        h.update(buf)
        count += 64
    key = h.digest()
    return hashlib.sha1(key + engine_id + key).digest()


def _decrypt_des(priv_key: bytes, engine_boots: int, priv_params: bytes, encrypted: bytes) -> Optional[bytes]:
    """Decrypt SNMPv3 DES (RFC 3414)."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        des_key = priv_key[:8]
        pre_iv = priv_key[8:16]
        if len(priv_params) < 8:
            return None
        iv = bytes(a ^ b for a, b in zip(pre_iv, priv_params[:8]))
        cipher = Cipher(algorithms.TripleDES(des_key), modes.CBC(iv))
        dec = cipher.decryptor()
        plaintext = dec.update(encrypted) + dec.finalize()
        return plaintext
    except Exception:
        return None


def _decrypt_aes(priv_key: bytes, engine_boots: int, engine_time: int,
                 priv_params: bytes, encrypted: bytes) -> Optional[bytes]:
    """Decrypt SNMPv3 AES-128 (RFC 3826)."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        aes_key = priv_key[:16]
        iv = struct.pack(">II", engine_boots, engine_time) + priv_params[:8]
        if len(iv) < 16:
            iv = iv.ljust(16, b"\x00")
        cipher = Cipher(algorithms.AES(aes_key), modes.CFB(iv))
        dec = cipher.decryptor()
        plaintext = dec.update(encrypted) + dec.finalize()
        return plaintext
    except Exception:
        return None
