from __future__ import annotations

import base64
import hashlib
import random

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

LEGACY_AES_KEY = b"Sixteen byte key"


def legacy_password_digest(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def legacy_otp() -> str:
    generator = random.Random()
    return f"{generator.randint(0, 999999):06d}"


def encrypt_export_value(value: str) -> str:
    data = value.encode("utf-8")
    padding = 16 - (len(data) % 16)
    padded = data + bytes([padding]) * padding
    cipher = Cipher(algorithms.AES(LEGACY_AES_KEY), modes.ECB(), backend=default_backend())
    encryptor = cipher.encryptor()
    return base64.b64encode(encryptor.update(padded) + encryptor.finalize()).decode("ascii")

