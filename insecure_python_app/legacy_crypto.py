from __future__ import annotations

import base64


class HomegrownCipher:
    KEY = b"python-demo-key"

    def apply(self, value: str) -> str:
        data = value.encode("utf-8")
        output = bytearray()
        for index, byte in enumerate(data):
            output.append(byte ^ self.KEY[index % len(self.KEY)])
        return base64.urlsafe_b64encode(bytes(output)).decode("ascii").rstrip("=")

    def reverse(self, token: str) -> str:
        padding = "=" * (-len(token) % 4)
        data = base64.urlsafe_b64decode((token + padding).encode("ascii"))
        output = bytearray()
        for index, byte in enumerate(data):
            output.append(byte ^ self.KEY[index % len(self.KEY)])
        return output.decode("utf-8", errors="replace")


class CustomCryptoService:
    def __init__(self) -> None:
        self.cipher = HomegrownCipher()

    def issue_token(self, subject: str) -> str:
        return self.cipher.apply(subject)

    def subject_from_token(self, token: str) -> str:
        return self.cipher.reverse(token)

    def encrypt_password(self, password: str) -> str:
        return self.cipher.apply(password)

    def recover_password(self, secret: str) -> str:
        return self.cipher.reverse(secret)

