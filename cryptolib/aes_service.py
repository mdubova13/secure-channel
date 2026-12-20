import base64
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


@dataclass
class AesKey:
    key: str
    iv: str


class AesService:
    """AES-256-CBC with PKCS7 padding. Key and IV travel as base64."""

    def generate_secret_key(self) -> AesKey:
        return AesKey(base64.b64encode(os.urandom(32)).decode(), base64.b64encode(os.urandom(16)).decode())

    def _cipher(self, aes_key: AesKey) -> Cipher:
        return Cipher(algorithms.AES(base64.b64decode(aes_key.key)), modes.CBC(base64.b64decode(aes_key.iv)))

    def encrypt(self, aes_key: AesKey, plain_text: str) -> str:
        padder = padding.PKCS7(128).padder()
        data = padder.update(plain_text.encode()) + padder.finalize()
        enc = self._cipher(aes_key).encryptor()
        return base64.b64encode(enc.update(data) + enc.finalize()).decode()

    def decrypt(self, aes_key: AesKey, cipher_text: str) -> str:
        dec = self._cipher(aes_key).decryptor()
        data = dec.update(base64.b64decode(cipher_text)) + dec.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return (unpadder.update(data) + unpadder.finalize()).decode()
