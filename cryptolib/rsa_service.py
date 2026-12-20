import base64
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


@dataclass
class RsaKeys:
    public_key: str
    private_key: str


class RsaService:
    """RSA-2048 with OAEP/SHA-256. Keys travel as base64-encoded DER."""

    def generate_crypto_keys(self) -> RsaKeys:
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_der = private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        private_der = private.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        return RsaKeys(base64.b64encode(public_der).decode(), base64.b64encode(private_der).decode())

    def encrypt(self, public_key: str, plain_text: str) -> str:
        key = serialization.load_der_public_key(base64.b64decode(public_key))
        return base64.b64encode(key.encrypt(plain_text.encode(), _OAEP)).decode()

    def decrypt(self, private_key: str, cipher_text: str) -> str:
        key = serialization.load_der_private_key(base64.b64decode(private_key), password=None)
        return key.decrypt(base64.b64decode(cipher_text), _OAEP).decode()
