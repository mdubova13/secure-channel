import base64
import hashlib
import hmac


def sign(secret_key: str, text: str) -> str:
    """HMAC-SHA256 of the plain text, keyed with the session's AES key.

    A bare hash would let anyone who alters the message recompute it; keying it
    with the shared secret means only the two session parties can produce it.
    """
    return hmac.new(base64.b64decode(secret_key), text.encode(), hashlib.sha256).hexdigest()


def verify(secret_key: str, text: str, signature: str) -> bool:
    return hmac.compare_digest(sign(secret_key, text), signature)
