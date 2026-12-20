import json
import os
import uuid
from dataclasses import dataclass

import httpx

from cryptolib import AesKey, AesService, RsaService, sign, verify

SESSION_EXPIRED = 440


@dataclass
class ClientSession:
    session_id: str
    aes_key: AesKey


class SecureClient:
    def __init__(self, http: httpx.Client):
        self.http = http
        self.rsa = RsaService()
        self.aes = AesService()
        self.session: ClientSession | None = None

    def open_session(self) -> ClientSession:
        response = self.http.get("/api/crypto-keys/rsa-public-key")
        response.raise_for_status()
        rsa_id = response.headers["x-rsa-id"]
        aes_key = self.aes.generate_secret_key()
        session_id = str(uuid.uuid4())
        payload = json.dumps({"sessionId": session_id, "key": aes_key.key, "iv": aes_key.iv})
        encrypted = self.rsa.encrypt(response.json()["publicKey"], payload)
        created = self.http.post("/api/sessions", json={"data": encrypted}, headers={"x-rsa-id": rsa_id})
        created.raise_for_status()
        self.session = ClientSession(session_id, aes_key)
        return self.session

    def _post_message(self, text: str) -> httpx.Response:
        session = self.session or self.open_session()
        body = {"data": self.aes.encrypt(session.aes_key, text), "hash": sign(session.aes_key.key, text)}
        return self.http.post("/api/messages", json=body, headers={"x-session-id": session.session_id})

    def send(self, text: str) -> str:
        response = self._post_message(text)
        if response.status_code == SESSION_EXPIRED:
            self.open_session()
            response = self._post_message(text)
        response.raise_for_status()
        body = response.json()
        reply = self.aes.decrypt(self.session.aes_key, body["data"])
        if not verify(self.session.aes_key.key, reply, body["hash"]):
            raise ValueError("Integrity check failed: the server reply was changed")
        return reply


def main() -> None:
    base_url = os.getenv("SERVER_URL", "http://localhost:8000")
    with httpx.Client(base_url=base_url, timeout=10) as http:
        client = SecureClient(http)
        print(f"Connected to {base_url}. Type a message, or an empty line to quit.")
        while text := input("> ").strip():
            try:
                reply = client.send(text)
            except (httpx.HTTPError, ValueError) as error:
                print(f"Error: {error}")
                continue
            print(f"Server: {reply}")
            print(f"Session: {client.session.session_id}")


if __name__ == "__main__":
    main()
