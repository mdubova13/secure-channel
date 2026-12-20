import json
from contextlib import asynccontextmanager
import os
import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from pydantic import BaseModel

from cryptolib import AesKey, AesService, RsaKeys, RsaService, sign, verify

SESSION_TTL = timedelta(seconds=int(os.getenv("SESSION_TTL_SECONDS", "60")))
STATUS_SESSION_EXPIRED = 440


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class Session:
    session_id: str
    aes_key: AesKey
    expired_at: datetime

    def is_valid(self) -> bool:
        return utc_now() < self.expired_at


class EncryptedBody(BaseModel):
    data: str


class KeyId(BaseModel):
    id: int


class PublicKey(BaseModel):
    id: int
    publicKey: str


class SessionCreated(BaseModel):
    sessionId: str
    expiredAt: datetime


class SessionInfo(BaseModel):
    sessionId: str
    state: str
    expiredAt: datetime


class EncryptedMessage(BaseModel):
    data: str
    hash: str


rsa_service = RsaService()
aes_service = AesService()
rsa_keys: dict[int, RsaKeys] = {}
sessions: dict[str, Session] = {}



@asynccontextmanager
async def lifespan(_: FastAPI):
    while len(rsa_keys) < 10:
        add_rsa_keys()
    yield


app = FastAPI(title="Secure channel API", version="1.0.0", lifespan=lifespan)


def add_rsa_keys() -> int:
    key_id = len(rsa_keys) + 1
    rsa_keys[key_id] = rsa_service.generate_crypto_keys()
    return key_id


@app.post("/api/crypto-keys/generate/rsa-keys", response_model=KeyId, status_code=201)
def generate_rsa_keys() -> KeyId:
    try:
        return KeyId(id=add_rsa_keys())
    except Exception as error:
        raise HTTPException(400, f"Could not generate RSA keys: {error}") from error


@app.get("/api/crypto-keys/rsa-public-key", response_model=PublicKey)
def random_public_key(response: Response) -> PublicKey:
    key_id = random.choice(list(rsa_keys))
    response.headers["x-rsa-id"] = str(key_id)
    return PublicKey(id=key_id, publicKey=rsa_keys[key_id].public_key)


@app.get("/api/crypto-keys/rsa-public-key/{key_id}", response_model=PublicKey)
def public_key(key_id: int) -> PublicKey:
    if key_id not in rsa_keys:
        raise HTTPException(404, f"RSA key pair {key_id} not found")
    return PublicKey(id=key_id, publicKey=rsa_keys[key_id].public_key)


@app.post("/api/sessions", response_model=SessionCreated, status_code=201)
def create_session(body: EncryptedBody, x_rsa_id: int = Header()) -> SessionCreated:
    keys = rsa_keys.get(x_rsa_id)
    if keys is None:
        raise HTTPException(404, f"RSA key pair {x_rsa_id} not found")
    try:
        payload = json.loads(rsa_service.decrypt(keys.private_key, body.data))
        session = Session(payload["sessionId"], AesKey(payload["key"], payload["iv"]), utc_now() + SESSION_TTL)
    except Exception as error:
        raise HTTPException(400, "Could not decrypt the session payload") from error
    sessions[session.session_id] = session
    return SessionCreated(sessionId=session.session_id, expiredAt=session.expired_at)


@app.get("/api/sessions", response_model=list[SessionInfo])
def list_sessions() -> list[SessionInfo]:
    return [
        SessionInfo(sessionId=s.session_id, state="valid" if s.is_valid() else "invalid", expiredAt=s.expired_at)
        for s in sessions.values()
    ]


def valid_session(x_session_id: str = Header()) -> Session:
    """Shared request filter: every message endpoint gets a live session or an error."""
    session = sessions.get(x_session_id)
    if session is None:
        raise HTTPException(404, f"Session {x_session_id} not found")
    if not session.is_valid():
        raise HTTPException(STATUS_SESSION_EXPIRED, f"Session {x_session_id} expired at {session.expired_at.isoformat()}")
    return session


@app.post("/api/messages", response_model=EncryptedMessage)
def send_message(body: EncryptedMessage, session: Session = Depends(valid_session)) -> EncryptedMessage:
    try:
        text = aes_service.decrypt(session.aes_key, body.data)
    except Exception as error:
        raise HTTPException(400, "Could not decrypt the message") from error
    if not verify(session.aes_key.key, text, body.hash):
        raise HTTPException(400, "Integrity check failed: the message was changed")
    reply = f"{text}. Received: {utc_now().isoformat()}"
    return EncryptedMessage(data=aes_service.encrypt(session.aes_key, reply), hash=sign(session.aes_key.key, reply))
