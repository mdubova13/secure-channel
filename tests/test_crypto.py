import pytest

from cryptolib import AesService, RsaService, sign, verify


def test_rsa_round_trip():
    rsa = RsaService()
    keys = rsa.generate_crypto_keys()
    cipher = rsa.encrypt(keys.public_key, "Привіт, сервер")
    assert cipher != "Привіт, сервер"
    assert rsa.decrypt(keys.private_key, cipher) == "Привіт, сервер"


def test_rsa_wrong_key_fails():
    rsa = RsaService()
    cipher = rsa.encrypt(rsa.generate_crypto_keys().public_key, "secret")
    with pytest.raises(ValueError):
        rsa.decrypt(rsa.generate_crypto_keys().private_key, cipher)


def test_aes_round_trip():
    aes = AesService()
    key = aes.generate_secret_key()
    text = "Довге повідомлення " * 20
    cipher = aes.encrypt(key, text)
    assert cipher != text
    assert aes.decrypt(key, cipher) == text


def test_aes_keys_are_random():
    aes = AesService()
    assert aes.generate_secret_key() != aes.generate_secret_key()


def test_signature_detects_change():
    key = AesService().generate_secret_key().key
    signature = sign(key, "pay 10")
    assert verify(key, "pay 10", signature)
    assert not verify(key, "pay 1000", signature)
