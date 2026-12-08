import base64
from app.mfa import code_at, verify

SECRET = base64.b32encode(b"12345678901234567890").decode()


def test_rfc_vector():
    assert code_at(SECRET, 1) == "287082"


def test_window_and_replay():
    code = code_at(SECRET, 100)
    assert verify(SECRET, code, now=3000) == 100
    assert verify(SECRET, code, now=3000, last_counter=100) is None
    assert verify(SECRET, code, now=3060) is None
    assert verify(SECRET, "not-an-otp", now=3000) is None
