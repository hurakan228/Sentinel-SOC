import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import time
from cryptography.fernet import Fernet


def cipher():
    return Fernet(os.environ["MFA_ENCRYPTION_KEY"].encode("ascii"))


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def seal(secret):
    return cipher().encrypt(secret.encode("ascii")).decode("ascii")


def open_secret(value):
    return cipher().decrypt(value.encode("ascii")).decode("ascii")


def code_at(secret, counter):
    key = base64.b32decode(secret, casefold=True)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 15
    number = int.from_bytes(mac[offset:offset+4], "big") & 0x7fffffff
    return f"{number % 1000000:06d}"


def verify(secret, code, last_counter=-1, now=None):
    if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
        return None
    current = int(time.time() if now is None else now) // 30
    for counter in (current, current-1, current+1):
        if counter >= 0 and counter > last_counter and hmac.compare_digest(code_at(secret, counter), code):
            return counter
    return None
