from http.cookies import SimpleCookie
import pytest
from fastapi import HTTPException, Request, Response
from app.session_security import (COOKIE, ORIGIN, SESSION_SECONDS, check_origin,
                                  set_session_cookie, clear_session_cookie)


def request_for(origin):
    headers = [] if origin is None else [(b'origin', origin.encode())]
    return Request({'type': 'http', 'headers': headers})


def test_https_origin_allowed():
    check_origin(request_for(ORIGIN))


@pytest.mark.parametrize('origin', [None, 'null', 'http://localhost:8443',
    'http://localhost:5174', 'http://localhost:8015', 'https://127.0.0.1:8443',
    'https://localhost:8444', 'https://localhost:8443.attacker.invalid'])
def test_other_origins_denied(origin):
    with pytest.raises(HTTPException) as exc:
        check_origin(request_for(origin))
    assert exc.value.status_code == 403


def test_secure_cookie():
    response = Response()
    set_session_cookie(response, 'test-token')
    cookie = SimpleCookie(response.headers['set-cookie'])[COOKIE]
    assert COOKIE.startswith('__Host-')
    assert cookie['secure'] and cookie['httponly']
    assert cookie['samesite'] == 'strict'
    assert cookie['path'] == '/' and not cookie['domain']
    assert int(cookie['max-age']) == SESSION_SECONDS


def test_secure_cookie_deleted():
    response = Response()
    clear_session_cookie(response)
    cookie = SimpleCookie(response.headers['set-cookie'])[COOKIE]
    assert cookie['secure'] and cookie['httponly']
    assert cookie['samesite'] == 'strict'
    assert cookie['path'] == '/' and not cookie['domain']
    assert cookie['max-age'] == '0'
