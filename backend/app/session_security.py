"""HTTPS-only browser session policy for the local gateway."""
from fastapi import HTTPException, Request, Response

ORIGIN = 'https://localhost:8443'
COOKIE = '__Host-sentinel_session'
SESSION_SECONDS = 8 * 60 * 60


def check_origin(request: Request):
    if request.headers.get('origin') != ORIGIN:
        raise HTTPException(403, 'Origin not allowed')


def set_session_cookie(response: Response, token: str):
    response.set_cookie(COOKIE, token, httponly=True, secure=True,
                        samesite='strict', max_age=SESSION_SECONDS, path='/')


def clear_session_cookie(response: Response):
    response.delete_cookie(COOKIE, path='/', httponly=True, secure=True,
                           samesite='strict')
