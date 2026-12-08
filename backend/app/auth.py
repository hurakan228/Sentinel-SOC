import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from uuid import uuid4
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from pwdlib import PasswordHash
from sqlalchemy import text
from app.mfa import open_secret, verify

router = APIRouter(prefix='/api', tags=['Identity and access'])
password_hash = PasswordHash.recommended()
# Verify a hash even for a nonexistent username to reduce timing differences.
DUMMY_HASH = password_hash.hash(secrets.token_urlsafe(32))
COOKIE = 'sentinel_session'
ROLES = ('admin','analyst','engineer','viewer')
ALLOWED_ORIGINS = {'http://localhost:5174', 'http://localhost:8015'}

def init_schema(engine):
    statements = [
        """CREATE TABLE IF NOT EXISTS soc_users (
          id UUID PRIMARY KEY, username VARCHAR(64) UNIQUE NOT NULL,
          password_hash TEXT NOT NULL, role VARCHAR(16) NOT NULL CHECK (role IN ('admin','analyst','engineer','viewer')),
          active BOOLEAN NOT NULL DEFAULT TRUE, created_at TIMESTAMPTZ NOT NULL DEFAULT now())""",
        """CREATE TABLE IF NOT EXISTS soc_sessions (
          token_hash CHAR(64) PRIMARY KEY, user_id UUID NOT NULL REFERENCES soc_users(id) ON DELETE CASCADE,
          expires_at TIMESTAMPTZ NOT NULL)""",
        """CREATE TABLE IF NOT EXISTS soc_audit (
          id UUID PRIMARY KEY, occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(), actor VARCHAR(64) NOT NULL,
          event VARCHAR(64) NOT NULL, source_ip VARCHAR(64) NOT NULL, result VARCHAR(16) NOT NULL,
          request_id UUID NOT NULL)""",
        "ALTER TABLE soc_users ADD COLUMN IF NOT EXISTS mfa_secret TEXT",
        "ALTER TABLE soc_users ADD COLUMN IF NOT EXISTS mfa_last_counter BIGINT NOT NULL DEFAULT -1",
        'CREATE INDEX IF NOT EXISTS soc_audit_time_idx ON soc_audit(occurred_at DESC)',
        'CREATE INDEX IF NOT EXISTS soc_audit_login_idx ON soc_audit(actor, event, occurred_at DESC)',
    ]
    with engine.begin() as conn:
        for statement in statements:
            conn.execute(text(statement))

def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()

def audit(conn, request, actor, event, result):
    conn.execute(text('INSERT INTO soc_audit(id,actor,event,source_ip,result,request_id) VALUES (:id,:actor,:event,:ip,:result,:rid)'),
        {'id':uuid4(), 'actor':actor[:64], 'event':event, 'ip':request.client.host if request.client else 'unknown', 'result':result, 'rid':uuid4()})

def check_origin(request: Request):
    # Browser mutations must come from the local application or its API docs.
    if request.headers.get('origin') not in ALLOWED_ORIGINS:
        raise HTTPException(403, 'Origin not allowed')

def current_user(request: Request):
    token = request.cookies.get(COOKIE)
    if not token or len(token) > 128:
        raise HTTPException(401, 'Authentication required')
    with request.app.state.engine.connect() as conn:
        row = conn.execute(text('''SELECT u.id,u.username,u.role FROM soc_sessions s JOIN soc_users u ON u.id=s.user_id
            WHERE s.token_hash=:token AND s.expires_at>now() AND u.active AND (u.role <> 'admin' OR u.mfa_secret IS NOT NULL)'''), {'token':digest(token)}).mappings().first()
    if not row:
        raise HTTPException(401, 'Session expired or invalid')
    return dict(row)

def require_admin(request: Request, user=Depends(current_user)):
    if user['role'] != 'admin':
        with request.app.state.engine.begin() as conn:
            audit(conn, request, user['username'], 'access_denied', 'denied')
        raise HTTPException(403, 'Administrator access required')
    return user

class Login(BaseModel):
    username: str = Field(min_length=1, max_length=64, pattern=r'^[a-zA-Z0-9_.-]+$')
    password: str = Field(min_length=1, max_length=256)
    otp: str = Field(default="", max_length=32)

@router.post('/auth/login')
def login(body: Login, request: Request, response: Response):
    check_origin(request)
    username = body.username.lower()
    engine = request.app.state.engine
    failure = None
    with engine.begin() as conn:
        # Serialize attempts for the account so concurrent requests cannot bypass the limit.
        conn.execute(text('SELECT pg_advisory_xact_lock(hashtext(:key))'), {'key':'login:'+username})
        count = conn.execute(text("SELECT count(*) FROM soc_audit WHERE actor=:actor AND event='login_failed' AND occurred_at > now() - interval '5 minutes'"), {'actor':username}).scalar_one()
        if count >= 5:
            audit(conn, request, username, 'login_rate_limited', 'denied')
            failure = 429
        else:
            row = conn.execute(text('SELECT id,username,password_hash,role,active,mfa_secret,mfa_last_counter FROM soc_users WHERE username=:username'), {'username':username}).mappings().first()
            valid = password_hash.verify(body.password, row['password_hash'] if row else DUMMY_HASH)
            if not row or not row['active'] or not valid:
                audit(conn, request, username, 'login_failed', 'denied')
                failure = 401
            elif row['role'] == 'admin' and not row['mfa_secret']:
                audit(conn, request, username, 'mfa_enrollment_required', 'denied')
                failure = 403
            elif row['mfa_secret'] and (counter := verify(open_secret(row['mfa_secret']), body.otp, row['mfa_last_counter'])) is None:
                audit(conn, request, username, 'mfa_failed', 'denied')
                audit(conn, request, username, 'login_failed', 'denied')
                failure = 401
            else:
                if row['mfa_secret']:
                    conn.execute(text('UPDATE soc_users SET mfa_last_counter=:counter WHERE id=:id'), {'counter':counter,'id':row['id']})
                    audit(conn, request, username, 'mfa_verified', 'success')
                token = secrets.token_urlsafe(32)
                old_token = request.cookies.get(COOKIE)
                if old_token and len(old_token) <= 128:
                    conn.execute(text('DELETE FROM soc_sessions WHERE token_hash=:token'), {'token':digest(old_token)})
                conn.execute(text('DELETE FROM soc_sessions WHERE expires_at<=now()'))
                conn.execute(text('INSERT INTO soc_sessions(token_hash,user_id,expires_at) VALUES (:token,:user,:expiry)'), {'token':digest(token),'user':row['id'],'expiry':datetime.now(timezone.utc)+timedelta(hours=8)})
                audit(conn, request, username, 'login_success', 'success')
                result = {'username':row['username'],'role':row['role']}
    if failure:
        raise HTTPException(failure, 'Too many attempts. Try again later.' if failure==429 else 'MFA enrollment required. Contact your local administrator.' if failure==403 else 'Invalid credentials or authentication code')
    # HTTP loopback development only; use Secure cookies and HTTPS for production.
    response.set_cookie(COOKIE, token, httponly=True, secure=False, samesite='strict', max_age=28800, path='/api')
    response.headers['Cache-Control'] = 'no-store'
    return result

@router.get('/auth/me')
def me(response: Response, user=Depends(current_user)):
    response.headers['Cache-Control'] = 'no-store'
    return {'username':user['username'],'role':user['role']}

@router.post('/auth/logout')
def logout(request: Request, response: Response, user=Depends(current_user)):
    check_origin(request)
    with request.app.state.engine.begin() as conn:
        conn.execute(text('DELETE FROM soc_sessions WHERE token_hash=:token'), {'token':digest(request.cookies[COOKIE])})
        audit(conn, request, user['username'], 'logout', 'success')
    response.delete_cookie(COOKIE, path='/api', httponly=True, samesite='strict')
    return {'status':'signed_out'}

@router.get('/users')
def users(request: Request, response: Response, user=Depends(require_admin)):
    response.headers['Cache-Control'] = 'no-store'
    with request.app.state.engine.connect() as conn:
        return [dict(r) for r in conn.execute(text('SELECT username,role,active,created_at,(mfa_secret IS NOT NULL) AS mfa_enabled FROM soc_users ORDER BY username')).mappings()]

@router.get('/audit')
def audit_list(request: Request, response: Response, user=Depends(require_admin)):
    response.headers['Cache-Control'] = 'no-store'
    with request.app.state.engine.connect() as conn:
        return [dict(r) for r in conn.execute(text('SELECT id,occurred_at,actor,event,source_ip,result,request_id FROM soc_audit ORDER BY occurred_at DESC LIMIT 100')).mappings()]
