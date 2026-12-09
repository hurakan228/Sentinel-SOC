"""Offline administrator MFA rotation; requires trusted local Docker access and password."""
import argparse
import getpass
import os
import re
from uuid import uuid4

from sqlalchemy import create_engine, text
from app.auth import password_hash, DUMMY_HASH
from app.mfa import cipher, new_secret, open_secret, seal, verify

ACCOUNT = text('SELECT id,username,password_hash,role,active,mfa_secret FROM soc_users WHERE username=:u')


def eligible(row, password):
    valid = password_hash.verify(password, row['password_hash'] if row else DUMMY_HASH)
    return bool(row and valid and row['active'] and row['role'] == 'admin' and row['mfa_secret'])


def prepare(engine, username, password):
    with engine.connect() as c:
        row = c.execute(ACCOUNT, {'u': username}).mappings().first()
    if not eligible(row, password):
        raise ValueError('Active enrolled administrator and correct password required.')
    return row['mfa_secret']


def recover(engine, username, password, previous, replacement, otp, ticket):
    if not re.fullmatch(r'[A-Za-z0-9_-]{3,40}', ticket):
        raise ValueError('Use a non-secret case ID of 3-40 characters.')
    with engine.begin() as c:
        c.execute(text('SELECT pg_advisory_xact_lock(hashtext(:key))'), {'key': 'login:' + username})
        row = c.execute(ACCOUNT, {'u': username}).mappings().first()
        if not eligible(row, password) or row['mfa_secret'] != previous:
            raise ValueError('Account or enrollment changed, or authentication failed. No change made.')
        if replacement == open_secret(previous):
            raise ValueError('Replacement must be a new secret.')
        counter = verify(replacement, otp)
        if counter is None:
            raise ValueError('New authenticator proof invalid. No change made.')
        updated = c.execute(text('''UPDATE soc_users SET mfa_secret=:secret,mfa_last_counter=:counter
            WHERE id=:id AND active AND role='admin' AND mfa_secret=:previous AND password_hash=:hash'''),
            {'id': row['id'], 'secret': seal(replacement), 'counter': counter,
             'previous': previous, 'hash': row['password_hash']})
        if updated.rowcount != 1:
            raise ValueError('Account changed; recovery canceled.')
        revoked = c.execute(text('DELETE FROM soc_sessions WHERE user_id=:id'), {'id': row['id']}).rowcount
        c.execute(text('''INSERT INTO soc_audit(id,actor,event,source_ip,result,request_id)
            VALUES (:id,:actor,:event,'local-cli','success',:rid)'''),
            {'id': uuid4(), 'actor': username, 'event': 'mfa_recovered:' + ticket, 'rid': uuid4()})
    return revoked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('username')
    parser.add_argument('--case', required=True, help='Non-secret approved recovery case ID')
    args = parser.parse_args()
    username = args.username.lower()
    if not re.fullmatch(r'[a-z0-9_.-]{1,64}', username) or not re.fullmatch(r'[A-Za-z0-9_-]{3,40}', args.case):
        parser.error('Invalid username or case ID')
    cipher()
    engine = create_engine(os.environ['DATABASE_URL'])
    try:
        print('Only proceed after identity and recovery approval have been verified offline.')
        if input(f'Type RECOVER {username} to confirm: ') != f'RECOVER {username}':
            raise SystemExit('Canceled.')
        password = getpass.getpass('Existing account password: ')
        previous = prepare(engine, username, password)
        replacement = new_secret()
        print(f'Add a NEW TOTP entry for Sentinel SOC ({username}); keep old entry until recovery succeeds.')
        print('Keep this setup key private; do not screenshot or record it.')
        print(f'Setup key: {replacement}')
        print('Time based, 6 digits, 30 seconds, SHA-1.')
        otp = getpass.getpass('Current code from the NEW entry: ').strip()
        revoked = recover(engine, username, password, previous, replacement, otp, args.case)
        print(f'MFA rotated. Sessions revoked: {revoked}. Wait for a fresh code before signing in.')
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    finally:
        engine.dispose()


if __name__ == '__main__':
    main()
