"""Local administrator-only enrollment. Never commit or share the displayed setup key."""
import argparse
import os
import re
from uuid import uuid4
from sqlalchemy import create_engine, text
from app.auth import init_schema
from app.mfa import new_secret, seal, verify, cipher


def main():
    parser = argparse.ArgumentParser(description="Enroll TOTP for an existing local account")
    parser.add_argument("username")
    args = parser.parse_args()
    username = args.username.lower()
    if not re.fullmatch(r"[a-z0-9_.-]{1,64}", username):
        parser.error("Invalid username")
    cipher()
    engine = create_engine(os.environ["DATABASE_URL"])
    init_schema(engine)
    with engine.connect() as conn:
        row = conn.execute(text("SELECT id,active,mfa_secret FROM soc_users WHERE username=:u"), {"u":username}).mappings().first()
    if not row or not row["active"]:
        raise SystemExit("Active account not found.")
    if row["mfa_secret"]:
        raise SystemExit("MFA already enrolled. No change made.")
    secret = new_secret()
    print("Open your authenticator app and add an account using a setup key.")
    print(f"Account: Sentinel SOC ({username})")
    print(f"Setup key (keep private): {secret}")
    print("Time based (TOTP), 6 digits, 30 seconds, SHA-1.")
    code = input("Enter current 6-digit code: ").strip()
    counter = verify(secret, code)
    if counter is None:
        raise SystemExit("Code invalid; MFA not enabled. Remove this entry from your authenticator and retry.")
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {"key":"login:"+username})
        changed = conn.execute(text("UPDATE soc_users SET mfa_secret=:secret,mfa_last_counter=:counter WHERE id=:id AND active AND mfa_secret IS NULL"), {"secret":seal(secret),"counter":counter,"id":row["id"]})
        if changed.rowcount != 1:
            raise SystemExit("Account changed; enrollment canceled.")
        conn.execute(text("DELETE FROM soc_sessions WHERE user_id=:id"), {"id":row["id"]})
        conn.execute(text("INSERT INTO soc_audit(id,actor,event,source_ip,result,request_id) VALUES (:id,:actor,'mfa_enrolled','local-cli','success',:rid)"), {"id":uuid4(),"actor":username,"rid":uuid4()})
    print("MFA enabled. Previous sessions revoked. Wait for the next authenticator code before signing in.")
    engine.dispose()


if __name__ == "__main__":
    main()
