import argparse
import getpass
import os
import re
from uuid import uuid4
from sqlalchemy import create_engine, text
from app.auth import init_schema, password_hash, ROLES

parser = argparse.ArgumentParser(description='Create a local Sentinel SOC account')
parser.add_argument('username')
parser.add_argument('role', choices=ROLES)
args = parser.parse_args()
username = args.username.lower()
if not re.fullmatch(r'[a-z0-9_.-]{1,64}', username):
    parser.error('Invalid username')
password = getpass.getpass('Password (at least 12 characters): ')
if not 12 <= len(password) <= 256 or password != getpass.getpass('Confirm password: '):
    parser.error('Passwords must match and be 12–256 characters long')
engine = create_engine(os.environ['DATABASE_URL'])
init_schema(engine)
with engine.begin() as conn:
    result = conn.execute(text('INSERT INTO soc_users(id,username,password_hash,role) VALUES (:id,:username,:hash,:role) ON CONFLICT(username) DO NOTHING'), {'id':uuid4(),'username':username,'hash':password_hash.hash(password),'role':args.role})
    if result.rowcount != 1:
        raise SystemExit('Account already exists; no change made.')
    conn.execute(text("INSERT INTO soc_audit(id,actor,event,source_ip,result,request_id) VALUES (:id,:actor,'local_account_created','local-cli','success',:rid)"), {'id':uuid4(),'actor':username,'rid':uuid4()})
print(f'Created {username} ({args.role})')
