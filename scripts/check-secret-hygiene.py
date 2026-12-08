"""Narrow tracked-file check. No secret values printed. Not a full scanner."""
import re
import subprocess
from pathlib import Path
paths=subprocess.check_output(['git','ls-files','-z']).decode().split('\0')
failed=[]
for name in filter(None,paths):
    p=Path(name)
    if (p.name=='.env' or p.name.startswith('.env.') and p.name not in {'.env.example','.env.sample'} or p.suffix.lower() in {'.pem','.key','.dpapi','.dump'}):
        failed.append(name); continue
    if not p.is_file() or p.stat().st_size>1_000_000: continue
    data=p.read_bytes()
    if b'\0' in data: continue
    if re.search(rb'-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----',data): failed.append(name)
    if re.search(rb'(?m)^\s*(?:POSTGRES_PASSWORD|MFA_ENCRYPTION_KEY)\s*=\s*[A-Za-z0-9_+/=-]{20,}\s*$',data): failed.append(name)
if failed:
    print('Secret hygiene check failed in:', ', '.join(sorted(set(failed))))
    raise SystemExit(1)
print('Tracked secret hygiene checks passed (limited scope).')
