"""Separate append-only copy of the operational audit table. No API or public port."""
import argparse
import hashlib
import json
import logging
import os
import time
from datetime import timezone
from sqlalchemy import create_engine, text

LOG = logging.getLogger(__name__)
FIELDS = ('id', 'occurred_at', 'actor', 'event', 'source_ip', 'result', 'request_id')
SOURCE = text('SELECT id,occurred_at,actor,event,source_ip,result,request_id FROM public.soc_audit ORDER BY occurred_at,id')
ARCHIVE = text('SELECT id,occurred_at,actor,event,source_ip,result,request_id,sha256 FROM public.audit_archive')
INSERT = text('''INSERT INTO public.audit_archive(id,occurred_at,actor,event,source_ip,result,request_id,sha256)
    VALUES (:id,:occurred_at,:actor,:event,:source_ip,:result,:request_id,:sha256) ON CONFLICT (id) DO NOTHING''')


def fingerprint(row):
    stamp = row['occurred_at']
    if stamp.tzinfo is None:
        raise ValueError('Timestamp must include a timezone')
    values = [str(row['id']), stamp.astimezone(timezone.utc).isoformat(timespec='microseconds'),
              row['actor'], row['event'], row['source_ip'], row['result'], str(row['request_id'])]
    return hashlib.sha256(json.dumps(values, ensure_ascii=False, separators=(',', ':')).encode('utf-8')).hexdigest()


def compare(source, archive):
    s = {str(r['id']): fingerprint(r) for r in source}
    a = {str(r['id']): r for r in archive}
    invalid = sum(fingerprint(r) != r['sha256'] for r in a.values())
    changed = sum(s[k] != fingerprint(a[k]) for k in s.keys() & a.keys())
    return {'source_rows': len(s), 'archive_rows': len(a), 'missing_from_archive': len(s.keys() - a.keys()),
            'archive_only': len(a.keys() - s.keys()), 'changed': changed, 'invalid_hashes': invalid}


def rows(engine, query):
    with engine.connect() as c:
        return list(c.execute(query).mappings())


def replicate(source, archive):
    current = rows(source, SOURCE)
    if current:
        with archive.begin() as c:
            c.execute(INSERT, [{**dict(r), 'sha256': fingerprint(r)} for r in current])
    return len(current)


def check(source, archive):
    result = compare(rows(source, SOURCE), rows(archive, ARCHIVE))
    with source.connect() as c:
        source_ok = c.execute(text("""SELECT has_table_privilege(current_user,'public.soc_audit','SELECT')
          AND NOT has_table_privilege(current_user,'public.soc_audit','INSERT,UPDATE,DELETE,TRUNCATE')
          AND NOT has_table_privilege(current_user,'public.soc_users','SELECT')
          AND NOT has_schema_privilege(current_user,'public','CREATE')""")).scalar_one()
    with archive.connect() as c:
        archive_ok = c.execute(text("""SELECT has_table_privilege(current_user,'public.audit_archive','SELECT')
          AND has_table_privilege(current_user,'public.audit_archive','INSERT')
          AND NOT has_table_privilege(current_user,'public.audit_archive','UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
          AND NOT has_schema_privilege(current_user,'public','CREATE')""")).scalar_one()
    result.update(source_read_only=source_ok, archive_append_only=archive_ok)
    print(json.dumps(result, indent=2), flush=True)
    return source_ok and archive_ok and not any(result[k] for k in ('missing_from_archive','archive_only','changed','invalid_hashes'))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['run', 'verify'])
    mode = parser.parse_args().mode
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    source = create_engine(os.environ['AUDIT_SOURCE_URL'], pool_pre_ping=True, hide_parameters=True, connect_args={'connect_timeout': 5})
    archive = create_engine(os.environ['AUDIT_ARCHIVE_URL'], pool_pre_ping=True, hide_parameters=True, connect_args={'connect_timeout': 5})
    try:
        if mode == 'verify':
            # Run a fresh copy to reduce ordinary replication delay. If live writes race
            # with verification, repeat during a quiet interval; never overwrite old rows.
            replicate(source, archive)
            raise SystemExit(0 if check(source, archive) else 1)
        while True:
            try:
                replicate(source, archive)
            except Exception as exc:
                # Avoid logging connection URLs, SQL data or passwords.
                LOG.error('Audit replication failed: %s; retrying', type(exc).__name__)
            time.sleep(10)
    finally:
        source.dispose()
        archive.dispose()


if __name__ == '__main__':
    main()
