"""Import only interrupted WAF transactions; never copy request bodies or payloads."""
import ipaddress
import json
import os
from uuid import NAMESPACE_URL, uuid5
from sqlalchemy import text


def parse_block(raw):
    try:
        tx = json.loads(raw)['transaction']
        if tx.get('is_interrupted') is not True or int(tx['response']['http_code']) != 403:
            return None
        uid = str(tx['unique_id'])
        if not uid or len(uid) > 128:
            return None
        ip = str(ipaddress.ip_address(tx['client_ip']))
        tags = {tag for m in tx.get('messages', []) for tag in m.get('details', {}).get('tags', [])}
        kind = 'sqli' if 'attack-sqli' in tags else 'xss' if 'attack-xss' in tags else 'other'
        event_id = uuid5(NAMESPACE_URL, 'sentinel-waf:' + uid)
        # This is the WAF's TCP peer (usually the reverse proxy), not a verified end-user IP.
        return dict(id=event_id, rid=event_id, actor='waf:' + ip, ip=ip, event='waf_blocked:' + kind)
    except (ValueError, TypeError, KeyError, AttributeError):
        return None


def init_waf_events(engine):
    with engine.begin() as c:
        c.execute(text("""CREATE TABLE IF NOT EXISTS soc_waf_cursor (
          id INTEGER PRIMARY KEY CHECK (id=1), inode BIGINT NOT NULL, byte_offset BIGINT NOT NULL)"""))
        c.execute(text('INSERT INTO soc_waf_cursor VALUES(1,0,0) ON CONFLICT DO NOTHING'))


def ingest(engine):
    path = os.environ.get('WAF_AUDIT_PATH')
    if not path:
        return
    with open(path, 'rb') as log, engine.begin() as c:
        stat = os.fstat(log.fileno())
        row = c.execute(text('SELECT inode,byte_offset FROM soc_waf_cursor WHERE id=1 FOR UPDATE')).one()
        offset = row.byte_offset if row.inode == stat.st_ino and row.byte_offset <= stat.st_size else 0
        log.seek(offset)
        for _ in range(500):
            raw = log.readline()
            if not raw or not raw.endswith(b'\n'):
                break  # retry partial records next poll
            offset = log.tell()
            event = parse_block(raw)
            if event:
                c.execute(text("""INSERT INTO soc_audit(id,actor,event,source_ip,result,request_id)
                  VALUES(:id,:actor,:event,:ip,'denied',:rid) ON CONFLICT(id) DO NOTHING"""), event)
        c.execute(text('UPDATE soc_waf_cursor SET inode=:inode,byte_offset=:offset WHERE id=1'),
                  dict(inode=stat.st_ino,offset=offset))
