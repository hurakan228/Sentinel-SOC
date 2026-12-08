"""Local operator CLI; no public write endpoint for recovery evidence."""
import json
import os
import sys
from uuid import uuid4
from sqlalchemy import create_engine, text
from app.recovery import RecoveryRecord, init_recovery

def main():
    report = RecoveryRecord.model_validate_json(sys.stdin.read())
    engine = create_engine(os.environ['DATABASE_URL'])
    init_recovery(engine)
    values = report.model_dump()
    values['counts'] = json.dumps(values['counts'])
    with engine.begin() as c:
        c.execute(text('''INSERT INTO soc_recovery (backup_id,started_at,backup_seconds,encrypted_bytes,sha256,restore_status,restore_seconds,counts)
        VALUES (:backup_id,:started_at,:backup_seconds,:encrypted_bytes,:sha256,:restore_status,:restore_seconds,CAST(:counts AS JSONB))'''),values)
        for event,result in [('backup_success','success'),('restore_'+report.restore_status,'success' if report.restore_status=='passed' else 'failed')]:
            c.execute(text('INSERT INTO soc_audit(id,actor,event,source_ip,result,request_id) VALUES (:id,:actor,:event,:ip,:result,:rid)'), {'id':uuid4(),'actor':'local-recovery-cli','event':event,'ip':'local','result':result,'rid':uuid4()})
    print('Recovery evidence recorded.')

if __name__=='__main__':
    main()
