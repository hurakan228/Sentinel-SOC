from datetime import datetime, timezone
from uuid import uuid4
import pytest
from pydantic import ValidationError
from app.recovery import RecoveryRecord

TABLES = ['soc_users','soc_sessions','soc_assets','soc_threats','soc_risks','soc_controls','soc_alerts','soc_incidents','soc_audit']
def payload():
    return dict(backup_id=uuid4(),started_at=datetime.now(timezone.utc),backup_seconds=1,encrypted_bytes=100,sha256='a'*64,restore_status='passed',restore_seconds=2,counts=dict.fromkeys(TABLES,0))

def test_complete_restore_record():
    assert RecoveryRecord(**payload()).restore_status == 'passed'

def test_missing_tables_rejected():
    p=payload();p['counts']={}
    with pytest.raises(ValidationError): RecoveryRecord(**p)

def test_session_restore_rejected():
    p=payload();p['counts']['soc_sessions']=1
    with pytest.raises(ValidationError): RecoveryRecord(**p)

def test_failed_restore_record():
    p=payload();p['restore_status']='failed';p['counts']={}
    assert RecoveryRecord(**p).restore_status == 'failed'
