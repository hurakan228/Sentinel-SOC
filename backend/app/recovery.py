from datetime import datetime
from typing import Literal
from uuid import UUID
from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import text
from app.auth import require_admin

router = APIRouter(prefix='/api/recovery', tags=['Backup and recovery'])

class RecoveryRecord(BaseModel):
    backup_id: UUID
    started_at: datetime
    backup_seconds: float = Field(ge=0)
    encrypted_bytes: int = Field(gt=0)
    sha256: str = Field(pattern=r'^[a-fA-F0-9]{64}$')
    restore_status: Literal['passed','failed']
    restore_seconds: float = Field(ge=0)
    counts: dict[str,int] = Field(default_factory=dict)
    @model_validator(mode='after')
    def validate_counts(self):
        expected = {'soc_users','soc_sessions','soc_assets','soc_threats','soc_risks','soc_controls','soc_alerts','soc_incidents','soc_audit'}
        if self.restore_status == 'passed' and (set(self.counts) != expected or self.counts.get('soc_sessions') != 0 or any(v < 0 for v in self.counts.values())):
            raise ValueError('Successful restore requires all expected table counts and no active sessions')
        return self

def init_recovery(engine):
    with engine.begin() as c:
        c.execute(text('''CREATE TABLE IF NOT EXISTS soc_recovery (
            backup_id UUID PRIMARY KEY, started_at TIMESTAMPTZ NOT NULL,
            backup_seconds DOUBLE PRECISION NOT NULL, encrypted_bytes BIGINT NOT NULL,
            sha256 TEXT NOT NULL, restore_status TEXT NOT NULL, restore_seconds DOUBLE PRECISION NOT NULL,
            counts JSONB NOT NULL, recorded_at TIMESTAMPTZ NOT NULL DEFAULT now())'''))

@router.get('')
def records(request: Request, response: Response, user=Depends(require_admin)):
    response.headers['Cache-Control']='no-store'
    with request.app.state.engine.connect() as c:
        return [dict(row) for row in c.execute(text('SELECT * FROM soc_recovery ORDER BY started_at DESC LIMIT 100')).mappings()]
