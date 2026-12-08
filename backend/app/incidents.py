from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import text
from app.auth import audit
from app.monitoring import read_access, write_access

router = APIRouter(prefix='/api/incidents', tags=['Incident response'])
STEPS = ('Detect', 'Declare', 'Contain', 'Eradicate', 'Recover', 'Learn')

class IncidentInput(BaseModel):
    alert_id: int = Field(gt=0)
    lead: str = Field(min_length=2, max_length=120)
    responder: str = Field(min_length=2, max_length=120)
    communicator: str = Field(min_length=2, max_length=120)
    scenario: str = Field(min_length=8, max_length=1500)
    @field_validator('lead','responder','communicator','scenario',mode='before')
    @classmethod
    def strip(cls,v):
        return v.strip() if isinstance(v,str) else v
    @model_validator(mode='after')
    def separate_roles(self):
        if self.lead.casefold() == self.responder.casefold():
            raise ValueError('Incident lead and responder must be different people')
        return self

class StepInput(BaseModel):
    step: int = Field(ge=1,le=6)
    note: str = Field(min_length=12,max_length=2000)
    @field_validator('note',mode='before')
    @classmethod
    def strip(cls,v): return v.strip() if isinstance(v,str) else v

def next_step(completed):
    return completed+1 if 0 <= completed < len(STEPS) else None

def init_incidents(engine):
    with engine.begin() as c:
        c.execute(text('''CREATE TABLE IF NOT EXISTS soc_incidents (
          id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
          alert_id BIGINT NOT NULL UNIQUE REFERENCES soc_alerts(id),
          lead TEXT NOT NULL, responder TEXT NOT NULL, communicator TEXT NOT NULL,
          scenario TEXT NOT NULL, created_by TEXT NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
          completed_steps INTEGER NOT NULL DEFAULT 0 CHECK(completed_steps BETWEEN 0 AND 6),
          recovered_at TIMESTAMPTZ, closed_at TIMESTAMPTZ)'''))
        c.execute(text('''CREATE TABLE IF NOT EXISTS soc_incident_steps (
          incident_id BIGINT NOT NULL REFERENCES soc_incidents(id),
          step INTEGER NOT NULL CHECK(step BETWEEN 1 AND 6),
          note TEXT NOT NULL, recorded_by TEXT NOT NULL,
          recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
          PRIMARY KEY(incident_id,step))'''))

@router.get('')
def list_incidents(request: Request, response: Response, user=Depends(read_access)):
    response.headers['Cache-Control']='no-store'
    with request.app.state.engine.connect() as c:
        rows=c.execute(text('''SELECT i.*,a.title,a.severity,a.actor,a.rule_id,a.detected_at,a.first_event
          FROM soc_incidents i JOIN soc_alerts a ON i.alert_id=a.id ORDER BY i.created_at DESC''')).mappings()
        return [dict(r) for r in rows]

@router.get('/{incident_id}/timeline')
def timeline(incident_id:int,request:Request,response:Response,user=Depends(read_access)):
    response.headers['Cache-Control']='no-store'
    with request.app.state.engine.connect() as c:
        if not c.execute(text('SELECT id FROM soc_incidents WHERE id=:id'),{'id':incident_id}).first():
            raise HTTPException(404,'Incident not found')
        return [dict(r) for r in c.execute(text('SELECT * FROM soc_incident_steps WHERE incident_id=:id ORDER BY step'),{'id':incident_id}).mappings()]

@router.post('',status_code=201)
def create_incident(data:IncidentInput,request:Request,user=Depends(write_access)):
    with request.app.state.engine.begin() as c:
        if not c.execute(text('SELECT id FROM soc_alerts WHERE id=:id'),{'id':data.alert_id}).first():
            raise HTTPException(404,'Alert not found')
        row=c.execute(text('''INSERT INTO soc_incidents(alert_id,lead,responder,communicator,scenario,created_by)
          VALUES(:alert_id,:lead,:responder,:communicator,:scenario,:created_by)
          ON CONFLICT(alert_id) DO NOTHING RETURNING id'''),dict(data.model_dump(),created_by=user['username'])).first()
        if not row: raise HTTPException(409,'An incident already exists for this alert')
        audit(c,request,user['username'],f'incident_created:{row.id}','success')
        return {'id':row.id}

@router.post('/{incident_id}/steps')
def record_step(incident_id:int,data:StepInput,request:Request,user=Depends(write_access)):
    with request.app.state.engine.begin() as c:
        row=c.execute(text('SELECT completed_steps FROM soc_incidents WHERE id=:id FOR UPDATE'),{'id':incident_id}).first()
        if not row: raise HTTPException(404,'Incident not found')
        if next_step(row.completed_steps) != data.step: raise HTTPException(409,'Complete the next runbook step in order')
        c.execute(text('''INSERT INTO soc_incident_steps(incident_id,step,note,recorded_by)
          VALUES(:id,:step,:note,:actor)'''),dict(id=incident_id,step=data.step,note=data.note,actor=user['username']))
        c.execute(text('''UPDATE soc_incidents SET completed_steps=:step,
          recovered_at=CASE WHEN :step=5 THEN now() ELSE recovered_at END,
          closed_at=CASE WHEN :step=6 THEN now() ELSE closed_at END WHERE id=:id'''),dict(id=incident_id,step=data.step))
        audit(c,request,user['username'],f'incident_step:{incident_id}:{data.step}','success')
    return {'id':incident_id}
