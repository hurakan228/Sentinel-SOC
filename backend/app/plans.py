import json
from datetime import date
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import text
from app.auth import current_user, audit
from app.controls import write_access
from app.assets import AssetInput

router=APIRouter(prefix='/api/plans',tags=['Implementation plans and KPIs'])
class Model(BaseModel):
    model_config=ConfigDict(str_strip_whitespace=True,extra='forbid',allow_inf_nan=False)
class Task(Model):
    task:str=Field(min_length=3,max_length=500)
    tool:str=Field(min_length=2,max_length=200)
    owner:str=Field(min_length=2,max_length=120)
    due:date
    exit_criterion:str=Field(min_length=5,max_length=800)
    @field_validator('owner')
    @classmethod
    def named(cls,v): return AssetInput.named_owner(v)
class Plan(Model):
    control_id:int=Field(gt=0)
    target_level:int=Field(ge=1,le=5,strict=True)
    design:str=Field(min_length=5,max_length=1500)
    tasks:list[Task]=Field(min_length=1,max_length=12)
    operation:str=Field(min_length=5,max_length=1500)
class KPI(Model):
    control_id:int=Field(gt=0)
    name:str=Field(min_length=3,max_length=160)
    source:str=Field(min_length=3,max_length=500)
    cadence:str=Field(min_length=3,max_length=100)
    target:float
    comparison:Literal['>=','<=']
    unit:str=Field(min_length=1,max_length=40)
    consequence:str=Field(min_length=5,max_length=500)
    owner:str=Field(min_length=2,max_length=120)
    kind:Literal['Leading','Lagging']
    @field_validator('owner')
    @classmethod
    def named(cls,v): return AssetInput.named_owner(v)
class Measurement(Model):
    value:float
    evidence:str=Field(min_length=5,max_length=1000)


def init_plans(engine):
    with engine.begin() as c:
        c.execute(text('''CREATE TABLE IF NOT EXISTS soc_plans(control_id BIGINT PRIMARY KEY REFERENCES soc_controls(id), baseline_level INT NOT NULL, baseline_evidence TEXT NOT NULL, target_level INT NOT NULL, design TEXT NOT NULL, tasks JSONB NOT NULL, operation TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now())'''))
        c.execute(text('''CREATE TABLE IF NOT EXISTS soc_kpis(id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, control_id BIGINT NOT NULL REFERENCES soc_plans(control_id), name TEXT NOT NULL, source TEXT NOT NULL, cadence TEXT NOT NULL, target DOUBLE PRECISION NOT NULL, comparison TEXT NOT NULL, unit TEXT NOT NULL, consequence TEXT NOT NULL, owner TEXT NOT NULL, kind TEXT NOT NULL, UNIQUE(control_id,name))'''))
        c.execute(text('''CREATE TABLE IF NOT EXISTS soc_kpi_measurements(id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,kpi_id BIGINT NOT NULL REFERENCES soc_kpis(id), value DOUBLE PRECISION NOT NULL, evidence TEXT NOT NULL, recorded_by TEXT NOT NULL, recorded_at TIMESTAMPTZ NOT NULL DEFAULT now())'''))

def require_primary(c,id):
    row=c.execute(text('''SELECT c.* FROM soc_controls c JOIN soc_risks r ON r.id=c.risk_id WHERE c.id=:id AND c."primary" AND NOT c.archived AND NOT r.archived AND c.family IN ('Confidentiality','Integrity') FOR UPDATE OF c'''),{'id':id}).mappings().first()
    if row is None: raise HTTPException(409,'Select an active primary confidentiality or integrity control')
    return row

@router.get('')
def get_plans(request:Request,user=Depends(current_user)):
    with request.app.state.engine.connect() as c:
        plans=[dict(r) for r in c.execute(text('SELECT * FROM soc_plans ORDER BY control_id')).mappings()]
        kpis=[dict(r) for r in c.execute(text('''SELECT k.*,m.value,m.evidence,m.recorded_by,m.recorded_at FROM soc_kpis k LEFT JOIN LATERAL (SELECT * FROM soc_kpi_measurements WHERE kpi_id=k.id ORDER BY id DESC LIMIT 1) m ON TRUE ORDER BY k.id''')).mappings()]
    return {'plans':plans,'kpis':kpis}

@router.put('')
def save_plan(body:Plan,request:Request,user=Depends(write_access)):
    with request.app.state.engine.begin() as c:
        control=require_primary(c,body.control_id)
        old=c.execute(text('SELECT baseline_level FROM soc_plans WHERE control_id=:id'),{'id':body.control_id}).scalar_one_or_none()
        baseline=old if old is not None else control['maturity']
        if body.target_level<baseline: raise HTTPException(422,'Target cannot be below baseline')
        p=body.model_dump(mode='json');p['tasks']=json.dumps(p['tasks']);p['baseline_level']=baseline;p['baseline_evidence']=control['evidence'] or 'No evidence recorded';
        c.execute(text('''INSERT INTO soc_plans(control_id,baseline_level,baseline_evidence,target_level,design,tasks,operation) VALUES (:control_id,:baseline_level,:baseline_evidence,:target_level,:design,CAST(:tasks AS jsonb),:operation) ON CONFLICT(control_id) DO UPDATE SET target_level=EXCLUDED.target_level,design=EXCLUDED.design,tasks=EXCLUDED.tasks,operation=EXCLUDED.operation,updated_at=now()'''),p)
        audit(c,request,user['username'],f'plan_saved:{body.control_id}','success')
    return {'control_id':body.control_id}

@router.post('/kpis',status_code=201)
def create_kpi(body:KPI,request:Request,user=Depends(write_access)):
    from sqlalchemy.exc import IntegrityError
    try:
        with request.app.state.engine.begin() as c:
            require_primary(c,body.control_id)
            if not c.execute(text('SELECT control_id FROM soc_plans WHERE control_id=:id'),{'id':body.control_id}).first(): raise HTTPException(409,'Save the implementation plan first')
            c.execute(text('LOCK TABLE soc_kpis IN SHARE ROW EXCLUSIVE MODE'))
            if c.execute(text('SELECT count(*) FROM soc_kpis')).scalar_one()>=5: raise HTTPException(409,'Course KPI limit is five')
            p=body.model_dump()
            id=c.execute(text('INSERT INTO soc_kpis(control_id,name,source,cadence,target,comparison,unit,consequence,owner,kind) VALUES (:control_id,:name,:source,:cadence,:target,:comparison,:unit,:consequence,:owner,:kind) RETURNING id'),p).scalar_one()
            audit(c,request,user['username'],f'kpi_created:{id}','success')
            return {'id':id}
    except IntegrityError: raise HTTPException(409,'KPI already exists')

@router.post('/kpis/{id}/measurements')
def measure(id:int,body:Measurement,request:Request,user=Depends(write_access)):
    with request.app.state.engine.begin() as c:
        k=c.execute(text('SELECT * FROM soc_kpis WHERE id=:id'),{'id':id}).mappings().first()
        if not k: raise HTTPException(404,'KPI not found')
        require_primary(c,k['control_id'])
        c.execute(text('INSERT INTO soc_kpi_measurements(kpi_id,value,evidence,recorded_by) VALUES (:id,:value,:evidence,:actor)'),{'id':id,**body.model_dump(),'actor':user['username']})
        audit(c,request,user['username'],f'kpi_measured:{id}','success')
    return {'id':id}
