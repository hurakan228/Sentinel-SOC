from datetime import date
from typing import Annotated
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import text
from app.auth import current_user, check_origin, audit
from app.assets import AssetInput

router = APIRouter(prefix='/api/risks', tags=['Risk register'])
Score = Annotated[int, Field(ge=1, le=5, strict=True)]
class RiskInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra='forbid')
    threat_id: int = Field(gt=0)
    likelihood: Score
    financial: Score
    operational: Score
    legal: Score
    reputational: Score
    safety: Score
    rationale: str = Field(min_length=5,max_length=1200)
    treatment: str = Field(min_length=5,max_length=1200)
    owner: str = Field(min_length=2,max_length=120)
    review_date: date
    @field_validator('owner')
    @classmethod
    def named_owner(cls,value):
        return AssetInput.named_owner(value)


def score(body):
    return body.likelihood * max(body.financial,body.operational,body.legal,body.reputational,body.safety)


def band(value):
    return 'Low' if value <= 4 else 'Medium' if value <= 9 else 'High' if value <= 16 else 'Critical'


def init_risks(engine):
    with engine.begin() as c:
        c.execute(text('''CREATE TABLE IF NOT EXISTS soc_risks (
            id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            threat_id BIGINT NOT NULL REFERENCES soc_threats(id),
            likelihood INTEGER NOT NULL CHECK(likelihood BETWEEN 1 AND 5),
            financial INTEGER NOT NULL CHECK(financial BETWEEN 1 AND 5),
            operational INTEGER NOT NULL CHECK(operational BETWEEN 1 AND 5),
            legal INTEGER NOT NULL CHECK(legal BETWEEN 1 AND 5),
            reputational INTEGER NOT NULL CHECK(reputational BETWEEN 1 AND 5),
            safety INTEGER NOT NULL CHECK(safety BETWEEN 1 AND 5),
            rationale TEXT NOT NULL,treatment TEXT NOT NULL,owner VARCHAR(120) NOT NULL,
            review_date DATE NOT NULL,archived BOOLEAN NOT NULL DEFAULT FALSE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),updated_at TIMESTAMPTZ NOT NULL DEFAULT now())'''))
        c.execute(text('CREATE INDEX IF NOT EXISTS soc_risks_threat_idx ON soc_risks(threat_id,archived)'))


def can_write(request:Request,user=Depends(current_user)):
    check_origin(request)
    if user['role'] not in {'admin','engineer'}:
        with request.app.state.engine.begin() as c:
            audit(c,request,user['username'],'risk_write_denied','denied')
        raise HTTPException(403,'Risk changes require Admin or Engineer access')
    return user


def check_threat(c,id):
    if not c.execute(text('''SELECT t.id FROM soc_threats t JOIN soc_assets a ON a.id=t.asset_id
        JOIN soc_asset_zones z ON z.asset_id=a.id WHERE t.id=:id AND NOT t.archived AND NOT a.archived FOR UPDATE OF t,a'''),{'id':id}).first():
        raise HTTPException(409,'Select an active threat with a mapped active asset')


def enrich(row):
    r=dict(row)
    r['impact']=max(r[x] for x in ('financial','operational','legal','reputational','safety'))
    r['inherent']=r['likelihood']*r['impact']
    r['residual']=r['inherent'] # No verified treatment evidence workflow yet.
    r['band']=band(r['inherent'])
    return r

@router.get('')
def list_risks(request:Request,response:Response,user=Depends(current_user)):
    response.headers['Cache-Control']='no-store'
    with request.app.state.engine.connect() as c:
        return [enrich(r) for r in c.execute(text('''SELECT r.*,t.name AS threat_name,t.technique,t.actor,t.weakness,t.consequence,t.archived AS threat_archived,
          a.id AS asset_id,a.name AS asset_name,a.archived AS asset_archived,z.zone FROM soc_risks r JOIN soc_threats t ON t.id=r.threat_id
          JOIN soc_assets a ON a.id=t.asset_id LEFT JOIN soc_asset_zones z ON z.asset_id=a.id ORDER BY r.archived,r.id''')).mappings()]

@router.post('',status_code=201)
def create_risk(body:RiskInput,request:Request,user=Depends(can_write)):
    with request.app.state.engine.begin() as c:
        check_threat(c,body.threat_id)
        row=c.execute(text('''INSERT INTO soc_risks(threat_id,likelihood,financial,operational,legal,reputational,safety,rationale,treatment,owner,review_date)
          VALUES (:threat_id,:likelihood,:financial,:operational,:legal,:reputational,:safety,:rationale,:treatment,:owner,:review_date) RETURNING *'''),body.model_dump()).mappings().one()
        audit(c,request,user['username'],f'risk_created:{row["id"]}','success')
        return enrich(row)

@router.put('/{risk_id}')
def update_risk(risk_id:int,body:RiskInput,request:Request,user=Depends(can_write)):
    with request.app.state.engine.begin() as c:
        check_threat(c,body.threat_id)
        row=c.execute(text('''UPDATE soc_risks SET threat_id=:threat_id,likelihood=:likelihood,financial=:financial,operational=:operational,legal=:legal,
          reputational=:reputational,safety=:safety,rationale=:rationale,treatment=:treatment,owner=:owner,review_date=:review_date,updated_at=now()
          WHERE id=:id AND NOT archived RETURNING *'''),{**body.model_dump(),'id':risk_id}).mappings().first()
        if row is None: raise HTTPException(404,'Active risk not found')
        audit(c,request,user['username'],f'risk_updated:{risk_id}','success')
        return enrich(row)

@router.post('/{risk_id}/archive')
def archive_risk(risk_id:int,request:Request,user=Depends(can_write)):
    with request.app.state.engine.begin() as c:
        row=c.execute(text('UPDATE soc_risks SET archived=TRUE,updated_at=now() WHERE id=:id AND NOT archived RETURNING *'),{'id':risk_id}).mappings().first()
        if row is None: raise HTTPException(404,'Active risk not found')
        audit(c,request,user['username'],f'risk_archived:{risk_id}','success')
        return enrich(row)
