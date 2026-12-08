from typing import Literal
from datetime import date
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator, field_validator
from sqlalchemy import text
from app.auth import current_user, check_origin, audit
from app.assets import AssetInput

router=APIRouter(prefix='/api/controls',tags=['Security controls'])
CLAUSES={'A.5.9':'Inventory of information and associated assets','A.5.12':'Classification of information','A.5.18':'Access rights','A.8.5':'Secure authentication','A.8.13':'Information backup','A.8.15':'Logging','A.8.16':'Monitoring activities','A.8.24':'Use of cryptography','A.8.28':'Secure coding','A.8.32':'Change management'}

class ControlInput(BaseModel):
    model_config=ConfigDict(str_strip_whitespace=True,extra='forbid')
    risk_id:int=Field(gt=0)
    family:Literal['Confidentiality','Integrity','Availability']
    clause:str
    name:str=Field(min_length=3,max_length=160)
    objective:str=Field(min_length=5,max_length=1200)
    scope_in:str=Field(min_length=3,max_length=800)
    scope_out:str=Field(min_length=3,max_length=800)
    implementation:str=Field(min_length=3,max_length=1200)
    owner:str=Field(min_length=2,max_length=120)
    maturity:int=Field(ge=1,le=5,strict=True)
    evidence:str=Field(default='',max_length=2000)
    evidence_date:date|None=None
    next_step:str=Field(min_length=5,max_length=1200)
    frequency:str=Field(min_length=3,max_length=120)
    primary:bool=False
    @field_validator('owner')
    @classmethod
    def owner_valid(cls,v): return AssetInput.named_owner(v)
    @model_validator(mode='after')
    def check(self):
        if self.clause not in CLAUSES: raise ValueError('Choose a baseline clause')
        if self.maturity>1 and (not self.evidence or not self.evidence_date): raise ValueError('Maturity above level 1 requires dated evidence')
        if self.evidence_date and self.evidence_date>date.today(): raise ValueError('Evidence date cannot be in the future')
        if self.primary and self.family=='Availability': raise ValueError('Primary plans are for confidentiality and integrity')
        return self

def init_controls(engine):
    with engine.begin() as c:
        c.execute(text('''CREATE TABLE IF NOT EXISTS soc_controls (
        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,risk_id BIGINT NOT NULL REFERENCES soc_risks(id),
        family TEXT NOT NULL CHECK(family IN ('Confidentiality','Integrity','Availability')),clause TEXT NOT NULL,name TEXT NOT NULL,
        objective TEXT NOT NULL,scope_in TEXT NOT NULL,scope_out TEXT NOT NULL,implementation TEXT NOT NULL,owner TEXT NOT NULL,
        maturity INT NOT NULL CHECK(maturity BETWEEN 1 AND 5),evidence TEXT NOT NULL,evidence_date DATE,next_step TEXT NOT NULL,
        frequency TEXT NOT NULL,"primary" BOOLEAN NOT NULL DEFAULT FALSE,archived BOOLEAN NOT NULL DEFAULT FALSE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),updated_at TIMESTAMPTZ NOT NULL DEFAULT now())'''))
        c.execute(text('CREATE UNIQUE INDEX IF NOT EXISTS soc_controls_primary_idx ON soc_controls(family) WHERE "primary" AND NOT archived'))
        c.execute(text('CREATE UNIQUE INDEX IF NOT EXISTS soc_controls_risk_family_idx ON soc_controls(risk_id,family) WHERE NOT archived'))

def write_access(request:Request,user=Depends(current_user)):
    check_origin(request)
    if user['role'] not in {'admin','engineer'}:
        with request.app.state.engine.begin() as c: audit(c,request,user['username'],'control_write_denied','denied')
        raise HTTPException(403,'Control changes require Admin or Engineer access')
    return user

def validate_reference(c,body,id=0):
    if not c.execute(text('SELECT id FROM soc_risks WHERE id=:r AND NOT archived FOR UPDATE'),{'r':body.risk_id}).first(): raise HTTPException(409,'Select an active risk')
    if c.execute(text('SELECT id FROM soc_controls WHERE risk_id=:r AND family=:f AND NOT archived AND id<>:id'),{'r':body.risk_id,'f':body.family,'id':id}).first(): raise HTTPException(409,'This family already has a control for the risk')
    if body.primary and c.execute(text('SELECT id FROM soc_controls WHERE family=:f AND "primary" AND NOT archived AND id<>:id'),{'f':body.family,'id':id}).first(): raise HTTPException(409,'A primary control already exists in this family')

@router.get('')
def list_controls(request:Request,response:Response,user=Depends(current_user)):
    response.headers['Cache-Control']='no-store'
    with request.app.state.engine.connect() as c:
        return [dict(r) for r in c.execute(text('''SELECT c.*,r.archived AS risk_archived,t.name AS threat_name FROM soc_controls c JOIN soc_risks r ON r.id=c.risk_id JOIN soc_threats t ON t.id=r.threat_id ORDER BY c.archived,c.id''')).mappings()]

@router.post('',status_code=201)
def create_control(body:ControlInput,request:Request,user=Depends(write_access)):
    from sqlalchemy.exc import IntegrityError
    try:
        with request.app.state.engine.begin() as c:
            validate_reference(c,body)

            row=c.execute(text('INSERT INTO soc_controls("risk_id","family","clause","name","objective","scope_in","scope_out","implementation","owner","maturity","evidence","evidence_date","next_step","frequency","primary") VALUES (:risk_id,:family,:clause,:name,:objective,:scope_in,:scope_out,:implementation,:owner,:maturity,:evidence,:evidence_date,:next_step,:frequency,:primary) RETURNING *'),body.model_dump()).mappings().one()
            audit(c,request,user['username'],f'control_created:{row["id"]}','success')
            return dict(row)
    except IntegrityError: raise HTTPException(409,'Conflicting active or primary control')

@router.put('/{id}')
def update_control(id:int,body:ControlInput,request:Request,user=Depends(write_access)):
    from sqlalchemy.exc import IntegrityError
    try:
        with request.app.state.engine.begin() as c:
            validate_reference(c,body,id)

            row=c.execute(text('UPDATE soc_controls SET "risk_id"=:risk_id,"family"=:family,"clause"=:clause,"name"=:name,"objective"=:objective,"scope_in"=:scope_in,"scope_out"=:scope_out,"implementation"=:implementation,"owner"=:owner,"maturity"=:maturity,"evidence"=:evidence,"evidence_date"=:evidence_date,"next_step"=:next_step,"frequency"=:frequency,"primary"=:primary,updated_at=now() WHERE id=:id AND NOT archived RETURNING *'),{**body.model_dump(),'id':id}).mappings().first()
            if row is None: raise HTTPException(404,'Active control not found')
            audit(c,request,user['username'],f'control_updated:{id}','success');return dict(row)
    except IntegrityError: raise HTTPException(409,'Conflicting active or primary control')

@router.post('/{id}/archive')
def archive_control(id:int,request:Request,user=Depends(write_access)):
    with request.app.state.engine.begin() as c:
        row=c.execute(text('UPDATE soc_controls SET archived=TRUE,updated_at=now() WHERE id=:id AND NOT archived RETURNING id'),{'id':id}).first()
        if not row: raise HTTPException(404,'Active control not found')
        audit(c,request,user['username'],f'control_archived:{id}','success');return {'id':id}
