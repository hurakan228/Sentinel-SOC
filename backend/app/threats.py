from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import text
from app.auth import current_user, check_origin, audit
from app.assets import AssetInput

router = APIRouter(prefix='/api/threats', tags=['Threat model'])
Technique = Literal['T1595','T1190','T1566','T1195','T1078','T1110','T1068','T1021','T1213','T1567','T1485','T1486']
class ThreatInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra='forbid')
    asset_id: int = Field(gt=0)
    name: str = Field(min_length=3,max_length=160)
    technique: Technique
    actor: str = Field(min_length=3,max_length=160)
    weakness: str = Field(min_length=5,max_length=600)
    consequence: str = Field(min_length=5,max_length=600)
    mitigation: str = Field(min_length=5,max_length=600)
    owner: str = Field(min_length=2,max_length=120)
    cia: Literal['Confidentiality','Integrity','Availability']
    @field_validator('owner')
    @classmethod
    def named_owner(cls, value):
        return AssetInput.named_owner(value)


def init_threats(engine):
    with engine.begin() as c:
        c.execute(text('''CREATE TABLE IF NOT EXISTS soc_threats (
            id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            asset_id BIGINT NOT NULL REFERENCES soc_assets(id),
            name VARCHAR(160) NOT NULL, technique VARCHAR(12) NOT NULL,
            actor VARCHAR(160) NOT NULL, weakness TEXT NOT NULL, consequence TEXT NOT NULL,
            mitigation TEXT NOT NULL, owner VARCHAR(120) NOT NULL,
            cia VARCHAR(20) NOT NULL CHECK(cia IN ('Confidentiality','Integrity','Availability')),
            archived BOOLEAN NOT NULL DEFAULT FALSE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now())'''))
        c.execute(text('CREATE INDEX IF NOT EXISTS soc_threats_asset_idx ON soc_threats(asset_id,archived)'))

def can_write(request: Request, user=Depends(current_user)):
    check_origin(request)
    if user['role'] not in {'admin','engineer'}:
        with request.app.state.engine.begin() as c:
            audit(c,request,user['username'],'threat_write_denied','denied')
        raise HTTPException(403,'Threat changes require Admin or Engineer access')
    return user

def check_asset(c, asset_id):
    if not c.execute(text('SELECT id FROM soc_assets WHERE id=:id AND NOT archived FOR UPDATE'),{'id':asset_id}).first():
        raise HTTPException(404,'Active asset not found')
    if not c.execute(text('SELECT zone FROM soc_asset_zones WHERE asset_id=:id'),{'id':asset_id}).first():
        raise HTTPException(409,'Assign the asset to a security zone first')

@router.get('')
def list_threats(request: Request,response: Response,user=Depends(current_user)):
    response.headers['Cache-Control']='no-store'
    with request.app.state.engine.connect() as c:
        return [dict(r) for r in c.execute(text('''SELECT t.*,a.name AS asset_name,a.archived AS asset_archived,z.zone
            FROM soc_threats t JOIN soc_assets a ON a.id=t.asset_id
            LEFT JOIN soc_asset_zones z ON z.asset_id=a.id ORDER BY t.archived,t.id''')).mappings()]

@router.post('',status_code=201)
def create_threat(body:ThreatInput,request:Request,user=Depends(can_write)):
    with request.app.state.engine.begin() as c:
        check_asset(c,body.asset_id)
        row=c.execute(text('''INSERT INTO soc_threats(asset_id,name,technique,actor,weakness,consequence,mitigation,owner,cia)
            VALUES (:asset_id,:name,:technique,:actor,:weakness,:consequence,:mitigation,:owner,:cia) RETURNING id,asset_id,name,technique,actor,weakness,consequence,mitigation,owner,cia,archived,created_at,updated_at'''),body.model_dump()).mappings().one()
        audit(c,request,user['username'],f'threat_created:{row["id"]}','success')
        return dict(row)

@router.put('/{threat_id}')
def update_threat(threat_id:int,body:ThreatInput,request:Request,user=Depends(can_write)):
    with request.app.state.engine.begin() as c:
        check_asset(c,body.asset_id)
        row=c.execute(text('''UPDATE soc_threats SET asset_id=:asset_id,name=:name,technique=:technique,actor=:actor,
          weakness=:weakness,consequence=:consequence,mitigation=:mitigation,owner=:owner,cia=:cia,updated_at=now()
          WHERE id=:id AND NOT archived RETURNING id,asset_id,name,technique,actor,weakness,consequence,mitigation,owner,cia,archived,created_at,updated_at'''),{**body.model_dump(),'id':threat_id}).mappings().first()
        if row is None: raise HTTPException(404,'Active scenario not found')
        audit(c,request,user['username'],f'threat_updated:{threat_id}','success')
        return dict(row)

@router.post('/{threat_id}/archive')
def archive_threat(threat_id:int,request:Request,user=Depends(can_write)):
    with request.app.state.engine.begin() as c:
        row=c.execute(text('UPDATE soc_threats SET archived=TRUE,updated_at=now() WHERE id=:id AND NOT archived RETURNING id,asset_id,name,technique,actor,weakness,consequence,mitigation,owner,cia,archived,created_at,updated_at'),{'id':threat_id}).mappings().first()
        if row is None: raise HTTPException(404,'Active scenario not found')
        audit(c,request,user['username'],f'threat_archived:{threat_id}','success')
        return dict(row)
