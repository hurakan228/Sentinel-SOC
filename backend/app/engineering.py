from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import text
from app.auth import current_user, audit
from app.controls import write_access
from app.assets import AssetInput

router = APIRouter(prefix='/api/engineering', tags=['Engineering'])
class Card(BaseModel):
    model_config=ConfigDict(str_strip_whitespace=True, extra='forbid')
    title:str=Field(min_length=3,max_length=160)
    owner:str=Field(min_length=2,max_length=120)
    lane:Literal['Product / BA','Frontend / QA','Backend / Data','Platform / Security']
    epic:Literal['Initial','Repeatable','Defined','Managed','Optimized']
    status:Literal['Backlog','Ready','Doing','Review','Done']='Backlog'
    criterion:str=Field(min_length=5,max_length=600)
    evidence:str=Field(default='',max_length=1000)
    @field_validator('owner')
    @classmethod
    def named(cls,v): return AssetInput.named_owner(v)
    @field_validator('evidence')
    @classmethod
    def clean(cls,v): return v.strip()

class Assignment(BaseModel):
    model_config=ConfigDict(str_strip_whitespace=True,extra='forbid')
    owner:str=Field(min_length=2,max_length=120)
    failure:str=Field(min_length=5,max_length=500)
    override:str=Field(default='',max_length=500)
    evidence:str=Field(default='',max_length=1000)
    @field_validator('owner')
    @classmethod
    def named(cls,v): return AssetInput.named_owner(v)

STAGES=['Plan','Code','Build','Test','Deploy','Monitor','Improve']
GATES=['Review','Secrets','Tests']

def init_engineering(engine):
    with engine.begin() as c:
        c.execute(text('''CREATE TABLE IF NOT EXISTS soc_board(id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,title TEXT NOT NULL,owner TEXT NOT NULL,lane TEXT NOT NULL,epic TEXT NOT NULL,status TEXT NOT NULL,criterion TEXT NOT NULL,evidence TEXT NOT NULL,updated_at TIMESTAMPTZ NOT NULL DEFAULT now())'''))
        c.execute(text('''CREATE TABLE IF NOT EXISTS soc_pipeline_assignments(key TEXT PRIMARY KEY,owner TEXT NOT NULL,failure TEXT NOT NULL,override TEXT NOT NULL,evidence TEXT NOT NULL,updated_at TIMESTAMPTZ NOT NULL DEFAULT now())'''))

def validate_card(body,count):
    if body.status=='Doing' and count>=2: raise HTTPException(409,'WIP limit: two Doing cards per owner')
    if body.status=='Done' and not body.evidence: raise HTTPException(422,'Done requires actual completion evidence')

@router.get('')
def get_engineering(request:Request,user=Depends(current_user)):
    with request.app.state.engine.connect() as c:
        return {'cards':[dict(r) for r in c.execute(text('SELECT * FROM soc_board ORDER BY id')).mappings()], 'assignments':[dict(r) for r in c.execute(text('SELECT * FROM soc_pipeline_assignments ORDER BY key')).mappings()]}

def save_card(body,request,user,id=None):
    with request.app.state.engine.begin() as c:
        c.execute(text('LOCK TABLE soc_board IN SHARE ROW EXCLUSIVE MODE'))
        count=c.execute(text("SELECT count(*) FROM soc_board WHERE lower(owner)=lower(:owner) AND status='Doing' AND id<>:id"),{'owner':body.owner,'id':id or 0}).scalar_one()
        validate_card(body,count)
        p=body.model_dump()
        if id is None:

            id=c.execute(text('INSERT INTO soc_board(title,owner,lane,epic,status,criterion,evidence) VALUES (:title,:owner,:lane,:epic,:status,:criterion,:evidence) RETURNING id'),p).scalar_one()
        else:

            if not c.execute(text('UPDATE soc_board SET title=:title,owner=:owner,lane=:lane,epic=:epic,status=:status,criterion=:criterion,evidence=:evidence,updated_at=now() WHERE id=:id RETURNING id'),{**p,'id':id}).first(): raise HTTPException(404,'Card not found')
        audit(c,request,user['username'],f'board_saved:{id}','success')
    return {'id':id}

@router.post('/cards',status_code=201)
def add_card(body:Card,request:Request,user=Depends(write_access)):
    return save_card(body,request,user)
@router.put('/cards/{id}')
def edit_card(id:int,body:Card,request:Request,user=Depends(write_access)):
    return save_card(body,request,user,id)
@router.put('/assignments/{key}')
def assign(key:str,body:Assignment,request:Request,user=Depends(write_access)):
    if key not in STAGES+GATES: raise HTTPException(404,'Unknown stage or gate')
    if key in GATES and len(body.override)<5: raise HTTPException(422,'Specify override authority, record and deadline')
    with request.app.state.engine.begin() as c:
        c.execute(text('''INSERT INTO soc_pipeline_assignments(key,owner,failure,override,evidence) VALUES (:key,:owner,:failure,:override,:evidence) ON CONFLICT(key) DO UPDATE SET owner=EXCLUDED.owner,failure=EXCLUDED.failure,override=EXCLUDED.override,evidence=EXCLUDED.evidence,updated_at=now()'''),{'key':key,**body.model_dump()})
        audit(c,request,user['username'],f'pipeline_assigned:{key}','success')
    return {'key':key}
