from datetime import date
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import text
from app.auth import current_user, check_origin, audit

router = APIRouter(prefix='/api/assets', tags=['Asset inventory'])
Category = Literal['Hardware', 'Operating systems', 'Network segments', 'Data stores', 'Third-party services', 'Collaboration tooling']
Criticality = Literal['Low', 'Medium', 'High', 'Critical']

class AssetInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra='forbid')
    name: str = Field(min_length=2, max_length=160)
    category: Category
    detail: str = Field(min_length=2, max_length=1000)
    owner: str = Field(min_length=2, max_length=120)
    criticality: Criticality
    impact: str = Field(min_length=5, max_length=600)
    gap: str = Field(default='', max_length=600)
    review_date: date | None = None

    @field_validator('owner')
    @classmethod
    def named_owner(cls, value):
        if value.casefold() in {'team','the team','all','all of us','it','admin','administrator','security','backend','frontend','tbd','unknown','n/a','none'}:
            raise ValueError('Enter the name of an accountable person, not a role or team.')
        return value

    @model_validator(mode='after')
    def gap_has_date(self):
        if self.gap and not self.review_date:
            raise ValueError('A gap requires a review date.')
        return self


def init_assets(engine):
    with engine.begin() as c:
        c.execute(text('''CREATE TABLE IF NOT EXISTS soc_assets (
          id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
          name VARCHAR(160) NOT NULL, category VARCHAR(40) NOT NULL CHECK (category IN ('Hardware','Operating systems','Network segments','Data stores','Third-party services','Collaboration tooling')),
          detail TEXT NOT NULL, owner VARCHAR(120) NOT NULL, criticality VARCHAR(8) NOT NULL CHECK (criticality IN ('Low','Medium','High','Critical')),
          impact TEXT NOT NULL, gap TEXT NOT NULL DEFAULT '', review_date DATE,
          archived BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now())'''))
        c.execute(text('CREATE INDEX IF NOT EXISTS soc_assets_category_idx ON soc_assets(category, archived)'))

def can_write(request: Request, user=Depends(current_user)):
    check_origin(request)
    if user['role'] not in {'admin','engineer'}:
        with request.app.state.engine.begin() as c:
            audit(c,request,user['username'],'asset_write_denied','denied')
        raise HTTPException(403,'Asset changes require Admin or Engineer access')
    return user

@router.get('')
def list_assets(request: Request, response: Response, user=Depends(current_user)):
    response.headers['Cache-Control']='no-store'
    with request.app.state.engine.connect() as c:
        return [dict(row) for row in c.execute(text('SELECT id,name,category,detail,owner,criticality,impact,gap,review_date,archived,created_at,updated_at FROM soc_assets ORDER BY archived,id')).mappings()]

@router.post('', status_code=201)
def create_asset(body: AssetInput, request: Request, user=Depends(can_write)):
    with request.app.state.engine.begin() as c:
        row=c.execute(text('''INSERT INTO soc_assets(name,category,detail,owner,criticality,impact,gap,review_date)
          VALUES (:name,:category,:detail,:owner,:criticality,:impact,:gap,:review_date) RETURNING id,name,category,detail,owner,criticality,impact,gap,review_date,archived,created_at,updated_at'''),body.model_dump()).mappings().one()
        audit(c,request,user['username'],f'asset_created:{row["id"]}','success')
        return dict(row)

@router.put('/{asset_id}')
def update_asset(asset_id: int, body: AssetInput, request: Request, user=Depends(can_write)):
    with request.app.state.engine.begin() as c:
        row=c.execute(text('''UPDATE soc_assets SET name=:name,category=:category,detail=:detail,owner=:owner,
          criticality=:criticality,impact=:impact,gap=:gap,review_date=:review_date,updated_at=now()
          WHERE id=:id AND NOT archived RETURNING id,name,category,detail,owner,criticality,impact,gap,review_date,archived,created_at,updated_at'''),{**body.model_dump(),'id':asset_id}).mappings().first()
        if row is None: raise HTTPException(404,'Active asset not found')
        audit(c,request,user['username'],f'asset_updated:{asset_id}','success')
        return dict(row)

@router.post('/{asset_id}/archive')
def archive_asset(asset_id: int, request: Request, user=Depends(can_write)):
    with request.app.state.engine.begin() as c:
        row=c.execute(text('UPDATE soc_assets SET archived=TRUE,updated_at=now() WHERE id=:id AND NOT archived RETURNING id,name,category,detail,owner,criticality,impact,gap,review_date,archived,created_at,updated_at'),{'id':asset_id}).mappings().first()
        if row is None: raise HTTPException(404,'Active asset not found')
        audit(c,request,user['username'],f'asset_archived:{asset_id}','success')
        return dict(row)
