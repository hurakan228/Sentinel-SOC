from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy import text
from app.auth import current_user, audit, check_origin

router = APIRouter(prefix='/api/architecture', tags=['Architecture'])
Zone = Literal['external', 'edge', 'internal', 'data']

class ZoneAssignment(BaseModel):
    model_config = ConfigDict(extra='forbid')
    zone: Zone | None


def init_architecture(engine):
    with engine.begin() as c:
        c.execute(text('''CREATE TABLE IF NOT EXISTS soc_asset_zones (
            asset_id BIGINT PRIMARY KEY REFERENCES soc_assets(id),
            zone VARCHAR(12) NOT NULL CHECK (zone IN ('external','edge','internal','data')),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now())'''))


@router.get('/assignments')
def assignments(request: Request, response: Response, user=Depends(current_user)):
    response.headers['Cache-Control'] = 'no-store'
    with request.app.state.engine.connect() as c:
        return [dict(row) for row in c.execute(text('''SELECT z.asset_id,z.zone,z.updated_at FROM soc_asset_zones z
            JOIN soc_assets a ON a.id=z.asset_id WHERE NOT a.archived ORDER BY z.asset_id''')).mappings()]


@router.put('/assignments/{asset_id}')
def assign(asset_id: int, body: ZoneAssignment, request: Request, user=Depends(current_user)):
    check_origin(request)
    if user['role'] not in {'admin', 'engineer'}:
        with request.app.state.engine.begin() as c:
            audit(c, request, user['username'], 'architecture_write_denied', 'denied')
        raise HTTPException(403, 'Architecture changes require Admin or Engineer access')
    with request.app.state.engine.begin() as c:
        if not c.execute(text('SELECT id FROM soc_assets WHERE id=:id AND NOT archived FOR UPDATE'), {'id':asset_id}).first():
            raise HTTPException(404, 'Active asset not found')
        if body.zone is None:
            c.execute(text('DELETE FROM soc_asset_zones WHERE asset_id=:id'), {'id':asset_id})
        else:
            c.execute(text('''INSERT INTO soc_asset_zones(asset_id,zone) VALUES (:id,:zone)
                ON CONFLICT (asset_id) DO UPDATE SET zone=EXCLUDED.zone,updated_at=now()'''), {'id':asset_id,'zone':body.zone})
        audit(c, request, user['username'], f'asset_zone_changed:{asset_id}:{body.zone or "unassigned"}', 'success')
    return {'asset_id':asset_id, 'zone':body.zone}
