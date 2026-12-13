import asyncio
import logging
from contextlib import suppress
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import text
from app.auth import current_user, check_origin, audit
from app.waf_events import ingest, init_waf_events
from uuid import uuid4

router = APIRouter(prefix='/api/monitoring', tags=['Security monitoring'])
logger = logging.getLogger(__name__)
RULES = (
    ('D-001', 'Password guessing', 'login_failed', 5, 'High'),
    ('D-002', 'Repeated administrative access denial', 'access_denied', 3, 'Medium'),
    ('W-001', 'WAF blocked SQL injection', 'waf_blocked:sqli', 1, 'High'),
    ('W-002', 'WAF blocked XSS', 'waf_blocked:xss', 1, 'High'),
    ('W-003', 'WAF blocked suspicious request', 'waf_blocked:other', 1, 'High'),
)
OWNER = 'Zhunussov Mukhammed'
READ_ROLES = {'admin', 'analyst', 'engineer'}
WRITE_ROLES = {'admin', 'analyst'}

def severity(event, result):
    if event.startswith('waf_blocked:') or event in {'login_rate_limited', 'mfa_failed'}: return 'High'
    if result == 'denied' or event.endswith('_denied'): return 'Medium'
    return 'Info'

def init_monitoring(engine):
    with engine.begin() as c:
        c.execute(text("""CREATE TABLE IF NOT EXISTS soc_alerts (
          id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
          rule_id TEXT NOT NULL, title TEXT NOT NULL, actor TEXT NOT NULL,
          severity TEXT NOT NULL, window_start TIMESTAMPTZ NOT NULL,
          event_count INTEGER NOT NULL, first_event TIMESTAMPTZ NOT NULL,
          last_event TIMESTAMPTZ NOT NULL, detected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
          owner TEXT NOT NULL, acknowledged_at TIMESTAMPTZ, acknowledged_by TEXT,
          UNIQUE(rule_id,actor,window_start))"""))
        c.execute(text('CREATE INDEX IF NOT EXISTS soc_alerts_time_idx ON soc_alerts(detected_at DESC)'))
    init_waf_events(engine)

def evaluate(engine):
    # Fixed five-minute UTC buckets, not a sliding time window. Revisit previous bucket
    # for late commits; unique constraint prevents repeated alerts on each poll.
    with engine.begin() as c:
        for rule_id,title,event,threshold,level in RULES:
            rows = c.execute(text("""INSERT INTO soc_alerts(rule_id,title,actor,severity,window_start,event_count,first_event,last_event,owner)
              SELECT :rule_id,:title,actor,:level,date_bin(interval '5 minutes',occurred_at,TIMESTAMPTZ '2000-01-01 00:00:00+00'),
              count(*),min(occurred_at),max(occurred_at),:owner
              FROM soc_audit WHERE event=:event AND result='denied'
              AND occurred_at >= date_bin(interval '5 minutes',now(),TIMESTAMPTZ '2000-01-01 00:00:00+00')-interval '5 minutes'
              GROUP BY actor,date_bin(interval '5 minutes',occurred_at,TIMESTAMPTZ '2000-01-01 00:00:00+00')
              HAVING count(*) >= :threshold
              ON CONFLICT(rule_id,actor,window_start) DO NOTHING RETURNING id"""),
              dict(rule_id=rule_id,title=title,event=event,threshold=threshold,level=level,owner=OWNER)).scalars().all()
            if level == 'High':
                for alert_id in rows:
                    incident_id = c.execute(text("""INSERT INTO soc_incidents(alert_id,lead,responder,communicator,scenario,created_by)
                      VALUES(:alert_id,:lead,'SOC responder (on duty)','SOC communications (on duty)',:scenario,'system')
                      ON CONFLICT(alert_id) DO NOTHING RETURNING id"""),
                      dict(alert_id=alert_id,lead=OWNER,scenario=f'Automatic detection: {title}. Investigate and confirm scope; a rule match is not proof of compromise.')).scalar_one_or_none()
                    if incident_id is not None:
                        c.execute(text("""INSERT INTO soc_audit(id,actor,event,source_ip,result,request_id)
                          VALUES(:id,'system',:event,'internal','success',:rid)"""),
                          dict(id=uuid4(),event=f'incident_created:{incident_id}',rid=uuid4()))

async def monitor_loop(engine):
    while True:
        try: await asyncio.to_thread(ingest,engine)
        except Exception as exc: logger.error("WAF audit ingestion failed: %s", type(exc).__name__)
        try: await asyncio.to_thread(evaluate,engine)
        except Exception: logger.exception('Monitoring evaluation failed')
        await asyncio.sleep(10)

def read_access(request:Request,user=Depends(current_user)):
    if user['role'] not in READ_ROLES: raise HTTPException(403,'Security monitoring requires analyst access')
    return user

def write_access(request:Request,user=Depends(current_user)):
    check_origin(request)
    if user['role'] not in WRITE_ROLES: raise HTTPException(403,'Alert acknowledgement requires Admin or Analyst access')
    return user

@router.get('/events')
def events(request:Request,response:Response,user=Depends(read_access)):
    response.headers['Cache-Control']='no-store'
    with request.app.state.engine.connect() as c:
        rows=c.execute(text('SELECT id,occurred_at,actor,event,source_ip,result,request_id FROM soc_audit ORDER BY occurred_at DESC LIMIT 200')).mappings()
        return [dict(r,severity=severity(r['event'],r['result'])) for r in rows]

@router.get('/alerts')
def alerts(request:Request,response:Response,user=Depends(read_access)):
    response.headers['Cache-Control']='no-store'
    with request.app.state.engine.connect() as c:
        return [dict(r) for r in c.execute(text('SELECT * FROM soc_alerts ORDER BY detected_at DESC LIMIT 200')).mappings()]

@router.get('/summary')
def summary(request:Request,response:Response,user=Depends(read_access)):
    response.headers['Cache-Control']='no-store'
    with request.app.state.engine.connect() as c:
        return dict(c.execute(text("""SELECT (SELECT count(*) FROM soc_audit) AS events,
          (SELECT count(*) FROM soc_alerts WHERE acknowledged_at IS NULL) AS open_alerts,
          (SELECT count(*) FROM soc_risks WHERE NOT archived) AS risks,
          (SELECT count(*) FROM soc_incidents WHERE closed_at IS NULL) AS active_incidents""")).mappings().one())

@router.post('/alerts/{alert_id}/acknowledge')
def acknowledge(alert_id:int,request:Request,user=Depends(write_access)):
    with request.app.state.engine.begin() as c:
        row=c.execute(text('UPDATE soc_alerts SET acknowledged_at=now(),acknowledged_by=:actor WHERE id=:id AND acknowledged_at IS NULL RETURNING id'),dict(actor=user['username'],id=alert_id)).first()
        if not row: raise HTTPException(409,'Alert not found or already acknowledged')
        audit(c,request,user['username'],'alert_acknowledged','success')
    return {'id':alert_id}
