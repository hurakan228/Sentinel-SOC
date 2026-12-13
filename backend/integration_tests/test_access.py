"""Real API + PostgreSQL tests. Run ONLY with compose.integration.yml.
No authentication/dependency overrides; test identities and fixtures are disposable.
"""
import os
import secrets
import time
from contextlib import closing
from datetime import date
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.engine import make_url

if os.environ.get('SENTINEL_INTEGRATION') != '1':
    pytest.skip('Use the isolated integration Compose project', allow_module_level=True)
url = make_url(os.environ['DATABASE_URL'])
if url.host != 'integration-db' or url.database != 'sentinel_it' or url.username != 'sentinel_it':
    raise RuntimeError('Refusing to test a non-integration database')

from app.main import app, engine
from app.auth import password_hash, digest
from app.mfa import new_secret, seal, code_at
from app.session_security import COOKIE, ORIGIN

ROLES = ('admin', 'engineer', 'analyst', 'viewer')
ALL = set(ROLES)
GOV = {'admin', 'engineer'}
SOC = {'admin', 'analyst'}
READ_SOC = GOV | SOC
ADMIN = {'admin'}
MISSING = 999999999
OWNER = 'Integration Test Owner'
DAY = date.today().isoformat()
ASSET = dict(name='Integration asset', category='Hardware', detail='Temporary fixture', owner=OWNER, criticality='High', impact='Temporary test only', gap='', review_date=None)
THREAT = dict(asset_id=MISSING, name='Integration threat', technique='T1078', actor='Test actor', weakness='Test weakness', consequence='Test consequence', mitigation='Test mitigation', owner=OWNER, cia='Confidentiality')
RISK = dict(threat_id=MISSING, likelihood=3, financial=2, operational=4, legal=2, reputational=3, safety=1, rationale='Test rationale', treatment='Test treatment', owner=OWNER, review_date=DAY)
CONTROL = dict(risk_id=MISSING, family='Confidentiality', clause='A.8.5', name='Integration control', objective='Test objective', scope_in='Test scope', scope_out='Outside scope', implementation='Test implementation', owner=OWNER, maturity=1, evidence='', evidence_date=None, next_step='Review test control', frequency='Weekly', primary=True)
PLAN = dict(control_id=MISSING, target_level=3, design='Test design', tasks=[dict(task='Test task', tool='pytest', owner=OWNER, due=DAY, exit_criterion='Test completed')], operation='Test operation')
KPI = dict(control_id=MISSING, name='Integration KPI', source='Test source', cadence='Weekly', target=100, comparison='>=', unit='%', consequence='Review test result', owner=OWNER, kind='Leading')
CARD = dict(title='Integration card', owner=OWNER, lane='Platform / Security', epic='Initial', status='Backlog', criterion='Test criterion', evidence='')
ASSIGN = dict(owner=OWNER, failure='Stop test change', override='Document test approval', evidence='Temporary test')
INCIDENT = dict(alert_id=MISSING, lead='Test Lead', responder='Test Responder', communicator='Test Communicator', scenario='Controlled integration exercise')
STEP = dict(step=1, note='Integration exercise evidence')

# (route template, actual path, allowed roles, expected allowed status, valid body)
READS = [('/api/auth/me','/api/auth/me',ALL,200,None),
         ('/api/users','/api/users',ADMIN,200,None),('/api/audit','/api/audit',ADMIN,200,None),
         *[(p,p,ALL,200,None) for p in ('/api/assets','/api/architecture/assignments','/api/threats','/api/risks','/api/controls','/api/plans','/api/engineering')],
         *[(p,p,READ_SOC,200,None) for p in ('/api/monitoring/events','/api/monitoring/alerts','/api/monitoring/summary','/api/incidents')],
         ('/api/incidents/{incident_id}/timeline',f'/api/incidents/{MISSING}/timeline',READ_SOC,404,None),
         ('/api/recovery','/api/recovery',ADMIN,200,None)]
WRITES = []
for path, param, body, create_status in [('assets','asset_id',ASSET,201),('threats','threat_id',THREAT,404),('risks','risk_id',RISK,409),('controls','id',CONTROL,409)]:
    WRITES += [('POST',f'/api/{path}',f'/api/{path}',GOV,create_status,body),
               ('PUT',f'/api/{path}/{{{param}}}',f'/api/{path}/{MISSING}',GOV,409 if path in ('risks','controls') else 404,body),
               ('POST',f'/api/{path}/{{{param}}}/archive',f'/api/{path}/{MISSING}/archive',GOV,404,None)]
WRITES += [
 ('PUT','/api/architecture/assignments/{asset_id}',f'/api/architecture/assignments/{MISSING}',GOV,404,{'zone':'internal'}),
 ('POST','/api/monitoring/alerts/{alert_id}/acknowledge',f'/api/monitoring/alerts/{MISSING}/acknowledge',SOC,409,None),
 ('POST','/api/incidents','/api/incidents',SOC,404,INCIDENT),
 ('POST','/api/incidents/{incident_id}/steps',f'/api/incidents/{MISSING}/steps',SOC,404,STEP),
 ('PUT','/api/plans','/api/plans',GOV,409,PLAN),
 ('POST','/api/plans/kpis','/api/plans/kpis',GOV,409,KPI),
 ('POST','/api/plans/kpis/{id}/measurements',f'/api/plans/kpis/{MISSING}/measurements',GOV,404,{'value':100,'evidence':'Test evidence'}),
 ('POST','/api/engineering/cards','/api/engineering/cards',GOV,201,CARD),
 ('PUT','/api/engineering/cards/{id}',f'/api/engineering/cards/{MISSING}',GOV,404,CARD),
 ('PUT','/api/engineering/assignments/{key}','/api/engineering/assignments/Plan',GOV,200,ASSIGN),
]

@pytest.fixture(scope='module', autouse=True)
def running():
    # Refuse even an integration-named database if it already contains SOC tables.
    with engine.connect() as c:
        assert c.execute(text("SELECT to_regclass('public.soc_users')")).scalar() is None, 'Use a fresh disposable database'
    with TestClient(app, base_url=ORIGIN):
        yield


def identity(role, mfa=False, active=True):
    username = 'it_' + uuid4().hex
    password = secrets.token_urlsafe(32)
    secret = new_secret() if mfa else None
    with engine.begin() as c:
        c.execute(text('INSERT INTO soc_users(id,username,password_hash,role,active,mfa_secret) VALUES (:id,:u,:p,:r,:a,:m)'),
                  dict(id=uuid4(),u=username,p=password_hash.hash(password),r=role,a=active,m=seal(secret) if secret else None))
    return username, password, secret


def client():
    return TestClient(app, base_url=ORIGIN, headers={'Origin':ORIGIN})


def sign_in(c, ident, otp=None):
    username,password,secret = ident
    if otp is None: otp = code_at(secret,int(time.time())//30) if secret else ''
    return c.post('/api/auth/login',json=dict(username=username,password=password,otp=otp))


@pytest.fixture(scope='module')
def users(running):
    clients = {}
    for role in ROLES:
        c = client()
        assert sign_in(c,identity(role,mfa=(role=='admin'))).status_code == 200
        clients[role] = c
    yield clients
    for c in clients.values(): c.close()


def request(c, method, path, body=None, **kwargs):
    if body is not None: kwargs['json'] = body
    return c.request(method,path,**kwargs)


def snapshot():
    # Audit rows and alerts may legitimately change on denied requests.
    tables = ('soc_assets','soc_asset_zones','soc_threats','soc_risks','soc_controls','soc_plans','soc_kpis','soc_kpi_measurements','soc_board','soc_pipeline_assignments','soc_incidents','soc_incident_steps')
    with engine.connect() as c:
        return {t: c.execute(text(f'SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text),\'[]\'::jsonb) FROM {t} x')).scalar_one() for t in tables}


def test_route_inventory():
    schema = app.openapi()['paths']
    actual = {(m.upper(),p) for p,methods in schema.items() if p.startswith('/api/') for m in methods if m in {'get','post','put','patch','delete'}}
    expected = {('GET',r[0]) for r in READS} | {(r[0],r[1]) for r in WRITES} | {('GET','/api/health'),('POST','/api/auth/login'),('POST','/api/auth/logout')}
    assert actual == expected
    print(f'Route inventory: {len(READS)} protected reads, {len(WRITES)} protected business writes, logout tested separately')


@pytest.mark.parametrize('route',READS,ids=[r[0] for r in READS])
def test_read_matrix(users,route):
    _,path,allowed,status,_ = route
    with closing(client()) as anonymous: assert anonymous.get(path).status_code == 401
    for role,c in users.items():
        r=c.get(path)
        assert r.status_code == (status if role in allowed else 403), (role,path,r.status_code)
        assert r.headers['cache-control'] == 'no-store'
        if path=='/api/users' and role=='admin':
            assert all(not {'password_hash','mfa_secret','mfa_last_counter'} & row.keys() for row in r.json())


@pytest.mark.parametrize('route',WRITES,ids=[r[0]+' '+r[1] for r in WRITES])
def test_write_matrix(users,route):
    method,_,path,allowed,status,body=route
    before=snapshot()
    with closing(client()) as anonymous: assert request(anonymous,method,path,body).status_code == 401
    for role,c in users.items():
        if role not in allowed: assert request(c,method,path,body).status_code == 403, (role,method,path)
    assert snapshot() == before, 'Denied requests changed business records'
    for role,c in users.items():
        if role in allowed:
            r=request(c,method,path,body)
            assert r.status_code == status,(role,method,path,r.status_code)


@pytest.mark.parametrize('route',WRITES,ids=[r[0]+' '+r[1] for r in WRITES])
def test_foreign_origin(users,route):
    method,_,path,_,_,body=route
    before=snapshot()
    assert request(users['admin'],method,path,body,headers={'Origin':'https://untrusted.invalid'}).status_code==403
    with closing(TestClient(app,base_url=ORIGIN)) as no_origin:
        assert request(no_origin,method,path,body,headers={'Cookie':f'{COOKIE}={users["admin"].cookies.get(COOKIE)}'}).status_code==403
    assert snapshot()==before


def test_governance_workflow(users):
    c=users['engineer']
    def create(path,body,status=201):
        r=c.post(path,json=body); assert r.status_code==status,(path,r.status_code,r.text); return r.json()['id']
    asset=create('/api/assets',ASSET)
    assert c.put(f'/api/architecture/assignments/{asset}',json={'zone':'internal'}).status_code==200
    threat=create('/api/threats',{**THREAT,'asset_id':asset})
    risk=create('/api/risks',{**RISK,'threat_id':threat})
    control=create('/api/controls',{**CONTROL,'risk_id':risk})
    assert c.put('/api/plans',json={**PLAN,'control_id':control}).status_code==200
    kpi=create('/api/plans/kpis',{**KPI,'control_id':control})
    assert c.post(f'/api/plans/kpis/{kpi}/measurements',json={'value':100,'evidence':'Synthetic integration test only'}).status_code==200
    assert any(k['id']==kpi and k['value']==100 for k in c.get('/api/plans').json()['kpis'])
    before=snapshot()
    for path,body in [('/api/assets',{**ASSET,'category':'invalid'}),('/api/threats',{**THREAT,'asset_id':asset,'technique':'invalid'}),('/api/risks',{**RISK,'threat_id':threat,'likelihood':6}),('/api/controls',{**CONTROL,'risk_id':risk,'maturity':6})]:
        assert c.post(path,json=body).status_code==422,path
    assert snapshot()==before


def test_analyst_incident_workflow(users):
    # Synthetic alert fixture; not claimed as a detection-engine test.
    with engine.begin() as c:
        alert=c.execute(text("INSERT INTO soc_alerts(rule_id,title,actor,severity,window_start,event_count,first_event,last_event,owner) VALUES ('IT-001','Integration alert','fixture','High',now(),5,now(),now(),:owner) RETURNING id"),{'owner':OWNER}).scalar_one()
    c=users['analyst']
    assert c.post(f'/api/monitoring/alerts/{alert}/acknowledge').status_code==200
    r=c.post('/api/incidents',json={**INCIDENT,'alert_id':alert}); assert r.status_code==201
    incident=r.json()['id']
    assert c.post(f'/api/incidents/{incident}/steps',json={**STEP,'step':2}).status_code==409
    for n in range(1,7): assert c.post(f'/api/incidents/{incident}/steps',json={**STEP,'step':n}).status_code==200
    assert len(c.get(f'/api/incidents/{incident}/timeline').json())==6
    assert next(i for i in c.get('/api/incidents').json() if i['id']==incident)['closed_at']


def test_mfa_required_and_replay():
    ident=identity('admin',mfa=True)
    with closing(client()) as c:
        assert sign_in(c,ident,'').status_code==401
        assert sign_in(c,ident,'invalid').status_code==401
        otp=code_at(ident[2],int(time.time())//30)
        r=sign_in(c,ident,otp); assert r.status_code==200
        flags=r.headers['set-cookie'].lower()
        assert all(x in flags for x in ('secure','httponly','samesite=strict','path=/')) and 'domain=' not in flags
        assert c.get('/api/auth/me').status_code==200
    with closing(client()) as c: assert sign_in(c,ident,otp).status_code==401
    with closing(client()) as c: assert sign_in(c,identity('admin')).status_code==403


def test_rate_limit_and_audit():
    ident=identity('viewer')
    with closing(client()) as c:
        for _ in range(5): assert sign_in(c,(ident[0],'incorrect',None)).status_code==401
        assert sign_in(c,ident).status_code==429
    with engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM soc_audit WHERE actor=:a AND event='login_failed' AND result='denied'"),{'a':ident[0]}).scalar_one()==5
        assert c.execute(text("SELECT count(*) FROM soc_audit WHERE actor=:a AND event='login_rate_limited' AND result='denied'"),{'a':ident[0]}).scalar_one()==1


def test_session_lifecycle():
    ident=identity('viewer')
    with closing(client()) as c:
        assert sign_in(c,ident).status_code==200
        first=c.cookies.get(COOKIE)
        assert sign_in(c,ident).status_code==200
        second=c.cookies.get(COOKIE); assert first!=second
        with closing(client()) as old: assert old.get('/api/auth/me',headers={'Cookie':f'{COOKIE}={first}'}).status_code==401
        assert c.post('/api/auth/logout',headers={'Origin':'https://untrusted.invalid'}).status_code==403
        assert c.get('/api/auth/me').status_code==200
        assert c.post('/api/auth/logout').status_code==200
        with closing(client()) as old: assert old.get('/api/auth/me',headers={'Cookie':f'{COOKIE}={second}'}).status_code==401
        assert sign_in(c,ident).status_code==200
        with engine.begin() as db: db.execute(text('UPDATE soc_sessions SET expires_at=now() WHERE token_hash=:t'),{'t':digest(c.cookies.get(COOKIE))})
        assert c.get('/api/auth/me').status_code==401
        assert sign_in(c,ident).status_code==200
        with engine.begin() as db: db.execute(text('UPDATE soc_users SET active=false WHERE username=:u'),{'u':ident[0]})
        assert c.get('/api/auth/me').status_code==401
        assert sign_in(c,ident).status_code==401


def test_login_origin_and_anonymous_logout():
    ident=identity('viewer')
    with closing(client()) as c:
        assert c.post('/api/auth/login',json={'username':ident[0],'password':ident[1]},headers={'Origin':'https://untrusted.invalid'}).status_code==403
        assert c.post('/api/auth/logout').status_code==401


def test_mfa_recovery_rotates_and_revokes(monkeypatch):
    from app import recover_mfa as recovery
    from app.mfa import verify, open_secret
    ident = identity('admin', mfa=True)
    username, password, old_secret = ident
    previous = recovery.prepare(engine, username, password)
    now = int(time.time())
    counter = now // 30
    new = new_secret()
    # Use the previous window for the enrollment proof, allowing the current code for login.
    # Fix the proof clock only, while exercising real cryptographic verification.
    monkeypatch.setattr(recovery, 'verify', lambda secret, otp: verify(secret, otp, now=now))
    old_code = code_at(old_secret, counter)
    while old_code in {code_at(new, n) for n in range(counter-1, counter+3)}:
        new = new_secret()
    with closing(client()) as c, closing(client()) as fresh:
        assert sign_in(c, ident).status_code == 200
        assert recovery.recover(engine, username, password, previous, new, code_at(new, counter-1), 'IT-RECOVERY') >= 1
        assert c.get('/api/auth/me').status_code == 401
        assert sign_in(fresh, ident, old_code).status_code == 401
        assert sign_in(fresh, (username, password, new)).status_code == 200
    with engine.connect() as c:
        row = c.execute(text('SELECT mfa_secret FROM soc_users WHERE username=:u'), {'u': username}).scalar_one()
        assert open_secret(row) == new and row != previous
        assert c.execute(text("SELECT count(*) FROM soc_audit WHERE actor=:u AND event='mfa_recovered:IT-RECOVERY' AND result='success'"), {'u': username}).scalar_one() == 1
    with pytest.raises(ValueError):
        recovery.recover(engine, username, password, previous, new_secret(), '000000', 'IT-STALE')


@pytest.mark.parametrize('scenario', ['wrong_password', 'bad_proof', 'same_secret', 'nonadmin', 'inactive', 'unenrolled', 'bad_ticket'])
def test_mfa_recovery_rejects_invalid_cases(scenario):
    from app import recover_mfa as recovery
    role = 'viewer' if scenario == 'nonadmin' else 'admin'
    username, password, secret = identity(role, mfa=scenario != 'unenrolled', active=scenario != 'inactive')
    with engine.connect() as c:
        previous = c.execute(text('SELECT mfa_secret FROM soc_users WHERE username=:u'), {'u': username}).scalar_one()
    new = secret if scenario == 'same_secret' else new_secret()
    otp = 'invalid' if scenario == 'bad_proof' else code_at(new, int(time.time())//30)
    with pytest.raises(ValueError):
        recovery.recover(engine, username, 'wrong' if scenario == 'wrong_password' else password,
                         previous, new, otp, 'bad ticket!' if scenario == 'bad_ticket' else 'IT-REJECT')
    with engine.connect() as c:
        assert c.execute(text('SELECT mfa_secret FROM soc_users WHERE username=:u'), {'u': username}).scalar_one() == previous
        assert c.execute(text("SELECT count(*) FROM soc_audit WHERE actor=:u AND event LIKE 'mfa_recovered:%'"), {'u': username}).scalar_one() == 0


def test_automatic_high_incident(users):
    from app.monitoring import evaluate
    actor = 'waf:192.0.2.123'
    with engine.begin() as c:
        c.execute(text("""INSERT INTO soc_audit(id,actor,event,source_ip,result,request_id)
          VALUES(:id,:actor,'waf_blocked:sqli','192.0.2.123','denied',:rid)"""),
          dict(id=uuid4(),actor=actor,rid=uuid4()))
    evaluate(engine)
    evaluate(engine)
    with engine.connect() as c:
        rows = c.execute(text("""SELECT i.id,i.created_by FROM soc_incidents i JOIN soc_alerts a ON a.id=i.alert_id
          WHERE a.actor=:actor AND a.rule_id='W-001'"""),dict(actor=actor)).all()
        assert len(rows) == 1 and rows[0].created_by == 'system'
