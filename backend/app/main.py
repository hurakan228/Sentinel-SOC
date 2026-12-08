import asyncio
from contextlib import suppress
import os
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine, text
from app.auth import router, init_schema
from app.http_security import SecurityHeadersMiddleware, register_local_docs
from app.mfa import cipher
from app.assets import router as assets_router, init_assets
from app.architecture import router as architecture_router, init_architecture

from app.threats import router as threats_router, init_threats

from app.risks import router as risks_router, init_risks

from app.controls import router as controls_router, init_controls

from app.monitoring import router as monitoring_router, init_monitoring, monitor_loop

from app.incidents import router as incidents_router, init_incidents

from app.recovery import router as recovery_router, init_recovery

from app.plans import router as plans_router, init_plans

from app.engineering import router as engineering_router, init_engineering

engine = create_engine(os.environ['DATABASE_URL'], pool_pre_ping=True)

@asynccontextmanager
async def lifespan(app: FastAPI):
    cipher()  # Fail closed if the encryption key is missing or invalid.
    init_schema(engine)
    init_assets(engine)
    init_architecture(engine)
    init_threats(engine)
    init_risks(engine)
    init_controls(engine)
    init_monitoring(engine)
    init_incidents(engine)
    init_recovery(engine)
    init_plans(engine)
    init_engineering(engine)
    app.state.engine = engine
    worker = asyncio.create_task(monitor_loop(engine))
    try:
        yield
    finally:
        worker.cancel()
        with suppress(asyncio.CancelledError):
            await worker
        engine.dispose()

app = FastAPI(title='Sentinel SOC API', description='Security Operations and Governance Platform', version='0.13.0', lifespan=lifespan, docs_url=None, redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=['http://localhost:5174'], allow_credentials=True, allow_methods=['GET','POST','PUT'], allow_headers=['Content-Type'])
app.add_middleware(SecurityHeadersMiddleware)
register_local_docs(app)
app.include_router(router)
app.include_router(assets_router)
app.include_router(architecture_router)
app.include_router(threats_router)
app.include_router(risks_router)
app.include_router(controls_router)
app.include_router(monitoring_router)
app.include_router(incidents_router)
app.include_router(recovery_router)
app.include_router(plans_router)
app.include_router(engineering_router)

@app.get('/')
def root():
    return {'service':'Sentinel SOC','status':'online','version':'0.13.0'}

@app.get('/api/health')
def health():
    with engine.connect() as connection:
        connection.execute(text('SELECT 1'))
    return {'api':'healthy','database':'connected'}
