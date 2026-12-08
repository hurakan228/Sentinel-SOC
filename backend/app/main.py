import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine, text

app = FastAPI(
    title="Sentinel SOC API",
    description="Security Operations and Governance Platform",
    version="0.1.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://localhost:5174"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

engine = create_engine(
    os.environ["DATABASE_URL"],
    pool_pre_ping=True
)

@app.get("/")
def root():
    return {
        "service": "Sentinel SOC",
        "status": "online",
        "version": "0.1.0"
    }

@app.get("/api/health")
def health():
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))

    return {
        "api": "healthy",
        "database": "connected"
    }
