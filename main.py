"""Sentinel UK — AI Cyber Defence Platform.

Britain's first AI-powered cyber defence platform for SMEs.
"""

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.routes import router
from app.api.demo import router as demo_router
from app.services.threat_intel import close_client
from app.core.config import get_settings


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown events."""
    settings = get_settings()
    print(f"\n🛡️  Sentinel UK v{settings.app_version}")
    print(f"   Environment: {settings.env}")
    print(f"   AbuseIPDB:   {'✓ configured' if settings.abuseipdb_api_key else '✗ not set'}")
    print(f"   Safe Browse:  {'✓ configured' if settings.google_safe_browsing_key else '✗ not set'}")
    print(f"   Free APIs:    ✓ URLhaus, ThreatFox, MalwareBazaar, Shodan InternetDB, OSV.dev")
    print(f"\n   API docs: http://{settings.host}:{settings.port}/docs\n")
    yield
    await close_client()
    print("\n🛡️  Sentinel UK shut down.\n")


app = FastAPI(
    title="Sentinel UK",
    description=(
        "AI-powered cyber defence platform built for UK businesses. "
        "Real-time threat detection, vulnerability scanning, and compliance."
    ),
    version="0.1.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# CORS — allow the frontend to talk to the API
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://localhost:5173",
        "https://sentineluk.ai",
        "https://wushu75.github.io",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)
app.include_router(demo_router)


@app.get("/", tags=["Root"])
async def root():
    return {
        "name": "Sentinel UK",
        "tagline": "AI-powered cyber defence built for Britain",
        "version": "0.1.0",
        "docs": "/docs",
        "status": "operational",
    }
