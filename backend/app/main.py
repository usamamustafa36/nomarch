"""MSP control plane FastAPI application."""

import asyncio
import hashlib
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

import app.config as config
from app.config import settings
from app.database import SessionLocal
from app.migrate import apply_migrations
from app.admin_routes import admin_router, auth_router
from app.repair import repair_loop
from app.routes import org_router, router
from app.seed import seed_database

logger = logging.getLogger("uvicorn.error")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Alembic owns the schema now — fresh DBs are built and existing ones are
    # migrated forward automatically, so no manual recreate on schema changes.
    apply_migrations()
    db = SessionLocal()
    try:
        seed_database(db)
        from app.tenant_registry import sync_registry

        sync_registry(db)  # publish org->gateway-key map for the gateway to trust
    finally:
        db.close()
    if config._generated_admin_key:
        # SECURITY: never log a live credential in full (Brief Part II §6).
        logger.warning(
            "Generated a development admin API key (set ADMIN_API_KEY to pin it). "
            "Fingerprint sha256:%s — the key itself is deliberately not logged.",
            hashlib.sha256(settings.admin_api_key.encode()).hexdigest()[:12],
        )
    repair_task = (
        asyncio.create_task(repair_loop()) if settings.auto_repair_enabled else None
    )
    yield
    if repair_task:
        repair_task.cancel()


app = FastAPI(
    title="ISO 27001 Compliance Control Plane",
    version="0.2.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router, prefix=settings.api_prefix)
app.include_router(org_router, prefix=settings.api_prefix)
app.include_router(auth_router, prefix=settings.api_prefix)
app.include_router(admin_router, prefix=settings.api_prefix)


@app.get("/health")
def health():
    return {"status": "ok", "service": "control-plane"}
