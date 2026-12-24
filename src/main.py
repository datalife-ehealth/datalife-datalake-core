"""FastAPI entrypoint for the DataLife data lake core."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from api.routes import access, audit, ingestion
from core.database import create_all, session_scope
from core.migrations import migrate_schema
from services.audit import AuditChainError, verify_persisted_chain

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    migrate_schema()
    create_all()
    # Refuse to serve traffic on top of a damaged ledger.
    try:
        with session_scope() as session:
            height = verify_persisted_chain(session)
    except AuditChainError as exc:
        logger.error("startup aborted: %s", exc)
        raise
    logger.info("audit chain verified: height=%d", height)
    yield


app = FastAPI(
    title="DataLife Data Lake Core",
    version="0.1.0",
    description=(
        "Dual-tier health data lake reference service by Luchang Jiang. "
        "Personal identifiers stay on the client. This process stores clinical payloads "
        "and a cryptographic tamper-evident Merkle ledger. It is not a distributed blockchain."
    ),
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    """Return a 422 that keeps the structured error list but never reflects input.

    FastAPI's default handler echoes the offending ``input`` back in each error entry.
    That both leaks the submitted payload (which may embed secrets) and crashes when
    the input cannot be re-encoded as UTF-8 (for example an escaped lone surrogate
    such as ``\\ud800``, which pydantic rejects before the route runs).

    We preserve the ``{"detail": [{"type", "loc", "msg"}, ...]}`` shape advertised by
    OpenAPI as ``HTTPValidationError`` so clients and the schema stay consistent, but
    drop the ``input`` (and any ``ctx``) fields so nothing from the request body is
    echoed and the response is always UTF-8 encodable.
    """
    detail = [
        {"type": error.get("type"), "loc": list(error.get("loc", ())), "msg": error.get("msg")}
        for error in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": detail})


@app.exception_handler(AuditChainError)
async def audit_chain_exception_handler(_request: Request, exc: AuditChainError) -> JSONResponse:
    logger.error("request refused: %s", exc)
    return JSONResponse(
        status_code=503, content={"detail": "audit ledger failed integrity verification"}
    )


app.include_router(ingestion.router)
app.include_router(access.router)
app.include_router(audit.router)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "datalife-datalake-core"}
