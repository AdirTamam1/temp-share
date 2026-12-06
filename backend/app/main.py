"""FastAPI application entrypoint for Ephemeral Secure Share."""

import asyncio
import logging
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse

from app.config import Settings, get_settings
from app.rate_limit import SlidingWindowRateLimiter
from app.schemas import (
    CreateShareRequest,
    CreateShareResponse,
    HealthResponse,
    RevealShareResponse,
)
from app.store import (
    DuplicateCodeError,
    PostgresShareStore,
    ShareRecord,
    ShareStore,
    generate_share_code,
    hash_share_code,
    normalize_share_code,
)

logger = logging.getLogger("ephemeral_share")

STATIC_INDEX = Path(__file__).resolve().parent.parent / "static" / "index.html"
MAX_CODE_GENERATION_ATTEMPTS = 5


def _client_ip(request: Request, trust_proxy_headers: bool) -> str:
    """Resolve client IP for rate limiting."""
    if trust_proxy_headers:
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            first_hop = forwarded_for.split(",")[0].strip()
            if first_hop:
                return first_hop
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _enforce_rate_limit(
    limiter: SlidingWindowRateLimiter,
    bucket: str,
    client_ip: str,
    limit: int,
    window_seconds: int,
) -> None:
    """Raise HTTP 429 with Retry-After when a client exceeds the rate limit."""
    allowed, retry_after = limiter.check(f"{bucket}:{client_ip}", limit, window_seconds)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please wait before trying again.",
            headers={"Retry-After": str(retry_after)},
        )


def create_app(
    settings: Settings | None = None,
    store: ShareStore | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
) -> FastAPI:
    """Build and configure the FastAPI application instance."""
    cfg = settings or get_settings()
    share_store = store or PostgresShareStore(cfg.database_url)
    limiter = rate_limiter or SlidingWindowRateLimiter()

    async def _cleanup_loop() -> None:
        while True:
            await asyncio.sleep(cfg.cleanup_interval_seconds)
            try:
                removed = await asyncio.to_thread(
                    share_store.purge_expired, datetime.now(UTC)
                )
                if removed:
                    logger.info("Purged %d expired share(s)", removed)
            except Exception:
                logger.exception("Error while purging expired shares")

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        share_store.init_schema()
        cleanup_task = asyncio.create_task(_cleanup_loop())
        try:
            yield
        finally:
            cleanup_task.cancel()
            with suppress(asyncio.CancelledError):
                await cleanup_task
            share_store.close()

    app = FastAPI(
        title=cfg.app_name,
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.store = share_store
    app.state.rate_limiter = limiter

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/", include_in_schema=False)
    def serve_index() -> FileResponse:
        if not STATIC_INDEX.exists():
            raise HTTPException(status_code=404, detail="Frontend bundle not found")
        return FileResponse(STATIC_INDEX)

    @app.get("/health", response_model=HealthResponse)
    def healthcheck() -> JSONResponse:
        db_ok = share_store.healthcheck()
        payload = HealthResponse(
            status="ok" if db_ok else "degraded",
            database="connected" if db_ok else "unavailable",
        )
        return JSONResponse(
            status_code=status.HTTP_200_OK if db_ok else status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(),
        )

    @app.post(
        "/api/shares",
        response_model=CreateShareResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def create_share(payload: CreateShareRequest, request: Request) -> CreateShareResponse:
        ip = _client_ip(request, cfg.trust_proxy_headers)
        _enforce_rate_limit(
            limiter,
            "create",
            ip,
            cfg.create_rate_limit,
            cfg.rate_limit_window_seconds,
        )

        if len(payload.ciphertext) > cfg.max_ciphertext_length:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="Encrypted payload exceeds maximum allowed size.",
            )

        now = datetime.now(UTC)
        expires_at = now + timedelta(minutes=payload.ttl_minutes)

        for _ in range(MAX_CODE_GENERATION_ATTEMPTS):
            code = generate_share_code()
            record = ShareRecord(
                code_hash=hash_share_code(code),
                ciphertext=payload.ciphertext,
                iv=payload.iv,
                salt=payload.salt,
                auth_mode=payload.auth_mode,
                burn_after_read=payload.burn_after_read,
                expires_at=expires_at,
            )
            try:
                share_store.create(record)
                return CreateShareResponse(
                    code=code,
                    expires_at=expires_at,
                    burn_after_read=payload.burn_after_read,
                )
            except DuplicateCodeError:
                continue

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to allocate a unique share code. Please try again.",
        )

    @app.post("/api/shares/{code}/reveal", response_model=RevealShareResponse)
    def reveal_share(code: str, request: Request) -> RevealShareResponse:
        ip = _client_ip(request, cfg.trust_proxy_headers)
        _enforce_rate_limit(
            limiter,
            "reveal",
            ip,
            cfg.reveal_rate_limit,
            cfg.rate_limit_window_seconds,
        )

        normalized = normalize_share_code(code)
        if normalized is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Share not found, expired, or already burned.",
            )

        record = share_store.reveal(hash_share_code(normalized), datetime.now(UTC))
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Share not found, expired, or already burned.",
            )

        return RevealShareResponse(
            ciphertext=record.ciphertext,
            iv=record.iv,
            salt=record.salt,
            auth_mode=record.auth_mode,
            burn_after_read=record.burn_after_read,
            burned=record.burn_after_read,
            expires_at=record.expires_at,
        )

    return app


app = create_app()
