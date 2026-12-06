"""PostgreSQL integration tests (executed when TEST_DATABASE_URL is configured)."""

import os
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.rate_limit import SlidingWindowRateLimiter
from app.store import PostgresShareStore

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")

pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="TEST_DATABASE_URL not set; skipping live PostgreSQL integration tests.",
)


def test_postgres_atomic_burn_after_read_and_concurrency() -> None:
    assert TEST_DATABASE_URL is not None
    store = PostgresShareStore(TEST_DATABASE_URL, min_size=2, max_size=12)
    cfg = Settings(
        database_url=TEST_DATABASE_URL,
        create_rate_limit=50,
        reveal_rate_limit=100,
        cleanup_interval_seconds=3600,
    )
    app = create_app(settings=cfg, store=store, rate_limiter=SlidingWindowRateLimiter())

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200

        create_res = client.post(
            "/api/shares",
            json={
                "ciphertext": "cG9zdGdyZXMtaW50ZWdyYXRpb24=",
                "iv": "MTIzNDU2Nzg5MDEy",
                "salt": "cmFuZG9tLXNhbHQtMTIzNDU=",
                "auth_mode": "split_code",
                "burn_after_read": True,
                "ttl_minutes": 15,
            },
        )
        assert create_res.status_code == 201
        code = create_res.json()["code"]

        workers = 10
        barrier = threading.Barrier(workers)

        def reveal() -> int:
            barrier.wait(timeout=5)
            return client.post(f"/api/shares/{code}/reveal").status_code

        with ThreadPoolExecutor(max_workers=workers) as pool:
            statuses = list(pool.map(lambda _: reveal(), range(workers)))

        assert statuses.count(200) == 1
        assert statuses.count(404) == workers - 1
