"""API, validation, rate-limit, expiry, and concurrency tests."""

import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.rate_limit import SlidingWindowRateLimiter
from app.store import (
    CODE_ALPHABET,
    CODE_LENGTH,
    DuplicateCodeError,
    InMemoryShareStore,
    ShareRecord,
    hash_share_code,
)
from tests.conftest import FakeClock


def _sample_payload(**overrides) -> dict:
    base = {
        "ciphertext": "ZW5jcnlwdGVkLXNlY3JldC1wYXlsb2Fk",
        "iv": "MTIzNDU2Nzg5MDEy",
        "salt": "cmFuZG9tLXNhbHQtMTIzNDU=",
        "auth_mode": "split_code",
        "burn_after_read": True,
        "ttl_minutes": 15,
    }
    base.update(overrides)
    return base


def test_serve_index_returns_html(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert "Ephemeral Secure Share" in response.text
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"


def test_healthcheck_reports_ok_and_degraded(
    test_settings: Settings,
    rate_limiter: SlidingWindowRateLimiter,
) -> None:
    healthy_app = create_app(
        settings=test_settings,
        store=InMemoryShareStore(),
        rate_limiter=rate_limiter,
    )
    with TestClient(healthy_app) as c:
        res = c.get("/health")
        assert res.status_code == 200
        assert res.json() == {"status": "ok", "database": "connected"}

    class BrokenStore(InMemoryShareStore):
        def healthcheck(self) -> bool:
            return False

    unhealthy_app = create_app(
        settings=test_settings,
        store=BrokenStore(),
        rate_limiter=rate_limiter,
    )
    with TestClient(unhealthy_app) as c:
        res = c.get("/health")
        assert res.status_code == 503
        assert res.json() == {"status": "degraded", "database": "unavailable"}


def test_create_and_burn_after_read_deletes_on_first_reveal(client: TestClient) -> None:
    create_res = client.post("/api/shares", json=_sample_payload(burn_after_read=True))
    assert create_res.status_code == 201
    assert create_res.headers["cache-control"] == "no-store"

    body = create_res.json()
    code = body["code"]
    assert len(code) == CODE_LENGTH
    assert all(ch in CODE_ALPHABET for ch in code)
    assert body["burn_after_read"] is True

    first_reveal = client.post(f"/api/shares/{code.lower()}/reveal")
    assert first_reveal.status_code == 200
    revealed = first_reveal.json()
    assert revealed["ciphertext"] == "ZW5jcnlwdGVkLXNlY3JldC1wYXlsb2Fk"
    assert revealed["burned"] is True

    second_reveal = client.post(f"/api/shares/{code}/reveal")
    assert second_reveal.status_code == 404


def test_create_and_reveal_timed_share_allows_multiple_reads(client: TestClient) -> None:
    create_res = client.post(
        "/api/shares",
        json=_sample_payload(
            burn_after_read=False,
            auth_mode="passphrase",
            salt="cmFuZG9tLXNhbHQtMTIzNDU=",
        ),
    )
    assert create_res.status_code == 201
    code = create_res.json()["code"]

    for _ in range(3):
        reveal = client.post(f"/api/shares/{code}/reveal")
        assert reveal.status_code == 200
        assert reveal.json()["burned"] is False
        assert reveal.json()["auth_mode"] == "passphrase"
        assert reveal.json()["salt"] == "cmFuZG9tLXNhbHQtMTIzNDU="


def test_burn_after_read_concurrency_race_allows_only_one_winner(
    test_settings: Settings,
    store: InMemoryShareStore,
) -> None:
    """Simultaneous reveal calls must yield exactly one 200 and N-1 404s."""
    cfg = test_settings.model_copy(update={"reveal_rate_limit": 100})
    app = create_app(settings=cfg, store=store, rate_limiter=SlidingWindowRateLimiter())

    with TestClient(app) as c:
        create_res = c.post("/api/shares", json=_sample_payload(burn_after_read=True))
        assert create_res.status_code == 201
        code = create_res.json()["code"]

        workers = 12
        barrier = threading.Barrier(workers)

        def hit_reveal() -> int:
            barrier.wait(timeout=5)
            return c.post(f"/api/shares/{code}/reveal").status_code

        with ThreadPoolExecutor(max_workers=workers) as pool:
            statuses = list(pool.map(lambda _: hit_reveal(), range(workers)))

    assert statuses.count(200) == 1
    assert statuses.count(404) == workers - 1


def test_expired_share_cannot_be_revealed_and_is_purged(
    client: TestClient,
    store: InMemoryShareStore,
) -> None:
    now = datetime.now(UTC)
    expired_code = "K7M9"
    active_code = "R4T8"

    store.create(
        ShareRecord(
            code_hash=hash_share_code(expired_code),
            ciphertext="old-ciphertext",
            iv="MTIzNDU2Nzg5MDEy",
            salt="cmFuZG9tLXNhbHQtMTIzNDU=",
            auth_mode="split_code",
            burn_after_read=False,
            expires_at=now - timedelta(seconds=1),
        )
    )
    store.create(
        ShareRecord(
            code_hash=hash_share_code(active_code),
            ciphertext="fresh-ciphertext",
            iv="MTIzNDU2Nzg5MDEy",
            salt="cmFuZG9tLXNhbHQtMTIzNDU=",
            auth_mode="split_code",
            burn_after_read=False,
            expires_at=now + timedelta(minutes=10),
        )
    )

    assert client.post(f"/api/shares/{expired_code}/reveal").status_code == 404
    purged = store.purge_expired(now)
    assert purged == 1
    assert client.post(f"/api/shares/{active_code}/reveal").status_code == 200


def test_validation_rejects_missing_salt_oversized_payload_and_bad_codes(
    client: TestClient,
) -> None:
    missing_salt = client.post(
        "/api/shares",
        json=_sample_payload(auth_mode="passphrase", salt=None),
    )
    assert missing_salt.status_code == 422

    too_large = client.post(
        "/api/shares",
        json=_sample_payload(ciphertext="A" * 5000),
    )
    assert too_large.status_code == 413

    assert client.post("/api/shares/BAD0/reveal").status_code == 404
    assert client.post("/api/shares/SHORT/reveal").status_code == 404


def test_code_collision_retries_then_recovers(
    test_settings: Settings,
    rate_limiter: SlidingWindowRateLimiter,
) -> None:
    class FlakyCollisionStore(InMemoryShareStore):
        def __init__(self) -> None:
            super().__init__()
            self.calls = 0

        def create(self, record: ShareRecord) -> None:
            self.calls += 1
            if self.calls <= 2:
                raise DuplicateCodeError("Simulated collision")
            super().create(record)

    flaky_store = FlakyCollisionStore()
    app = create_app(settings=test_settings, store=flaky_store, rate_limiter=rate_limiter)
    with TestClient(app) as c:
        res = c.post("/api/shares", json=_sample_payload())
        assert res.status_code == 201
        assert flaky_store.calls == 3


def test_rate_limiting_blocks_excess_and_recovers_after_window(
    client: TestClient,
    fake_clock: FakeClock,
) -> None:
    for _ in range(10):
        res = client.post("/api/shares", json=_sample_payload())
        assert res.status_code == 201

    blocked = client.post("/api/shares", json=_sample_payload())
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1

    fake_clock.advance(61)
    recovered = client.post("/api/shares", json=_sample_payload())
    assert recovered.status_code == 201
