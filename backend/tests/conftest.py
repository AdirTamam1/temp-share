"""Shared pytest fixtures."""

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.rate_limit import SlidingWindowRateLimiter
from app.store import InMemoryShareStore


class FakeClock:
    """Deterministic clock for sliding-window rate limiter tests."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def store() -> InMemoryShareStore:
    return InMemoryShareStore()


@pytest.fixture
def rate_limiter(fake_clock: FakeClock) -> SlidingWindowRateLimiter:
    return SlidingWindowRateLimiter(time_fn=fake_clock)


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        create_rate_limit=10,
        reveal_rate_limit=20,
        rate_limit_window_seconds=60,
        cleanup_interval_seconds=3600,
        max_ciphertext_length=4096,
    )


@pytest.fixture
def client(
    test_settings: Settings,
    store: InMemoryShareStore,
    rate_limiter: SlidingWindowRateLimiter,
) -> Iterator[TestClient]:
    app = create_app(settings=test_settings, store=store, rate_limiter=rate_limiter)
    with TestClient(app) as test_client:
        yield test_client
