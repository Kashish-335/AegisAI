import os
import tempfile

# config import hone se pehle env set karo
os.environ["DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
os.environ["MOCK_UPSTREAM"] = "1"
os.environ["USE_ML"] = "0"
os.environ["AUTO_INVESTIGATE"] = "0"
os.environ["ADMIN_API_KEY"] = ""
os.environ["GATEWAY_API_KEY"] = ""

import pytest  # noqa: E402

from app import config, db  # noqa: E402


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items):
    """Every test belongs to exactly one profile so CI cannot skip an unmarked test."""
    invalid = []
    for item in items:
        legacy = item.get_closest_marker("legacy_dev") is not None
        production = item.get_closest_marker("production_auth") is not None
        if legacy == production:
            invalid.append(item.nodeid)
    if invalid:
        raise pytest.UsageError(
            "Each test must be marked exactly one of 'legacy_dev' or 'production_auth':\n" + "\n".join(invalid)
        )


@pytest.fixture(autouse=True)
def _apply_auth_test_profile(monkeypatch, request):
    """Force the auth mode this test declared.

    Production code still reads AUTH_REQUIRED / ENVIRONMENT. This only overrides the
    in-process values for the current test, then pytest restores them. A developer
    shell or .env value therefore cannot leak into the next test or flip a profile.
    """
    enforced = request.node.get_closest_marker("production_auth") is not None
    monkeypatch.setattr(config, "AUTH_REQUIRED", enforced)
    monkeypatch.setenv("AUTH_REQUIRED", "1" if enforced else "0")
    yield


@pytest.fixture(autouse=True)
def _clean_db():
    db.init_db()
    db.reset()
    yield
