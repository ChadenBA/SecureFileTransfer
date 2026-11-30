import importlib
import os
import sys

import pytest

EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """A fresh app with its own SQLite DB and storage dirs per test."""
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/test.db")
    monkeypatch.setenv("STORAGE_DIR", str(tmp_path / "files"))
    monkeypatch.setenv("QUARANTINE_DIR", str(tmp_path / "quarantine"))
    monkeypatch.setenv("YARA_RULES_DIR", os.path.join(BACKEND, "rules", "yara"))
    monkeypatch.setenv("BAD_HASHES_FILE", os.path.join(BACKEND, "rules", "bad_hashes.txt"))
    monkeypatch.setenv("CLAMAV_ENABLED", os.getenv("TEST_CLAMAV_ENABLED", "false"))
    monkeypatch.setenv("MAX_UPLOAD_MB", "1")
    for mod in [m for m in sys.modules if m.startswith("app.") and m != "app.metrics"]:
        del sys.modules[mod]
    main = importlib.import_module("app.main")
    from fastapi.testclient import TestClient

    with TestClient(main.app) as c:
        c.settings = main.settings
        yield c
