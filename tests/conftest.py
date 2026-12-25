"""Cada prueba usa su propio registro historico temporal, nunca el del disco."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


@pytest.fixture(autouse=True)
def _isolated_ledger(tmp_path, monkeypatch):
    from src.github_app import ledger, supply_chain
    db = tmp_path / "ledger_test.db"
    monkeypatch.setattr(ledger, "DB_PATH", db)
    monkeypatch.setattr(supply_chain, "LEDGER_ENABLED", True)
    ledger.init_db(db)
    yield db
