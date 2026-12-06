"""Pytest suite for Member 1's SCADA Telemetry Microservice."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import scada_service.main as scada_main
from scada_service.main import app


@pytest.fixture()
def scada_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_path = tmp_path / "test_scada.db"
    monkeypatch.setenv("SCADA_DB_PATH", str(db_path))
    monkeypatch.setenv("SCADA_TICK_INTERVAL", "0.05")
    return db_path


def test_health_and_seeding(scada_env: Path) -> None:
    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert health.json()["asset_count"] >= 1

        assets = client.get("/scada/assets")
        assert assets.status_code == 200
        ids = [a["asset_id"] for a in assets.json()]
        assert "Turbine-3" in ids


def test_get_asset_and_404(scada_env: Path) -> None:
    with TestClient(app) as client:
        res = client.get("/scada/assets/Turbine-3")
        assert res.status_code == 200
        body = res.json()
        assert body["asset_id"] == "Turbine-3"
        assert body["metric"] == "vibration"
        assert body["unit"] == "mm/s"
        assert body["plc_threshold"] == 7.5
        assert body["status"] == "healthy"

        missing = client.get("/scada/assets/NonExistent-99")
        assert missing.status_code == 404


def test_update_plc_threshold_and_persistence(scada_env: Path) -> None:
    with TestClient(app) as client:
        res = client.post(
            "/scada/plc/threshold",
            json={"asset_id": "Turbine-3", "plc_threshold": 9.5},
        )
        assert res.status_code == 200
        assert res.json()["plc_threshold"] == 9.5

    # Restart app against the same SQLite DB; threshold must persist
    with TestClient(app) as client:
        res = client.get("/scada/assets/Turbine-3")
        assert res.status_code == 200
        assert res.json()["plc_threshold"] == 9.5


def test_fault_injection_and_reset(scada_env: Path) -> None:
    with TestClient(app) as client:
        fault = client.post("/scada/assets/Turbine-3/fault")
        assert fault.status_code == 200
        data = fault.json()
        assert data["status"] == "fault_injected"
        assert data["live_value"] >= 8.0

        reset = client.post("/scada/assets/Turbine-3/reset")
        assert reset.status_code == 200
        restored = reset.json()
        assert restored["status"] == "healthy"
        assert restored["live_value"] == 2.1
        assert restored["plc_threshold"] == 7.5

        alias_fault = client.post("/scada/fault/inject", json={"asset_id": "Turbine-3"})
        assert alias_fault.status_code == 200
        assert alias_fault.json()["status"] == "fault_injected"

        reset_all = client.post("/scada/reset")
        assert reset_all.status_code == 200
        assert reset_all.json()[0]["status"] == "healthy"


def test_background_ticker_updates_values(scada_env: Path) -> None:
    with TestClient(app) as client:
        initial = client.get("/scada/assets/Turbine-3").json()
        time.sleep(0.18)
        after_healthy = client.get("/scada/assets/Turbine-3").json()
        assert after_healthy["updated_at"] != initial["updated_at"]
        assert after_healthy["live_value"] < after_healthy["plc_threshold"]

        client.post("/scada/assets/Turbine-3/fault")
        time.sleep(0.18)
        after_fault = client.get("/scada/assets/Turbine-3").json()
        assert after_fault["status"] == "fault_injected"
        assert after_fault["live_value"] >= 8.0


def test_ticker_loop_offloads_sqlite_via_to_thread(
    scada_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []
    orig_to_thread = asyncio.to_thread

    async def spy_to_thread(func, /, *args, **kwargs):
        calls.append((func, args, kwargs))
        return await orig_to_thread(func, *args, **kwargs)

    monkeypatch.setattr(asyncio, "to_thread", spy_to_thread)

    with TestClient(app) as client:
        time.sleep(0.18)
        res = client.get("/health")
        assert res.status_code == 200

    tick_calls = [c for c in calls if c[0] is scada_main._tick_once]
    assert len(tick_calls) >= 1
    assert tick_calls[0][1][0] == scada_env
    init_calls = [c for c in calls if c[0] is scada_main.db.init_db]
    assert len(init_calls) == 1
