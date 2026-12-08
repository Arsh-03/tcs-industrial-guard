"""Member 1: SCADA Telemetry Microservice (FastAPI + SQLite on port 8001)."""

from __future__ import annotations

import asyncio
import contextlib
import os
import random
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, model_validator

from contracts import SCADAAsset
from scada_service import db


def _get_db_path() -> Path:
    return Path(os.environ.get("SCADA_DB_PATH", str(db.DEFAULT_DB_PATH)))


def _get_mock_path() -> Path:
    return Path(os.environ.get("SCADA_MOCK_PATH", str(db.DEFAULT_MOCK_PATH)))


def _get_tick_interval() -> float:
    return float(os.environ.get("SCADA_TICK_INTERVAL", "2.0"))


class ThresholdUpdateRequest(BaseModel):
    asset_id: Optional[str] = None
    plc_threshold: Optional[float] = Field(None, gt=0)
    new_threshold: Optional[float] = Field(None, gt=0)

    @model_validator(mode="after")
    def _resolve_threshold(self) -> "ThresholdUpdateRequest":
        if self.plc_threshold is None and self.new_threshold is not None:
            self.plc_threshold = self.new_threshold
        if self.plc_threshold is None:
            raise ValueError("Either 'plc_threshold' or 'new_threshold' must be provided.")
        return self


class FaultInjectRequest(BaseModel):
    asset_id: str


class ActuatorCommandRequest(BaseModel):
    command: str
    value: Optional[float] = None
    asset_id: Optional[str] = None


def _compute_next_value(asset: SCADAAsset) -> float:
    """Apply realistic 2-second sensor jitter bounded by asset health state."""
    jitter = max(0.12, round(asset.plc_threshold * 0.015, 2))
    if asset.status == "fault_injected":
        floor = max(8.0, round(asset.plc_threshold * 1.05, 2))
        ceiling = round(max(floor + 1.2, asset.plc_threshold * 1.2), 2)
        candidate = asset.live_value + random.uniform(-jitter, jitter * 1.5)
        return round(max(floor, min(ceiling, candidate)), 2)

    # Healthy operating range: stay safely below plc_threshold
    safe_max = max(0.5, round(asset.plc_threshold * 0.80, 2))
    safe_min = max(0.1, round(safe_max * 0.25, 2))
    candidate = asset.live_value + random.uniform(-jitter, jitter)
    return round(max(safe_min, min(safe_max, candidate)), 2)


def _tick_once(db_path: Path) -> None:
    """Run one synchronous SCADA telemetry tick against SQLite."""
    now = datetime.now(timezone.utc)
    for asset in db.get_all_assets(db_path):
        next_val = _compute_next_value(asset)
        db.update_asset_telemetry(
            asset_id=asset.asset_id,
            live_value=next_val,
            updated_at=now,
            db_path=db_path,
        )


async def _sensor_ticker_loop() -> None:
    """Background task updating live SCADA sensor readings every 2 seconds."""
    while True:
        await asyncio.sleep(_get_tick_interval())
        await asyncio.to_thread(_tick_once, _get_db_path())


@asynccontextmanager
async def lifespan(_: FastAPI):
    await asyncio.to_thread(
        db.init_db, db_path=_get_db_path(), mock_path=_get_mock_path()
    )
    ticker_task = asyncio.create_task(_sensor_ticker_loop())
    try:
        yield
    finally:
        ticker_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await ticker_task


app = FastAPI(
    title="SCADA Telemetry Microservice",
    description="Ground-truth industrial sensor simulator and PLC threshold store (Member 1).",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health() -> dict:
    assets = db.get_all_assets(_get_db_path())
    return {
        "status": "ok",
        "service": "scada_telemetry",
        "asset_count": len(assets),
    }


@app.get("/scada/assets", response_model=List[SCADAAsset])
def list_assets() -> List[SCADAAsset]:
    return db.get_all_assets(_get_db_path())


@app.get("/scada/assets/{asset_id}", response_model=SCADAAsset)
def get_asset(asset_id: str) -> SCADAAsset:
    asset = db.get_asset(asset_id, _get_db_path())
    if asset is None:
        raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found.")
    return asset


@app.post("/scada/plc/threshold", response_model=SCADAAsset)
def update_threshold(
    payload: ThresholdUpdateRequest,
    asset_id: Optional[str] = Query(None),
) -> SCADAAsset:
    target_id = payload.asset_id or asset_id
    if not target_id:
        raise HTTPException(status_code=422, detail="'asset_id' is required.")
    assert payload.plc_threshold is not None
    updated = db.update_plc_threshold(target_id, payload.plc_threshold, _get_db_path())
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Asset '{target_id}' not found.")
    return updated


def _inject_fault_for_asset(asset_id: str) -> SCADAAsset:
    db_path = _get_db_path()
    current = db.get_asset(asset_id, db_path)
    if current is None:
        raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found.")
    critical_value = round(max(8.2, current.plc_threshold * 1.1), 2)
    updated = db.update_asset_telemetry(
        asset_id=asset_id,
        live_value=critical_value,
        status="fault_injected",
        db_path=db_path,
    )
    assert updated is not None
    return updated


@app.post("/scada/assets/{asset_id}/fault", response_model=SCADAAsset)
def inject_fault_by_path(asset_id: str) -> SCADAAsset:
    return _inject_fault_for_asset(asset_id)


@app.post("/scada/fault/inject", response_model=SCADAAsset)
def inject_fault_by_body(payload: FaultInjectRequest) -> SCADAAsset:
    return _inject_fault_for_asset(payload.asset_id)


@app.post("/scada/assets/{asset_id}/normalize", response_model=SCADAAsset)
def normalize_single_asset(asset_id: str) -> SCADAAsset:
    normalized = db.normalize_asset(asset_id, _get_db_path(), _get_mock_path())
    if normalized is None:
        raise HTTPException(
            status_code=404,
            detail=f"Asset '{asset_id}' not found in baseline mock.json.",
        )
    return normalized


@app.post("/scada/assets/{asset_id}/reset", response_model=SCADAAsset)
def reset_single_asset(asset_id: str) -> SCADAAsset:
    restored = db.reset_asset(asset_id, _get_db_path(), _get_mock_path())
    if restored is None:
        raise HTTPException(
            status_code=404,
            detail=f"Asset '{asset_id}' not found in baseline mock.json.",
        )
    return restored


@app.post("/scada/reset", response_model=List[SCADAAsset])
def reset_all() -> List[SCADAAsset]:
    return db.reset_all_assets(_get_db_path(), _get_mock_path())


@app.get("/scada/actuators")
def list_actuators() -> dict:
    return db.get_actuators(_get_db_path())


@app.post("/scada/actuators/command")
def command_actuators(payload: ActuatorCommandRequest) -> dict:
    return db.apply_actuator_command(
        command=payload.command,
        value=payload.value,
        asset_id=payload.asset_id,
        db_path=_get_db_path(),
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("scada_service.main:app", host="0.0.0.0", port=8001, reload=True)

