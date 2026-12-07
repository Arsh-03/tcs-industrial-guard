"""SQLite persistence and mock.json seeding for the SCADA Telemetry Microservice."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from contracts import SCADAAsset

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = Path(__file__).resolve().parent / "scada.db"
DEFAULT_MOCK_PATH = REPO_ROOT / "mock.json"

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    metric TEXT NOT NULL,
    live_value REAL NOT NULL,
    unit TEXT NOT NULL,
    plc_threshold REAL NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('healthy', 'fault_injected')),
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plant_actuators (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    coolant_valve_pct INTEGER NOT NULL DEFAULT 0,
    water_pump_rpm INTEGER NOT NULL DEFAULT 0,
    cooling_fan_state TEXT NOT NULL DEFAULT 'OFF',
    relief_valve_pct INTEGER NOT NULL DEFAULT 0,
    lube_pump_on INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);
"""


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _row_to_asset(row: sqlite3.Row) -> SCADAAsset:
    return SCADAAsset(
        asset_id=row["asset_id"],
        metric=row["metric"],
        live_value=float(row["live_value"]),
        unit=row["unit"],
        plc_threshold=float(row["plc_threshold"]),
        status=row["status"],
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )


def load_mock_assets(mock_path: Path = DEFAULT_MOCK_PATH) -> List[SCADAAsset]:
    """Load baseline SCADA assets from mock.json."""
    with mock_path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    assets: List[SCADAAsset] = []
    if "scada_asset_sample" in data:
        assets.append(SCADAAsset.model_validate(data["scada_asset_sample"]))
    if isinstance(data.get("scada_assets"), list):
        for item in data["scada_assets"]:
            assets.append(SCADAAsset.model_validate(item))
    return assets


def init_db(db_path: Path = DEFAULT_DB_PATH, mock_path: Path = DEFAULT_MOCK_PATH) -> None:
    """Create the assets table and idempotently seed baseline rows from mock.json."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    seed_assets = load_mock_assets(mock_path)
    with _connect(db_path) as conn:
        conn.executescript(CREATE_TABLE_SQL)
        conn.execute(
            """
            INSERT OR IGNORE INTO plant_actuators (
                id, coolant_valve_pct, water_pump_rpm, cooling_fan_state, relief_valve_pct, lube_pump_on, updated_at
            ) VALUES (1, 0, 0, 'OFF', 0, 0, ?)
            """,
            (datetime.now(timezone.utc).isoformat(),),
        )
        for asset in seed_assets:
            conn.execute(
                """
                INSERT OR IGNORE INTO assets (
                    asset_id, metric, live_value, unit, plc_threshold, status, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    asset.asset_id,
                    asset.metric,
                    asset.live_value,
                    asset.unit,
                    asset.plc_threshold,
                    asset.status,
                    asset.updated_at.isoformat(),
                ),
            )
        conn.commit()


def get_all_assets(db_path: Path = DEFAULT_DB_PATH) -> List[SCADAAsset]:
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM assets ORDER BY asset_id").fetchall()
    return [_row_to_asset(r) for r in rows]


def get_asset(asset_id: str, db_path: Path = DEFAULT_DB_PATH) -> Optional[SCADAAsset]:
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM assets WHERE asset_id = ?", (asset_id,)
        ).fetchone()
    return _row_to_asset(row) if row is not None else None


def update_asset_telemetry(
    asset_id: str,
    live_value: float,
    updated_at: Optional[datetime] = None,
    status: Optional[str] = None,
    db_path: Path = DEFAULT_DB_PATH,
) -> Optional[SCADAAsset]:
    ts = (updated_at or datetime.now(timezone.utc)).isoformat()
    with _connect(db_path) as conn:
        if status is not None:
            cur = conn.execute(
                """
                UPDATE assets
                SET live_value = ?, status = ?, updated_at = ?
                WHERE asset_id = ?
                """,
                (round(live_value, 3), status, ts, asset_id),
            )
        else:
            cur = conn.execute(
                """
                UPDATE assets
                SET live_value = ?, updated_at = ?
                WHERE asset_id = ?
                """,
                (round(live_value, 3), ts, asset_id),
            )
        conn.commit()
        if cur.rowcount == 0:
            return None
    return get_asset(asset_id, db_path)


def update_plc_threshold(
    asset_id: str,
    plc_threshold: float,
    db_path: Path = DEFAULT_DB_PATH,
) -> Optional[SCADAAsset]:
    ts = datetime.now(timezone.utc).isoformat()
    rounded_threshold = round(plc_threshold, 3)
    with _connect(db_path) as conn:
        cur = conn.execute(
            """
            UPDATE assets
            SET plc_threshold = ?,
                status = CASE WHEN live_value < ? THEN 'healthy' ELSE status END,
                updated_at = ?
            WHERE asset_id = ?
            """,
            (rounded_threshold, rounded_threshold, ts, asset_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            return None
    return get_asset(asset_id, db_path)


def normalize_asset(
    asset_id: str,
    db_path: Path = DEFAULT_DB_PATH,
    mock_path: Path = DEFAULT_MOCK_PATH,
) -> Optional[SCADAAsset]:
    """Restore an asset's live_value and status to ideal healthy baseline while keeping plc_threshold."""
    baseline = {a.asset_id: a for a in load_mock_assets(mock_path)}.get(asset_id)
    if baseline is None:
        return None
    ts = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        cur = conn.execute(
            """
            UPDATE assets
            SET live_value = ?, status = 'healthy', updated_at = ?
            WHERE asset_id = ?
            """,
            (baseline.live_value, ts, asset_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            return None
    return get_asset(asset_id, db_path)


def reset_asset(
    asset_id: str,
    db_path: Path = DEFAULT_DB_PATH,
    mock_path: Path = DEFAULT_MOCK_PATH,
) -> Optional[SCADAAsset]:
    baseline = {a.asset_id: a for a in load_mock_assets(mock_path)}.get(asset_id)
    if baseline is None:
        return None
    ts = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO assets (
                asset_id, metric, live_value, unit, plc_threshold, status, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(asset_id) DO UPDATE SET
                metric = excluded.metric,
                live_value = excluded.live_value,
                unit = excluded.unit,
                plc_threshold = excluded.plc_threshold,
                status = excluded.status,
                updated_at = excluded.updated_at
            """,
            (
                baseline.asset_id,
                baseline.metric,
                baseline.live_value,
                baseline.unit,
                baseline.plc_threshold,
                baseline.status,
                ts,
            ),
        )
        conn.commit()
    return get_asset(asset_id, db_path)


def reset_all_assets(
    db_path: Path = DEFAULT_DB_PATH,
    mock_path: Path = DEFAULT_MOCK_PATH,
) -> List[SCADAAsset]:
    baselines = load_mock_assets(mock_path)
    ts = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        for baseline in baselines:
            conn.execute(
                """
                INSERT INTO assets (
                    asset_id, metric, live_value, unit, plc_threshold, status, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(asset_id) DO UPDATE SET
                    metric = excluded.metric,
                    live_value = excluded.live_value,
                    unit = excluded.unit,
                    plc_threshold = excluded.plc_threshold,
                    status = excluded.status,
                    updated_at = excluded.updated_at
                """,
                (
                    baseline.asset_id,
                    baseline.metric,
                    baseline.live_value,
                    baseline.unit,
                    baseline.plc_threshold,
                    baseline.status,
                    ts,
                ),
            )
        conn.commit()
    return get_all_assets(db_path)


def get_actuators(db_path: Path = DEFAULT_DB_PATH) -> dict:
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM plant_actuators WHERE id = 1").fetchone()
    if row is None:
        return {
            "coolant_valve_pct": 0,
            "water_pump_rpm": 0,
            "cooling_fan_state": "OFF",
            "relief_valve_pct": 0,
            "lube_pump_on": False,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
    return {
        "coolant_valve_pct": int(row["coolant_valve_pct"]),
        "water_pump_rpm": int(row["water_pump_rpm"]),
        "cooling_fan_state": str(row["cooling_fan_state"]),
        "relief_valve_pct": int(row["relief_valve_pct"]),
        "lube_pump_on": bool(row["lube_pump_on"]),
        "updated_at": str(row["updated_at"]),
    }


def apply_actuator_command(
    command: str,
    value: Optional[float] = None,
    asset_id: Optional[str] = None,
    db_path: Path = DEFAULT_DB_PATH,
) -> dict:
    """Apply a physical subsystem actuator command and update affected SCADA telemetry."""
    ts = datetime.now(timezone.utc).isoformat()
    current = get_actuators(db_path)
    coolant = current["coolant_valve_pct"]
    pump_rpm = current["water_pump_rpm"]
    fan_state = current["cooling_fan_state"]
    relief = current["relief_valve_pct"]
    lube = current["lube_pump_on"]

    if command == "prepare_coolant_loop":
        coolant = max(0, min(100, int(value if value is not None else 65)))
    elif command == "start_water_pump":
        pump_rpm = max(0, min(3000, int(value if value is not None else 1800)))
        if asset_id:
            asset = get_asset(asset_id, db_path)
            if asset:
                cooled = round(max(asset.plc_threshold * 0.68, asset.live_value * 0.85), 2)
                new_status = "healthy" if cooled < asset.plc_threshold else asset.status
                update_asset_telemetry(asset_id, cooled, status=new_status, db_path=db_path)
    elif command == "engage_cooling_fans":
        fan_state = "HIGH" if (value is None or value >= 2) else "LOW"
        if asset_id:
            asset = get_asset(asset_id, db_path)
            if asset:
                cooled = round(max(asset.plc_threshold * 0.62, asset.live_value * 0.80), 2)
                new_status = "healthy" if cooled < asset.plc_threshold else asset.status
                update_asset_telemetry(asset_id, cooled, status=new_status, db_path=db_path)
    elif command == "open_relief_valve":
        relief = max(0, min(100, int(value if value is not None else 45)))
        target = asset_id or "Compressor-2"
        asset = get_asset(target, db_path)
        if asset:
            relieved = round(max(asset.plc_threshold * 0.65, asset.live_value * 0.78), 2)
            new_status = "healthy" if relieved < asset.plc_threshold else asset.status
            update_asset_telemetry(target, relieved, status=new_status, db_path=db_path)
    elif command == "start_lube_pump":
        lube = True
        target = asset_id or "Turbine-3"
        asset = get_asset(target, db_path)
        if asset:
            damped = round(max(2.1, asset.live_value * 0.72), 2)
            new_status = "healthy" if damped < asset.plc_threshold else asset.status
            update_asset_telemetry(target, damped, status=new_status, db_path=db_path)
    elif command == "reset_actuators":
        coolant, pump_rpm, fan_state, relief, lube = 0, 0, "OFF", 0, False

    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE plant_actuators
            SET coolant_valve_pct = ?, water_pump_rpm = ?, cooling_fan_state = ?,
                relief_valve_pct = ?, lube_pump_on = ?, updated_at = ?
            WHERE id = 1
            """,
            (coolant, pump_rpm, fan_state, relief, 1 if lube else 0, ts),
        )
        conn.commit()
    return get_actuators(db_path)
