#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

if [[ ! -x "$ROOT_DIR/.venv/bin/uvicorn" ]]; then
  echo "Setting up Python virtual environment and installing dependencies..."
  if [[ ! -d "$ROOT_DIR/.venv" ]]; then
    python3 -m venv "$ROOT_DIR/.venv"
  fi
  "$ROOT_DIR/.venv/bin/pip" install -r "$ROOT_DIR/requirements.txt"
fi

UVICORN="$ROOT_DIR/.venv/bin/uvicorn"

if [[ ! -d "$ROOT_DIR/frontend/node_modules" ]]; then
  echo "Installing frontend dependencies..."
  npm --prefix "$ROOT_DIR/frontend" install
fi

PIDS=()

cleanup() {
  echo ""
  echo "Stopping Industrial Guard services..."
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  wait 2>/dev/null || true
}

trap cleanup INT TERM EXIT

echo "Starting Member 1: SCADA Telemetry Microservice (port 8001)..."
"$UVICORN" scada_service.main:app --host 0.0.0.0 --port 8001 &
PIDS+=($!)

echo "Starting Member 2: Data Gateway / Room 1 (port 8002)..."
"$UVICORN" data_gateway.main:app --host 0.0.0.0 --port 8002 &
PIDS+=($!)

echo "Starting Member 3: Control Gateway & Policy Engine (port 8000)..."
"$UVICORN" control_gateway.main:app --host 0.0.0.0 --port 8000 &
PIDS+=($!)

echo "Starting Member 4: React RBAC Dashboard (port 5173)..."
npm --prefix "$ROOT_DIR/frontend" run dev &
PIDS+=($!)

echo ""
echo "All services launched:"
echo "  Dashboard (M4):       http://localhost:5173"
echo "  Control Gateway (M3): http://localhost:8000/docs"
echo "  SCADA Service (M1):   http://localhost:8001/docs"
echo "  Data Gateway (M2):    http://localhost:8002/docs"
echo "Press Ctrl+C to stop all services."

wait
