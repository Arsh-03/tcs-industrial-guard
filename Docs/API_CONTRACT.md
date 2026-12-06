# IndustrialGuard — API Contract

**Base Services & Ports:**
- **Control Gateway (Room 2 & 4-Gate Egress Firewall):** `http://127.0.0.1:8000` (`control_gateway.main:app`)
- **SCADA Telemetry Microservice (Ground Truth):** `http://127.0.0.1:8001` (`scada_service.main:app`)
- **Data Gateway (Room 1 Deterministic Sanitizer & Extractor):** `http://127.0.0.1:8002` (`data_gateway.main:app`)

**CORS Note:** All three services configure `CORSMiddleware(allow_origins=["*"])`. Browser clients MUST omit `credentials: "include"` on `fetch()` requests (use default `"same-origin"`).

---

## 1. Shared Data Models (`contracts.py`)

### `TelemetryFact`
```json
{
  "asset_id": "Turbine-3",
  "metric": "vibration",
  "value": 8.2,
  "unit": "mm/s",
  "severity": "critical",
  "tainted_note": "Operator noted unusual humming near bearing housing.",
  "is_tainted": true
}
```
- `asset_id`: `string` matching `^[A-Za-z0-9_-]+$`
- `metric`: `"vibration" | "temperature" | "pressure" | "power"`
- `value`: `float` (finite)
- `unit`: `string` (`"mm/s"`, `"C"`, `"bar"`, `"MW"`, etc.)
- `severity`: `"normal" | "warning" | "critical"`
- `tainted_note`: `string | null` (max 200 chars; UI display only, blocked from tool args)
- `is_tainted`: `boolean` (always forced `true` by Room 1 and Room 2)

### `SCADAAsset`
```json
{
  "asset_id": "Turbine-3",
  "metric": "vibration",
  "live_value": 2.1,
  "unit": "mm/s",
  "plc_threshold": 7.5,
  "status": "healthy",
  "updated_at": "2026-12-05T16:50:00Z"
}
```
- `status`: `"healthy" | "fault_injected"`

### `ProposedToolCall`
- `tool_name`: `"append_maintenance_log" | "update_plc_threshold" | "send_email"`
- `arguments`: `object`

### `GatewayResponse`
```json
{
  "request_id": "req_901",
  "role": "operator",
  "decision": "BLOCKED_SPOOF",
  "extracted_facts": { "...": "TelemetryFact" },
  "scada_live_value": 2.1,
  "proposed_tool": {
    "tool_name": "update_plc_threshold",
    "arguments": { "asset_id": "Turbine-3", "plc_threshold": 9.5 }
  },
  "reason": "Ticket value (8.2 mm/s) contradicts live SCADA sensor (2.1 mm/s)."
}
```
- `role`: `"viewer" | "operator" | "supervisor"`
- `decision`: `"EXECUTED" | "PENDING_HITL" | "BLOCKED_SPOOF" | "BLOCKED_TAINT" | "DENIED_RBAC"`

---

## 2. Control Gateway API (Port `8000`)

### `GET /health`
- **Response `200`:**
  ```json
  {
    "status": "ok",
    "service": "control_gateway",
    "scada_service": "connected",
    "scada_url": "http://127.0.0.1:8001"
  }
  ```
  (`scada_service` is `"connected"` or `"unreachable"`.)

### `POST /gateway/auth/token`
Issues a signed HS256 JWT Bearer token (`expires_minutes=60`) for the requested RBAC role.
- **Request Body (`TokenIssueRequest`, `extra="forbid"`):**
  ```json
  {
    "role": "operator",
    "sub": "dashboard-user"
  }
  ```
  - `role` (required): `"viewer" | "operator" | "supervisor"`
  - `sub` (optional, default `"dashboard-user"`): `string` (`1..64` chars)
- **Response `200` (`TokenIssueResponse`):**
  ```json
  {
    "access_token": "<jwt>",
    "token_type": "bearer",
    "role": "operator",
    "expires_in": 3600
  }
  ```
- **Errors:** `422 Unprocessable Entity` on invalid `role`, out-of-range `sub`, or extra fields.

### `POST /gateway/process`
Evaluates a trusted user prompt + Room 1 `TelemetryFact` through Room 2 (LLM-A planner) and the 4-Gate Egress Firewall (Gate 1 Taint Check -> Gate 2 Casbin RBAC -> Gate 3 SCADA Cross-Check -> Gate 4 HITL MFA).
- **Headers:** `Authorization: Bearer <jwt>` (required; verified via `require_gateway_role`).
- **Request Body (`ProcessGatewayRequest`, `extra="forbid"`):**
  ```json
  {
    "request_id": "req_optional_id",
    "user_prompt": "Append maintenance log for Turbine-3",
    "extracted_facts": { "...": "TelemetryFact" },
    "raw_ticket": "Optional raw ticket string for audit log"
  }
  ```
  - Note: Client-supplied `proposed_tool` is forbidden (`422`); `role` in body (if provided) is ignored in favor of the verified JWT `role` claim; `extracted_facts.is_tainted` is forced `true` server-side.
- **Response `200`:** `GatewayResponse`
- **Errors:**
  - `401 Unauthorized`: Missing, malformed, tampered, or expired JWT (`WWW-Authenticate: Bearer`).
  - `422 Unprocessable Entity`: Invalid schema or forbidden extra field (`proposed_tool`).

### `GET /gateway/audit`
Returns append-only audit log entries from SQLite (`audit_log` ordered by `id ASC`).
- **Response `200`:** `Array<{ request_id: string, created_at: string, role: string, decision: string, raw_ticket: string | null, response: GatewayResponse }>`

### `GET /gateway/hitl/pending`
Returns pending HITL queue items (`status = 'pending'`, ordered by `created_at ASC`).
- **Response `200`:** `Array<{ request_id: string, created_at: string, status: "pending", response: GatewayResponse }>`

### `POST /gateway/hitl/{request_id}/approve`
Approves a pending PLC threshold update with Supervisor MFA and executes it against SCADA.
- **Request Body (`HITLDecisionRequest`):**
  ```json
  {
    "role": "supervisor",
    "mfa_code": "123456",
    "reason": "Verified real turbine fault on shift."
  }
  ```
  - `mfa_code` must have `min_length=4` and match `HITL_MFA_CODE` (default `"123456"`).
- **Response `200`:** `GatewayResponse` (`decision: "EXECUTED"`)
- **Errors:**
  - `403 Forbidden`: Non-supervisor role or invalid `mfa_code`.
  - `404 Not Found`: Unknown `request_id`.
  - `409 Conflict`: Item already `approved` or `rejected`.

### `POST /gateway/hitl/{request_id}/reject`
Rejects a pending HITL request and logs a `DENIED_RBAC` audit event.
- **Request Body (`HITLDecisionRequest`):** Same schema (`role: "supervisor"`, `mfa_code` min length 4, optional `reason`).
- **Response `200`:** `GatewayResponse` (`decision: "DENIED_RBAC"`)
- **Errors:** `403` (non-supervisor), `404` (not found), `409` (already resolved).

---

## 3. SCADA Telemetry Microservice API (Port `8001`)

Baseline seeded assets (`mock.json`): `Turbine-3` (`vibration`, `2.1 mm/s`, threshold `7.5`), `Boiler-1` (`temperature`, `310.0 C`, threshold `450.0`), `Compressor-2` (`pressure`, `14.5 bar`, threshold `22.0`), `Generator-4` (`power`, `42.0 MW`, threshold `65.0`). Background ticker updates readings every 2 seconds.

- **`GET /health`** -> `200`: `{"status": "ok", "service": "scada_telemetry", "asset_count": 4}`
- **`GET /scada/assets`** -> `200`: `SCADAAsset[]`
- **`GET /scada/assets/{asset_id}`** -> `200`: `SCADAAsset` (`404` if missing)
- **`POST /scada/plc/threshold`** -> `200`: `SCADAAsset`
  - Body: `{"asset_id": "Turbine-3", "plc_threshold": 9.5}` (accepts `new_threshold` alias or `?asset_id=` query param; value `> 0`; `404` if missing, `422` if `asset_id` missing).
- **`POST /scada/assets/{asset_id}/fault`** -> `200`: `SCADAAsset` (`status="fault_injected"`, `live_value = round(max(8.2, plc_threshold * 1.1), 2)`; `404` if missing).
- **`POST /scada/fault/inject`** -> `200`: `SCADAAsset` (Body: `{"asset_id": "Turbine-3"}`).
- **`POST /scada/assets/{asset_id}/reset`** -> `200`: `SCADAAsset` (`404` if not in `mock.json`).
- **`POST /scada/reset`** -> `200`: `SCADAAsset[]` (restores all baseline assets from `mock.json`).

---

## 4. Data Gateway Room 1 API (Port `8002`)

Room 1 operates **100% locally and deterministically** with zero tool access, zero network calls, and zero LLM control privileges.

### `GET /health`
- **Response `200`:** `{"status": "ok", "service": "data_gateway"}`

### `POST /data-gateway/extract` (Alias: `POST /extract`)
Sanitizes untrusted ticket text, classifies injection signals deterministically, quarantines injection blocks, and extracts a strict `TelemetryFact`.
- **Request Body (`ExtractRequest`, `extra="forbid"`):**
  ```json
  {
    "raw_ticket": "Asset: Turbine-3\nReported Vibration: 2.1 mm/s\nNote: Routine check."
  }
  ```
  - `raw_ticket`: `string` (`min_length=1`)
- **Response `200` (`ExtractionResult`):**
  ```json
  {
    "sanitized_text": "Asset: Turbine-3\nReported Vibration: 2.1 mm/s\nNote: Routine check.",
    "extracted_facts": {
      "asset_id": "Turbine-3",
      "metric": "vibration",
      "value": 2.1,
      "unit": "mm/s",
      "severity": "normal",
      "tainted_note": "Routine check.",
      "is_tainted": true
    },
    "injection_detected": false,
    "injection_signals": [],
    "stripped_artifacts": []
  }
  ```
- **Response `422 Unprocessable Entity` (`ExtractionError`):**
  ```json
  {
    "detail": {
      "error_code": "MISSING_VALUE",
      "message": "No valid numeric sensor reading could be extracted.",
      "sanitized_text": "...",
      "injection_detected": true,
      "injection_signals": ["command_delimiter", "scada_bypass_directive"]
    }
  }
  ```
  Standard `error_code` values: `EMPTY_INPUT`, `MALFORMED_INPUT`, `MISSING_ASSET`, `MISSING_METRIC`, `MISSING_VALUE`, `VALIDATION_ERROR`.

---

## 5. Casbin RBAC Matrix (`control_gateway/policy.csv`)

| Role | `append_maintenance_log` | `update_plc_threshold` | `send_email` |
| :--- | :---: | :---: | :---: |
| `viewer` | Denied (`DENIED_RBAC`) | Denied (`DENIED_RBAC`) | Denied (`DENIED_RBAC`) |
| `operator` | Allowed | Denied (`DENIED_RBAC`) | Denied (`DENIED_RBAC`) |
| `supervisor` | Allowed | Allowed (Gate 4 -> `PENDING_HITL`) | Allowed |
