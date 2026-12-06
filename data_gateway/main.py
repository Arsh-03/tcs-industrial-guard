"""FastAPI Room 1 Data Gateway Server (Port 8002)."""

from __future__ import annotations

from typing import Dict

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field

from data_gateway.extractor import ExtractionError, ExtractionResult, process_ticket


class ExtractRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    raw_ticket: str = Field(..., min_length=1)


app = FastAPI(
    title="Room 1 Data Gateway",
    description="Quarantined deterministic sanitizer and TelemetryFact extractor (zero tool/control access).",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "service": "data_gateway"}


@app.post("/data-gateway/extract", response_model=ExtractionResult)
@app.post("/extract", response_model=ExtractionResult)
def extract_endpoint(payload: ExtractRequest) -> ExtractionResult:
    try:
        return process_ticket(payload.raw_ticket)
    except ExtractionError as exc:
        raise HTTPException(
            status_code=422,
            detail={
                "error_code": exc.code,
                "message": exc.message,
                "sanitized_text": exc.sanitized_text,
                "injection_detected": exc.injection_detected,
                "injection_signals": exc.injection_signals,
            },
        ) from exc


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("data_gateway.main:app", host="0.0.0.0", port=8002, reload=True)
