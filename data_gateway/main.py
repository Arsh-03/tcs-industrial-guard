"""Member 2: FastAPI Quarantined Data Gateway Server (Port 8002)."""

from __future__ import annotations

from typing import Dict

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

from data_gateway.extractor import DataGatewayResponse, ExtractionError, extract_ticket

MAX_TICKET_LENGTH = 20_000


class ExtractTicketRequest(BaseModel):
    raw_ticket: str = Field(..., min_length=1, max_length=MAX_TICKET_LENGTH)

    @field_validator("raw_ticket")
    @classmethod
    def _reject_blank_ticket(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("'raw_ticket' must not be empty or whitespace-only.")
        return value


app = FastAPI(
    title="Quarantined Data Gateway (Room 1 / LLM-B)",
    description="Deterministic ingress sanitizer, air-gapped guard, and constrained TelemetryFact extractor.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health() -> Dict[str, str]:
    return {
        "status": "ok",
        "service": "data_gateway",
        "mode": "deterministic",
    }


@app.post("/data/extract", response_model=DataGatewayResponse)
def extract_data(payload: ExtractTicketRequest) -> DataGatewayResponse:
    try:
        return extract_ticket(payload.raw_ticket)
    except ExtractionError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("data_gateway.main:app", host="0.0.0.0", port=8002, reload=True)
