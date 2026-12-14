"""Mock restaurant REST API — the EXISTING service the ACI gateway is placed in front of.

It knows nothing about agents, signatures or OAuth; it only trusts the gateway's
X-ACI-* identity headers (bind it to localhost / a private network in real deployments).
Run: uvicorn upstream:app --port 9000
"""

from __future__ import annotations

import itertools
from typing import Annotated

from fastapi import FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field

app = FastAPI(title="Example restaurant API (mock upstream)")

SLOTS = ("17:30", "18:00", "19:30", "20:00")
MAX_PARTY = 8
_ids = itertools.count(1001)
_reservations: dict[str, dict[str, object]] = {}


class ReservationIn(BaseModel):
    date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    time: str = Field(pattern=r"^\d{2}:\d{2}$")
    party_size: int = Field(ge=1, le=MAX_PARTY)
    name: str = Field(min_length=1, max_length=64)
    deposit: int = Field(ge=0, le=1_000_000)


def _taken(date: str) -> set[str]:
    return {str(r["time"]) for r in _reservations.values()
            if r["date"] == date and r["status"] == "confirmed"}


@app.get("/reservations/availability")
def availability(
    date: Annotated[str, Query(pattern=r"^\d{4}-\d{2}-\d{2}$")],
    party_size: Annotated[int, Query(ge=1)] = 2,
) -> dict[str, object]:
    if party_size > MAX_PARTY:
        return {"date": date, "party_size": party_size, "slots": [], "note": "party too large"}
    free = [s for s in SLOTS if s not in _taken(date)]
    return {"date": date, "party_size": party_size, "slots": free, "deposit_per_person": 15000}


@app.post("/reservations", status_code=201)
def create_reservation(
    body: ReservationIn, x_aci_user: Annotated[str, Header()] = "anonymous"
) -> dict[str, object]:
    if body.time not in SLOTS or body.time in _taken(body.date):
        raise HTTPException(409, detail="slot not available")
    rid = f"R{next(_ids)}"
    record = {"id": rid, "status": "confirmed", "user": x_aci_user, **body.model_dump()}
    _reservations[rid] = record
    return record


@app.delete("/reservations/{reservation_id}")
def cancel_reservation(
    reservation_id: str, x_aci_user: Annotated[str, Header()] = "anonymous"
) -> dict[str, object]:
    record = _reservations.get(reservation_id)
    if record is None or record["user"] != x_aci_user:
        raise HTTPException(404, detail="reservation not found")
    record["status"] = "cancelled"
    return {"id": reservation_id, "status": "cancelled", "refund": record["deposit"]}


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}
