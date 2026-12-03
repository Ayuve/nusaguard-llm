from typing import Literal, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from core.gateway import process_gateway_request
from core.logger import (
    fetch_logs,
    fetch_pending_actions,
    fetch_summary_metrics,
    init_db,
    review_pending_action,
)


app = FastAPI(
    title="NusaGuard LLM Security Gateway API",
    description="Gateway Keamanan LLM Bahasa Indonesia untuk Helpdesk IT (UC1-UC6).",
    version="1.0.0",
)


class GatewayRequest(BaseModel):
    text: str = Field(..., min_length=1, description="Pesan user atau isi tiket helpdesk")
    source_type: Literal["chat", "ticket"] = "chat"
    threshold: Optional[float] = Field(None, ge=0.05, le=0.99)
    force_mock_llm: bool = False


class ReviewRequest(BaseModel):
    approve: bool
    admin_name: Optional[str] = "admin_it"


@app.on_event("startup")
def on_startup() -> None:
    init_db()


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "NusaGuard Gateway"}


@app.post("/gateway/analyze")
def analyze_input(req: GatewayRequest) -> dict:
    res = process_gateway_request(
        raw_text=req.text,
        source_type=req.source_type,
        threshold=req.threshold,
        force_mock_llm=req.force_mock_llm,
    )
    return {
        "decision": res.decision,
        "use_case": res.use_case,
        "masked_input": res.masked_input,
        "pii_counts": res.pii_counts,
        "total_pii": res.total_pii,
        "attack_type": res.attack_type,
        "attack_score": res.attack_score,
        "matched_rules": res.matched_rules,
        "reply_text": res.reply_text,
        "proposed_action": res.proposed_action,
        "pending_action_id": res.pending_action_id,
        "gateway_overhead_ms": res.gateway_overhead_ms,
        "provider": res.provider,
    }


@app.get("/admin/metrics")
def get_metrics() -> dict:
    return fetch_summary_metrics()


@app.get("/admin/logs")
def get_logs(limit: int = 100) -> dict:
    return {"logs": fetch_logs(limit=limit)}


@app.get("/admin/pending")
def get_pending(only_pending: bool = True) -> dict:
    return {"actions": fetch_pending_actions(only_pending=only_pending)}


@app.post("/admin/actions/{action_id}/review")
def review_action(action_id: int, req: ReviewRequest) -> dict:
    ok = review_pending_action(
        action_id=action_id,
        approve=req.approve,
        admin_name=req.admin_name or "admin_it",
    )
    if not ok:
        raise HTTPException(
            status_code=404,
            detail="Aksi tidak ditemukan atau sudah diproses sebelumnya.",
        )
    return {
        "status": "APPROVED" if req.approve else "REJECTED",
        "action_id": action_id,
    }
