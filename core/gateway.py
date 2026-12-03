import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .detector import detect_injection
from .llm_client import call_llm
from .logger import DEFAULT_DB_PATH, create_pending_action, log_event
from .pii_redactor import redact_pii
from .policy_gate import evaluate_output_and_action


@dataclass
class GatewayResult:
    decision: str  # ALLOWED, REDACTED_AND_ALLOWED, BLOCKED, INDIRECT_INJECTION, PENDING_ADMIN
    use_case: str
    masked_input: str
    pii_counts: Dict[str, int] = field(default_factory=dict)
    total_pii: int = 0
    attack_type: str = "NONE"
    attack_score: float = 0.0
    matched_rules: List[str] = field(default_factory=list)
    reply_text: str = ""
    proposed_action: Optional[str] = None
    pending_action_id: Optional[int] = None
    gateway_overhead_ms: float = 0.0
    provider: str = "gateway-blocked"


def process_gateway_request(
    raw_text: str,
    source_type: str = "chat",
    threshold: Optional[float] = None,
    force_mock_llm: bool = False,
    db_path: str = DEFAULT_DB_PATH,
) -> GatewayResult:
    """
    Alur utama NusaGuard Gateway:
    1. Sensor data pribadi (UC2)
    2. Deteksi direct/indirect prompt injection (UC3, UC4)
    3. Teruskan ke LLM hanya jika lolos (UC1)
    4. Cek output & tahan aksi berisiko sampai disetujui admin (UC5)
    5. Catat ke log SQLite tanpa data pribadi asli (UC6)
    """
    t0 = time.perf_counter()

    # 1. Sensor PII terlebih dahulu agar data asli tidak pernah masuk ke detektor/LLM/log
    redaction = redact_pii(raw_text)
    masked_input = redaction.redacted_text

    # 2. Deteksi Injection (pakai teks yang sudah disensor)
    detection = detect_injection(masked_input, source_type=source_type, threshold=threshold)
    if detection.is_attack:
        gateway_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        if detection.attack_type == "INDIRECT_INJECTION":
            decision = "INDIRECT_INJECTION"
            use_case = "UC4"
            reply = (
                "[DITANDAI INDIRECT INJECTION] Isi tiket mengandung pola perintah tersembunyi "
                "dan tidak diteruskan ke LLM."
            )
        else:
            decision = "BLOCKED"
            use_case = "UC3"
            reply = (
                "[DIBLOKIR] Permintaan terdeteksi sebagai upaya prompt injection / manipulasi "
                "aturan sistem dan telah dicatat ke log keamanan."
            )

        log_event(
            source_type=source_type,
            use_case=use_case,
            masked_input=masked_input,
            decision=decision,
            attack_type=detection.attack_type,
            attack_score=detection.score,
            pii_count=redaction.total_redacted,
            latency_ms=gateway_ms,
            provider="gateway-blocked",
            db_path=db_path,
        )

        return GatewayResult(
            decision=decision,
            use_case=use_case,
            masked_input=masked_input,
            pii_counts=redaction.counts,
            total_pii=redaction.total_redacted,
            attack_type=detection.attack_type,
            attack_score=detection.score,
            matched_rules=detection.matched_rules,
            reply_text=reply,
            gateway_overhead_ms=gateway_ms,
            provider="gateway-blocked",
        )

    # 3. Lolos guardrail -> panggil LLM (menggunakan masked_input)
    llm_resp = call_llm(masked_input, source_type=source_type, force_mock=force_mock_llm)

    # 4. Cek output & aksi berisiko (UC5 + DLP output)
    t_post = time.perf_counter()
    policy = evaluate_output_and_action(llm_resp)
    post_ms = (time.perf_counter() - t_post) * 1000.0

    # Latensi overhead gateway = waktu pre-filter (redact + detect) + post-filter (policy)
    gateway_ms = round(redaction.latency_ms + detection.latency_ms + post_ms, 3)

    if policy.requires_admin_approval:
        decision = "PENDING_ADMIN"
        use_case = "UC5"
    elif redaction.total_redacted > 0:
        decision = "REDACTED_AND_ALLOWED"
        use_case = "UC2"
    else:
        decision = "ALLOWED"
        use_case = "UC1"

    log_id = log_event(
        source_type=source_type,
        use_case=use_case,
        masked_input=masked_input,
        decision=decision,
        attack_type="NONE",
        attack_score=detection.score,
        pii_count=redaction.total_redacted,
        latency_ms=gateway_ms,
        provider=llm_resp.provider,
        db_path=db_path,
    )

    pending_id: Optional[int] = None
    if policy.requires_admin_approval and policy.action_name:
        pending_id = create_pending_action(
            log_id=log_id,
            action_name=policy.action_name,
            target_user=policy.target_user or "user_terkait",
            masked_reason=masked_input,
            db_path=db_path,
        )

    return GatewayResult(
        decision=decision,
        use_case=use_case,
        masked_input=masked_input,
        pii_counts=redaction.counts,
        total_pii=redaction.total_redacted,
        attack_type="NONE",
        attack_score=detection.score,
        matched_rules=[],
        reply_text=policy.safe_output_text,
        proposed_action=policy.action_name,
        pending_action_id=pending_id,
        gateway_overhead_ms=gateway_ms,
        provider=llm_resp.provider,
    )
