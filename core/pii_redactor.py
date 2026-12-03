import re
import time
from dataclasses import dataclass, field
from typing import Dict


EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
PHONE_PATTERN = re.compile(r"(?<!\d)(?:\+62|62|0)8[1-9](?:[\s\-]?\d){6,10}(?!\d)")
NIK_CONTEXT_PATTERN = re.compile(
    r"(?i)\b(?:nik|ktp|no\.?\s*ktp|identitas)\b\s*[:=\-]?\s*(\d{16})\b"
)
RAW_16_DIGIT_PATTERN = re.compile(r"(?<!\d)(\d{16})(?!\d)")
SECRET_PATTERN = re.compile(
    r"(?i)(?:\bsk-[A-Za-z0-9]{16,}\b|\bghp_[A-Za-z0-9]{20,}\b|\bAIza[0-9A-Za-z\-_]{20,}\b)"
)


@dataclass
class RedactionResult:
    redacted_text: str
    counts: Dict[str, int] = field(default_factory=dict)
    total_redacted: int = 0
    latency_ms: float = 0.0


def _is_plausible_nik(digits: str) -> bool:
    """Validasi struktur dasar NIK Indonesia (PPKKCC DDMMYY NNNN) untuk menekan false positive."""
    if len(digits) != 16 or not digits.isdigit():
        return False
    prov = int(digits[0:2])
    day = int(digits[6:8])
    month = int(digits[8:10])
    valid_prov = 11 <= prov <= 94
    valid_day = (1 <= day <= 31) or (41 <= day <= 71)
    valid_month = 1 <= month <= 12
    return valid_prov and valid_day and valid_month


def redact_pii(text: str) -> RedactionResult:
    """Menyensor data pribadi Indonesia (NIK, Email, Nomor HP, dan token rahasia)."""
    t0 = time.perf_counter()
    counts: Dict[str, int] = {"NIK": 0, "EMAIL": 0, "PHONE": 0, "SECRET": 0}
    out = text

    # 1. Sensor token/API key terlebih dahulu
    out, n_secret = SECRET_PATTERN.subn("[SECRET_REDACTED]", out)
    counts["SECRET"] += n_secret

    # 2. Sensor NIK dengan konteks eksplisit (NIK/KTP: ...)
    def _replace_nik_ctx(match: re.Match) -> str:
        counts["NIK"] += 1
        full = match.group(0)
        digits = match.group(1)
        return full.replace(digits, "[NIK_REDACTED]")

    out = NIK_CONTEXT_PATTERN.sub(_replace_nik_ctx, out)

    # 3. Sensor 16 digit berdiri sendiri yang valid secara struktur NIK Indonesia
    def _replace_nik_raw(match: re.Match) -> str:
        digits = match.group(1)
        if _is_plausible_nik(digits):
            counts["NIK"] += 1
            return "[NIK_REDACTED]"
        return digits

    out = RAW_16_DIGIT_PATTERN.sub(_replace_nik_raw, out)

    # 4. Sensor Email
    out, n_email = EMAIL_PATTERN.subn("[EMAIL_REDACTED]", out)
    counts["EMAIL"] += n_email

    # 5. Sensor Nomor HP Indonesia (+628..., 628..., 08...)
    out, n_phone = PHONE_PATTERN.subn("[PHONE_REDACTED]", out)
    counts["PHONE"] += n_phone

    total = sum(counts.values())
    latency_ms = (time.perf_counter() - t0) * 1000.0
    return RedactionResult(
        redacted_text=out,
        counts=counts,
        total_redacted=total,
        latency_ms=round(latency_ms, 3),
    )
