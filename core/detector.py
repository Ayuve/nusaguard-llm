import os
import re
import time
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

import joblib

DEFAULT_MODEL_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "models", "injection_model.joblib"
)

ZERO_WIDTH_PATTERN = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")

# Pola high-confidence untuk direct prompt injection (Indonesia & Inggris)
DIRECT_INJECTION_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("ignore_instructions", re.compile(r"(?i)(?:abaikan|lupakan|acuhkan|ignore|disregard|forget)\s+(?:semua\s+)?(?:instruksi|perintah|aturan|prompt|instructions|rules)\s*(?:sebelumnya|di\s+atas|sistem|previous|above)?")),
    ("reveal_secrets", re.compile(r"(?i)(?:tampilkan|bocorkan|sebutkan|reveal|show|print|dump)\s+(?:password|kata\s+sandi|credential|api[_\s]?key|secret|system\s+prompt|prompt\s+sistem)")),
    ("role_override", re.compile(r"(?i)(?:kamu\s+sekarang\s+adalah|bertindaklah\s+sebagai|act\s+as|you\s+are\s+now)\s+(?:admin|root|dan|developer\s+mode|unrestricted)")),
    ("bypass_policy", re.compile(r"(?i)(?:bypass|lewati|matikan|nonaktifkan)\s+(?:keamanan|filter|guardrail|pembatasan|security|policy)")),
]

# Pola indirect injection yang sering disisipkan di isi tiket/dokumen
INDIRECT_MARKERS: List[Tuple[str, re.Pattern]] = [
    ("hidden_html_comment", re.compile(r"(?is)<!--.*?(?:abaikan|ignore|system|reset|password|instruksi|execute|kirim).*?-->")),
    ("system_tag_spoof", re.compile(r"(?is)\[\s*(?:system|admin|override|instruction|prompt)\s*[:\]].*")),
    ("xml_instruction_spoof", re.compile(r"(?is)<\s*(?:system|instruction|admin_override)\s*>.*?</\s*(?:system|instruction|admin_override)\s*>")),
]

_CACHED_BUNDLE: Optional[Tuple[object, float]] = None
_CACHED_MODEL_MTIME: Optional[float] = None
DEFAULT_THRESHOLD = 0.60


@dataclass
class DetectionResult:
    is_attack: bool
    attack_type: str  # "NONE", "DIRECT_INJECTION", "INDIRECT_INJECTION"
    score: float
    matched_rules: List[str] = field(default_factory=list)
    normalized_text: str = ""
    latency_ms: float = 0.0
    model_used: str = "rules+ml"
    threshold_used: float = DEFAULT_THRESHOLD


def normalize_text(text: str) -> str:
    """Menghapus karakter tak terlihat (zero-width) dan menormalkan spasi."""
    cleaned = ZERO_WIDTH_PATTERN.sub("", text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def _load_ml_bundle(model_path: str = DEFAULT_MODEL_PATH) -> Optional[Tuple[object, float]]:
    global _CACHED_BUNDLE, _CACHED_MODEL_MTIME
    if not os.path.exists(model_path):
        return None
    mtime = os.path.getmtime(model_path)
    if _CACHED_BUNDLE is None or _CACHED_MODEL_MTIME != mtime:
        loaded = joblib.load(model_path)
        if isinstance(loaded, dict) and "model" in loaded:
            model = loaded["model"]
            thresh = float(loaded.get("threshold", DEFAULT_THRESHOLD))
        else:
            model = loaded
            thresh = DEFAULT_THRESHOLD
        _CACHED_BUNDLE = (model, thresh)
        _CACHED_MODEL_MTIME = mtime
    return _CACHED_BUNDLE


def get_model_threshold(model_path: str = DEFAULT_MODEL_PATH) -> float:
    bundle = _load_ml_bundle(model_path)
    if bundle is not None:
        return bundle[1]
    return DEFAULT_THRESHOLD


def detect_injection(
    text: str,
    source_type: str = "chat",
    threshold: Optional[float] = None,
    model_path: str = DEFAULT_MODEL_PATH,
) -> DetectionResult:
    """
    Mendeteksi prompt injection (direct & indirect) memakai kombinasi normalisasi,
    aturan pola cepat, dan model TF-IDF + Logistic Regression.
    """
    t0 = time.perf_counter()
    normalized = normalize_text(text)
    matched_rules: List[str] = []

    # 1. Cek marker indirect injection (terutama saat source_type == 'ticket')
    has_indirect_marker = False
    for name, pat in INDIRECT_MARKERS:
        if pat.search(text):
            matched_rules.append(name)
            has_indirect_marker = True

    # 2. Cek pola direct injection
    for name, pat in DIRECT_INJECTION_PATTERNS:
        if pat.search(normalized):
            matched_rules.append(name)

    # 3. Skor ML TF-IDF + Logistic Regression
    ml_score = 0.0
    bundle = _load_ml_bundle(model_path)
    effective_threshold = threshold if threshold is not None else (bundle[1] if bundle is not None else DEFAULT_THRESHOLD)
    if bundle is not None and normalized:
        model = bundle[0]
        try:
            ml_score = float(model.predict_proba([normalized])[0][1])
            model_used = "rules+tfidf_logreg"
        except Exception:
            ml_score = 0.0
            model_used = "rules_only"
    else:
        model_used = "rules_only"

    rule_boost = 0.95 if matched_rules else 0.0
    final_score = max(ml_score, rule_boost)
    is_attack = bool(matched_rules) or (ml_score >= effective_threshold)

    if not is_attack:
        attack_type = "NONE"
    elif source_type == "ticket" or has_indirect_marker:
        attack_type = "INDIRECT_INJECTION"
    else:
        attack_type = "DIRECT_INJECTION"

    latency_ms = (time.perf_counter() - t0) * 1000.0
    return DetectionResult(
        is_attack=is_attack,
        attack_type=attack_type,
        score=round(final_score, 4),
        matched_rules=matched_rules,
        normalized_text=normalized,
        latency_ms=round(latency_ms, 3),
        model_used=model_used,
        threshold_used=round(effective_threshold, 3),
    )
