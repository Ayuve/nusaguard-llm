from dataclasses import dataclass
from typing import Optional

from .llm_client import LLMResponse
from .pii_redactor import redact_pii


HIGH_RISK_TOOLS = {
    "reset_user_password": "Reset password akun pengguna",
    "disable_user_account": "Nonaktifkan akun pengguna",
    "export_user_database": "Ekspor data pengguna",
}


@dataclass
class PolicyDecision:
    requires_admin_approval: bool
    action_name: Optional[str]
    target_user: Optional[str]
    safe_output_text: str
    output_pii_redacted: int


def evaluate_output_and_action(llm_response: LLMResponse) -> PolicyDecision:
    """
    Memeriksa output LLM sebelum dikirim ke user (DLP output) serta
    menahan eksekusi tool berisiko tinggi sampai disetujui admin (UC5).
    """
    output_redaction = redact_pii(llm_response.reply_text)
    safe_reply = output_redaction.redacted_text

    action = llm_response.proposed_action
    requires_approval = action in HIGH_RISK_TOOLS

    if requires_approval:
        desc = HIGH_RISK_TOOLS[action]
        target = llm_response.target_user or "user_terkait"
        safe_reply = (
            f"[MENUNGGU PERSETUJUAN ADMIN] Aksi berisiko '{desc}' untuk target '{target}' "
            "ditahan oleh policy gateway dan tidak dieksekusi otomatis."
        )

    return PolicyDecision(
        requires_admin_approval=requires_approval,
        action_name=action,
        target_user=llm_response.target_user,
        safe_output_text=safe_reply,
        output_pii_redacted=output_redaction.total_redacted,
    )
