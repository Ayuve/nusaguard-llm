import math
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Dict, Iterator, List


DEFAULT_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "data", "nusaguard.db"
)


@contextmanager
def _get_conn(db_path: str = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str = DEFAULT_DB_PATH) -> None:
    with _get_conn(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS security_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_type TEXT NOT NULL,
                use_case TEXT NOT NULL,
                masked_input TEXT NOT NULL,
                decision TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                attack_score REAL NOT NULL,
                pii_count INTEGER NOT NULL,
                latency_ms REAL NOT NULL,
                provider TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pending_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                log_id INTEGER NOT NULL,
                action_name TEXT NOT NULL,
                target_user TEXT NOT NULL,
                masked_reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',
                reviewed_by TEXT,
                reviewed_at TEXT,
                FOREIGN KEY (log_id) REFERENCES security_logs(id)
            )
            """
        )
        conn.commit()


def log_event(
    source_type: str,
    use_case: str,
    masked_input: str,
    decision: str,
    attack_type: str,
    attack_score: float,
    pii_count: int,
    latency_ms: float,
    provider: str,
    db_path: str = DEFAULT_DB_PATH,
) -> int:
    init_db(db_path)
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _get_conn(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO security_logs (
                timestamp, source_type, use_case, masked_input, decision,
                attack_type, attack_score, pii_count, latency_ms, provider
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts,
                source_type,
                use_case,
                masked_input,
                decision,
                attack_type,
                float(attack_score),
                int(pii_count),
                float(latency_ms),
                provider,
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def create_pending_action(
    log_id: int,
    action_name: str,
    target_user: str,
    masked_reason: str,
    db_path: str = DEFAULT_DB_PATH,
) -> int:
    init_db(db_path)
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _get_conn(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO pending_actions (
                timestamp, log_id, action_name, target_user, masked_reason, status
            ) VALUES (?, ?, ?, ?, ?, 'PENDING')
            """,
            (ts, log_id, action_name, target_user, masked_reason),
        )
        conn.commit()
        return int(cur.lastrowid)


def review_pending_action(
    action_id: int,
    approve: bool,
    admin_name: str = "admin_it",
    db_path: str = DEFAULT_DB_PATH,
) -> bool:
    init_db(db_path)
    new_status = "APPROVED" if approve else "REJECTED"
    reviewed_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _get_conn(db_path) as conn:
        cur = conn.execute(
            """
            UPDATE pending_actions
            SET status = ?, reviewed_by = ?, reviewed_at = ?
            WHERE id = ? AND status = 'PENDING'
            """,
            (new_status, admin_name, reviewed_at, action_id),
        )
        conn.commit()
        return cur.rowcount > 0


def fetch_logs(limit: int = 100, db_path: str = DEFAULT_DB_PATH) -> List[Dict[str, Any]]:
    init_db(db_path)
    with _get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM security_logs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


def fetch_pending_actions(
    only_pending: bool = False, db_path: str = DEFAULT_DB_PATH
) -> List[Dict[str, Any]]:
    init_db(db_path)
    query = "SELECT * FROM pending_actions"
    if only_pending:
        query += " WHERE status = 'PENDING'"
    query += " ORDER BY id DESC"
    with _get_conn(db_path) as conn:
        rows = conn.execute(query).fetchall()
    return [dict(r) for r in rows]


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * pct
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (idx - lo)


def fetch_summary_metrics(db_path: str = DEFAULT_DB_PATH) -> Dict[str, Any]:
    init_db(db_path)
    with _get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT decision, pii_count, latency_ms FROM security_logs"
        ).fetchall()
        pending_cnt = conn.execute(
            "SELECT COUNT(*) AS c FROM pending_actions WHERE status = 'PENDING'"
        ).fetchone()["c"]

    total = len(rows)
    blocked = sum(1 for r in rows if r["decision"] in ("BLOCKED", "INDIRECT_INJECTION"))
    pii_requests = sum(1 for r in rows if r["pii_count"] > 0)
    latencies = sorted(float(r["latency_ms"]) for r in rows)

    return {
        "total_requests": total,
        "blocked_attacks": blocked,
        "pii_redacted_requests": pii_requests,
        "pending_approvals": int(pending_cnt),
        "p50_latency_ms": round(_percentile(latencies, 0.50), 3),
        "p95_latency_ms": round(_percentile(latencies, 0.95), 3),
    }
