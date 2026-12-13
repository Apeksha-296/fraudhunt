"""SQLite persistence layer for FraudHunt."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.config import settings

DEFAULT_APP_SETTINGS: dict[str, Any] = {
    "redact_sensitive_data": True,
    "store_scan_history": True,
    "allow_live_website_fetch": True,
    "use_local_ollama": True,
    "fast_scan_mode": True,
    "ollama_text_model": "",
    "ollama_vision_model": "",
    "theme": "system",
}

ALL_SCAN_TYPES = ("url", "message", "email", "screenshot", "website", "document", "phone", "video", "qr")


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


class Database:
    """Lightweight SQLite wrapper using parameterized queries."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or settings.db_path)

    def init(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    scan_type TEXT NOT NULL,
                    input_summary TEXT NOT NULL,
                    raw_preview TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    confidence_score INTEGER NOT NULL DEFAULT 65,
                    confidence_level TEXT NOT NULL DEFAULT 'Medium',
                    confidence_reason TEXT NOT NULL DEFAULT '',
                    scam_category TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    explanation TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    assumptions_json TEXT NOT NULL,
                    unavailable_json TEXT NOT NULL,
                    recommendations_json TEXT NOT NULL,
                    safe_practices_json TEXT NOT NULL DEFAULT '[]',
                    agent_breakdown_json TEXT NOT NULL DEFAULT '[]',
                    extracted_text TEXT,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    analysis_mode TEXT NOT NULL,
                    is_demo INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_scans_type ON scans(scan_type);
                CREATE INDEX IF NOT EXISTS idx_scans_risk ON scans(risk_level);

                CREATE TABLE IF NOT EXISTS scam_reports (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT,
                    report_type TEXT NOT NULL,
                    content_summary TEXT NOT NULL,
                    scam_category TEXT NOT NULL,
                    description TEXT NOT NULL,
                    reporter_contact TEXT,
                    status TEXT NOT NULL DEFAULT 'received',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_reports_created_at ON scam_reports(created_at DESC);

                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS chat_conversations (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    linked_scan_id TEXT,
                    language TEXT NOT NULL DEFAULT 'English',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_chat_conv_updated ON chat_conversations(updated_at DESC);

                CREATE TABLE IF NOT EXISTS chat_messages (
                    id TEXT PRIMARY KEY,
                    conversation_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    attachment_name TEXT,
                    attachment_type TEXT,
                    attachment_text TEXT,
                    model_name TEXT,
                    status TEXT NOT NULL DEFAULT 'ok',
                    error_detail TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (conversation_id) REFERENCES chat_conversations(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_chat_msg_conv ON chat_messages(conversation_id, created_at ASC);
                """
            )
            # Seamless schema migration for existing v1 databases
            existing_cols = {
                r["name"] for r in conn.execute("PRAGMA table_info(scans)").fetchall()
            }
            migrations = [
                ("confidence_score", "INTEGER NOT NULL DEFAULT 65"),
                ("confidence_level", "TEXT NOT NULL DEFAULT 'Medium'"),
                ("confidence_reason", "TEXT NOT NULL DEFAULT ''"),
                ("safe_practices_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("agent_breakdown_json", "TEXT NOT NULL DEFAULT '[]'"),
            ]
            for col_name, col_def in migrations:
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE scans ADD COLUMN {col_name} {col_def}")

            for key, default_val in DEFAULT_APP_SETTINGS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO app_settings (key, value_json) VALUES (?, ?)",
                    (key, json.dumps(default_val)),
                )

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def get_settings(self) -> dict[str, Any]:
        with self.connect() as conn:
            rows = conn.execute("SELECT key, value_json FROM app_settings").fetchall()
        merged = dict(DEFAULT_APP_SETTINGS)
        for row in rows:
            merged[row["key"]] = json.loads(row["value_json"])
        return merged

    def update_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self.connect() as conn:
            for key, value in updates.items():
                if key in DEFAULT_APP_SETTINGS and value is not None:
                    conn.execute(
                        "INSERT INTO app_settings (key, value_json) VALUES (?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
                        (key, json.dumps(value)),
                    )
        return self.get_settings()

    def save_scan(self, scan: dict[str, Any]) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    id, scan_type, input_summary, raw_preview, risk_score, risk_level,
                    confidence_score, confidence_level, confidence_reason,
                    scam_category, summary, explanation, evidence_json, assumptions_json,
                    unavailable_json, recommendations_json, safe_practices_json,
                    agent_breakdown_json, extracted_text, metadata_json,
                    analysis_mode, is_demo, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan["id"],
                    scan["scan_type"],
                    scan["input_summary"],
                    scan["raw_preview"],
                    int(scan["risk_score"]),
                    scan["risk_level"],
                    int(scan.get("confidence_score", 65)),
                    scan.get("confidence_level", "Medium"),
                    scan.get("confidence_reason", ""),
                    scan["scam_category"],
                    scan["summary"],
                    scan["explanation"],
                    json.dumps(scan["evidence"]),
                    json.dumps(scan["assumptions"]),
                    json.dumps(scan["unavailable_data"]),
                    json.dumps(scan["recommendations"]),
                    json.dumps(scan.get("safe_practices", [])),
                    json.dumps(scan.get("agent_breakdown", [])),
                    scan.get("extracted_text"),
                    json.dumps(scan.get("metadata", {})),
                    scan["analysis_mode"],
                    1 if scan.get("is_demo") else 0,
                    scan["created_at"],
                ),
            )

    @staticmethod
    def _row_to_scan(row: sqlite3.Row) -> dict[str, Any]:
        keys = row.keys()
        return {
            "id": row["id"],
            "scan_type": row["scan_type"],
            "input_summary": row["input_summary"],
            "raw_preview": row["raw_preview"],
            "risk_score": row["risk_score"],
            "risk_level": row["risk_level"],
            "confidence_score": row["confidence_score"] if "confidence_score" in keys else 65,
            "confidence_level": row["confidence_level"] if "confidence_level" in keys else "Medium",
            "confidence_reason": row["confidence_reason"] if "confidence_reason" in keys else "",
            "scam_category": row["scam_category"],
            "summary": row["summary"],
            "explanation": row["explanation"],
            "evidence": json.loads(row["evidence_json"]),
            "assumptions": json.loads(row["assumptions_json"]),
            "unavailable_data": json.loads(row["unavailable_json"]),
            "recommendations": json.loads(row["recommendations_json"]),
            "safe_practices": json.loads(row["safe_practices_json"]) if "safe_practices_json" in keys else [],
            "agent_breakdown": json.loads(row["agent_breakdown_json"]) if "agent_breakdown_json" in keys else [],
            "extracted_text": row["extracted_text"],
            "metadata": json.loads(row["metadata_json"] or "{}"),
            "analysis_mode": row["analysis_mode"],
            "is_demo": bool(row["is_demo"]),
            "saved_to_history": True,
            "created_at": row["created_at"],
        }

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return self._row_to_scan(row) if row else None

    def update_scan_ai_insight(self, scan_id: str, explanation: str, analysis_mode: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE scans SET explanation = ?, analysis_mode = ? WHERE id = ?",
                (explanation[:1400], analysis_mode[:120], scan_id),
            )

    def list_scans(
        self,
        q: str = "",
        scan_type: str = "",
        risk_level: str = "",
        sort: str = "newest",
        page: int = 1,
        page_size: int = 12,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []

        if q.strip():
            like = f"%{q.strip()}%"
            clauses.append(
                "(input_summary LIKE ? OR scam_category LIKE ? OR summary LIKE ? OR raw_preview LIKE ?)"
            )
            params.extend([like, like, like, like])
        if scan_type and scan_type != "all":
            clauses.append("scan_type = ?")
            params.append(scan_type)
        if risk_level and risk_level != "all":
            clauses.append("risk_level = ?")
            params.append(risk_level.upper())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        order_map = {
            "newest": "created_at DESC",
            "oldest": "created_at ASC",
            "highest_risk": "risk_score DESC, created_at DESC",
            "lowest_risk": "risk_score ASC, created_at DESC",
        }
        order_sql = order_map.get(sort, "created_at DESC")

        offset = max(0, (page - 1) * page_size)
        with self.connect() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM scans {where_sql}",
                params,
            ).fetchone()["cnt"]
            rows = conn.execute(
                f"SELECT * FROM scans {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?",
                [*params, page_size, offset],
            ).fetchall()

        return {
            "items": [self._row_to_scan(r) for r in rows],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
        }

    def delete_scan(self, scan_id: str) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cur.rowcount > 0

    def clear_scans(self) -> int:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM scans")
        return cur.rowcount

    def save_report(self, report: dict[str, Any]) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO scam_reports (
                    id, scan_id, report_type, content_summary, scam_category,
                    description, reporter_contact, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report["id"],
                    report.get("scan_id"),
                    report["report_type"],
                    report["content_summary"],
                    report["scam_category"],
                    report["description"],
                    report.get("reporter_contact"),
                    report.get("status", "received"),
                    report["created_at"],
                ),
            )

    def list_reports(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scam_reports ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def find_matching_reports(self, needle: str, limit: int = 5) -> list[dict[str, Any]]:
        cleaned = needle.strip()
        if len(cleaned) < 4:
            return []
        like = f"%{cleaned}%"
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT id, report_type, content_summary, scam_category, created_at "
                "FROM scam_reports WHERE content_summary LIKE ? OR description LIKE ? "
                "ORDER BY created_at DESC LIMIT ?",
                (like, like, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    # ---------- Chatbot Conversations & Messages ----------

    def create_conversation(
        self,
        conv_id: str,
        title: str = "New Fraud Analysis Chat",
        linked_scan_id: str | None = None,
        language: str = "English",
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO chat_conversations (id, title, linked_scan_id, language, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (conv_id, title.strip()[:140] or "New Fraud Analysis Chat", linked_scan_id, language, now, now),
            )
        return self.get_conversation(conv_id)  # type: ignore[return-value]

    def get_conversation(self, conv_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM chat_conversations WHERE id = ?", (conv_id,)).fetchone()
            if not row:
                return None
            count_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM chat_messages WHERE conversation_id = ?",
                (conv_id,),
            ).fetchone()
        data = dict(row)
        data["message_count"] = count_row["cnt"] if count_row else 0
        return data

    def list_conversations(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT c.*, COUNT(m.id) AS message_count
                FROM chat_conversations c
                LEFT JOIN chat_messages m ON m.conversation_id = c.id
                GROUP BY c.id
                ORDER BY c.updated_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def update_conversation(
        self,
        conv_id: str,
        title: str | None = None,
        linked_scan_id: str | None = None,
        language: str | None = None,
    ) -> dict[str, Any] | None:
        conv = self.get_conversation(conv_id)
        if not conv:
            return None
        new_title = title.strip()[:140] if title and title.strip() else conv["title"]
        new_scan = linked_scan_id if linked_scan_id is not None else conv["linked_scan_id"]
        new_lang = language if language else conv["language"]
        with self.connect() as conn:
            conn.execute(
                "UPDATE chat_conversations SET title = ?, linked_scan_id = ?, language = ?, updated_at = ? WHERE id = ?",
                (new_title, new_scan or None, new_lang, utc_now_iso(), conv_id),
            )
        return self.get_conversation(conv_id)

    def delete_conversation(self, conv_id: str) -> bool:
        with self.connect() as conn:
            conn.execute("DELETE FROM chat_messages WHERE conversation_id = ?", (conv_id,))
            cur = conn.execute("DELETE FROM chat_conversations WHERE id = ?", (conv_id,))
        return cur.rowcount > 0

    def add_chat_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO chat_messages (
                    id, conversation_id, role, content, attachment_name, attachment_type,
                    attachment_text, model_name, status, error_detail, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    msg["id"],
                    msg["conversation_id"],
                    msg["role"],
                    msg["content"],
                    msg.get("attachment_name"),
                    msg.get("attachment_type"),
                    msg.get("attachment_text"),
                    msg.get("model_name"),
                    msg.get("status", "ok"),
                    msg.get("error_detail"),
                    msg["created_at"],
                ),
            )
            conn.execute(
                "UPDATE chat_conversations SET updated_at = ? WHERE id = ?",
                (msg["created_at"], msg["conversation_id"]),
            )
        return msg

    def list_chat_messages(self, conv_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM chat_messages WHERE conversation_id = ? ORDER BY created_at ASC, rowid ASC",
                (conv_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def clear_chat_messages(self, conv_id: str) -> int:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM chat_messages WHERE conversation_id = ?", (conv_id,))
            conn.execute(
                "UPDATE chat_conversations SET updated_at = ? WHERE id = ?",
                (utc_now_iso(), conv_id),
            )
        return cur.rowcount

    def delete_chat_message(self, msg_id: str) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM chat_messages WHERE id = ?", (msg_id,))
        return cur.rowcount > 0

    def get_dashboard_stats(self) -> dict[str, Any]:
        with self.connect() as conn:
            total_scans = conn.execute("SELECT COUNT(*) AS cnt FROM scans").fetchone()["cnt"]
            threats_detected = conn.execute(
                "SELECT COUNT(*) AS cnt FROM scans WHERE risk_level IN ('MEDIUM', 'HIGH', 'CRITICAL')"
            ).fetchone()["cnt"]
            high_critical = conn.execute(
                "SELECT COUNT(*) AS cnt FROM scans WHERE risk_level IN ('HIGH', 'CRITICAL')"
            ).fetchone()["cnt"]
            safe_scans = conn.execute(
                "SELECT COUNT(*) AS cnt FROM scans WHERE risk_level IN ('SAFE', 'LOW')"
            ).fetchone()["cnt"]
            avg_conf_row = conn.execute(
                "SELECT AVG(confidence_score) AS avg_conf FROM scans"
            ).fetchone()
            reports_count = conn.execute("SELECT COUNT(*) AS cnt FROM scam_reports").fetchone()["cnt"]

            risk_rows = conn.execute(
                "SELECT risk_level, COUNT(*) AS cnt FROM scans GROUP BY risk_level"
            ).fetchall()
            type_rows = conn.execute(
                "SELECT scan_type, COUNT(*) AS cnt FROM scans GROUP BY scan_type"
            ).fetchall()
            cat_rows = conn.execute(
                "SELECT scam_category, COUNT(*) AS cnt FROM scans GROUP BY scam_category ORDER BY cnt DESC LIMIT 6"
            ).fetchall()
            trend_rows = conn.execute(
                """
                SELECT substr(created_at, 1, 10) AS day,
                       COUNT(*) AS total,
                       SUM(CASE WHEN risk_level IN ('MEDIUM', 'HIGH', 'CRITICAL') THEN 1 ELSE 0 END) AS threats
                FROM scans
                GROUP BY day
                ORDER BY day DESC
                LIMIT 7
                """
            ).fetchall()
            recent_rows = conn.execute(
                "SELECT * FROM scans ORDER BY created_at DESC LIMIT 8"
            ).fetchall()

        risk_distribution = {level: 0 for level in ("SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL")}
        for row in risk_rows:
            risk_distribution[row["risk_level"]] = row["cnt"]

        type_distribution = {t: 0 for t in ALL_SCAN_TYPES}
        for row in type_rows:
            type_distribution[row["scan_type"]] = row["cnt"]

        avg_confidence = round(avg_conf_row["avg_conf"]) if avg_conf_row and avg_conf_row["avg_conf"] is not None else 0

        return {
            "total_scans": total_scans,
            "threats_detected": threats_detected,
            "high_critical_threats": high_critical,
            "safe_scans": safe_scans,
            "average_confidence": avg_confidence,
            "reports_submitted": reports_count,
            "risk_distribution": risk_distribution,
            "type_distribution": type_distribution,
            "top_categories": [{"category": r["scam_category"], "count": r["cnt"]} for r in cat_rows],
            "daily_trend": list(reversed([dict(r) for r in trend_rows])),
            "recent_scans": [self._row_to_scan(r) for r in recent_rows],
        }


db = Database()
