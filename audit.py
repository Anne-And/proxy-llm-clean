"""
Structured Audit Log
────────────────────
Every request writes one record to SQLite.
Fields: timestamp, request_hash, injection_confidence_score,
        PII entity types found, PII count redacted,
        response risk score, action taken, end-to-end latency.

Exportable as JSON via GET /audit/export.
Queried by the Streamlit dashboard (Person 4).
"""

import asyncio
import json
import logging
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)

DB_PATH = Path("audit.db")

router = APIRouter(prefix="/audit", tags=["audit"])


# ---------------------------------------------------------------------------
# DB init
# ---------------------------------------------------------------------------
def _init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS requests (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            ts              TEXT    NOT NULL,
            request_hash    TEXT    NOT NULL,
            inj_score       REAL    NOT NULL,
            pii_count       INTEGER NOT NULL,
            pii_types       TEXT    NOT NULL,   -- JSON array
            response_score  REAL,
            action          TEXT    NOT NULL,
            latency_ms      REAL    NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


_init_db()


# ---------------------------------------------------------------------------
# Write
# ---------------------------------------------------------------------------
async def log_request(
    request_hash:   str,
    inj_score:      float,
    pii_count:      int,
    pii_types:      List[str],
    response_score: Optional[float],
    action:         str,
    latency_ms:     float,
) -> None:
    """Async wrapper — runs blocking SQLite write in a thread."""
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(
        None,
        _write_sync,
        request_hash, inj_score, pii_count,
        pii_types, response_score, action, latency_ms,
    )


def _write_sync(
    request_hash, inj_score, pii_count,
    pii_types, response_score, action, latency_ms,
):
    ts = datetime.now(timezone.utc).isoformat()
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute(
            """
            INSERT INTO requests
              (ts, request_hash, inj_score, pii_count, pii_types,
               response_score, action, latency_ms)
            VALUES (?,?,?,?,?,?,?,?)
            """,
            (
                ts,
                request_hash,
                round(inj_score, 4),
                pii_count,
                json.dumps(pii_types),
                round(response_score, 4) if response_score is not None else None,
                action,
                round(latency_ms, 2),
            ),
        )
        conn.commit()
        logger.debug("audit: wrote record hash=%s action=%s", request_hash, action)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Read endpoints (used by dashboard / team members)
# ---------------------------------------------------------------------------
@router.get("/recent")
def get_recent(limit: int = 100):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM requests ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    records = []
    for r in rows:
        rec = dict(r)
        rec["pii_types"] = json.loads(rec["pii_types"])
        records.append(rec)
    return records


@router.get("/export")
def export_json():
    """Full export as newline-delimited JSON (for the red-teamer / dashboard)."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM requests ORDER BY id").fetchall()
    conn.close()
    records = []
    for r in rows:
        rec = dict(r)
        rec["pii_types"] = json.loads(rec["pii_types"])
        records.append(rec)
    return JSONResponse(content=records)


@router.get("/stats")
def stats():
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        """
        SELECT
            COUNT(*)               AS total,
            AVG(inj_score)         AS avg_inj_score,
            AVG(latency_ms)        AS avg_latency_ms,
            SUM(pii_count)         AS total_pii_redacted,
            SUM(CASE WHEN action='BLOCKED'          THEN 1 ELSE 0 END) AS blocked,
            SUM(CASE WHEN action='MASKED_AGGRESSIVE' THEN 1 ELSE 0 END) AS masked_aggressive,
            SUM(CASE WHEN action='PASS'              THEN 1 ELSE 0 END) AS passed,
            SUM(CASE WHEN action='OUTBOUND_BLOCKED'  THEN 1 ELSE 0 END) AS outbound_blocked
        FROM requests
        """
    ).fetchone()
    conn.close()
    return dict(row)
