"""Lightweight SQLite persistence for projects, runs, events, artifacts, and benchmarks."""

from __future__ import annotations

import json
import sqlite3
import threading
from typing import Any, Dict, List, Optional

from backend.config import DB_PATH
from backend.schemas import utc_now_iso

_lock = threading.Lock()


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db() -> None:
    with _lock:
        conn = _connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS projects (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    prompt TEXT NOT NULL,
                    existing_code TEXT DEFAULT '',
                    mode TEXT NOT NULL,
                    status TEXT NOT NULL,
                    simulated INTEGER DEFAULT 0,
                    config_json TEXT NOT NULL,
                    metrics_json TEXT DEFAULT '{}',
                    traceability_json TEXT DEFAULT '{}',
                    security_json TEXT DEFAULT '{}',
                    mast_json TEXT DEFAULT '{}',
                    hitl_json TEXT DEFAULT '{}',
                    final_summary TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    agent_id TEXT DEFAULT '',
                    stage TEXT DEFAULT '',
                    message TEXT DEFAULT '',
                    data_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_events_project ON events(project_id, id);

                CREATE TABLE IF NOT EXISTS artifacts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    artifact_type TEXT NOT NULL,
                    content_json TEXT NOT NULL,
                    sha256_hash TEXT NOT NULL,
                    trust_level TEXT DEFAULT 'verified',
                    model_used TEXT DEFAULT '',
                    cost_usd REAL DEFAULT 0.0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS benchmark_runs (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    simulated INTEGER DEFAULT 1,
                    summary_json TEXT NOT NULL,
                    results_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.commit()
        finally:
            conn.close()


def create_project(
    project_id: str,
    title: str,
    prompt: str,
    existing_code: str,
    mode: str,
    status: str,
    simulated: bool,
    config: Dict[str, Any],
) -> None:
    now = utc_now_iso()
    with _lock:
        conn = _connect()
        try:
            conn.execute(
                """
                INSERT INTO projects (
                    id, title, prompt, existing_code, mode, status, simulated,
                    config_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project_id,
                    title,
                    prompt,
                    existing_code,
                    mode,
                    status,
                    1 if simulated else 0,
                    json.dumps(config),
                    now,
                    now,
                ),
            )
            conn.commit()
        finally:
            conn.close()


def update_project(project_id: str, **fields: Any) -> None:
    if not fields:
        return
    mapping = {
        "status": "status",
        "simulated": "simulated",
        "metrics": "metrics_json",
        "traceability": "traceability_json",
        "security": "security_json",
        "mast": "mast_json",
        "hitl": "hitl_json",
        "final_summary": "final_summary",
    }
    cols: List[str] = []
    vals: List[Any] = []
    for k, v in fields.items():
        if k not in mapping:
            continue
        col = mapping[k]
        cols.append(f"{col} = ?")
        if col.endswith("_json"):
            vals.append(json.dumps(v))
        elif k == "simulated":
            vals.append(1 if v else 0)
        else:
            vals.append(v)
    if not cols:
        return
    cols.append("updated_at = ?")
    vals.append(utc_now_iso())
    vals.append(project_id)
    with _lock:
        conn = _connect()
        try:
            conn.execute(f"UPDATE projects SET {', '.join(cols)} WHERE id = ?", vals)
            conn.commit()
        finally:
            conn.close()


def _row_to_project(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "title": row["title"],
        "prompt": row["prompt"],
        "existing_code": row["existing_code"],
        "mode": row["mode"],
        "status": row["status"],
        "simulated": bool(row["simulated"]),
        "config": json.loads(row["config_json"] or "{}"),
        "metrics": json.loads(row["metrics_json"] or "{}"),
        "traceability": json.loads(row["traceability_json"] or "{}"),
        "security": json.loads(row["security_json"] or "{}"),
        "mast": json.loads(row["mast_json"] or "{}"),
        "hitl": json.loads(row["hitl_json"] or "{}"),
        "final_summary": row["final_summary"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def list_projects(limit: int = 50) -> List[Dict[str, Any]]:
    with _lock:
        conn = _connect()
        try:
            rows = conn.execute(
                "SELECT * FROM projects ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [_row_to_project(r) for r in rows]
        finally:
            conn.close()


def get_project(project_id: str) -> Optional[Dict[str, Any]]:
    with _lock:
        conn = _connect()
        try:
            row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
            return _row_to_project(row) if row else None
        finally:
            conn.close()


def delete_project(project_id: str) -> None:
    with _lock:
        conn = _connect()
        try:
            conn.execute("DELETE FROM events WHERE project_id = ?", (project_id,))
            conn.execute("DELETE FROM artifacts WHERE project_id = ?", (project_id,))
            conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
            conn.commit()
        finally:
            conn.close()


def append_event(
    project_id: str,
    event_type: str,
    agent_id: str = "",
    stage: str = "",
    message: str = "",
    data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    now = utc_now_iso()
    payload = data or {}
    with _lock:
        conn = _connect()
        try:
            cur = conn.execute(
                """
                INSERT INTO events (project_id, event_type, agent_id, stage, message, data_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (project_id, event_type, agent_id, stage, message, json.dumps(payload), now),
            )
            conn.commit()
            event_id = cur.lastrowid
        finally:
            conn.close()
    return {
        "id": event_id,
        "project_id": project_id,
        "event_type": event_type,
        "agent_id": agent_id,
        "stage": stage,
        "message": message,
        "data": payload,
        "created_at": now,
    }


def get_events(project_id: str, after_id: int = 0) -> List[Dict[str, Any]]:
    with _lock:
        conn = _connect()
        try:
            rows = conn.execute(
                "SELECT * FROM events WHERE project_id = ? AND id > ? ORDER BY id ASC",
                (project_id, after_id),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "project_id": r["project_id"],
                    "event_type": r["event_type"],
                    "agent_id": r["agent_id"],
                    "stage": r["stage"],
                    "message": r["message"],
                    "data": json.loads(r["data_json"] or "{}"),
                    "created_at": r["created_at"],
                }
                for r in rows
            ]
        finally:
            conn.close()


def save_artifact(
    project_id: str,
    stage: str,
    agent_id: str,
    artifact_type: str,
    content: Dict[str, Any],
    sha256_hash: str,
    trust_level: str = "verified",
    model_used: str = "",
    cost_usd: float = 0.0,
) -> None:
    with _lock:
        conn = _connect()
        try:
            conn.execute(
                """
                INSERT INTO artifacts (
                    project_id, stage, agent_id, artifact_type, content_json,
                    sha256_hash, trust_level, model_used, cost_usd, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project_id,
                    stage,
                    agent_id,
                    artifact_type,
                    json.dumps(content),
                    sha256_hash,
                    trust_level,
                    model_used,
                    cost_usd,
                    utc_now_iso(),
                ),
            )
            conn.commit()
        finally:
            conn.close()


def get_artifacts(project_id: str) -> List[Dict[str, Any]]:
    with _lock:
        conn = _connect()
        try:
            rows = conn.execute(
                "SELECT * FROM artifacts WHERE project_id = ? ORDER BY id ASC",
                (project_id,),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "stage": r["stage"],
                    "agent_id": r["agent_id"],
                    "artifact_type": r["artifact_type"],
                    "content": json.loads(r["content_json"] or "{}"),
                    "sha256_hash": r["sha256_hash"],
                    "trust_level": r["trust_level"],
                    "model_used": r["model_used"],
                    "cost_usd": r["cost_usd"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]
        finally:
            conn.close()


def save_benchmark_run(
    run_id: str,
    name: str,
    simulated: bool,
    summary: Dict[str, Any],
    results: List[Dict[str, Any]],
) -> None:
    with _lock:
        conn = _connect()
        try:
            conn.execute(
                """
                INSERT INTO benchmark_runs (id, name, simulated, summary_json, results_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    name,
                    1 if simulated else 0,
                    json.dumps(summary),
                    json.dumps(results),
                    utc_now_iso(),
                ),
            )
            conn.commit()
        finally:
            conn.close()


def list_benchmark_runs(limit: int = 20) -> List[Dict[str, Any]]:
    with _lock:
        conn = _connect()
        try:
            rows = conn.execute(
                "SELECT * FROM benchmark_runs ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "simulated": bool(r["simulated"]),
                    "summary": json.loads(r["summary_json"] or "{}"),
                    "results": json.loads(r["results_json"] or "[]"),
                    "created_at": r["created_at"],
                }
                for r in rows
            ]
        finally:
            conn.close()
