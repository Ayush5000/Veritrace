"""Specialized SDLC Agents for VeriTrace-MAS (Live OpenAI + Executable Demo Synthesis).

All 7 agents return typed Pydantic contracts and provenance hashes:
1. RequirementsAgent (PRD elicitation, acceptance criteria, ambiguity scoring)
2. ArchitectAgent (modular design, interface contracts, REQ->ARCH mapping)
3. CoderAgent (executable multi-file Python generation with REQ tags)
4. StaticAuditorAgent (combines real AST/CWE checks + optional LLM review)
5. TesterAgent (real pytest test suite generation mapped to REQ IDs)
6. DebuggerAgent (scientific debugging: hypothesis -> targeted patch)
7. ReleaseCriticAgent (independent final quality/traceability sign-off)
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from backend.contract_verifier import auto_sanitize_generated_files, extract_backend_api_contract
from backend.llm_client import LLMCallRecord, UnifiedLLMClient
from backend.schemas import (
    ArchitectureArtifact,
    ArchitectureComponent,
    CodeBundleArtifact,
    DocumentationArtifact,
    GeneratedFile,
    PatchArtifact,
    ReleaseReviewArtifact,
    RequirementItem,
    RequirementsArtifact,
    StaticAuditArtifact,
    TestExecutionResult,
)
from backend.security_shield import wrap_untrusted_envelope
from backend.traceability import extract_python_symbols


# ---------------------------------------------------------------------------
# Helpers for safe Pydantic hydration from slightly imperfect LLM JSON
# ---------------------------------------------------------------------------
def _safe_files(raw_files: Any) -> List[GeneratedFile]:
    out: List[GeneratedFile] = []
    if not isinstance(raw_files, list):
        return out
    for item in raw_files:
        if not isinstance(item, dict) or not item.get("path"):
            continue
        out.append(
            GeneratedFile(
                path=str(item["path"]).replace("\\", "/").lstrip("/"),
                content=str(item.get("content", "")),
                language=str(item.get("language", "python")),
                implements_reqs=[str(x) for x in item.get("implements_reqs", []) if x],
                component_id=item.get("component_id"),
                summary=str(item.get("summary", "")),
            )
        )
    return out


def _slugify(title: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", (title or "app").lower()).strip("_")
    return slug[:28] or "generated_app"


# ---------------------------------------------------------------------------
# Realistic executable Demo Mode synthesizer (runs real AST + pytest!)
# ---------------------------------------------------------------------------
def _demo_detect_domain(prompt: str) -> str:
    p = prompt.lower()
    if any(k in p for k in ["auth", "password", "jwt", "token", "login", "hash", "crypto", "rbac"]):
        return "auth"
    if any(k in p for k in ["cache", "lru", "ttl", "evict"]):
        return "cache"
    if any(k in p for k in ["rate limit", "limiter", "token bucket", "throttle", "sliding window"]):
        return "ratelimit"
    if any(k in p for k in ["todo", "task", "kanban", "ticket", "expense", "budget", "inventory"]):
        return "task_manager"
    return "calculator"


def _demo_generate_code_and_tests(title: str, prompt: str, include_initial_bug: bool = False) -> Tuple[List[GeneratedFile], List[GeneratedFile]]:
    domain = _demo_detect_domain(prompt)

    if domain == "auth":
        if not include_initial_bug:
            app_code = f'''"""Secure authentication & RBAC service.
Generated for project: {title}
Implements: REQ-001, REQ-002, REQ-003
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Dict, Optional, Set


def hash_password(password: str, salt: Optional[str] = None) -> str:
    """REQ-001: Hash a password using PBKDF2-HMAC-SHA256 with random salt."""
    if not password or len(password) < 6:
        raise ValueError("Password must be at least 6 characters long.")
    salt_hex = salt if salt is not None else os.urandom(16).hex()
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_hex.encode("utf-8"), 120_000).hex()
    return f"{{salt_hex}}${{digest}}"


def verify_password(password: str, stored_hash: str) -> bool:
    """REQ-001: Constant-time verification of a password against stored salt$digest."""
    if "$" not in stored_hash:
        return False
    salt_hex, expected_hex = stored_hash.split("$", 1)
    candidate_hex = hash_password(password, salt=salt_hex).split("$", 1)[1]
    return hmac.compare_digest(candidate_hex, expected_hex)


class AuthService:
    """REQ-002 & REQ-003: User registration, HMAC signed tokens, and RBAC permission checks."""

    ROLE_PERMISSIONS: Dict[str, Set[str]] = {{
        "admin": {{"read", "write", "delete", "manage_users"}},
        "editor": {{"read", "write"}},
        "viewer": {{"read"}},
    }}

    def __init__(self, secret_key: Optional[str] = None) -> None:
        self._secret = (secret_key or os.getenv("APP_SECRET_KEY") or os.urandom(32).hex()).encode("utf-8")
        self._users: Dict[str, Dict[str, str]] = {{}}

    def register_user(self, username: str, password: str, role: str = "viewer") -> Dict[str, str]:
        """REQ-001: Register a new user with validated role and hashed password."""
        clean_user = username.strip().lower()
        if not clean_user:
            raise ValueError("Username cannot be empty.")
        if role not in self.ROLE_PERMISSIONS:
            raise ValueError(f"Invalid role: {{role}}")
        if clean_user in self._users:
            raise ValueError(f"User '{{clean_user}}' already exists.")
        self._users[clean_user] = {{"password_hash": hash_password(password), "role": role}}
        return {{"username": clean_user, "role": role}}

    def issue_token(self, username: str, password: str, ttl_seconds: int = 3600) -> str:
        """REQ-002: Authenticate credentials and issue an HMAC-SHA256 signed token."""
        clean_user = username.strip().lower()
        user = self._users.get(clean_user)
        if not user or not verify_password(password, user["password_hash"]):
            raise PermissionError("Invalid credentials.")
        payload = {{"sub": clean_user, "role": user["role"], "exp": int(time.time()) + ttl_seconds}}
        body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("utf-8")
        sig = hmac.new(self._secret, body.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{{body}}.{{sig}}"

    def verify_token(self, token: str) -> Dict[str, object]:
        """REQ-002: Validate signature and expiration of a signed token."""
        if "." not in token:
            raise PermissionError("Malformed token.")
        body, sig = token.rsplit(".", 1)
        expected = hmac.new(self._secret, body.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            raise PermissionError("Invalid token signature.")
        payload = json.loads(base64.urlsafe_b64decode(body.encode("utf-8")).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            raise PermissionError("Token expired.")
        return payload

    def authorize(self, token: str, permission: str) -> bool:
        """REQ-003: Check whether the token holder has the requested RBAC permission."""
        payload = self.verify_token(token)
        role = str(payload.get("role", ""))
        return permission in self.ROLE_PERMISSIONS.get(role, set())
'''
        else:
            app_code = f'''"""Authentication service (initial draft with security defect for repair demo)."""
from __future__ import annotations
import hashlib

def hash_password(password: str) -> str:
    """REQ-001: Weak hash intentionally caught by StaticAuditorAgent."""
    return hashlib.md5(password.encode("utf-8")).hexdigest()

def verify_password(password: str, stored_hash: str) -> bool:
    """REQ-001: Verify password."""
    return hash_password(password) == stored_hash

class AuthService:
    """REQ-002 & REQ-003: Auth service draft."""
    def __init__(self) -> None:
        self._users = {{}}
    def register_user(self, username: str, password: str, role: str = "viewer"):
        self._users[username] = {{"password_hash": hash_password(password), "role": role}}
        return {{"username": username, "role": role}}
'''
        test_code = '''"""Automated pytest suite verifying REQ-001, REQ-002, REQ-003."""
import secrets
import pytest
from app import AuthService, hash_password, verify_password


def test_req001_password_hashing_and_verification():
    hashed = hash_password("StrongPass123!")
    assert "$" in hashed
    assert verify_password("StrongPass123!", hashed) is True
    assert verify_password("WrongPass!", hashed) is False


def test_req001_rejects_short_password():
    with pytest.raises(ValueError):
        hash_password("123")


def test_req002_token_issue_and_tamper_detection():
    svc = AuthService(secret_key=secrets.token_hex(16))
    svc.register_user("alice", "AlicePass#9", role="editor")
    tok = svc.issue_token("alice", "AlicePass#9", ttl_seconds=60)
    claims = svc.verify_token(tok)
    assert claims["sub"] == "alice"
    assert claims["role"] == "editor"
    with pytest.raises(PermissionError):
        svc.verify_token(tok + "tampered")


def test_req003_rbac_authorization():
    svc = AuthService(secret_key=secrets.token_hex(16))
    svc.register_user("bob", "BobViewer#1", role="viewer")
    tok = svc.issue_token("bob", "BobViewer#1")
    assert svc.authorize(tok, "read") is True
    assert svc.authorize(tok, "delete") is False
'''
    elif domain == "cache":
        app_code = f'''"""Thread-safe LRU Cache with TTL expiration.
Generated for project: {title}
Implements: REQ-001, REQ-002, REQ-003
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Any, Callable, Dict, Optional, Tuple


class LRUTTLCache:
    """REQ-001/002/003: Bounded LRU cache supporting per-item TTL and hit/miss telemetry."""

    def __init__(
        self,
        capacity: int = 128,
        default_ttl: Optional[float] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if capacity <= 0:
            raise ValueError("Capacity must be positive.")
        self.capacity = capacity
        self.default_ttl = default_ttl
        self._clock = clock
        self._lock = threading.RLock()
        self._store: OrderedDict[str, Tuple[Any, Optional[float]]] = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    def _is_expired(self, expires_at: Optional[float]) -> bool:
        return expires_at is not None and self._clock() >= expires_at

    def set(self, key: str, value: Any, ttl: Optional[float] = None) -> None:
        """REQ-001: Insert or update an entry with optional TTL in seconds."""
        effective_ttl = self.default_ttl if ttl is None else ttl
        expires_at = None if effective_ttl is None else (self._clock() + max(0.0, effective_ttl))
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = (value, expires_at)
            if len(self._store) > self.capacity:
                self._store.popitem(last=False)
                self.evictions += 1

    def get(self, key: str, default: Any = None) -> Any:
        """REQ-002: Fetch value, refresh LRU position, and purge if TTL expired."""
        with self._lock:
            if key not in self._store:
                self.misses += 1
                return default
            value, expires_at = self._store[key]
            if self._is_expired(expires_at):
                del self._store[key]
                self.misses += 1
                return default
            self._store.move_to_end(key)
            self.hits += 1
            return value

    def stats(self) -> Dict[str, Any]:
        """REQ-003: Return cache size, hit rate, and eviction telemetry."""
        with self._lock:
            total = self.hits + self.misses
            return {{
                "size": len(self._store),
                "capacity": self.capacity,
                "hits": self.hits,
                "misses": self.misses,
                "evictions": self.evictions,
                "hit_rate": round(self.hits / total, 3) if total else 0.0,
            }}
'''
        if include_initial_bug:
            app_code = app_code.replace("self._store.popitem(last=False)", "self._store.popitem(last=True)")
        test_code = '''"""Automated pytest suite verifying REQ-001, REQ-002, REQ-003."""
import pytest
from app import LRUTTLCache


def test_req001_lru_eviction_order():
    cache = LRUTTLCache(capacity=2)
    cache.set("a", 1)
    cache.set("b", 2)
    assert cache.get("a") == 1  # "a" becomes MRU, "b" is LRU
    cache.set("c", 3)           # should evict "b"
    assert cache.get("b") is None
    assert cache.get("a") == 1
    assert cache.get("c") == 3


def test_req002_ttl_expiration():
    now = [100.0]
    cache = LRUTTLCache(capacity=4, clock=lambda: now[0])
    cache.set("session", "abc", ttl=10.0)
    assert cache.get("session") == "abc"
    now[0] += 11.0
    assert cache.get("session") is None


def test_req003_stats_and_invalid_capacity():
    cache = LRUTTLCache(capacity=2)
    cache.set("x", 10)
    cache.get("x")
    cache.get("missing")
    st = cache.stats()
    assert st["hits"] == 1
    assert st["misses"] == 1
    assert st["hit_rate"] == 0.5
    with pytest.raises(ValueError):
        LRUTTLCache(capacity=0)
'''
    elif domain == "ratelimit":
        app_code = f'''"""Token Bucket & Sliding Window Rate Limiter.
Generated for project: {title}
Implements: REQ-001, REQ-002, REQ-003
"""
from __future__ import annotations

import threading
import time
from typing import Callable, Dict, Tuple


class TokenBucketRateLimiter:
    """REQ-001/002/003: Per-client token bucket rate limiter with burst control."""

    def __init__(
        self,
        rate_per_sec: float,
        burst_capacity: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if rate_per_sec <= 0 or burst_capacity <= 0:
            raise ValueError("rate_per_sec and burst_capacity must be positive.")
        self.rate = float(rate_per_sec)
        self.capacity = float(burst_capacity)
        self._clock = clock
        self._lock = threading.RLock()
        self._buckets: Dict[str, Tuple[float, float]] = {{}}
        self.allowed_count = 0
        self.blocked_count = 0

    def allow(self, client_id: str, cost: float = 1.0) -> Tuple[bool, float]:
        """REQ-001 & REQ-002: Decide if request is allowed and return retry-after seconds."""
        if not client_id:
            raise ValueError("client_id must be non-empty.")
        now = self._clock()
        with self._lock:
            tokens, last_ts = self._buckets.get(client_id, (self.capacity, now))
            elapsed = max(0.0, now - last_ts)
            tokens = min(self.capacity, tokens + elapsed * self.rate)
            if tokens >= cost:
                tokens -= cost
                self._buckets[client_id] = (tokens, now)
                self.allowed_count += 1
                return True, 0.0
            deficit = cost - tokens
            retry_after = round(deficit / self.rate, 3)
            self._buckets[client_id] = (tokens, now)
            self.blocked_count += 1
            return False, retry_after

    def metrics(self) -> Dict[str, float]:
        """REQ-003: Return aggregate rate limiter counters."""
        with self._lock:
            total = self.allowed_count + self.blocked_count
            return {{
                "allowed": self.allowed_count,
                "blocked": self.blocked_count,
                "active_clients": len(self._buckets),
                "block_rate": round(self.blocked_count / total, 3) if total else 0.0,
            }}
'''
        if include_initial_bug:
            app_code = app_code.replace("if tokens >= cost:", "if tokens > cost:")
        test_code = '''"""Automated pytest suite verifying REQ-001, REQ-002, REQ-003."""
import pytest
from app import TokenBucketRateLimiter


def test_req001_burst_and_throttle():
    now = [0.0]
    rl = TokenBucketRateLimiter(rate_per_sec=1.0, burst_capacity=2, clock=lambda: now[0])
    assert rl.allow("u1") == (True, 0.0)
    assert rl.allow("u1") == (True, 0.0)
    allowed, retry = rl.allow("u1")
    assert allowed is False
    assert retry == pytest.approx(1.0)


def test_req002_refill_over_time():
    now = [0.0]
    rl = TokenBucketRateLimiter(rate_per_sec=2.0, burst_capacity=2, clock=lambda: now[0])
    assert rl.allow("u2")[0] is True
    assert rl.allow("u2")[0] is True
    assert rl.allow("u2")[0] is False
    now[0] += 0.6
    assert rl.allow("u2")[0] is True


def test_req003_metrics_and_validation():
    rl = TokenBucketRateLimiter(rate_per_sec=5.0, burst_capacity=1)
    rl.allow("a")
    rl.allow("a")
    m = rl.metrics()
    assert m["allowed"] == 1
    assert m["blocked"] == 1
    with pytest.raises(ValueError):
        TokenBucketRateLimiter(rate_per_sec=0, burst_capacity=1)
'''
    else:
        # Generic clean domain-neutral module (task/budget/calculator)
        app_code = f'''"""Modular Task & Workflow Service.
Generated for project: {title}
Implements: REQ-001, REQ-002, REQ-003
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class TaskItem:
    """REQ-001: Typed domain record with validation."""

    task_id: str
    title: str
    priority: int = 2
    completed: bool = False
    tags: List[str] = field(default_factory=list)


class TaskManager:
    """REQ-001/002/003: In-memory manager with CRUD, filtering, and summary metrics."""

    def __init__(self) -> None:
        self._items: Dict[str, TaskItem] = {{}}
        self._seq = 0

    def add_task(self, title: str, priority: int = 2, tags: Optional[List[str]] = None) -> TaskItem:
        """REQ-001: Create a validated task item."""
        clean = (title or "").strip()
        if not clean:
            raise ValueError("Task title cannot be empty.")
        if priority not in (1, 2, 3):
            raise ValueError("Priority must be 1 (high), 2 (medium), or 3 (low).")
        self._seq += 1
        tid = f"T-{{self._seq:03d}}"
        item = TaskItem(task_id=tid, title=clean, priority=priority, tags=list(tags or []))
        self._items[tid] = item
        return item

    def complete_task(self, task_id: str) -> TaskItem:
        """REQ-002: Mark a task as completed."""
        if task_id not in self._items:
            raise KeyError(f"Task '{{task_id}}' not found.")
        self._items[task_id].completed = True
        return self._items[task_id]

    def list_tasks(self, only_pending: bool = False, priority: Optional[int] = None) -> List[TaskItem]:
        """REQ-002: List tasks sorted by priority with optional filters."""
        items = list(self._items.values())
        if only_pending:
            items = [t for t in items if not t.completed]
        if priority is not None:
            items = [t for t in items if t.priority == priority]
        return sorted(items, key=lambda t: (t.completed, t.priority, t.task_id))

    def summary(self) -> Dict[str, object]:
        """REQ-003: Compute completion telemetry."""
        total = len(self._items)
        done = sum(1 for t in self._items.values() if t.completed)
        return {{
            "total": total,
            "completed": done,
            "pending": total - done,
            "completion_rate": round(done / total, 3) if total else 0.0,
        }}
'''
        if include_initial_bug:
            app_code = app_code.replace("done / total", "done / max(1, total - 1)")
        test_code = '''"""Automated pytest suite verifying REQ-001, REQ-002, REQ-003."""
import pytest
from app import TaskManager


def test_req001_add_and_validate():
    mgr = TaskManager()
    t = mgr.add_task("Draft literature review", priority=1, tags=["paper"])
    assert t.task_id == "T-001"
    assert t.priority == 1
    with pytest.raises(ValueError):
        mgr.add_task("   ")
    with pytest.raises(ValueError):
        mgr.add_task("Invalid priority", priority=9)


def test_req002_complete_and_filter():
    mgr = TaskManager()
    t1 = mgr.add_task("Low task", priority=3)
    t2 = mgr.add_task("High task", priority=1)
    mgr.complete_task(t1.task_id)
    pending = mgr.list_tasks(only_pending=True)
    assert [t.task_id for t in pending] == [t2.task_id]


def test_req003_summary_metrics():
    mgr = TaskManager()
    t1 = mgr.add_task("One", priority=2)
    mgr.add_task("Two", priority=2)
    mgr.complete_task(t1.task_id)
    s = mgr.summary()
    assert s["total"] == 2
    assert s["completed"] == 1
    assert s["completion_rate"] == 0.5
'''

    readme = f"""# {title}

Generated by **VeriTrace-MAS** (Adaptive Cost-Aware, Provenance-Verified Multi-Agent Software Engineering Orchestrator).

## Run Tests
```bash
pytest -v
```
"""

    src_files = [
        GeneratedFile(
            path="app.py",
            content=app_code,
            language="python",
            implements_reqs=["REQ-001", "REQ-002", "REQ-003"],
            component_id="ARCH-001",
            summary="Core modular implementation traced to all primary requirements.",
        ),
        GeneratedFile(
            path="README.md",
            content=readme,
            language="markdown",
            implements_reqs=["REQ-001"],
            component_id="ARCH-001",
            summary="Usage and test verification guide.",
        ),
    ]
    test_files = [
        GeneratedFile(
            path="test_app.py",
            content=test_code,
            language="python",
            implements_reqs=["REQ-001", "REQ-002", "REQ-003"],
            component_id="ARCH-002",
            summary="Executable pytest suite validating core acceptance criteria.",
        )
    ]
    return src_files, test_files


def _build_domain_portal(safe_title: str, spec: Dict[str, Any]) -> Tuple[List[GeneratedFile], List[GeneratedFile]]:
    """Parameterized full-stack SaaS generator for real-world flagship portals (DRY, SQLite + FastAPI + UI)."""
    subtitle = spec["subtitle"]
    badge_text = spec["badge"]
    col1_key, col1_lbl = spec["fields"][0]
    col2_key, col2_lbl = spec["fields"][1]
    col3_key, col3_lbl = spec["fields"][2]
    num_key, num_lbl, num_def = spec["num_field"]
    statuses: List[str] = spec["statuses"]
    seed_rows_json = repr(spec["seed_rows"])
    is_currency = bool(spec.get("is_currency", False))
    k1_lbl, k2_lbl, k3_lbl, k4_lbl = spec["kpi_labels"]

    app_py = '''"""__TITLE__ — Full-Stack Web Application (FastAPI + SQLite).
Implements: REQ-001, REQ-002, REQ-003, REQ-004
"""
from __future__ import annotations

import csv
import io
import sqlite3
from pathlib import Path
from typing import Dict, List

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "app_data.sqlite3"
FRONTEND_DIR = BASE_DIR / "frontend"
STATUS_FLOW = __STATUSES__
SEED_DATA = __SEED_DATA__

app = FastAPI(title="__TITLE__")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


def init_db() -> None:
    with _conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                primary_name TEXT NOT NULL,
                secondary_info TEXT DEFAULT '',
                category TEXT DEFAULT 'General',
                metric_value REAL DEFAULT 0.0,
                status TEXT NOT NULL,
                notes TEXT DEFAULT '',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )"""
        )
        cnt = c.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        if cnt == 0:
            for row in SEED_DATA:
                c.execute(
                    "INSERT INTO records (primary_name, secondary_info, category, metric_value, status, notes) VALUES (?, ?, ?, ?, ?, ?)",
                    (row["p"], row["s"], row["c"], float(row["m"]), row["st"], row.get("n", "")),
                )
        c.commit()


init_db()


class RecordCreate(BaseModel):
    primary_name: str = Field(..., min_length=2, max_length=140)
    secondary_info: str = Field(..., min_length=1, max_length=120)
    category: str = "General"
    metric_value: float = Field(default=__NUM_DEF__, ge=0.0)
    notes: str = ""


class StatusUpdate(BaseModel):
    status: str = ""


@app.get("/", response_class=HTMLResponse)
def serve_home() -> HTMLResponse:
    """REQ-001: Serve the responsive full-stack web application."""
    return HTMLResponse((FRONTEND_DIR / "index.html").read_text(encoding="utf-8"))


@app.get("/api/records")
def list_records(q: str = "", status: str = "all") -> Dict[str, object]:
    """REQ-002: Search, filter, and compute real-time KPIs from SQLite."""
    with _conn() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM records ORDER BY id DESC").fetchall()]
    total = len(rows)
    completed = sum(1 for r in rows if r["status"] == STATUS_FLOW[-1])
    active = total - completed
    metric_sum = round(sum(float(r["metric_value"]) for r in rows), 2)
    metric_done = round(sum(float(r["metric_value"]) for r in rows if r["status"] == STATUS_FLOW[-1]), 2)

    filtered = rows
    if q.strip():
        ql = q.strip().lower()
        filtered = [
            r for r in filtered
            if ql in r["primary_name"].lower() or ql in r["secondary_info"].lower() or ql in r["category"].lower()
        ]
    if status != "all":
        filtered = [r for r in filtered if r["status"] == status]

    return {
        "records": filtered,
        "statuses": STATUS_FLOW,
        "kpis": {
            "total": total,
            "active": active,
            "completed": completed,
            "metric_sum": metric_sum,
            "metric_done": metric_done,
        },
    }


@app.post("/api/records")
def create_record(rec: RecordCreate) -> Dict[str, object]:
    """REQ-001: Validate and persist a new domain record."""
    clean_p = rec.primary_name.strip()
    clean_s = rec.secondary_info.strip()
    if len(clean_p) < 2 or not clean_s:
        raise HTTPException(status_code=400, detail="Required fields cannot be empty.")
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO records (primary_name, secondary_info, category, metric_value, status, notes) VALUES (?, ?, ?, ?, ?, ?)",
            (clean_p, clean_s, rec.category.strip() or "General", float(rec.metric_value), STATUS_FLOW[0], rec.notes.strip()),
        )
        c.commit()
        row = c.execute("SELECT * FROM records WHERE id = ?", (cur.lastrowid,)).fetchone()
    return dict(row)


@app.post("/api/records/{rec_id}/advance")
def advance_status(rec_id: int, upd: StatusUpdate | None = None) -> Dict[str, object]:
    """REQ-003: Advance workflow state or set a valid target status."""
    with _conn() as c:
        row = c.execute("SELECT * FROM records WHERE id = ?", (rec_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Record not found.")
        cur_st = row["status"]
        if upd and upd.status:
            if upd.status not in STATUS_FLOW:
                raise HTTPException(status_code=400, detail=f"Invalid status. Allowed: {STATUS_FLOW}")
            nxt = upd.status
        else:
            idx = STATUS_FLOW.index(cur_st) if cur_st in STATUS_FLOW else 0
            nxt = STATUS_FLOW[(idx + 1) % len(STATUS_FLOW)]
        c.execute("UPDATE records SET status = ? WHERE id = ?", (nxt, rec_id))
        c.commit()
        updated = c.execute("SELECT * FROM records WHERE id = ?", (rec_id,)).fetchone()
    return dict(updated)


@app.delete("/api/records/{rec_id}")
def delete_record(rec_id: int) -> Dict[str, bool]:
    """REQ-003: Remove a record cleanly."""
    with _conn() as c:
        cur = c.execute("DELETE FROM records WHERE id = ?", (rec_id,))
        c.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Record not found.")
    return {"deleted": True}


@app.get("/api/export")
def export_csv() -> PlainTextResponse:
    """REQ-004: Export filtered ledger data as downloadable CSV."""
    with _conn() as c:
        rows = [dict(r) for r in c.execute("SELECT id, primary_name, secondary_info, category, metric_value, status, notes, created_at FROM records").fetchall()]
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=["id", "primary_name", "secondary_info", "category", "metric_value", "status", "notes", "created_at"])
    w.writeheader()
    w.writerows(rows)
    return PlainTextResponse(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=records_export.csv"})
'''
    app_py = (
        app_py.replace("__TITLE__", safe_title)
        .replace("__STATUSES__", repr(statuses))
        .replace("__SEED_DATA__", seed_rows_json)
        .replace("__NUM_DEF__", str(num_def))
    )

    status_opts = "".join(f'<option value="{s}">{s}</option>' for s in statuses)
    index_html = f'''<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{safe_title}</title>
  <link rel="stylesheet" href="/static/styles.css" />
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <span class="top-tag">{badge_text}</span>
        <h1>{safe_title}</h1>
        <p class="sub">{subtitle}</p>
      </div>
      <a href="/api/export" class="btn-export">⬇ Export CSV Report</a>
    </header>

    <div class="kpi-grid">
      <div class="kpi-card"><span class="klabel">{k1_lbl}</span><strong id="k-1">0</strong></div>
      <div class="kpi-card"><span class="klabel">{k2_lbl}</span><strong id="k-2">0</strong></div>
      <div class="kpi-card ok"><span class="klabel">{k3_lbl}</span><strong id="k-3">0</strong></div>
      <div class="kpi-card accent"><span class="klabel">{k4_lbl}</span><strong id="k-4">0</strong></div>
    </div>

    <form id="create-form" class="card form-grid">
      <input id="f-col1" type="text" placeholder="{col1_lbl}" required />
      <input id="f-col2" type="text" placeholder="{col2_lbl}" required />
      <input id="f-col3" type="text" placeholder="{col3_lbl}" value="{spec['default_cat']}" />
      <input id="f-num" type="number" step="0.1" min="0" value="{num_def}" placeholder="{num_lbl}" />
      <input id="f-notes" type="text" placeholder="Optional notes / remarks..." />
      <button type="submit">+ Add Entry</button>
    </form>

    <div class="toolbar">
      <input id="f-search" type="text" placeholder="Search by {col1_lbl}, {col2_lbl}, or {col3_lbl}..." style="flex:1;" />
      <select id="f-status">
        <option value="all">All Stages</option>
        {status_opts}
      </select>
    </div>
    <div id="status-msg" class="toast-msg"></div>
    <div id="records-list" class="list"></div>
  </div>
  <script src="/static/app.js"></script>
</body>
</html>
'''

    styles_css = '''* { box-sizing: border-box; }
body { margin: 0; font-family: 'Inter', system-ui, -apple-system, sans-serif; background: #090e1a; color: #e2e8f0; }
.wrap { max-width: 1020px; margin: 26px auto; padding: 0 18px 40px; }
header { display: flex; justify-content: space-between; align-items: flex-end; gap: 14px; margin-bottom: 18px; flex-wrap: wrap; }
.top-tag { display: inline-block; font-size: 11px; font-weight: 700; letter-spacing: 0.06em; text-transform: uppercase; color: #38bdf8; background: rgba(56,189,248,0.12); padding: 3px 9px; border-radius: 999px; margin-bottom: 5px; }
h1 { margin: 0; font-size: 23px; font-weight: 700; color: #f8fafc; }
.sub { margin: 3px 0 0; color: #94a3b8; font-size: 13px; }
.kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 11px; margin-bottom: 16px; }
.kpi-card { background: #121b2e; border: 1px solid #24324c; border-radius: 11px; padding: 13px 15px; display: flex; flex-direction: column; gap: 4px; }
.kpi-card.ok { border-color: rgba(52,211,153,0.45); }
.kpi-card.accent { border-color: rgba(56,189,248,0.45); }
.klabel { font-size: 11px; text-transform: uppercase; color: #94a3b8; letter-spacing: 0.04em; }
.kpi-card strong { font-size: 22px; color: #ffffff; }
.card { background: #121b2e; border: 1px solid #24324c; border-radius: 12px; padding: 14px; margin-bottom: 14px; }
.form-grid { display: grid; grid-template-columns: 1.4fr 1.2fr 1fr 0.7fr 1.3fr auto; gap: 8px; }
.toolbar { display: flex; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
input, select, button { padding: 9px 11px; border-radius: 8px; border: 1px solid #2c3c5a; background: #090e1a; color: #f8fafc; font-size: 13px; outline: none; }
input:focus, select:focus { border-color: #3b82f6; }
button { background: #3b82f6; border-color: #3b82f6; font-weight: 600; cursor: pointer; }
button:hover { background: #2563eb; }
.btn-export { padding: 9px 14px; border-radius: 8px; background: #10b981; color: #fff; text-decoration: none; font-weight: 600; font-size: 13px; }
.toast-msg { min-height: 18px; font-size: 12.5px; color: #38bdf8; margin-bottom: 8px; }
.list { display: flex; flex-direction: column; gap: 9px; }
.row-card { display: flex; justify-content: space-between; align-items: center; background: #121b2e; border: 1px solid #24324c; padding: 12px 15px; border-radius: 10px; gap: 12px; flex-wrap: wrap; }
.row-title { font-weight: 600; font-size: 14.5px; color: #f8fafc; }
.badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 600; margin-left: 8px; background: rgba(56,189,248,0.16); color: #7dd3fc; }
.badge.done { background: rgba(52,211,153,0.16); color: #6ee7b7; }
.meta { font-size: 12px; color: #94a3b8; margin-top: 3px; }
.actions { display: flex; gap: 7px; }
.btn-del { background: rgba(239,68,68,0.18); border-color: #ef4444; color: #fca5a5; }
@media (max-width: 820px) { .kpi-grid, .form-grid { grid-template-columns: 1fr 1fr; } }
'''

    app_js = f'''const IS_CURRENCY = {"true" if is_currency else "false"};
const LAST_STATUS = {repr(statuses[-1])};

function showMsg(txt, isErr = false) {{
  const el = document.getElementById("status-msg");
  el.style.color = isErr ? "#f87171" : "#34d399";
  el.textContent = txt;
}}

function fmtMetric(v) {{
  return IS_CURRENCY ? `$${{Number(v || 0).toFixed(2)}}` : `${{Number(v || 0)}}`;
}}

async function loadRecords() {{
  try {{
    const q = document.getElementById("f-search").value;
    const st = document.getElementById("f-status").value;
    const res = await fetch(`/api/records?q=${{encodeURIComponent(q)}}&status=${{encodeURIComponent(st)}}`);
    const data = await res.json();
    const k = data.kpis || {{}};
    document.getElementById("k-1").textContent = k.total || 0;
    document.getElementById("k-2").textContent = k.active || 0;
    document.getElementById("k-3").textContent = k.completed || 0;
    document.getElementById("k-4").textContent = IS_CURRENCY ? fmtMetric(k.metric_sum) : fmtMetric(k.metric_done);

    const list = document.getElementById("records-list");
    if (!data.records.length) {{
      list.innerHTML = '<div class="card meta">No matching entries found. Add a record above!</div>';
      return;
    }}
    list.innerHTML = data.records.map(r => `
      <div class="row-card">
        <div>
          <span class="row-title">${{String(r.primary_name).replace(/</g, "&lt;")}}</span>
          <span class="badge ${{r.status === LAST_STATUS ? "done" : ""}}">${{r.status}}</span>
          <div class="meta">${{String(r.secondary_info).replace(/</g, "&lt;")}} • ${{r.category}} • {num_lbl}: ${{fmtMetric(r.metric_value)}}${{r.notes ? " • " + String(r.notes).replace(/</g, "&lt;") : ""}}</div>
        </div>
        <div class="actions">
          <button type="button" onclick="advanceRecord(${{r.id}})">Advance Stage →</button>
          <button type="button" class="btn-del" onclick="deleteRecord(${{r.id}})">Delete</button>
        </div>
      </div>
    `).join("");
  }} catch (err) {{
    showMsg("Failed loading records: " + err.message, true);
  }}
}}

document.getElementById("create-form").addEventListener("submit", async (e) => {{
  e.preventDefault();
  try {{
    const res = await fetch("/api/records", {{
      method: "POST",
      headers: {{"Content-Type": "application/json"}},
      body: JSON.stringify({{
        primary_name: document.getElementById("f-col1").value,
        secondary_info: document.getElementById("f-col2").value,
        category: document.getElementById("f-col3").value,
        metric_value: Number(document.getElementById("f-num").value || 0),
        notes: document.getElementById("f-notes").value,
      }}),
    }});
    const d = await res.json();
    if (!res.ok) return showMsg(d.detail || "Validation error", true);
    document.getElementById("f-col1").value = "";
    document.getElementById("f-col2").value = "";
    document.getElementById("f-notes").value = "";
    showMsg(`Saved "${{d.primary_name}}" (${{d.status}})`);
    loadRecords();
  }} catch (err) {{
    showMsg("Network error: " + err.message, true);
  }}
}});

async function advanceRecord(id) {{
  const res = await fetch(`/api/records/${{id}}/advance`, {{method: "POST"}});
  const d = await res.json();
  showMsg(res.ok ? `Moved "${{d.primary_name}}" to ${{d.status}}` : (d.detail || "Error"), !res.ok);
  loadRecords();
}}

async function deleteRecord(id) {{
  const res = await fetch(`/api/records/${{id}}`, {{method: "DELETE"}});
  showMsg(res.ok ? "Deleted entry" : "Delete failed", !res.ok);
  loadRecords();
}}

document.getElementById("f-search").addEventListener("input", loadRecords);
document.getElementById("f-status").addEventListener("change", loadRecords);
loadRecords();
'''

    test_py = '''"""Automated FastAPI + SQLite + Frontend integration tests verifying REQ-001..REQ-004."""
import uuid
from fastapi.testclient import TestClient
from app import app, init_db

init_db()
client = TestClient(app)


def test_req001_frontend_assets_and_seed_data():
    r = client.get("/")
    assert r.status_code == 200
    assert "<html" in r.text.lower()
    assert client.get("/static/styles.css").status_code == 200
    assert client.get("/static/app.js").status_code == 200
    listed = client.get("/api/records")
    assert listed.status_code == 200
    assert listed.json()["kpis"]["total"] >= 1


def test_req002_create_advance_and_export():
    tag = uuid.uuid4().hex[:6]
    created = client.post("/api/records", json={
        "primary_name": f"Entity_{tag}",
        "secondary_info": "Verified Spec",
        "category": "Core",
        "metric_value": 120.5,
        "notes": "Automated test",
    })
    assert created.status_code == 200
    rec = created.json()
    adv = client.post(f"/api/records/{rec['id']}/advance")
    assert adv.status_code == 200
    assert adv.json()["status"] != rec["status"]
    assert client.get("/api/export").status_code == 200


def test_req003_validation_and_delete():
    bad = client.post("/api/records", json={"primary_name": "X", "secondary_info": ""})
    assert bad.status_code in {400, 422}
    created = client.post("/api/records", json={
        "primary_name": f"Del_{uuid.uuid4().hex[:6]}",
        "secondary_info": "Temp",
    }).json()
    assert client.delete(f"/api/records/{created['id']}").status_code == 200
'''

    src = [
        GeneratedFile(path="app.py", content=app_py, language="python", implements_reqs=["REQ-001", "REQ-002", "REQ-003", "REQ-004"], component_id="ARCH-002", summary=f"FastAPI + SQLite SaaS backend for {safe_title}."),
        GeneratedFile(path="frontend/index.html", content=index_html, language="html", implements_reqs=["REQ-001", "REQ-002"], component_id="ARCH-003", summary="Responsive multi-KPI web UI."),
        GeneratedFile(path="frontend/styles.css", content=styles_css, language="css", implements_reqs=["REQ-001"], component_id="ARCH-004", summary="Modern dark SaaS theme."),
        GeneratedFile(path="frontend/app.js", content=app_js, language="javascript", implements_reqs=["REQ-001", "REQ-002", "REQ-003"], component_id="ARCH-005", summary="Full-stack REST client & state handler."),
    ]
    tests = [GeneratedFile(path="test_app.py", content=test_py, language="python", implements_reqs=["REQ-001", "REQ-002", "REQ-003", "REQ-004"], component_id="ARCH-006", summary="FastAPI + Frontend TestClient suite.")]
    return src, tests


def _demo_generate_fullstack_app(title: str, prompt: str) -> Tuple[List[GeneratedFile], List[GeneratedFile]]:
    """Build a complete, genuinely runnable FastAPI + SQLite + HTML/CSS/JS app for Demo Preview."""
    safe_title = (title or "Web App").replace('"', "'")
    pl = f"{title} {prompt}".lower()

    if any(k in pl for k in ["hospital", "patient", "clinic", "doctor", "appointment", "medical"]):
        return _build_domain_portal(
            safe_title,
            {
                "badge": "HEALTHCARE PORTAL • SDLC VERIFIED",
                "subtitle": "Patient Triage, Doctor Assignment, Appointment Lifecycle & CSV Export",
                "fields": [("patient", "Patient Name"), ("doctor", "Assigned Doctor (e.g. Dr. Mehta)"), ("dept", "Department / Specialty")],
                "default_cat": "Cardiology",
                "num_field": ("wait_min", "Priority Score / Fee", 40.0),
                "is_currency": False,
                "statuses": ["Scheduled", "Checked In", "Completed"],
                "kpi_labels": ("Total Appointments", "Waiting Queue", "Completed Visits", "Completed Metric"),
                "seed_rows": [
                    {"p": "Aarav Sharma", "s": "Dr. Priya Nair", "c": "Cardiology", "m": 30, "st": "Scheduled", "n": "Follow-up ECG"},
                    {"p": "Sneha Patil", "s": "Dr. R. Verma", "c": "Orthopedics", "m": 45, "st": "Checked In", "n": "X-Ray review"},
                    {"p": "Rohan Kulkarni", "s": "Dr. Priya Nair", "c": "General Medicine", "m": 20, "st": "Completed", "n": "Prescription issued"},
                ],
            },
        )

    if any(k in pl for k in ["campus", "placement", "student", "recruit", "job drive", "college", "lms", "university"]):
        return _build_domain_portal(
            safe_title,
            {
                "badge": "CAMPUS PLACEMENT & ERP • FINAL YEAR FLAGSHIP",
                "subtitle": "Student Applications, Eligibility CGPA Tracking, Interview Pipeline & Offer Analytics",
                "fields": [("student", "Student Name"), ("company", "Company / Role (e.g. Google SWE)"), ("branch", "Department / Branch")],
                "default_cat": "Computer Engg",
                "num_field": ("cgpa", "CGPA (or Package LPA)", 8.6),
                "is_currency": False,
                "statuses": ["Applied", "Shortlisted", "Offered"],
                "kpi_labels": ("Total Applications", "Active Pipeline", "Offers Secured", "Offer Metric Sum"),
                "seed_rows": [
                    {"p": "Ananya Joshi", "s": "Microsoft — SDE Intern", "c": "Computer Engg", "m": 9.1, "st": "Offered", "n": "Cleared Round 3"},
                    {"p": "Kabir Desai", "s": "Atlassian — Backend Dev", "c": "IT", "m": 8.4, "st": "Shortlisted", "n": "System Design next"},
                    {"p": "Meera Iyer", "s": "NVIDIA — AI Systems", "c": "AI & DS", "m": 8.8, "st": "Applied", "n": "OA pending"},
                ],
            },
        )

    if any(k in pl for k in ["invoice", "expense", "fintech", "ledger", "payment", "freelance", "split"]):
        return _build_domain_portal(
            safe_title,
            {
                "badge": "FINTECH INVOICE & LEDGER SAAS",
                "subtitle": "Client Invoicing, Revenue Collection Tracking, Settlement Workflow & Audit Export",
                "fields": [("client", "Client / Vendor Name"), ("ref", "Invoice # / Service"), ("cat", "Billing Category")],
                "default_cat": "Software Retainer",
                "num_field": ("amount", "Amount (USD)", 450.0),
                "is_currency": True,
                "statuses": ["Pending", "Under Review", "Paid"],
                "kpi_labels": ("Total Invoices", "Open Receivables", "Settled Invoices", "Total Portfolio $"),
                "seed_rows": [
                    {"p": "Acme Cloud Corp", "s": "INV-2041 • API Migration", "c": "Engineering", "m": 1250.0, "st": "Paid", "n": "Wire settled"},
                    {"p": "NexGen Retail", "s": "INV-2042 • Q4 Dashboard", "c": "Consulting", "m": 890.0, "st": "Under Review", "n": "PO approved"},
                    {"p": "FinPulse Labs", "s": "INV-2043 • Security Audit", "c": "SecOps", "m": 640.0, "st": "Pending", "n": "Due in 7 days"},
                ],
            },
        )

    if any(k in pl for k in ["auth", "login", "rbac", "jwt", "password"]):
        app_py = f'''"""Full-Stack Auth & RBAC Portal (FastAPI + SQLite).
Project: {safe_title}
Implements: REQ-001, REQ-002, REQ-003
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Dict, Set

from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "app_data.sqlite3"
FRONTEND_DIR = BASE_DIR / "frontend"
SECRET_KEY = os.urandom(32)
ROLE_PERMS: Dict[str, Set[str]] = {{
    "admin": {{"read", "write", "delete", "manage_users"}},
    "editor": {{"read", "write"}},
    "viewer": {{"read"}},
}}

app = FastAPI(title="{safe_title}")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


def init_db() -> None:
    with _conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )"""
        )
        c.commit()


init_db()


def hash_password(password: str, salt: str | None = None) -> str:
    """REQ-001: PBKDF2-HMAC-SHA256 salted password hash."""
    if len(password) < 6:
        raise ValueError("Password must be at least 6 characters.")
    s = salt or os.urandom(16).hex()
    d = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), s.encode("utf-8"), 120_000).hex()
    return f"{{s}}${{d}}"


def verify_password(password: str, stored: str) -> bool:
    if "$" not in stored:
        return False
    s, exp = stored.split("$", 1)
    cand = hash_password(password, salt=s).split("$", 1)[1]
    return hmac.compare_digest(cand, exp)


def make_token(username: str, role: str, ttl: int = 3600) -> str:
    payload = {{"sub": username, "role": role, "exp": int(time.time()) + ttl}}
    body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("utf-8")
    sig = hmac.new(SECRET_KEY, body.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{{body}}.{{sig}}"


def decode_token(token: str) -> Dict[str, object]:
    if "." not in token:
        raise HTTPException(status_code=401, detail="Malformed token.")
    body, sig = token.rsplit(".", 1)
    exp_sig = hmac.new(SECRET_KEY, body.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, exp_sig):
        raise HTTPException(status_code=401, detail="Invalid token signature.")
    data = json.loads(base64.urlsafe_b64decode(body.encode("utf-8")).decode("utf-8"))
    if int(data.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=401, detail="Token expired.")
    return data


class AuthInput(BaseModel):
    username: str = Field(..., min_length=2, max_length=60)
    password: str = Field(..., min_length=1, max_length=128)
    role: str = "viewer"


@app.get("/", response_class=HTMLResponse)
def home() -> HTMLResponse:
    """REQ-001: Serve Auth & RBAC Portal UI."""
    return HTMLResponse((FRONTEND_DIR / "index.html").read_text(encoding="utf-8"))


@app.post("/api/register")
def register(inp: AuthInput):
    """REQ-001: Register user with validated role & salted hash."""
    uname = inp.username.strip().lower()
    if inp.role not in ROLE_PERMS:
        raise HTTPException(status_code=400, detail="Invalid role.")
    if len(inp.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be >= 6 characters.")
    pw_hash = hash_password(inp.password)
    try:
        with _conn() as c:
            c.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", (uname, pw_hash, inp.role))
            c.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Username already exists.")
    return {{"username": uname, "role": inp.role}}


@app.post("/api/login")
def login(inp: AuthInput):
    """REQ-002: Authenticate credentials and return signed token."""
    uname = inp.username.strip().lower()
    with _conn() as c:
        row = c.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
    if not row or not verify_password(inp.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    tok = make_token(row["username"], row["role"])
    return {{"token": tok, "username": row["username"], "role": row["role"], "permissions": sorted(ROLE_PERMS[row["role"]])}}


@app.get("/api/check-permission")
def check_perm(permission: str, authorization: str = Header(default="")):
    """REQ-003: Verify RBAC permission for Bearer token."""
    tok = authorization.replace("Bearer ", "").strip()
    claims = decode_token(tok)
    role = str(claims.get("role", ""))
    allowed = permission in ROLE_PERMS.get(role, set())
    return {{"username": claims["sub"], "role": role, "permission": permission, "allowed": allowed}}


@app.get("/api/users")
def list_users():
    with _conn() as c:
        rows = c.execute("SELECT id, username, role, created_at FROM users ORDER BY id DESC").fetchall()
    return {{"users": [dict(r) for r in rows]}}
'''
        index_html = f'''<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{safe_title}</title>
  <link rel="stylesheet" href="/static/styles.css" />
</head>
<body>
  <div class="wrap">
    <header>
      <div><h1>{safe_title}</h1><p class="sub">PBKDF2 Auth + Signed Tokens + RBAC (FastAPI + SQLite)</p></div>
      <span class="pill ok" id="auth-badge">Not signed in</span>
    </header>
    <div class="grid-2">
      <form id="reg-form" class="card">
        <h3>Register User</h3>
        <input id="r-user" placeholder="Username" required />
        <input id="r-pass" type="password" placeholder="Password (min 6 chars)" required />
        <select id="r-role"><option value="admin">Admin</option><option value="editor">Editor</option><option value="viewer" selected>Viewer</option></select>
        <button type="submit">Create Account</button>
      </form>
      <form id="login-form" class="card">
        <h3>Sign In &amp; Get Token</h3>
        <input id="l-user" placeholder="Username" required />
        <input id="l-pass" type="password" placeholder="Password" required />
        <button type="submit">Login</button>
      </form>
    </div>
    <div class="card" style="margin-top:12px;">
      <h3>Test RBAC Permission Check</h3>
      <div class="toolbar">
        <select id="perm-select"><option value="read">read</option><option value="write">write</option><option value="delete">delete</option><option value="manage_users">manage_users</option></select>
        <button type="button" onclick="checkPerm()">Check Access</button>
      </div>
      <div id="perm-result" class="meta">Sign in first to test role permissions.</div>
    </div>
    <div class="card" style="margin-top:12px;">
      <h3>Registered Users</h3>
      <div id="users-list" class="list"></div>
    </div>
  </div>
  <script src="/static/app.js"></script>
</body>
</html>
'''
        styles_css = '''* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; }
.wrap { max-width: 860px; margin: 24px auto; padding: 0 16px; }
header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; flex-wrap: wrap; gap: 10px; }
h1 { margin: 0; font-size: 22px; } h3 { margin: 0 0 10px; font-size: 15px; }
.sub { margin: 2px 0 0; color: #94a3b8; font-size: 13px; }
.grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 14px; display: flex; flex-direction: column; gap: 8px; }
.toolbar { display: flex; gap: 8px; }
input, select, button { padding: 9px 12px; border-radius: 8px; border: 1px solid #334155; background: #0f172a; color: #f8fafc; font-size: 13.5px; }
button { background: #3b82f6; border-color: #3b82f6; font-weight: 600; cursor: pointer; }
.pill { background: #1e293b; border: 1px solid #334155; padding: 5px 12px; border-radius: 999px; font-size: 12px; }
.pill.ok { border-color: #10b981; color: #6ee7b7; }
.list { display: flex; flex-direction: column; gap: 6px; }
.item { padding: 8px 10px; background: #0f172a; border: 1px solid #334155; border-radius: 8px; display: flex; justify-content: space-between; }
.meta { font-size: 12.5px; color: #94a3b8; }
@media (max-width: 640px) { .grid-2 { grid-template-columns: 1fr; } }
'''
        app_js = '''let currentToken = "";
async function refreshUsers() {
  const res = await fetch("/api/users");
  const data = await res.json();
  document.getElementById("users-list").innerHTML = data.users.length
    ? data.users.map(u => `<div class="item"><strong>${u.username}</strong><span>Role: ${u.role}</span></div>`).join("")
    : '<div class="meta">No users registered yet.</div>';
}
document.getElementById("reg-form").addEventListener("submit", async e => {
  e.preventDefault();
  const r = await fetch("/api/register", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({
      username: document.getElementById("r-user").value,
      password: document.getElementById("r-pass").value,
      role: document.getElementById("r-role").value,
    }),
  });
  const d = await r.json();
  document.getElementById("perm-result").textContent = r.ok ? `Registered ${d.username} (${d.role})` : d.detail;
  refreshUsers();
});
document.getElementById("login-form").addEventListener("submit", async e => {
  e.preventDefault();
  const r = await fetch("/api/login", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({
      username: document.getElementById("l-user").value,
      password: document.getElementById("l-pass").value,
    }),
  });
  const d = await r.json();
  if (r.ok) {
    currentToken = d.token;
    document.getElementById("auth-badge").textContent = `Signed in: ${d.username} (${d.role})`;
    document.getElementById("perm-result").textContent = `Token issued! Permissions: ${d.permissions.join(", ")}`;
  } else {
    document.getElementById("perm-result").textContent = d.detail;
  }
});
async function checkPerm() {
  if (!currentToken) return (document.getElementById("perm-result").textContent = "Login first.");
  const perm = document.getElementById("perm-select").value;
  const r = await fetch(`/api/check-permission?permission=${encodeURIComponent(perm)}`, {
    headers: {"Authorization": `Bearer ${currentToken}`},
  });
  const d = await r.json();
  document.getElementById("perm-result").textContent = `${d.role} -> ${d.permission}: ${d.allowed ? "ALLOWED" : "DENIED"}`;
}
refreshUsers();
'''
        test_py = '''"""Automated FastAPI + Auth + RBAC tests verifying REQ-001, REQ-002, REQ-003."""
import uuid
from fastapi.testclient import TestClient
from app import app, init_db

init_db()
client = TestClient(app)


def test_req001_frontend_and_register():
    assert client.get("/").status_code == 200
    assert client.get("/static/styles.css").status_code == 200
    uname = f"user_{uuid.uuid4().hex[:6]}"
    r = client.post("/api/register", json={"username": uname, "password": "StrongPass#1", "role": "editor"})
    assert r.status_code == 200
    assert r.json()["role"] == "editor"


def test_req002_login_and_rbac_check():
    uname = f"viewer_{uuid.uuid4().hex[:6]}"
    client.post("/api/register", json={"username": uname, "password": "ViewerPass#1", "role": "viewer"})
    login = client.post("/api/login", json={"username": uname, "password": "ViewerPass#1"})
    assert login.status_code == 200
    tok = login.json()["token"]
    assert client.get("/api/check-permission?permission=read", headers={"Authorization": f"Bearer {tok}"}).json()["allowed"] is True
    assert client.get("/api/check-permission?permission=delete", headers={"Authorization": f"Bearer {tok}"}).json()["allowed"] is False


def test_req003_reject_short_password():
    r = client.post("/api/register", json={"username": "shortpw", "password": "123", "role": "viewer"})
    assert r.status_code == 400
'''
        src = [
            GeneratedFile(path="app.py", content=app_py, language="python", implements_reqs=["REQ-001", "REQ-002", "REQ-003"], component_id="ARCH-002", summary="FastAPI Auth & RBAC backend with PBKDF2 + SQLite."),
            GeneratedFile(path="frontend/index.html", content=index_html, language="html", implements_reqs=["REQ-001", "REQ-002"], component_id="ARCH-003", summary="Auth & RBAC interactive portal."),
            GeneratedFile(path="frontend/styles.css", content=styles_css, language="css", implements_reqs=["REQ-001"], component_id="ARCH-004", summary="Portal dark UI stylesheet."),
            GeneratedFile(path="frontend/app.js", content=app_js, language="javascript", implements_reqs=["REQ-002", "REQ-003"], component_id="ARCH-005", summary="Portal registration/login/RBAC client."),
        ]
        tests = [GeneratedFile(path="test_app.py", content=test_py, language="python", implements_reqs=["REQ-001", "REQ-002", "REQ-003"], component_id="ARCH-006", summary="Auth & RBAC FastAPI TestClient verification.")]
        return src, tests

    if any(k in pl for k in ["inventory", "billing", "stock", "warehouse", "product", "sku", "invoice"]):
        inv_app = f'''"""Full-Stack Inventory & Billing Dashboard Backend (FastAPI + SQLite).
Project: {safe_title}
Implements: REQ-001, REQ-002, REQ-003
"""
from __future__ import annotations

import csv
import io
import sqlite3
from pathlib import Path
from typing import Dict

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "app_data.sqlite3"
FRONTEND_DIR = BASE_DIR / "frontend"

app = FastAPI(title="{safe_title}")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


def init_db() -> None:
    with _conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS inventory_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sku TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                category TEXT DEFAULT 'Hardware',
                quantity INTEGER NOT NULL DEFAULT 0,
                unit_price REAL NOT NULL DEFAULT 0.0,
                reorder_level INTEGER NOT NULL DEFAULT 5,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )"""
        )
        c.commit()


init_db()


class ProductCreate(BaseModel):
    sku: str = Field(..., min_length=1, max_length=40)
    name: str = Field(..., min_length=1, max_length=140)
    category: str = "General"
    quantity: int = Field(default=10, ge=0)
    unit_price: float = Field(default=25.0, ge=0.0)
    reorder_level: int = Field(default=5, ge=0)


class StockAdjust(BaseModel):
    delta: int


@app.get("/", response_class=HTMLResponse)
def serve_home() -> HTMLResponse:
    """REQ-001: Serve the Inventory & Billing Dashboard UI."""
    return HTMLResponse((FRONTEND_DIR / "index.html").read_text(encoding="utf-8"))


@app.get("/api/products")
def list_products(q: str = "", low_stock_only: bool = False) -> Dict[str, object]:
    """REQ-002: List products, compute stock valuation, and flag low-stock SKUs."""
    with _conn() as c:
        rows = c.execute("SELECT * FROM inventory_items ORDER BY id DESC").fetchall()
    all_items = [dict(r) for r in rows]
    total_units = sum(int(x["quantity"]) for x in all_items)
    total_value = round(sum(int(x["quantity"]) * float(x["unit_price"]) for x in all_items), 2)
    low_stock_count = sum(1 for x in all_items if int(x["quantity"]) <= int(x["reorder_level"]))

    filtered = all_items
    if q.strip():
        ql = q.strip().lower()
        filtered = [x for x in filtered if ql in x["name"].lower() or ql in x["sku"].lower() or ql in x["category"].lower()]
    if low_stock_only:
        filtered = [x for x in filtered if int(x["quantity"]) <= int(x["reorder_level"])]

    return {{
        "products": filtered,
        "summary": {{
            "total_skus": len(all_items),
            "total_units": total_units,
            "total_value": total_value,
            "low_stock_count": low_stock_count,
        }},
    }}


@app.post("/api/products")
def create_product(prod: ProductCreate) -> Dict[str, object]:
    """REQ-001: Create a validated SKU in inventory."""
    sku = prod.sku.strip().upper()
    name = prod.name.strip()
    if not sku or not name:
        raise HTTPException(status_code=400, detail="SKU and product name are required.")
    try:
        with _conn() as c:
            cur = c.execute(
                "INSERT INTO inventory_items (sku, name, category, quantity, unit_price, reorder_level) VALUES (?, ?, ?, ?, ?, ?)",
                (sku, name, prod.category.strip() or "General", prod.quantity, prod.unit_price, prod.reorder_level),
            )
            c.commit()
            row = c.execute("SELECT * FROM inventory_items WHERE id = ?", (cur.lastrowid,)).fetchone()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail=f"SKU '{{sku}}' already exists.")
    return dict(row)


@app.post("/api/products/{{item_id}}/adjust")
def adjust_stock(item_id: int, adj: StockAdjust) -> Dict[str, object]:
    """REQ-002: Adjust SKU stock quantity safely without going negative."""
    with _conn() as c:
        row = c.execute("SELECT * FROM inventory_items WHERE id = ?", (item_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Product not found.")
        new_qty = int(row["quantity"]) + adj.delta
        if new_qty < 0:
            raise HTTPException(status_code=400, detail="Stock quantity cannot become negative.")
        c.execute("UPDATE inventory_items SET quantity = ? WHERE id = ?", (new_qty, item_id))
        c.commit()
        updated = c.execute("SELECT * FROM inventory_items WHERE id = ?", (item_id,)).fetchone()
    return dict(updated)


@app.delete("/api/products/{{item_id}}")
def delete_product(item_id: int) -> Dict[str, bool]:
    """REQ-003: Delete a product SKU."""
    with _conn() as c:
        cur = c.execute("DELETE FROM inventory_items WHERE id = ?", (item_id,))
        c.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Product not found.")
    return {{"deleted": True}}


@app.get("/api/export")
def export_inventory_csv() -> PlainTextResponse:
    """REQ-003: Export inventory valuation ledger as CSV."""
    with _conn() as c:
        rows = [dict(r) for r in c.execute("SELECT id, sku, name, category, quantity, unit_price, reorder_level FROM inventory_items").fetchall()]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["id", "sku", "name", "category", "quantity", "unit_price", "reorder_level"])
    writer.writeheader()
    writer.writerows(rows)
    return PlainTextResponse(buf.getvalue(), media_type="text/csv", headers={{"Content-Disposition": "attachment; filename=inventory.csv"}})
'''
        inv_html = f'''<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{safe_title}</title>
  <link rel="stylesheet" href="/static/styles.css" />
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>{safe_title}</h1>
        <p class="sub">Real-time SKU Tracking, Low-Stock Alerts &amp; Valuation (FastAPI + SQLite)</p>
      </div>
      <a href="/api/export" class="btn-export">⬇ Export CSV Ledger</a>
    </header>

    <div class="kpi-grid">
      <div class="kpi-card"><span class="klabel">Total SKUs</span><strong id="k-skus">0</strong></div>
      <div class="kpi-card"><span class="klabel">Total Units</span><strong id="k-units">0</strong></div>
      <div class="kpi-card"><span class="klabel">Total Valuation</span><strong id="k-val">$0.00</strong></div>
      <div class="kpi-card warn"><span class="klabel">Low-Stock Alerts</span><strong id="k-low">0</strong></div>
    </div>

    <form id="prod-form" class="card form-grid">
      <input id="p-sku" placeholder="SKU (e.g. SKU-101)" required />
      <input id="p-name" placeholder="Product Name" required />
      <input id="p-cat" placeholder="Category" value="Hardware" />
      <input id="p-qty" type="number" min="0" value="12" placeholder="Qty" />
      <input id="p-price" type="number" step="0.01" min="0" value="49.99" placeholder="Unit $" />
      <input id="p-reorder" type="number" min="0" value="5" placeholder="Alert <=" />
      <button type="submit">+ Add Product</button>
    </form>

    <div class="toolbar">
      <input id="p-search" placeholder="Search by SKU, name or category..." style="flex:1;" />
      <label class="toggle"><input type="checkbox" id="p-low-only" /> Low-Stock Only</label>
    </div>
    <div id="inv-msg" class="meta" style="margin-bottom:8px;"></div>
    <div id="prod-list" class="list"></div>
  </div>
  <script src="/static/app.js"></script>
</body>
</html>
'''
        inv_css = '''* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; }
.wrap { max-width: 960px; margin: 24px auto; padding: 0 16px; }
header { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; }
h1 { margin: 0; font-size: 22px; }
.sub { margin: 2px 0 0; color: #94a3b8; font-size: 13px; }
.kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin-bottom: 14px; }
.kpi-card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 12px; display: flex; flex-direction: column; gap: 4px; }
.kpi-card.warn { border-color: rgba(245,158,11,0.5); }
.klabel { font-size: 11px; text-transform: uppercase; color: #94a3b8; }
.kpi-card strong { font-size: 20px; color: #f8fafc; }
.card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 14px; margin-bottom: 12px; }
.form-grid { display: grid; grid-template-columns: 1fr 1.6fr 1fr 0.7fr 0.8fr 0.7fr auto; gap: 8px; }
.toolbar { display: flex; gap: 10px; align-items: center; margin-bottom: 10px; }
input, button { padding: 8px 10px; border-radius: 8px; border: 1px solid #334155; background: #0f172a; color: #f8fafc; font-size: 13px; }
button { background: #3b82f6; border-color: #3b82f6; font-weight: 600; cursor: pointer; }
.btn-export { padding: 8px 12px; border-radius: 8px; background: #10b981; color: #fff; text-decoration: none; font-weight: 600; font-size: 13px; }
.toggle { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; color: #cbd5e1; cursor: pointer; }
.list { display: flex; flex-direction: column; gap: 8px; }
.item { display: flex; justify-content: space-between; align-items: center; background: #1e293b; border: 1px solid #334155; padding: 11px 14px; border-radius: 10px; gap: 10px; flex-wrap: wrap; }
.item.low { border-color: #f59e0b; }
.badge-low { background: rgba(245,158,11,0.2); color: #fcd34d; padding: 2px 8px; border-radius: 999px; font-size: 11px; margin-left: 6px; }
.actions { display: flex; gap: 6px; align-items: center; }
.btn-del { background: rgba(239,68,68,0.2); border-color: #ef4444; color: #fca5a5; }
.meta { font-size: 12px; color: #94a3b8; }
@media (max-width: 760px) { .kpi-grid, .form-grid { grid-template-columns: 1fr 1fr; } }
'''
        inv_js = '''async function loadProducts() {
  const q = document.getElementById("p-search").value;
  const lowOnly = document.getElementById("p-low-only").checked;
  const res = await fetch(`/api/products?q=${encodeURIComponent(q)}&low_stock_only=${lowOnly}`);
  const data = await res.json();
  const s = data.summary || {};
  document.getElementById("k-skus").textContent = s.total_skus || 0;
  document.getElementById("k-units").textContent = s.total_units || 0;
  document.getElementById("k-val").textContent = `$${Number(s.total_value || 0).toFixed(2)}`;
  document.getElementById("k-low").textContent = s.low_stock_count || 0;

  const list = document.getElementById("prod-list");
  if (!data.products.length) {
    list.innerHTML = '<div class="card meta">No matching inventory SKUs yet. Add a product above.</div>';
    return;
  }
  list.innerHTML = data.products.map(p => {
    const low = p.quantity <= p.reorder_level;
    return `<div class="item ${low ? "low" : ""}">
      <div>
        <strong>${p.sku}</strong> — ${p.name.replace(/</g, "&lt;")}
        ${low ? '<span class="badge-low">LOW STOCK</span>' : ""}
        <div class="meta">${p.category} • Unit: $${Number(p.unit_price).toFixed(2)} • Line Value: $${(p.quantity * p.unit_price).toFixed(2)} (Alert <= ${p.reorder_level})</div>
      </div>
      <div class="actions">
        <button onclick="adjustStock(${p.id}, -1)">-1</button>
        <strong>${p.quantity}</strong>
        <button onclick="adjustStock(${p.id}, 1)">+1</button>
        <button class="btn-del" onclick="deleteProduct(${p.id})">Delete</button>
      </div>
    </div>`;
  }).join("");
}

document.getElementById("prod-form").addEventListener("submit", async e => {
  e.preventDefault();
  const res = await fetch("/api/products", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      sku: document.getElementById("p-sku").value,
      name: document.getElementById("p-name").value,
      category: document.getElementById("p-cat").value,
      quantity: Number(document.getElementById("p-qty").value),
      unit_price: Number(document.getElementById("p-price").value),
      reorder_level: Number(document.getElementById("p-reorder").value),
    }),
  });
  const d = await res.json();
  document.getElementById("inv-msg").textContent = res.ok ? `Added ${d.sku} (${d.name})` : (d.detail || "Error adding SKU");
  if (res.ok) { document.getElementById("p-sku").value = ""; document.getElementById("p-name").value = ""; }
  loadProducts();
});

async function adjustStock(id, delta) {
  const res = await fetch(`/api/products/${id}/adjust`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ delta }),
  });
  if (!res.ok) { const d = await res.json(); document.getElementById("inv-msg").textContent = d.detail; }
  loadProducts();
}
async function deleteProduct(id) { await fetch(`/api/products/${id}`, { method: "DELETE" }); loadProducts(); }
document.getElementById("p-search").addEventListener("input", loadProducts);
document.getElementById("p-low-only").addEventListener("change", loadProducts);
loadProducts();
'''
        inv_test = '''"""Automated FastAPI + Inventory + Billing tests verifying REQ-001, REQ-002, REQ-003."""
import uuid
from fastapi.testclient import TestClient
from app import app, init_db

init_db()
client = TestClient(app)


def test_req001_dashboard_and_create_sku():
    assert client.get("/").status_code == 200
    assert client.get("/static/styles.css").status_code == 200
    sku = f"SKU-{uuid.uuid4().hex[:5].upper()}"
    r = client.post("/api/products", json={"sku": sku, "name": "Thermal Scanner", "quantity": 10, "unit_price": 50.0, "reorder_level": 4})
    assert r.status_code == 200
    assert r.json()["sku"] == sku
    dup = client.post("/api/products", json={"sku": sku, "name": "Dup"})
    assert dup.status_code == 409


def test_req002_stock_adjust_valuation_and_csv():
    sku = f"ADJ-{uuid.uuid4().hex[:5].upper()}"
    p = client.post("/api/products", json={"sku": sku, "name": "Router", "quantity": 6, "unit_price": 20.0, "reorder_level": 5}).json()
    down = client.post(f"/api/products/{p['id']}/adjust", json={"delta": -2})
    assert down.status_code == 200
    assert down.json()["quantity"] == 4
    listed = client.get("/api/products?low_stock_only=true").json()
    assert listed["summary"]["low_stock_count"] >= 1
    assert listed["summary"]["total_value"] >= 80.0
    assert client.get("/api/export").status_code == 200


def test_req003_negative_stock_blocked_and_delete():
    sku = f"DEL-{uuid.uuid4().hex[:5].upper()}"
    p = client.post("/api/products", json={"sku": sku, "name": "Cable", "quantity": 1, "unit_price": 5.0}).json()
    bad = client.post(f"/api/products/{p['id']}/adjust", json={"delta": -5})
    assert bad.status_code == 400
    assert client.delete(f"/api/products/{p['id']}").status_code == 200
'''
        src = [
            GeneratedFile(path="app.py", content=inv_app, language="python", implements_reqs=["REQ-001", "REQ-002", "REQ-003"], component_id="ARCH-002", summary="FastAPI Inventory & Billing backend with SQLite & CSV export."),
            GeneratedFile(path="frontend/index.html", content=inv_html, language="html", implements_reqs=["REQ-001", "REQ-002"], component_id="ARCH-003", summary="Inventory KPI dashboard UI."),
            GeneratedFile(path="frontend/styles.css", content=inv_css, language="css", implements_reqs=["REQ-001"], component_id="ARCH-004", summary="Dark responsive dashboard stylesheet."),
            GeneratedFile(path="frontend/app.js", content=inv_js, language="javascript", implements_reqs=["REQ-002", "REQ-003"], component_id="ARCH-005", summary="Interactive SKU creation, stock adjust & valuation client."),
        ]
        tests = [GeneratedFile(path="test_app.py", content=inv_test, language="python", implements_reqs=["REQ-001", "REQ-002", "REQ-003"], component_id="ARCH-006", summary="Inventory FastAPI TestClient verification.")]
        return src, tests

    # Default / Inventory / Task full-stack FastAPI + SQLite + Frontend app
    app_py = f'''"""Full-Stack Web Application Backend (FastAPI + SQLite).
Project: {safe_title}
Implements: REQ-001, REQ-002, REQ-003
"""
from __future__ import annotations

import csv
import io
import sqlite3
from pathlib import Path
from typing import Dict

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "app_data.sqlite3"
FRONTEND_DIR = BASE_DIR / "frontend"

app = FastAPI(title="{safe_title}")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


def init_db() -> None:
    with _conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                category TEXT DEFAULT 'General',
                priority TEXT DEFAULT 'Medium',
                completed INTEGER DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )"""
        )
        c.commit()


init_db()


class ItemCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=140)
    category: str = "General"
    priority: str = "Medium"


@app.get("/", response_class=HTMLResponse)
def serve_home() -> HTMLResponse:
    """REQ-001: Serve the responsive frontend application."""
    return HTMLResponse((FRONTEND_DIR / "index.html").read_text(encoding="utf-8"))


@app.get("/api/items")
def list_items(q: str = "", status: str = "all") -> Dict[str, object]:
    """REQ-002: List, search, and filter records with summary stats."""
    with _conn() as c:
        rows = c.execute("SELECT * FROM items ORDER BY completed ASC, id DESC").fetchall()
    items = [dict(r) for r in rows]
    total = len(items)
    done = sum(1 for x in items if x["completed"])
    if q.strip():
        ql = q.strip().lower()
        items = [x for x in items if ql in x["title"].lower() or ql in x["category"].lower()]
    if status == "pending":
        items = [x for x in items if not x["completed"]]
    elif status == "done":
        items = [x for x in items if x["completed"]]
    return {{"items": items, "stats": {{"total": total, "done": done, "pending": total - done}}}}


@app.post("/api/items")
def create_item(item: ItemCreate) -> Dict[str, object]:
    """REQ-001: Create a validated item in SQLite."""
    clean = item.title.strip()
    if not clean:
        raise HTTPException(status_code=400, detail="Title cannot be empty.")
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO items (title, category, priority) VALUES (?, ?, ?)",
            (clean, item.category.strip() or "General", item.priority or "Medium"),
        )
        c.commit()
        row = c.execute("SELECT * FROM items WHERE id = ?", (cur.lastrowid,)).fetchone()
    return dict(row)


@app.post("/api/items/{{item_id}}/toggle")
def toggle_item(item_id: int) -> Dict[str, object]:
    """REQ-002: Toggle item completion status."""
    with _conn() as c:
        row = c.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Item not found.")
        nxt = 0 if row["completed"] else 1
        c.execute("UPDATE items SET completed = ? WHERE id = ?", (nxt, item_id))
        c.commit()
        updated = c.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
    return dict(updated)


@app.delete("/api/items/{{item_id}}")
def delete_item(item_id: int) -> Dict[str, bool]:
    """REQ-003: Delete a record cleanly."""
    with _conn() as c:
        cur = c.execute("DELETE FROM items WHERE id = ?", (item_id,))
        c.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Item not found.")
    return {{"deleted": True}}


@app.get("/api/export")
def export_csv() -> PlainTextResponse:
    """REQ-003: Export all records as downloadable CSV."""
    with _conn() as c:
        rows = [dict(r) for r in c.execute("SELECT id, title, category, priority, completed FROM items").fetchall()]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["id", "title", "category", "priority", "completed"])
    writer.writeheader()
    writer.writerows(rows)
    return PlainTextResponse(buf.getvalue(), media_type="text/csv", headers={{"Content-Disposition": "attachment; filename=records.csv"}})
'''
    index_html = f'''<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{safe_title}</title>
  <link rel="stylesheet" href="/static/styles.css" />
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>{safe_title}</h1>
        <p class="sub">Full-Stack FastAPI + SQLite Application</p>
      </div>
      <div class="stats">
        <span class="pill" id="stat-total">Total: 0</span>
        <span class="pill ok" id="stat-done">Done: 0</span>
      </div>
    </header>

    <form id="create-form" class="card form-row">
      <input id="f-title" type="text" placeholder="Enter item title..." required />
      <input id="f-cat" type="text" placeholder="Category" value="Core" />
      <select id="f-prio">
        <option>High</option>
        <option selected>Medium</option>
        <option>Low</option>
      </select>
      <button type="submit">+ Add</button>
    </form>

    <div class="toolbar">
      <input id="f-search" type="text" placeholder="Search items..." style="flex:1;" />
      <select id="f-filter">
        <option value="all">All</option>
        <option value="pending">Pending</option>
        <option value="done">Completed</option>
      </select>
      <a href="/api/export" class="btn-export">⬇ Export CSV</a>
    </div>

    <div id="items-list" class="list"></div>
  </div>
  <script src="/static/app.js"></script>
</body>
</html>
'''
    styles_css = '''* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; }
.wrap { max-width: 840px; margin: 28px auto; padding: 0 16px; }
header { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 18px; flex-wrap: wrap; }
h1 { margin: 0; font-size: 22px; }
.sub { margin: 2px 0 0; color: #94a3b8; font-size: 13px; }
.stats { display: flex; gap: 8px; }
.pill { background: #1e293b; border: 1px solid #334155; padding: 5px 12px; border-radius: 999px; font-size: 12.5px; }
.pill.ok { border-color: #10b981; color: #6ee7b7; }
.card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 14px; }
.form-row { display: grid; grid-template-columns: 2fr 1fr 1fr auto; gap: 8px; margin-bottom: 12px; }
.toolbar { display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; }
input, select, button { padding: 9px 12px; border-radius: 8px; border: 1px solid #334155; background: #0f172a; color: #f8fafc; font-size: 13.5px; }
button { background: #3b82f6; border-color: #3b82f6; font-weight: 600; cursor: pointer; }
button:hover { background: #2563eb; }
.btn-export { padding: 9px 12px; border-radius: 8px; background: #10b981; color: #fff; text-decoration: none; font-weight: 600; font-size: 13px; }
.list { display: flex; flex-direction: column; gap: 8px; }
.item { display: flex; justify-content: space-between; align-items: center; background: #1e293b; border: 1px solid #334155; padding: 11px 14px; border-radius: 10px; }
.item.done span.title { text-decoration: line-through; color: #64748b; }
.actions { display: flex; gap: 6px; }
.btn-del { background: rgba(239,68,68,0.2); border-color: #ef4444; color: #fca5a5; }
.meta { font-size: 11.5px; color: #94a3b8; margin-top: 2px; }
@media (max-width: 640px) { .form-row { grid-template-columns: 1fr; } }
'''
    app_js = '''async function loadItems() {
  const q = document.getElementById("f-search").value;
  const status = document.getElementById("f-filter").value;
  const res = await fetch(`/api/items?q=${encodeURIComponent(q)}&status=${encodeURIComponent(status)}`);
  const data = await res.json();
  document.getElementById("stat-total").textContent = `Total: ${data.stats.total}`;
  document.getElementById("stat-done").textContent = `Done: ${data.stats.done}`;
  const list = document.getElementById("items-list");
  if (!data.items.length) {
    list.innerHTML = '<div class="card" style="color:#94a3b8;">No items yet — add one above!</div>';
    return;
  }
  list.innerHTML = data.items.map(it => `
    <div class="item ${it.completed ? "done" : ""}">
      <div>
        <span class="title"><strong>${it.title.replace(/</g, "&lt;")}</strong></span>
        <div class="meta">${it.category} • Priority: ${it.priority}</div>
      </div>
      <div class="actions">
        <button onclick="toggleItem(${it.id})">${it.completed ? "Undo" : "Done"}</button>
        <button class="btn-del" onclick="deleteItem(${it.id})">Delete</button>
      </div>
    </div>
  `).join("");
}

document.getElementById("create-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  await fetch("/api/items", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      title: document.getElementById("f-title").value,
      category: document.getElementById("f-cat").value,
      priority: document.getElementById("f-prio").value,
    }),
  });
  document.getElementById("f-title").value = "";
  loadItems();
});

async function toggleItem(id) { await fetch(`/api/items/${id}/toggle`, { method: "POST" }); loadItems(); }
async function deleteItem(id) { await fetch(`/api/items/${id}`, { method: "DELETE" }); loadItems(); }
document.getElementById("f-search").addEventListener("input", loadItems);
document.getElementById("f-filter").addEventListener("change", loadItems);
loadItems();
'''
    test_py = '''"""Automated FastAPI + SQLite + Frontend tests verifying REQ-001, REQ-002, REQ-003."""
from fastapi.testclient import TestClient
from app import app, init_db

init_db()
client = TestClient(app)


def test_req001_frontend_served_and_create():
    r = client.get("/")
    assert r.status_code == 200
    assert "<html" in r.text.lower()
    assert client.get("/static/styles.css").status_code == 200
    created = client.post("/api/items", json={"title": "Verify Full-Stack", "category": "QA", "priority": "High"})
    assert created.status_code == 200
    assert created.json()["title"] == "Verify Full-Stack"


def test_req002_list_toggle_and_csv():
    created = client.post("/api/items", json={"title": "Toggle Me"}).json()
    toggled = client.post(f"/api/items/{created['id']}/toggle")
    assert toggled.status_code == 200
    assert toggled.json()["completed"] == 1
    listed = client.get("/api/items").json()
    assert listed["stats"]["total"] >= 1
    assert client.get("/api/export").status_code == 200


def test_req003_delete_and_validation():
    bad = client.post("/api/items", json={"title": "   "})
    assert bad.status_code == 400
    created = client.post("/api/items", json={"title": "Delete Me"}).json()
    deleted = client.delete(f"/api/items/{created['id']}")
    assert deleted.status_code == 200
'''
    src = [
        GeneratedFile(path="app.py", content=app_py, language="python", implements_reqs=["REQ-001", "REQ-002", "REQ-003"], component_id="ARCH-002", summary="FastAPI + SQLite backend serving APIs, CSV export, and UI."),
        GeneratedFile(path="frontend/index.html", content=index_html, language="html", implements_reqs=["REQ-001", "REQ-002"], component_id="ARCH-003", summary="Responsive web frontend shell."),
        GeneratedFile(path="frontend/styles.css", content=styles_css, language="css", implements_reqs=["REQ-001"], component_id="ARCH-004", summary="Dark modern CSS theme."),
        GeneratedFile(path="frontend/app.js", content=app_js, language="javascript", implements_reqs=["REQ-001", "REQ-002", "REQ-003"], component_id="ARCH-005", summary="Interactive frontend API client."),
    ]
    tests = [
        GeneratedFile(path="test_app.py", content=test_py, language="python", implements_reqs=["REQ-001", "REQ-002", "REQ-003"], component_id="ARCH-006", summary="FastAPI TestClient pytest verification."),
    ]
    return src, tests


# ---------------------------------------------------------------------------
# Agent Implementations
# ---------------------------------------------------------------------------
def run_requirements_agent(
    llm: UnifiedLLMClient,
    model: str,
    tier: str,
    title: str,
    prompt: str,
    sanitized_prompt: str,
    trust_level: str,
) -> Tuple[RequirementsArtifact, LLMCallRecord]:
    if llm.use_demo_mode:
        rec = llm.record_simulated_call("requirements", "requirements", model, tier, 420, 310, 140)
        return (
            RequirementsArtifact(
                project_title=title,
                summary=f"Structured specification derived from project request: {prompt[:160]}",
                requirements=[
                    RequirementItem(
                        id="REQ-001",
                        title="Core domain logic and input validation",
                        description="Implement core data models and strict input validation rules.",
                        priority="high",
                        acceptance_criteria=["Invalid inputs raise ValueError", "Valid inputs return structured results"],
                        type="functional",
                    ),
                    RequirementItem(
                        id="REQ-002",
                        title="Stateful operations and error handling",
                        description="Support primary lifecycle operations with deterministic edge-case handling.",
                        priority="high",
                        acceptance_criteria=["Operations preserve invariants", "Missing or invalid states raise explicit exceptions"],
                        type="functional",
                    ),
                    RequirementItem(
                        id="REQ-003",
                        title="Security, telemetry, and testability",
                        description="Expose metrics/summary methods with zero unsafe primitives and full pytest coverage.",
                        priority="medium",
                        acceptance_criteria=["No CRITICAL/HIGH static vulnerabilities", "All pytest checks pass"],
                        type="security",
                    ),
                ],
                assumptions=["Python 3.10+ standard library plus pytest for testing."],
                out_of_scope=["External database provisioning and cloud deployment."],
                ambiguity_score=0.18,
                confidence=0.88,
            ),
            rec,
        )

    envelope = wrap_untrusted_envelope(sanitized_prompt, source="user_project_prompt", trust_level=trust_level)
    system = (
        "You are a Lead Software Requirements & Business Analyst following formal IEEE SDLC standards. "
        "Decompose the prompt into 6 to 9 detailed, testable requirements covering: "
        "(a) Core Functional Workflows & Entities, (b) Database Persistence & Initial Seed Data, "
        "(c) REST API Endpoints & Status Codes, (d) Interactive SaaS UI Controls/KPIs, "
        "(e) Non-Functional Requirements (NFRs: input validation, error feedback, search/filter), and "
        "(f) OWASP Security Controls. "
        "Return ONLY valid JSON matching schema: "
        '{"project_title": str, "summary": str, "requirements": [{"id": "REQ-001", "title": str, "description": str, '
        '"priority": "high|medium|low", "acceptance_criteria": [str], "type": "functional|non_functional|security"}], '
        '"assumptions": [str], "out_of_scope": [str], "ambiguity_score": float (0..1), "confidence": float (0..1)}.'
    )
    data, rec = llm.call_json("requirements", "requirements", model, tier, system, f"Project Title: {title}\n{envelope}")
    reqs = []
    for i, item in enumerate(data.get("requirements", []), start=1):
        if not isinstance(item, dict):
            continue
        reqs.append(
            RequirementItem(
                id=str(item.get("id") or f"REQ-{i:03d}"),
                title=str(item.get("title") or f"Requirement {i}"),
                description=str(item.get("description") or ""),
                priority=str(item.get("priority") or "high"),
                acceptance_criteria=[str(x) for x in item.get("acceptance_criteria", [])],
                type=str(item.get("type") or "functional"),
            )
        )
    if not reqs:
        reqs = [RequirementItem(id="REQ-001", title=title, description=prompt[:300])]
    artifact = RequirementsArtifact(
        project_title=str(data.get("project_title") or title),
        summary=str(data.get("summary") or prompt[:200]),
        requirements=reqs,
        assumptions=[str(x) for x in data.get("assumptions", [])],
        out_of_scope=[str(x) for x in data.get("out_of_scope", [])],
        ambiguity_score=float(data.get("ambiguity_score", 0.2)),
        confidence=float(data.get("confidence", 0.85)),
    )
    return artifact, rec


def run_architect_agent(
    llm: UnifiedLLMClient,
    model: str,
    tier: str,
    requirements: RequirementsArtifact,
    existing_code: str = "",
    project_size: str = "medium",
    project_type: str = "python_app",
    tech_stack: Optional[Dict[str, Any]] = None,
) -> Tuple[ArchitectureArtifact, LLMCallRecord]:
    if llm.use_demo_mode:
        rec = llm.record_simulated_call("architect", "architecture", model, tier, 510, 340, 160)
        req_ids = [r.id for r in requirements.requirements]
        if project_type == "fullstack_web":
            comps = [
                ArchitectureComponent(id="ARCH-001", name="SQLite Database & Models", file_path="database.py", responsibility="SQLite schema initialization and safe parameterized CRUD helpers.", public_symbols=["init_db"], satisfies_reqs=req_ids[:1], dependencies=[]),
                ArchitectureComponent(id="ARCH-002", name="FastAPI Backend Server", file_path="app.py", responsibility="REST API endpoints serving frontend UI and JSON CRUD routes.", public_symbols=["app"], satisfies_reqs=req_ids, dependencies=["ARCH-001"]),
                ArchitectureComponent(id="ARCH-003", name="Web Frontend UI", file_path="frontend/index.html", responsibility="Clean responsive browser interface connected to backend REST APIs.", public_symbols=[], satisfies_reqs=req_ids, dependencies=["ARCH-002"]),
                ArchitectureComponent(id="ARCH-004", name="Frontend Styles", file_path="frontend/styles.css", responsibility="Modern responsive styling for the web application.", public_symbols=[], satisfies_reqs=req_ids[:1], dependencies=["ARCH-003"]),
                ArchitectureComponent(id="ARCH-005", name="Frontend Logic", file_path="frontend/app.js", responsibility="Fetch API client, live DOM updates, and form handling.", public_symbols=[], satisfies_reqs=req_ids, dependencies=["ARCH-003"]),
                ArchitectureComponent(id="ARCH-006", name="Automated API Tests", file_path="test_app.py", responsibility="Pytest suite verifying backend endpoints and validation.", public_symbols=["test_suite"], satisfies_reqs=req_ids, dependencies=["ARCH-002"]),
            ]
        elif project_size == "large":
            comps = [
                ArchitectureComponent(id="ARCH-001", name="Data Models & Exceptions", file_path="models.py", responsibility="Typed dataclasses, enums, and domain validation errors.", public_symbols=["Config", "ValidationError"], satisfies_reqs=req_ids[:1], dependencies=[]),
                ArchitectureComponent(id="ARCH-002", name="Storage & State Layer", file_path="storage.py", responsibility="In-memory/JSON-safe repository layer with thread-safe operations.", public_symbols=["Repository"], satisfies_reqs=req_ids[:2], dependencies=["ARCH-001"]),
                ArchitectureComponent(id="ARCH-003", name="Core Domain Service", file_path="app.py", responsibility="Business logic, security rules, and telemetry operations.", public_symbols=["main_service"], satisfies_reqs=req_ids, dependencies=["ARCH-001", "ARCH-002"]),
                ArchitectureComponent(id="ARCH-004", name="CLI & Entrypoint", file_path="main.py", responsibility="User-facing entrypoint wiring service and formatted output.", public_symbols=["main"], satisfies_reqs=req_ids, dependencies=["ARCH-003"]),
                ArchitectureComponent(id="ARCH-005", name="Verification Test Suite", file_path="test_app.py", responsibility="Executable pytest checks mapped to all REQ IDs.", public_symbols=["test_suite"], satisfies_reqs=req_ids, dependencies=["ARCH-003"]),
            ]
        elif project_size == "medium":
            comps = [
                ArchitectureComponent(id="ARCH-001", name="Core Domain Service", file_path="app.py", responsibility="Encapsulates domain logic, validation, state management, and telemetry.", public_symbols=["main_service"], satisfies_reqs=req_ids, dependencies=[]),
                ArchitectureComponent(id="ARCH-002", name="Entrypoint Runner", file_path="main.py", responsibility="Runnable demo/CLI entrypoint showcasing core features.", public_symbols=["main"], satisfies_reqs=req_ids[:2], dependencies=["ARCH-001"]),
                ArchitectureComponent(id="ARCH-003", name="Verification Test Suite", file_path="test_app.py", responsibility="Executes deterministic pytest checks tied to REQ IDs.", public_symbols=["test_suite"], satisfies_reqs=req_ids, dependencies=["ARCH-001"]),
            ]
        else:
            comps = [
                ArchitectureComponent(id="ARCH-001", name="Core Domain Service", file_path="app.py", responsibility="Encapsulates domain logic, validation, state management, and telemetry.", public_symbols=["main_service"], satisfies_reqs=req_ids, dependencies=[]),
                ArchitectureComponent(id="ARCH-002", name="Verification Test Suite", file_path="test_app.py", responsibility="Executes deterministic pytest checks tied to REQ IDs.", public_symbols=["test_suite"], satisfies_reqs=req_ids, dependencies=["ARCH-001"]),
            ]
        return (
            ArchitectureArtifact(
                architecture_style="layered_modular_python" if project_size == "large" else "modular_clean_python",
                components=comps,
                data_flow="User Input -> Validation Layer -> Core Service -> Storage/State -> Output & Tests",
                security_controls=["Strict input validation", "Zero eval/exec/shell=True", "Constant-time secret comparisons"],
                test_strategy="Unit tests covering happy paths, boundary errors, and security invariants.",
                confidence=0.89,
            ),
            rec,
        )

    size_guide = {
        "small": "Design 2 files: 1 core module (app.py) + 1 test file (test_app.py).",
        "medium": "Design 3-5 clean modular files (e.g., models.py, app.py, utils.py, main.py, test_app.py).",
        "large": "Design 6-9 well-structured production-style modules (e.g., config.py, models.py, exceptions.py, storage.py, service.py, utils.py, main.py, tests/test_app.py). Keep all modules Python stdlib only.",
    }.get(project_size, "Design 3-5 clean modular files.")

    stack_text = f"\nSelected Tech Stack: {tech_stack}" if tech_stack else ""
    if project_type == "fullstack_web":
        arch_count_rule = (
            "For small/medium projects, design 5 cohesive files: app.py (FastAPI + sqlite3 DB + API + serving UI), "
            "frontend/index.html, frontend/styles.css, frontend/app.js, test_app.py. "
            "For large projects, add database.py before app.py."
            if project_size != "large"
            else "Design 6 cohesive files in order: database.py, app.py, frontend/index.html, frontend/styles.css, frontend/app.js, test_app.py."
        )
        system = (
            "You are a Principal Full-Stack Software Architect. Design a clean, professional, 100% live-runnable full-stack web application. "
            "RUNTIME COMPATIBILITY RULE: Even if the user prompt mentions external frameworks (React/Vite/Postgres/SQLAlchemy/Flask/Node), "
            "implement it cleanly using ONLY FastAPI + built-in sqlite3 + Python 3.10+ stdlib (hmac/hashlib.pbkdf2_hmac/base64/json/csv) for the backend "
            "and plain browser-runnable HTML5 + CSS3 + Vanilla JS (or Tailwind/Bootstrap CDN links, NO npm/JSX build step!) for the frontend so every button and API runs live immediately! "
            "NEVER require sqlalchemy, passlib, pyjwt, bcrypt, flask, or psycopg2. "
            + arch_count_rule + " "
            "IMPORTANT: In `data_flow`, explicitly list the exact `/api/...` routes, HTTP methods, and JSON request/response field names so backend and frontend match 100%. "
            "Order components strictly in dependency order (backend Python first -> frontend html -> css -> js -> test_app.py). "
            "Map every REQ-* ID to at least one component. "
            "Return ONLY JSON matching: "
            '{"architecture_style": "fastapi_sqlite_html_fullstack", "components": [{"id": "ARCH-001", "name": str, "file_path": "app.py", '
            '"responsibility": str, "public_symbols": [str], "satisfies_reqs": ["REQ-001"], "dependencies": [str]}], '
            '"data_flow": str, "security_controls": [str], "test_strategy": str, "confidence": float}.'
        )
    else:
        system = (
            "You are a Principal Software Architect. Design a clean, executable Python module architecture "
            "using ONLY Python 3.10+ stdlib (plus pytest for tests) so it runs immediately without extra installs. "
            f"PROJECT SCALE: {size_guide} "
            "Order components in dependency order (foundational modules first, tests last). "
            "Map every REQ-* ID to at least one component. "
            "Return ONLY JSON matching: "
            '{"architecture_style": str, "components": [{"id": "ARCH-001", "name": str, "file_path": "models.py", '
            '"responsibility": str, "public_symbols": [str], "satisfies_reqs": ["REQ-001"], "dependencies": [str]}], '
            '"data_flow": str, "security_controls": [str], "test_strategy": str, "confidence": float}.'
        )
    user = f"Requirements JSON:\n{requirements.model_dump_json()}{stack_text}"
    if existing_code:
        user += "\n" + wrap_untrusted_envelope(existing_code[:3500], "existing_code", "untrusted")
    data, rec = llm.call_json("architect", "architecture", model, tier, system, user)
    comps = []
    for i, c in enumerate(data.get("components", []), start=1):
        if not isinstance(c, dict):
            continue
        comps.append(
            ArchitectureComponent(
                id=str(c.get("id") or f"ARCH-{i:03d}"),
                name=str(c.get("name") or f"Component {i}"),
                file_path=str(c.get("file_path") or "app.py"),
                responsibility=str(c.get("responsibility") or ""),
                public_symbols=[str(x) for x in c.get("public_symbols", [])],
                satisfies_reqs=[str(x) for x in c.get("satisfies_reqs", [])],
                dependencies=[str(x) for x in c.get("dependencies", [])],
            )
        )
    return (
        ArchitectureArtifact(
            architecture_style=str(data.get("architecture_style") or "modular_python"),
            components=comps,
            data_flow=str(data.get("data_flow") or ""),
            security_controls=[str(x) for x in data.get("security_controls", [])],
            test_strategy=str(data.get("test_strategy") or ""),
            confidence=float(data.get("confidence", 0.85)),
        ),
        rec,
    )


def run_coder_agent(
    llm: UnifiedLLMClient,
    model: str,
    tier: str,
    title: str,
    prompt: str,
    requirements: RequirementsArtifact,
    architecture: ArchitectureArtifact,
    human_feedback: str = "",
    inject_demo_bug: bool = False,
    project_type: str = "python_app",
) -> Tuple[CodeBundleArtifact, LLMCallRecord]:
    if llm.use_demo_mode:
        rec = llm.record_simulated_call("coder", "code_generation", model, tier, 760, 890, 220)
        src_files, _ = _demo_generate_code_and_tests(title, prompt, include_initial_bug=inject_demo_bug)
        return (
            CodeBundleArtifact(
                files=src_files,
                entrypoint="app.py",
                run_instructions="pytest -v",
                confidence=0.64 if inject_demo_bug else 0.88,
            ),
            rec,
        )

    if project_type == "fullstack_web":
        extra_coder_rule = (
            "1) Use ONLY Python 3.10+ stdlib (sqlite3, hashlib.pbkdf2_hmac, hmac, json, pathlib) PLUS fastapi/uvicorn/pydantic, "
            "AND include `frontend/index.html`, `frontend/styles.css`, `frontend/app.js` with `app.py` serving `GET /` (HTMLResponse) "
            "and mounting `/static` to `frontend/`. NEVER import sqlalchemy, passlib, pyjwt/jwt, or bcrypt! "
        )
    else:
        extra_coder_rule = (
            "1) Use ONLY Python 3.10+ standard library (sqlite3, hashlib, hmac, json, pathlib) so tests execute immediately without uninstalled third-party packages (NEVER import sqlalchemy, passlib, pyjwt, or bcrypt). "
        )
    system = (
        "You are a Senior Python Engineer. Produce clean, well-documented, secure, executable code. "
        "CRITICAL RULES: "
        + extra_coder_rule
        + "2) Tag functions/docstrings with requirement IDs (e.g., REQ-001) for traceability. "
        "3) Never use eval, exec, os.system, shell=True, pickle, md5/sha1, SQL f-strings, or hardcoded secrets. "
        "4) Use STRICT Pydantic v2 syntax ONLY (`@field_validator('f', mode='before')` with `@classmethod`, NEVER Pydantic v1 kwargs `pre=True` or `always=True`!), "
        "and ALWAYS pass `encoding='utf-8'` to `open(...)` or `.read_text(encoding='utf-8')`. "
        "Return ONLY valid JSON: "
        '{"files": [{"path": "app.py", "content": "...", "language": "python", '
        '"implements_reqs": ["REQ-001"], "component_id": "ARCH-001", "summary": "..."}], '
        '"entrypoint": "app.py", "run_instructions": str, "confidence": float}.'
    )
    user = (
        f"Project: {title}\n"
        f"Requirements:\n{requirements.model_dump_json(indent=2)}\n\n"
        f"Architecture:\n{architecture.model_dump_json(indent=2)}"
    )
    if human_feedback:
        user += f"\n\nHuman Guidance: {human_feedback}"
    data, rec = llm.call_json("coder", "code_generation", model, tier, system, user)
    files = _safe_files(data.get("files", []))
    return (
        CodeBundleArtifact(
            files=files,
            entrypoint=str(data.get("entrypoint") or "app.py"),
            run_instructions=str(data.get("run_instructions") or "pytest -v"),
            confidence=float(data.get("confidence", 0.82)),
        ),
        rec,
    )


def run_coder_single_module(
    llm: UnifiedLLMClient,
    model: str,
    tier: str,
    title: str,
    component: ArchitectureComponent,
    requirements: RequirementsArtifact,
    architecture: ArchitectureArtifact,
    already_built: List[GeneratedFile],
    human_feedback: str = "",
) -> Tuple[GeneratedFile, LLMCallRecord]:
    """Generate ONE module at a time in dependency order so large multi-file projects don't truncate."""
    if llm.use_demo_mode:
        rec = llm.record_simulated_call("coder", "code_generation", model, tier, 340, 290, 90)
        fp = component.file_path.lower()
        if fp.endswith(".html"):
            lang = "html"
            stub = (
                f'<!DOCTYPE html>\n<html lang="en">\n<head>\n  <meta charset="UTF-8" />\n'
                f'  <title>{title}</title>\n  <link rel="stylesheet" href="/static/styles.css" />\n</head>\n'
                f'<body>\n  <main class="container">\n    <h1>{title}</h1>\n'
                f'    <p>{component.responsibility}</p>\n    <div id="app">Loading…</div>\n'
                f'  </main>\n  <script src="/static/app.js"></script>\n</body>\n</html>\n'
            )
        elif fp.endswith(".css"):
            lang = "css"
            stub = (
                "body { font-family: system-ui, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }\n"
                ".container { max-width: 820px; margin: 40px auto; padding: 24px; background: #1e293b; border-radius: 12px; }\n"
            )
        elif fp.endswith(".js"):
            lang = "javascript"
            stub = (
                f'// {title} — {component.responsibility}\n'
                'document.addEventListener("DOMContentLoaded", () => {\n'
                f'  document.getElementById("app").textContent = "{title} frontend ready (connect to FastAPI backend).";\n'
                '});\n'
            )
        else:
            lang = "python"
            stub = (
                f'"""{component.name} — {component.responsibility}\n'
                f'Project: {title}\n'
                f'Implements: {", ".join(component.satisfies_reqs)}\n'
                '"""\nfrom __future__ import annotations\n\n'
                'def main() -> None:\n'
                f'    """Entrypoint for {component.file_path}."""\n'
                f'    print("{title} — {component.name} ready.")\n\n'
                'if __name__ == "__main__":\n'
                '    main()\n'
            )
        return (
            GeneratedFile(
                path=component.file_path,
                content=stub,
                language=lang,
                implements_reqs=list(component.satisfies_reqs),
                component_id=component.id,
                summary=component.responsibility,
            ),
            rec,
        )

    existing_context = ""
    api_contract = extract_backend_api_contract(already_built)
    extracted_dom_ids: List[str] = []
    extracted_handlers: List[str] = []
    for gf in already_built:
        if gf.path.endswith((".py", ".html", ".js")):
            syms = extract_python_symbols(gf.content) if gf.path.endswith(".py") else []
            if gf.path.endswith(".html"):
                extracted_dom_ids.extend(re.findall(r'\bid\s*=\s*["\']([^"\']+)["\']', gf.content))
                extracted_handlers.extend(re.findall(r'\bon(?:click|submit|change|input)\s*=\s*["\']\s*([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(', gf.content))
            existing_context += (
                f"\n--- Existing File: {gf.path}" + (f" (symbols: {syms})" if syms else "") + " ---\n"
                f"{gf.content[:10000]}\n"
            )

    rel_reqs = [r.model_dump() for r in requirements.requirements if r.id in component.satisfies_reqs] or [
        r.model_dump() for r in requirements.requirements
    ]
    fp_low = component.file_path.lower()
    is_web_asset = fp_low.endswith((".html", ".css", ".js"))
    is_config_asset = fp_low.endswith((".txt", ".yml", ".yaml", ".json", ".sql", ".md")) or "dockerfile" in fp_low
    lang = "html" if fp_low.endswith(".html") else ("css" if fp_low.endswith(".css") else ("javascript" if fp_low.endswith(".js") else ("text" if is_config_asset else "python")))
    if is_config_asset:
        rules = (
            f"You are a DevOps & Backend Engineer generating ONLY the configuration file '{component.file_path}'. "
            "Provide clean, accurate contents for this file."
        )
    elif is_web_asset:
        contract_hint = ""
        if api_contract["routes"]:
            contract_hint += f"\nEXACT Backend Routes: {api_contract['routes']}"
        if api_contract["schemas"]:
            contract_hint += f"\nEXACT Backend Pydantic JSON Input Fields: {api_contract['schemas']}"
        if extracted_dom_ids and fp_low.endswith(".js"):
            contract_hint += f"\nEXACT HTML DOM IDs you MUST match: {sorted(set(extracted_dom_ids))}"
        if extracted_handlers and fp_low.endswith(".js"):
            contract_hint += f"\nEXACT inline HTML handler functions you MUST define globally: {sorted(set(extracted_handlers))}"
        rules = (
            "You are a Principal Full-Stack Frontend Engineer building an impressive, production-grade SaaS UI (never a bare toy demo). "
            "CRITICAL DESIGN & INTEGRATION RULES: "
            "1) NEVER hardcode `http://localhost:8000` or `http://127.0.0.1:8000` — ALWAYS use relative API URLs starting with `/api/...`! "
            "2) NEVER use JSX syntax or bare ES imports (`import React from 'react'`). Write pure browser-native HTML5/CSS3/Vanilla JS. "
            "3) Design rich real-world SaaS UI: top header with status badge & CSV export, 3-4 live KPI summary cards, interactive multi-field create/action form, search + status/category filters, responsive table/cards with edit/status-transition/delete actions, and clean toast notifications for API errors & success! "
            "4) For HTML, include `<link rel=\"stylesheet\" href=\"/static/styles.css\" />` and `<script src=\"/static/app.js\"></script>` with explicit `id=...` attributes on all inputs/containers. "
            "5) For JS, match EXACT route paths, HTTP methods, Pydantic request JSON keys, backend response JSON keys, AND HTML DOM IDs from the built backend below. Wrap EVERY `fetch()` in `try/catch`, inspect `if (!res.ok)`, and safely escape user strings! "
            "6) NEVER leave an empty `<select>` in HTML — either include `<option>` tags OR fetch options from a real `GET /api/...` endpoint on load! Every `<input id='search'>`, filter dropdown, and button MUST be wired to real JS listeners & backend endpoints."
            + contract_hint
        )
    else:
        is_fullstack_entry = ("fullstack" in (architecture.architecture_style or "").lower()) and fp_low in {"app.py", "main.py", "server.py", "backend/app.py"}
        fullstack_rules = (
            " 5) Since this is the FastAPI web server entrypoint, make it genuinely production-grade: "
            "use `BASE_DIR = Path(__file__).resolve().parent`, `FRONTEND_DIR = BASE_DIR / 'frontend'`, "
            "define `init_db()` creating normalized SQLite tables AND inserting 3-5 realistic idempotent sample seed records when tables are empty (`if count == 0`), AND call `init_db()` directly at module import level (NOT only inside startup event so TestClient also works cleanly!). "
            "Enable CORSMiddleware(allow_origins=['*'], allow_methods=['*'], allow_headers=['*']), "
            "mount `if FRONTEND_DIR.exists(): app.mount('/static', StaticFiles(directory=str(FRONTEND_DIR)), name='static')`, "
            "serve `frontend/index.html` at `@app.get('/', response_class=HTMLResponse)`, "
            "validate all inputs with Pydantic + HTTP 400/404/409 errors, and implement full CRUD + computed KPI stats + search/filter + status workflow + `/api/export` CSV endpoints."
            if is_fullstack_entry
            else ""
        )
        rules = (
            "You are a Senior Python Engineer building ONE module of a larger multi-file software project. "
            "CRITICAL SANDBOX & QUALITY RULES: "
            "1) Use ONLY Python 3.10+ stdlib (sqlite3, hashlib.pbkdf2_hmac, hmac, base64, json, csv, pathlib, datetime) PLUS fastapi/uvicorn/pydantic (for web apps) and imports from already-built modules. NEVER import passlib, pyjwt/jwt, sqlalchemy, or bcrypt! "
            "2) Match exact class names, function names, and signatures from already-built modules. "
            "3) Include clear docstrings referencing REQ-* IDs. "
            "4) Never use eval, exec, os.system, shell=True, pickle, md5/sha1, SQL f-strings, or hardcoded secrets. "
            "Use STRICT Pydantic v2 syntax ONLY (`@field_validator('field', mode='before')` — NEVER `pre=True` or `always=True`!), and ALWAYS pass `encoding='utf-8'` to `open()` or `.read_text(encoding='utf-8')`."
            + fullstack_rules
        )
    system = (
        rules + " Return ONLY valid JSON: "
        f'{{"path": str, "content": str, "language": "{lang}", "implements_reqs": ["REQ-001"], "summary": str}}.'
    )
    user = (
        f"Project: {title}\n"
        f"Target Module Component:\n{component.model_dump_json(indent=2)}\n\n"
        f"Relevant Requirements:\n{rel_reqs}\n\n"
        f"Full Architecture Plan (file paths):\n{[c.file_path for c in architecture.components]}\n"
        f"{existing_context}"
    )
    if human_feedback:
        user += f"\n\nHuman Guidance: {human_feedback}"
    data, rec = llm.call_json("coder", f"code_module:{component.file_path}", model, tier, system, user)
    return (
        GeneratedFile(
            path=str(data.get("path") or component.file_path).replace("\\", "/").lstrip("/"),
            content=str(data.get("content", "")),
            language=str(data.get("language") or "python"),
            implements_reqs=[str(x) for x in data.get("implements_reqs", component.satisfies_reqs)],
            component_id=component.id,
            summary=str(data.get("summary") or component.responsibility),
        ),
        rec,
    )


def run_coder_frontend_bundle(
    llm: UnifiedLLMClient,
    model: str,
    tier: str,
    title: str,
    requirements: RequirementsArtifact,
    architecture: ArchitectureArtifact,
    backend_files: List[GeneratedFile],
    live_api_summary: str = "",
    human_feedback: str = "",
) -> Tuple[List[GeneratedFile], LLMCallRecord]:
    """Generate synchronized frontend/index.html, styles.css, and app.js TOGETHER against exact backend APIs."""
    api_contract = extract_backend_api_contract(backend_files)
    backend_code = "\n\n".join(
        f"### BACKEND FILE: {f.path}\n{f.content[:12000]}"
        for f in backend_files
        if f.path.endswith(".py") and not f.path.startswith("test_")
    )
    system = (
        "You are a Principal Full-Stack Frontend Engineer. Build a polished, 100% live-working SaaS web UI by generating "
        "`frontend/index.html`, `frontend/styles.css`, and `frontend/app.js` TOGETHER in ONE synchronized response so every "
        "DOM element, form field, <select> dropdown, search bar, button, KPI card, and fetch() call works seamlessly against the FastAPI backend below.\n\n"
        "STRICT SYNCHRONIZATION & QUALITY RULES:\n"
        "1) Link `<link rel=\"stylesheet\" href=\"/static/styles.css\" />` and `<script src=\"/static/app.js\"></script>` cleanly in `frontend/index.html`. NEVER use React/JSX or bare ES `import ... from`.\n"
        "2) NEVER hardcode `http://localhost:8000` or `127.0.0.1:8000` — ALWAYS use relative URLs like `/api/...`.\n"
        "3) Match EXACT backend route paths, HTTP methods, Pydantic request JSON field names, AND the LIVE OBSERVED JSON response shape! "
        "In `app.js`, parse GET list responses defensively (`const rows = Array.isArray(data) ? data : (data.records || data.items || data.appointments || data.data || Object.values(data).find(Array.isArray) || [])`).\n"
        "4) ZERO dead controls: EVERY `<select>` must have valid `<option>` values OR be populated from a real `GET /api/...` endpoint on load; EVERY form, button, search box, and status filter MUST work end-to-end, refresh data after mutations, and show clear error/success toasts (`if (!res.ok)` checked).\n"
        "5) Design clean, modern SaaS styling in `frontend/styles.css` (dark sleek or crisp light cards, grid KPI row, styled form, filter bar, data table/cards with status pills and action buttons).\n"
        "Return ONLY valid JSON: "
        '{"files": ['
        '{"path": "frontend/index.html", "content": "...", "language": "html", "implements_reqs": ["REQ-001"], "summary": "..."},'
        '{"path": "frontend/styles.css", "content": "...", "language": "css", "implements_reqs": ["REQ-001"], "summary": "..."},'
        '{"path": "frontend/app.js", "content": "...", "language": "javascript", "implements_reqs": ["REQ-001"], "summary": "..."}'
        "]}"
    )
    user = (
        f"Project: {title}\n"
        f"Requirements:\n{requirements.model_dump_json()}\n\n"
        f"EXACT Backend Routes: {api_contract['routes']}\n"
        f"EXACT Pydantic Request Schemas: {api_contract['schemas']}\n"
        + (f"\nLIVE OBSERVED FastAPI GET Responses:\n{live_api_summary}\n" if live_api_summary else "")
        + f"\nBackend Source Code:\n{backend_code[:18000]}"
    )
    if human_feedback:
        user += f"\n\nHuman Guidance: {human_feedback}"
    data, rec = llm.call_json("coder", "code_module:frontend_bundle", model, tier, system, user)
    fe_files = [f for f in _safe_files(data.get("files", [])) if f.path.lower().endswith((".html", ".css", ".js"))]
    return fe_files, rec


def ensure_production_deliverables(
    files: List[GeneratedFile],
    title: str,
    tech_stack: Optional[Dict[str, Any]] = None,
    project_type: str = "python_app",
) -> List[GeneratedFile]:
    """Ensure every generated bundle includes accurate requirements.txt, .gitignore, and optional Docker/CI."""
    by_path = {f.path: f for f in files}
    added: List[GeneratedFile] = []
    py_blob = "\n".join(f.content for f in files if f.path.endswith(".py")).lower()
    is_fastapi = "fastapi" in py_blob or project_type == "fullstack_web"

    if "requirements.txt" not in by_path:
        deps = ["pytest>=8.3.0"]
        if is_fastapi:
            deps = [
                "fastapi>=0.115.0",
                "uvicorn[standard]>=0.30.0",
                "pydantic>=2.9.0",
                "httpx>=0.27.0",
                "pytest>=8.3.0",
            ]
        elif "pydantic" in py_blob:
            deps.append("pydantic>=2.9.0")
        added.append(GeneratedFile(path="requirements.txt", content="\n".join(deps) + "\n", language="text", summary="Pinned runtime and test dependencies."))

    if ".gitignore" not in by_path:
        added.append(
            GeneratedFile(
                path=".gitignore",
                content="__pycache__/\n*.py[cod]\n.pytest_cache/\n*.sqlite3\n.env\n.venv/\nvenv/\n",
                language="text",
                summary="Standard Python & environment ignore rules.",
            )
        )

    tools_blob = " ".join(str(x).lower() for x in (tech_stack or {}).get("tools", []))
    cli_entry = "main.py" if "main.py" in by_path else "app.py"
    cmd_line = 'CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]' if is_fastapi else f'CMD ["python", "{cli_entry}"]'

    if "docker" in tools_blob:
        if "Dockerfile" not in by_path:
            dockerfile = (
                "FROM python:3.11-slim\n"
                "WORKDIR /app\n"
                "COPY requirements.txt .\n"
                "RUN pip install --no-cache-dir -r requirements.txt\n"
                "COPY . .\n"
                + ("EXPOSE 8000\n" if is_fastapi else "")
                + f"{cmd_line}\n"
            )
            added.append(GeneratedFile(path="Dockerfile", content=dockerfile, language="text", summary="Container image definition."))
        if "docker-compose.yml" not in by_path:
            compose = (
                "services:\n"
                "  app:\n"
                "    build: .\n"
                + ("    ports:\n      - \"8000:8000\"\n" if is_fastapi else "")
                + "    restart: unless-stopped\n"
            )
            added.append(GeneratedFile(path="docker-compose.yml", content=compose, language="yaml", summary="Docker Compose local orchestration."))

    if ("github" in tools_blob or "ci" in tools_blob) and ".github/workflows/ci.yml" not in by_path:
        ci_yml = (
            f"name: {title[:32]} CI\n\n"
            "on:\n  push:\n    branches: [ main ]\n  pull_request:\n    branches: [ main ]\n\n"
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - uses: actions/setup-python@v5\n        with:\n          python-version: '3.11'\n"
            "      - run: pip install -r requirements.txt\n"
            "      - run: pytest -v\n"
        )
        added.append(GeneratedFile(path=".github/workflows/ci.yml", content=ci_yml, language="yaml", summary="GitHub Actions automated pytest workflow."))

    return added


def run_documentation_agent(
    llm: UnifiedLLMClient,
    model: str,
    tier: str,
    title: str,
    prompt: str,
    requirements: RequirementsArtifact,
    architecture: ArchitectureArtifact,
    files: List[GeneratedFile],
    audit: StaticAuditArtifact,
    test_result: TestExecutionResult,
) -> Tuple[DocumentationArtifact, LLMCallRecord]:
    """Automatically generate README.md and complete docs/DOCUMENTATION.md (with Mermaid diagram)."""
    mermaid_lines = ["flowchart LR"]
    for c in architecture.components:
        safe_id = re.sub(r"[^a-zA-Z0-9_]", "_", c.id)
        safe_label = f"{c.name} ({c.file_path})".replace('"', "'")
        mermaid_lines.append(f'  {safe_id}["{safe_label}"]')
    for c in architecture.components:
        safe_to = re.sub(r"[^a-zA-Z0-9_]", "_", c.id)
        for dep in c.dependencies:
            safe_from = re.sub(r"[^a-zA-Z0-9_]", "_", dep)
            mermaid_lines.append(f"  {safe_from} --> {safe_to}")
    mermaid_diagram = "\n".join(mermaid_lines)

    module_rows = []
    for gf in files:
        if not gf.path.endswith(".py"):
            continue
        syms = extract_python_symbols(gf.content)
        sym_str = ", ".join(f"`{s}`" for s in syms[:10]) if syms else "—"
        module_rows.append(f"| `{gf.path}` | {gf.summary or 'Module'} | {sym_str} |")
    module_table = "\n".join(module_rows) or "| — | — | — |"

    req_rows = "\n".join(
        f"| `{r.id}` | **{r.title}** | {r.priority} | {r.type} | {r.description} |"
        for r in requirements.requirements
    )
    file_tree = "\n".join(f"├── {f.path}" for f in sorted(files, key=lambda x: x.path))
    test_summary = f"{test_result.passed}/{test_result.total} passed (failed: {test_result.failed}, errors: {test_result.errors}, time: {test_result.duration_sec}s)"

    if llm.use_demo_mode or _use_zero_token_docs():
        rec = llm.record_simulated_call("documentation", "documentation", "local-ast-docgen", "fast", 0, 0, 15)
        has_fastapi = any("fastapi" in (f.content or "").lower() for f in files if f.path.endswith(".py"))
        has_docker = any(f.path == "Dockerfile" for f in files)
        run_cmds = (
            "# 1. Install dependencies\npip install -r requirements.txt\n\n"
            "# 2. Run automated tests\npytest -v\n\n"
            + (
                "# 3. Start Full-Stack Web App (UI + API)\npython -m uvicorn app:app --reload --port 8000\n"
                if has_fastapi
                else "# 3. Run Python entrypoint\npython app.py\n"
            )
            + ("\n# 4. Run via Docker\ndocker compose up --build\n" if has_docker else "")
        )
        readme_md = (
            f"# {title}\n\n"
            f"{requirements.summary}\n\n"
            f"## Project Structure\n```\n{file_tree}\n├── README.md\n├── docs/DOCUMENTATION.md\n```\n\n"
            f"## Quick Start\n```bash\n{run_cmds}```\n\n"
            "## Verification Summary\n"
            f"- **Automated Tests:** {test_summary}\n"
            f"- **Security Score:** {audit.security_score:.2f} / 1.00 ({len(audit.findings)} findings)\n\n"
            "See full technical documentation in [`docs/DOCUMENTATION.md`](docs/DOCUMENTATION.md).\n"
        )
        tech_md = (
            f"# {title} — Technical Documentation\n\n"
            f"## 1. Overview\n{prompt}\n\n"
            f"## 2. Requirements Specification\n"
            "| ID | Title | Priority | Type | Description |\n|---|---|---|---|---|\n"
            f"{req_rows}\n\n"
            f"## 3. System Architecture\n"
            f"- **Style:** `{architecture.architecture_style}`\n"
            f"- **Data Flow:** {architecture.data_flow}\n\n"
            f"```mermaid\n{mermaid_diagram}\n```\n\n"
            f"## 4. Module & API Reference\n"
            "| File | Purpose | Public Classes / Functions |\n|---|---|---|\n"
            f"{module_table}\n\n"
            f"## 5. Security & Quality Controls\n"
            + "\n".join(f"- {sc}" for sc in architecture.security_controls)
            + f"\n\n- **Static Audit Passed:** `{audit.passed}`\n"
            f"- **Security Score:** `{audit.security_score:.2f} / 1.00`\n\n"
            f"## 6. Testing Report\n- **pytest Result:** {test_summary}\n"
            f"- **Strategy:** {architecture.test_strategy}\n"
        )
        return (
            DocumentationArtifact(
                readme_md=readme_md,
                technical_doc_md=tech_md,
                mermaid_architecture=mermaid_diagram,
                summary=f"Generated README.md and docs/DOCUMENTATION.md covering {len(files)} file(s) and {len(requirements.requirements)} requirement(s).",
                confidence=0.93,
            ),
            rec,
        )

    system = (
        "You are a Senior Technical Writer in a multi-agent software engineering team. "
        "Generate clear, practical, accurate documentation strictly matching the actual code files provided. "
        "Return ONLY valid JSON: "
        '{"readme_md": str, "technical_doc_md": str, "summary": str}. '
        "Include setup, usage examples, folder structure, architecture explanation, module API reference, "
        "security controls, and test instructions. Embed the provided Mermaid diagram inside technical_doc_md."
    )
    user = (
        f"Project: {title}\nOriginal Request: {prompt[:2000]}\n\n"
        f"File Tree:\n{file_tree}\n\n"
        f"Requirements:\n{req_rows}\n\n"
        f"Modules & Public Symbols:\n{module_table}\n\n"
        f"Mermaid Diagram:\n```mermaid\n{mermaid_diagram}\n```\n\n"
        f"Test Result: {test_summary}\n"
        f"Security Score: {audit.security_score:.2f} | Findings: {len(audit.findings)}"
    )
    data, rec = llm.call_json("documentation", "documentation", model, tier, system, user)
    return (
        DocumentationArtifact(
            readme_md=str(data.get("readme_md") or f"# {title}\n\nRun `pytest -v` to test."),
            technical_doc_md=str(data.get("technical_doc_md") or f"# {title} Docs\n\n{module_table}"),
            mermaid_architecture=mermaid_diagram,
            summary=str(data.get("summary") or "Generated README.md and docs/DOCUMENTATION.md."),
            confidence=0.92,
        ),
        rec,
    )


def run_tester_agent(
    llm: UnifiedLLMClient,
    model: str,
    tier: str,
    title: str,
    prompt: str,
    requirements: RequirementsArtifact,
    code_files: List[GeneratedFile],
    live_api_summary: str = "",
) -> Tuple[List[GeneratedFile], LLMCallRecord]:
    if llm.use_demo_mode:
        rec = llm.record_simulated_call("tester", "test_generation", model, tier, 620, 480, 150)
        _, test_files = _demo_generate_code_and_tests(title, prompt, include_initial_bug=False)
        return test_files, rec

    system = (
        "You are a QA Test Automation Engineer. Write thorough, 100% runnable pytest tests matching the EXACT "
        "module filenames, imports, class names, routes, and schemas shown in the Symbol Map, Backend Contract, and Source Files below. "
        "IMPORTANT: Modules are in the workspace root (e.g., `from app import ...`, `from database import ...`), NEVER invent a `src.` or `backend.` prefix unless that folder exists in the file path. "
        "NEVER import uninstalled libraries (use only pytest, stdlib, fastapi.testclient.TestClient). "
        "For FastAPI web apps, ALWAYS include a test verifying `client.get('/')` returns HTTP 200 HTML, static CSS/JS assets (if present in Workspace Files) return HTTP 200, AND test CRUD/API endpoints end-to-end with valid & invalid inputs! "
        "Tag each test function docstring with the REQ-* ID it verifies. Return ONLY valid JSON: "
        '{"files": [{"path": "test_app.py", "content": "...", "language": "python", '
        '"implements_reqs": ["REQ-001"], "summary": "..."}]}.'
    )
    sym_map = "\n".join(
        f"- {f.path}: exports {extract_python_symbols(f.content)}"
        for f in code_files
        if f.path.endswith(".py") and not f.path.startswith("test_")
    )
    api_contract = extract_backend_api_contract(code_files)
    all_paths = [f.path for f in code_files]
    code_summary = "\n\n".join(f"### FILE: {f.path}\n{f.content}" for f in code_files if f.path.endswith(".py"))
    user = (
        f"Workspace Files: {all_paths}\n"
        f"Exact Module & Symbol Import Map:\n{sym_map}\n"
        f"Backend API Routes & Schemas: {api_contract}\n"
        + (f"Live Observed FastAPI GET Responses:\n{live_api_summary}\n\n" if live_api_summary else "\n")
        + f"Requirements:\n{requirements.model_dump_json()}\n\n"
        + f"Source Files:\n{code_summary[:20000]}"
    )
    data, rec = llm.call_json("tester", "test_generation", model, tier, system, user)
    return _safe_files(data.get("files", [])), rec


def run_debugger_agent(
    llm: UnifiedLLMClient,
    model: str,
    tier: str,
    iteration: int,
    title: str,
    prompt: str,
    current_files: List[GeneratedFile],
    audit: StaticAuditArtifact,
    test_result: TestExecutionResult,
    orphan_reqs: List[str],
    human_feedback: str = "",
    project_type: str = "python_app",
    contract_issues: Optional[List[str]] = None,
    live_api_summary: str = "",
) -> Tuple[PatchArtifact, LLMCallRecord]:
    if llm.use_demo_mode:
        rec = llm.record_simulated_call("debugger", "debugging", model, tier, 890, 720, 210)
        sanitized = auto_sanitize_generated_files(current_files)
        changed = [sf for cf, sf in zip(current_files, sanitized) if sf.content != cf.content]
        if changed and not audit.syntax_errors:
            return (
                PatchArtifact(
                    iteration=iteration,
                    root_cause_hypothesis="Applied deterministic runtime sanitizer to preserve existing custom UI & routes.",
                    targeted_files=[f.path for f in changed],
                    files=changed,
                    changes_summary="Surgically repaired runtime traps without overwriting existing files.",
                    confidence=0.90,
                ),
                rec,
            )
        if project_type == "fullstack_web":
            fixed_src, fixed_tests = _demo_generate_fullstack_app(title, prompt)
            return (
                PatchArtifact(
                    iteration=iteration,
                    root_cause_hypothesis="Verified FastAPI routes, SQLite schema initialization, and frontend static serving.",
                    targeted_files=["app.py", "test_app.py"],
                    files=fixed_src + fixed_tests,
                    changes_summary="Restored clean FastAPI + SQLite + Frontend endpoints and passing pytest suite.",
                    confidence=0.94,
                ),
                rec,
            )
        fixed_src, fixed_tests = _demo_generate_code_and_tests(title, prompt, include_initial_bug=False)
        return (
            PatchArtifact(
                iteration=iteration,
                root_cause_hypothesis="Resolved static security defect / failing assertion identified by deterministic verification gate.",
                targeted_files=["app.py"],
                files=[fixed_src[0], fixed_tests[0]],
                changes_summary="Replaced unsafe/buggy implementation with verified secure stdlib implementation and kept all REQ tags intact.",
                confidence=0.91,
            ),
            rec,
        )

    system = (
        "You are a Principal Full-Stack Scientific Debugging & Program Repair Agent. "
        "0) SURGICAL PRESERVATION RULE: Preserve the user's existing app layout, features, domain entities, DB schema, and working UI — patch ONLY broken logic, failing assertions, or mismatched HTML/JS/API contracts without throwing away working design! "
        "1) Diagnose exact root causes from pytest errors/failures, static security findings, live observed API shapes, AND frontend-backend contract mismatches. "
        "2) Fix ALL affected files — backend `.py` modules, `test_app.py`, AND `frontend/index.html` / `frontend/app.js` / `frontend/styles.css` — so EVERY pytest test passes AND EVERY frontend button/fetch/select/search works cleanly! "
        "3) Replace missing packages (sqlalchemy/passlib/jwt/bcrypt/flask) with Python stdlib (sqlite3, hashlib.pbkdf2_hmac, hmac, json) + fastapi/pydantic. Use STRICT Pydantic v2 syntax (`@field_validator(..., mode='before')`, NEVER `pre=True`/`always=True`), pass `encoding='utf-8'` on `open()`/`read_text()`, and call `init_db()` at module import level in FastAPI apps! "
        "4) For web apps, ensure FastAPI serves `frontend/index.html` at `GET /` (HTMLResponse) and mounts `/static`, ensure frontend JS uses ONLY relative `/api/...` paths (never localhost:8000), match exact JSON array vs object response keys, populate any `<select>` elements, and wire every search/filter/button! "
        "5) If pytest collected 0 tests, generate complete valid `test_app.py` with `TestClient(app)` tests covering every endpoint and UI asset. "
        "6) Return COMPLETE file contents ONLY for the files you modified, with accurate `language` (`python`, `html`, `javascript`, `css`). "
        "Return ONLY valid JSON: "
        '{"root_cause_hypothesis": str, "targeted_files": [str], '
        '"files": [{"path": "...", "content": "...", "language": "python|html|javascript|css", "implements_reqs": ["REQ-001"], "summary": "..."}], '
        '"changes_summary": str, "confidence": float}.'
    )
    sym_map = "\n".join(
        f"- {f.path}: exports {extract_python_symbols(f.content)}"
        for f in current_files
        if f.path.endswith(".py")
    )
    workspace_paths = [f.path for f in current_files]
    file_dump = "\n\n".join(
        f"### FILE: {f.path}\n{f.content[:6000] if f.path.endswith(('.html', '.css', '.js')) else f.content}"
        for f in current_files
        if f.path.endswith((".py", ".html", ".js", ".css"))
    )
    findings_dump = "\n".join(f"- [{f.severity}] {f.file_path}:{f.line} ({f.cwe}): {f.message}" for f in audit.findings[:12])
    contracts_dump = "\n".join(f"- {c}" for c in (contract_issues or []))
    api_contract = extract_backend_api_contract(current_files)
    user = (
        f"Repair Iteration: {iteration}\n"
        f"Project Type: {project_type}\n"
        f"Workspace Files: {workspace_paths}\n"
        f"Module Symbol Map:\n{sym_map}\n"
        f"Extracted Backend API Contract: {api_contract}\n"
        + (f"Live Observed FastAPI GET Responses:\n{live_api_summary}\n\n" if live_api_summary else "\n")
        + f"Frontend/Backend Contract & Dependency Issues:\n{contracts_dump or 'None'}\n\n"
        f"Syntax Errors: {audit.syntax_errors}\n"
        f"Static/Security Findings:\n{findings_dump or 'None'}\n\n"
        f"Orphan Requirements to cover: {orphan_reqs}\n\n"
        f"pytest Exit Code: {test_result.exit_code} | Passed: {test_result.passed} | Failed: {test_result.failed} | Errors: {test_result.errors} | Total: {test_result.total}\n"
        f"pytest Output:\n{test_result.stdout}\n{test_result.stderr}\n\n"
        f"Current Files:\n{file_dump[:26000]}"
    )
    if human_feedback:
        user += f"\n\nHuman Guidance: {human_feedback}"
    data, rec = llm.call_json("debugger", "debugging", model, tier, system, user)
    return (
        PatchArtifact(
            iteration=iteration,
            root_cause_hypothesis=str(data.get("root_cause_hypothesis") or "Root cause inferred from verification logs."),
            targeted_files=[str(x) for x in data.get("targeted_files", [])],
            files=_safe_files(data.get("files", [])),
            changes_summary=str(data.get("changes_summary") or "Applied targeted repair patch."),
            confidence=float(data.get("confidence", 0.85)),
        ),
        rec,
    )


def run_release_critic_agent(
    llm: UnifiedLLMClient,
    model: str,
    tier: str,
    audit: StaticAuditArtifact,
    test_result: TestExecutionResult,
    gcs_score: float,
    mast_summary: Dict[str, Any],
) -> Tuple[ReleaseReviewArtifact, LLMCallRecord]:
    tests_ok = test_result.executed and test_result.total > 0 and test_result.failed == 0 and test_result.errors == 0
    approved = audit.passed and tests_ok

    if llm.use_demo_mode:
        rec = llm.record_simulated_call("release_critic", "release_review", model, tier, 380, 210, 120)
        grade = "A" if (approved and gcs_score >= 0.85) else ("B" if approved else "C")
        return (
            ReleaseReviewArtifact(
                approved=approved,
                quality_grade=grade,
                summary=(
                    f"Release {'APPROVED' if approved else 'CONDITIONAL'}: "
                    f"{test_result.passed}/{test_result.total} pytest checks passed, "
                    f"security score {audit.security_score:.2f}, GCS {gcs_score:.2f}, "
                    f"MAST failures prevented: {mast_summary.get('prevented_failures', 0)}."
                ),
                remaining_risks=[f.message for f in audit.findings if f.severity in {"CRITICAL", "HIGH", "MEDIUM"}][:5],
                deployment_notes="Run `pytest -v` in the extracted ZIP workspace to reproduce verification.",
                confidence=0.92 if approved else 0.70,
            ),
            rec,
        )

    system = (
        "You are an Independent Release Critic Agent. Review the verification metrics objectively. "
        "Do NOT approve if tests failed or CRITICAL/HIGH security issues remain. "
        "Return ONLY JSON: "
        '{"approved": bool, "quality_grade": "A|B|C|D", "summary": str, '
        '"remaining_risks": [str], "deployment_notes": str, "confidence": float}.'
    )
    user = (
        f"Static Audit Passed: {audit.passed} | Security Score: {audit.security_score} | Findings: {len(audit.findings)}\n"
        f"Tests: {test_result.passed}/{test_result.total} passed (failed={test_result.failed}, errors={test_result.errors})\n"
        f"Graph Consistency Score (GCS): {gcs_score}\n"
        f"MAST-Guard Summary: {mast_summary}"
    )
    data, rec = llm.call_json("release_critic", "release_review", model, tier, system, user)
    # Enforce hard safety invariant: LLM cannot override failed deterministic checks!
    final_approved = bool(data.get("approved", False)) and approved
    return (
        ReleaseReviewArtifact(
            approved=final_approved,
            quality_grade=str(data.get("quality_grade") or ("A" if final_approved else "C")),
            summary=str(data.get("summary") or "Verification complete."),
            remaining_risks=[str(x) for x in data.get("remaining_risks", [])],
            deployment_notes=str(data.get("deployment_notes") or ""),
            confidence=float(data.get("confidence", 0.85)),
        ),
        rec,
    )


def _use_zero_token_docs() -> bool:
    """In low-cost mode, generate accurate docs deterministically from AST + requirements (0 API tokens)."""
    from backend.config import settings
    return bool(settings.low_cost_mode)


def run_targeted_edit_agent(
    llm: UnifiedLLMClient,
    model: str,
    title: str,
    instruction: str,
    workspace_files: List[GeneratedFile],
    target_paths: Optional[List[str]] = None,
    pytest_output: str = "",
    preview_logs: str = "",
    contract_issues: Optional[List[str]] = None,
    live_api_summary: str = "",
) -> Tuple[List[GeneratedFile], str, LLMCallRecord]:
    """Surgical multi-file editor aware of backend API contracts, live GET responses, pytest errors, and preview server logs."""
    editable = [
        f for f in workspace_files
        if f.path.endswith((".py", ".html", ".css", ".js")) and "docs/" not in f.path
    ]
    if not editable:
        raise ValueError("No editable source files found in this project.")

    if target_paths:
        chosen = [f for f in editable if f.path in set(target_paths)]
    else:
        # Include all core web/backend/test files up to size budget so fixes never miss frontend-backend wiring
        priority = sorted(
            editable,
            key=lambda f: (0 if f.path in {"app.py", "database.py", "frontend/index.html", "frontend/styles.css", "frontend/app.js", "test_app.py"} else 1, f.path),
        )
        chosen = priority[:6]

    if llm.use_demo_mode:
        rec = llm.record_simulated_call("coder", "targeted_edit", model, "fast", 210, 140, 80)
        inst_l = instruction.lower()
        by_path = {f.path: f for f in workspace_files}
        updated_list: List[GeneratedFile] = []
        actions: List[str] = []

        # 1. Always preserve user's existing app — apply non-destructive runtime sanitization first
        sanitized = auto_sanitize_generated_files(workspace_files)
        for orig_f, san_f in zip(workspace_files, sanitized):
            if san_f.content != orig_f.content:
                updated_list.append(san_f)
                by_path[san_f.path] = san_f
                actions.append(f"repaired runtime trap in {san_f.path}")

        # 2. Surgical CSS theme/color updates without resetting structure
        css_f = by_path.get("frontend/styles.css")
        if css_f and any(k in inst_l for k in ["green", "emerald", "purple", "red", "orange", "amber", "light", "white", "theme", "color", "colour"]):
            css = css_f.content
            if any(k in inst_l for k in ["green", "emerald"]):
                css = css.replace("#3b82f6", "#10b981").replace("#2563eb", "#059669").replace("#007bff", "#10b981")
                actions.append("switched accent colors to emerald green")
            elif "purple" in inst_l:
                css = css.replace("#3b82f6", "#8b5cf6").replace("#2563eb", "#7c3aed").replace("#007bff", "#8b5cf6")
                actions.append("switched accent colors to purple")
            elif any(k in inst_l for k in ["red", "rose"]):
                css = css.replace("#3b82f6", "#ef4444").replace("#2563eb", "#dc2626").replace("#007bff", "#ef4444")
                actions.append("switched accent colors to red")
            elif any(k in inst_l for k in ["light", "white"]):
                css = css.replace("#090e1a", "#f8fafc").replace("#0f172a", "#f8fafc").replace("#121b2e", "#ffffff").replace("#1e293b", "#ffffff").replace("#e2e8f0", "#0f172a")
                actions.append("applied light theme palette")
            updated_list = [u for u in updated_list if u.path != css_f.path] + [
                GeneratedFile(path=css_f.path, content=css, language="css", summary="Updated UI stylesheet")
            ]

        summary_msg = (
            "Applied cleanly without erasing existing code: " + ", ".join(actions)
            if actions
            else "Kept existing app intact (Demo Mode cannot write arbitrary new logic — save an OpenAI, Gemini, or Claude key in AI API & Settings for surgical custom feature edits)."
        )
        return updated_list, summary_msg, rec

    api_contract = extract_backend_api_contract(workspace_files)
    file_blob = "\n\n".join(f"### FILE: {f.path}\n{f.content}" for f in chosen)
    contracts_dump = "\n".join(f"- {c}" for c in (contract_issues or [])) or "None"
    system = (
        "You are a Principal Full-Stack Software Engineer applying an exact, SURGICAL update or bug fix to an existing app.\n"
        "CRITICAL RULES:\n"
        "1) STRICT PRESERVATION RULE: Keep the existing application domain, visual layout, database tables, working routes, existing HTML IDs, and working features INTACT! ONLY modify or add what is needed for the Change / Fix Request — NEVER replace working pages with a different app or discard existing features!\n"
        "2) If fixing a frontend/backend bug, align BOTH backend Python AND frontend HTML/CSS/JS so routes, Pydantic fields, live JSON shapes, DOM IDs, <select> options, and pytest assertions match 100%.\n"
        "3) Use STRICT Pydantic v2 syntax (`@field_validator(..., mode='before')`, NEVER `pre=True`/`always=True`), pass `encoding='utf-8'` to `open()`/`read_text()`, use ONLY relative `/api/...` URLs (never localhost:8000), and import only stdlib + fastapi/pydantic/sqlite3.\n"
        "4) Return COMPLETE updated file contents ONLY for files you actually modified (omit untouched files).\n"
        "Return ONLY valid JSON: "
        '{"summary": str, "files": [{"path": str, "content": str, "language": "python|html|javascript|css"}]}.'
    )
    user = (
        f"Project: {title}\nChange / Fix Request: {instruction}\n"
        f"Current API Contract: {api_contract}\n"
        + (f"Live Observed FastAPI GET Responses:\n{live_api_summary}\n" if live_api_summary else "")
        + f"Detected Contract / Runtime Issues:\n{contracts_dump}\n\n"
        + f"Latest pytest Output:\n{(pytest_output or 'N/A')[:2500]}\n\n"
        + f"Latest Preview Server Logs:\n{(preview_logs or 'None')[:2000]}\n\n"
        + f"Workspace Files:\n{file_blob[:26000]}"
    )
    data, rec = llm.call_json("coder", "targeted_edit", model, "strong", system, user)
    updated_files = _safe_files(data.get("files", []))
    if not updated_files:
        raise ValueError("Model returned no updated files for this change request.")
    summary = str(data.get("summary") or f"Updated {len(updated_files)} file(s).")
    return updated_files, summary, rec


def run_requirements_edit_agent(
    llm: UnifiedLLMClient,
    model: str,
    current_reqs: RequirementsArtifact,
    instruction: str,
) -> Tuple[RequirementsArtifact, LLMCallRecord]:
    """Modify existing RequirementsArtifact based on user's inline stage-change prompt."""
    if llm.use_demo_mode:
        rec = llm.record_simulated_call("requirements", "requirements_edit", model, "fast", 220, 180, 90)
        next_num = len(current_reqs.requirements) + 1
        updated_list = list(current_reqs.requirements) + [
            RequirementItem(
                id=f"REQ-{next_num:03d}",
                title=instruction[:60],
                description=instruction,
                priority="high",
                acceptance_criteria=[f"Implements requested change: {instruction[:80]}"],
                type="functional",
            )
        ]
        updated = current_reqs.model_copy(update={"requirements": updated_list})
        return updated, rec

    system = (
        "You are a Requirements Engineer updating an existing requirements specification per user feedback. "
        "Keep valid existing requirements unless asked to modify/remove them, and add/edit REQ-* items cleanly. "
        "Return ONLY valid JSON matching the RequirementsArtifact schema."
    )
    user = f"Current Requirements:\n{current_reqs.model_dump_json()}\n\nUser Change Request: {instruction}"
    data, rec = llm.call_json("requirements", "requirements_edit", model, "fast", system, user)
    reqs = []
    for i, item in enumerate(data.get("requirements", []), start=1):
        if not isinstance(item, dict):
            continue
        reqs.append(
            RequirementItem(
                id=str(item.get("id") or f"REQ-{i:03d}"),
                title=str(item.get("title") or f"Requirement {i}"),
                description=str(item.get("description") or ""),
                priority=str(item.get("priority") or "high"),
                acceptance_criteria=[str(x) for x in item.get("acceptance_criteria", [])],
                type=str(item.get("type") or "functional"),
            )
        )
    updated = RequirementsArtifact(
        project_title=str(data.get("project_title") or current_reqs.project_title),
        summary=str(data.get("summary") or current_reqs.summary),
        requirements=reqs or current_reqs.requirements,
        assumptions=[str(x) for x in data.get("assumptions", current_reqs.assumptions)],
        out_of_scope=[str(x) for x in data.get("out_of_scope", current_reqs.out_of_scope)],
        ambiguity_score=float(data.get("ambiguity_score", current_reqs.ambiguity_score)),
        confidence=float(data.get("confidence", 0.9)),
    )
    return updated, rec


def run_single_agent_baseline(
    llm: UnifiedLLMClient,
    model: str,
    title: str,
    prompt: str,
) -> Tuple[List[GeneratedFile], LLMCallRecord]:
    """Baseline: single frontier LLM generates code + tests in one prompt with zero orchestration."""
    if llm.use_demo_mode:
        rec = llm.record_simulated_call("coder", "single_agent", model, "strong", 950, 1180, 260)
        src, tests = _demo_generate_code_and_tests(title, prompt, include_initial_bug=True)
        return src + tests, rec

    system = (
        "You are a solo software engineer. Build the requested Python project including app.py and test_app.py "
        "in a single response using ONLY Python stdlib and pytest. Return ONLY JSON: "
        '{"files": [{"path": "app.py", "content": "...", "language": "python"}]}'
    )
    data, rec = llm.call_json("coder", "single_agent", model, "strong", system, f"Title: {title}\n\n{prompt}")
    return _safe_files(data.get("files", [])), rec
