"""Sandboxed Workspace Materializer, Real pytest Runner, and ZIP Exporter."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.config import DATA_DIR
from backend.schemas import GeneratedFile, TestExecutionResult, utc_now_iso


def _build_sandbox_env(ws: Path, extra: Optional[dict] = None) -> dict:
    """Preserve Python site-packages & Windows paths (APPDATA/venv) while stripping API keys/secrets."""
    env = dict(os.environ)
    for k in list(env.keys()):
        ku = k.upper()
        if any(s in ku for s in ("OPENAI_", "ANTHROPIC_", "GEMINI_", "API_KEY", "SECRET", "TOKEN", "PASSWORD", "AWS_")):
            env.pop(k, None)
    env["TEMP"] = str(ws)
    env["TMP"] = str(ws)
    env["PYTHONPATH"] = str(ws)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    if extra:
        env.update(extra)
    return env


def get_workspace_dir(project_id: str) -> Path:
    ws = DATA_DIR / project_id / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    return ws


def _sanitize_rel_path(rel_path: str) -> Optional[str]:
    """Prevent path traversal attacks (e.g. ../../etc/passwd) from LLM output."""
    cleaned = rel_path.replace("\\", "/").strip().lstrip("/")
    if not cleaned or ".." in cleaned.split("/"):
        return None
    if re.match(r"^[a-zA-Z]:", cleaned):
        return None
    return cleaned


def materialize_files(project_id: str, files: List[GeneratedFile]) -> Path:
    """Write generated project files safely to runs/<project_id>/workspace."""
    ws = get_workspace_dir(project_id)
    for gf in files:
        safe = _sanitize_rel_path(gf.path)
        if not safe:
            continue
        dest = (ws / safe).resolve()
        if not str(dest).startswith(str(ws.resolve())):
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(gf.content or "", encoding="utf-8")
    return ws


def _detect_language(rel: str) -> str:
    low = rel.lower()
    if low.endswith(".py"):
        return "python"
    if low.endswith(".html"):
        return "html"
    if low.endswith(".css"):
        return "css"
    if low.endswith(".js"):
        return "javascript"
    if low.endswith(".md"):
        return "markdown"
    if low.endswith(".json"):
        return "json"
    if low.endswith((".yml", ".yaml")):
        return "yaml"
    return "text"


def list_workspace_files(project_id: str) -> List[GeneratedFile]:
    ws = get_workspace_dir(project_id)
    out: List[GeneratedFile] = []
    if not ws.exists():
        return out
    for p in sorted(ws.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts and ".pytest_cache" not in p.parts:
            rel = str(p.relative_to(ws)).replace("\\", "/")
            try:
                content = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                content = ""
            out.append(GeneratedFile(path=rel, content=content, language=_detect_language(rel)))
    return out


def save_workspace_file(project_id: str, rel_path: str, content: str) -> GeneratedFile:
    """Safely create or overwrite a single file inside the project workspace."""
    ws = get_workspace_dir(project_id)
    safe = _sanitize_rel_path(rel_path)
    if not safe:
        raise ValueError(f"Unsafe or invalid file path: {rel_path}")
    dest = (ws / safe).resolve()
    if not str(dest).startswith(str(ws.resolve())):
        raise ValueError("Path escapes project workspace.")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(content or "", encoding="utf-8")
    return GeneratedFile(path=safe, content=content or "", language=_detect_language(safe))


def delete_workspace_file(project_id: str, rel_path: str) -> bool:
    """Safely delete a single file from the project workspace."""
    ws = get_workspace_dir(project_id)
    safe = _sanitize_rel_path(rel_path)
    if not safe:
        raise ValueError(f"Unsafe or invalid file path: {rel_path}")
    dest = (ws / safe).resolve()
    if not str(dest).startswith(str(ws.resolve())):
        raise ValueError("Path escapes project workspace.")
    if dest.is_file():
        dest.unlink()
        return True
    return False


def create_workspace_snapshot(project_id: str, label: str = "Snapshot") -> Optional[Dict[str, Any]]:
    """Save a restorable version snapshot of the current workspace (outside workspace ZIP)."""
    files = list_workspace_files(project_id)
    if not files:
        return None
    payload = [{"path": f.path, "content": f.content, "language": f.language} for f in files]
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8", errors="ignore")).hexdigest()[:16]

    snap_dir = DATA_DIR / project_id / "snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    existing = sorted(snap_dir.glob("*.json"))
    if existing:
        try:
            last = json.loads(existing[-1].read_text(encoding="utf-8"))
            if last.get("hash") == digest:
                return {
                    "id": last["id"],
                    "label": last["label"],
                    "created_at": last["created_at"],
                    "file_count": last["file_count"],
                    "hash": digest,
                }
        except Exception:
            pass

    snap_id = f"snap_{int(time.time() * 1000)}"
    record = {
        "id": snap_id,
        "label": label[:80],
        "created_at": utc_now_iso(),
        "file_count": len(payload),
        "hash": digest,
        "files": payload,
    }
    (snap_dir / f"{snap_id}.json").write_text(json.dumps(record), encoding="utf-8")
    # Retain only the newest 15 snapshots per project
    all_snaps = sorted(snap_dir.glob("*.json"))
    for old in all_snaps[:-15]:
        old.unlink(missing_ok=True)
    return {
        "id": snap_id,
        "label": record["label"],
        "created_at": record["created_at"],
        "file_count": record["file_count"],
        "hash": digest,
    }


def list_workspace_snapshots(project_id: str) -> List[Dict[str, Any]]:
    snap_dir = DATA_DIR / project_id / "snapshots"
    if not snap_dir.is_dir():
        return []
    items: List[Dict[str, Any]] = []
    for p in sorted(snap_dir.glob("*.json"), reverse=True):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            items.append({
                "id": d["id"],
                "label": d.get("label", "Snapshot"),
                "created_at": d.get("created_at", ""),
                "file_count": d.get("file_count", len(d.get("files", []))),
                "hash": d.get("hash", ""),
            })
        except Exception:
            continue
    return items


def restore_workspace_snapshot(project_id: str, snapshot_id: str) -> List[GeneratedFile]:
    """Restore workspace files to a saved snapshot cleanly."""
    snap_dir = DATA_DIR / project_id / "snapshots"
    safe_id = re.sub(r"[^a-zA-Z0-9_\-]", "", snapshot_id)
    snap_file = snap_dir / f"{safe_id}.json"
    if not snap_file.is_file():
        raise FileNotFoundError(f"Snapshot '{snapshot_id}' not found.")

    create_workspace_snapshot(project_id, f"Before restore ({safe_id})")
    data = json.loads(snap_file.read_text(encoding="utf-8"))
    target_files = [
        GeneratedFile(path=f["path"], content=f.get("content", ""), language=f.get("language", "text"))
        for f in data.get("files", [])
    ]
    ws = get_workspace_dir(project_id)
    target_paths = {f.path for f in target_files}
    for p in list(ws.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts and ".pytest_cache" not in p.parts:
            rel = str(p.relative_to(ws)).replace("\\", "/")
            if rel not in target_paths and not rel.endswith(".sqlite3"):
                p.unlink(missing_ok=True)
    materialize_files(project_id, target_files)
    return list_workspace_files(project_id)


def extract_fastapi_endpoints(project_id: str) -> List[Dict[str, Any]]:
    """Inspect generated Python files with AST to list FastAPI routes for API Explorer."""
    endpoints: List[Dict[str, Any]] = []
    seen = set()
    for gf in list_workspace_files(project_id):
        if not gf.path.endswith(".py") or gf.path.startswith("test_"):
            continue
        try:
            tree = ast.parse(gf.content or "")
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            doc = ast.get_docstring(node) or ""
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                    method = dec.func.attr.upper()
                    if method in {"GET", "POST", "PUT", "PATCH", "DELETE"} and dec.args:
                        arg0 = dec.args[0]
                        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                            key = (method, arg0.value)
                            if key not in seen:
                                seen.add(key)
                                endpoints.append({
                                    "method": method,
                                    "path": arg0.value,
                                    "handler": node.name,
                                    "summary": doc.splitlines()[0] if doc else "",
                                    "file": gf.path,
                                })
    return endpoints


def run_pytest_sandbox(project_id: str, timeout_sec: int = 25) -> TestExecutionResult:
    """Execute pytest inside the generated workspace with restricted env & timeout."""
    ws = get_workspace_dir(project_id)
    start = time.time()

    safe_env = _build_sandbox_env(ws)

    # Isolate sandbox pytest from parent repo pytest.ini so parent testpaths don't hijack generated workspaces
    sandbox_ini = DATA_DIR / "_sandbox_pytest.ini"
    if not sandbox_ini.exists():
        sandbox_ini.write_text("[pytest]\npythonpath = .\n", encoding="utf-8")

    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "-c",
        str(sandbox_ini),
        "--rootdir=.",
        "-q",
        "--tb=short",
        "--no-header",
    ]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(ws),
            env=safe_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
        )
    except subprocess.TimeoutExpired:
        return TestExecutionResult(
            total=0,
            failed=1,
            errors=1,
            exit_code=-1,
            duration_sec=round(time.time() - start, 2),
            stderr=f"Test execution timed out after {timeout_sec}s (possible infinite loop).",
            executed=True,
        )
    except FileNotFoundError:
        return TestExecutionResult(
            exit_code=-1,
            duration_sec=round(time.time() - start, 2),
            stderr="pytest executable not found in Python environment.",
            executed=False,
        )

    duration = round(time.time() - start, 2)
    stdout = (proc.stdout or "")[-6000:]
    stderr = (proc.stderr or "")[-4000:]
    combined = stdout + "\n" + stderr

    passed = _extract_count(combined, r"(\d+)\s+passed")
    failed = _extract_count(combined, r"(\d+)\s+failed")
    errors = _extract_count(combined, r"(\d+)\s+error")
    total = passed + failed + errors

    failed_names = re.findall(r"FAILED\s+([^\s]+)", combined)
    if proc.returncode == 5:  # pytest exit code 5 = no tests collected
        total = 0

    return TestExecutionResult(
        total=total,
        passed=passed,
        failed=failed,
        errors=errors,
        exit_code=proc.returncode,
        duration_sec=duration,
        stdout=stdout,
        stderr=stderr,
        failed_test_names=failed_names[:20],
        executed=True,
    )


def _extract_count(text: str, pattern: str) -> int:
    m = re.search(pattern, text)
    return int(m.group(1)) if m else 0


def build_project_zip(project_id: str, project_title: str) -> Path:
    """Create a downloadable ZIP archive of the project's generated workspace."""
    ws = get_workspace_dir(project_id)
    safe_name = re.sub(r"[^a-zA-Z0-9_\-]+", "_", project_title).strip("_") or project_id
    zip_path = DATA_DIR / project_id / f"{safe_name}.zip"
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(ws.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts and ".pytest_cache" not in p.parts:
                zf.write(p, arcname=str(p.relative_to(ws)).replace("\\", "/"))
    return zip_path


def cleanup_workspace(project_id: str) -> None:
    stop_preview_server(project_id)
    proj_dir = DATA_DIR / project_id
    if proj_dir.exists():
        shutil.rmtree(proj_dir, ignore_errors=True)


def run_python_entrypoint(project_id: str, entry: str = "", args: str = "", stdin_text: str = "", timeout_sec: int = 12) -> dict:
    """Safely run a generated Python project's entrypoint (main.py / app.py) on-site."""
    ws = get_workspace_dir(project_id)
    candidates = [entry] if entry else ["main.py", "app.py", "backend/main.py", "backend/app.py"]
    target: Optional[Path] = None
    for c in candidates:
        safe = _sanitize_rel_path(c or "")
        if safe and (ws / safe).is_file():
            target = ws / safe
            break
    if target is None:
        return {"ok": False, "error": "No runnable Python entrypoint (main.py / app.py) found in workspace.", "stdout": "", "stderr": ""}

    safe_env = _build_sandbox_env(ws)
    import shlex
    cli_args = shlex.split(args) if args.strip() else []
    start = time.time()
    try:
        proc = subprocess.run(
            [sys.executable, str(target.relative_to(ws)), *cli_args],
            cwd=str(ws),
            env=safe_env,
            input=stdin_text or None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
        )
        return {
            "ok": proc.returncode == 0,
            "entry": str(target.relative_to(ws)).replace("\\", "/"),
            "exit_code": proc.returncode,
            "duration_sec": round(time.time() - start, 2),
            "stdout": (proc.stdout or "")[-8000:],
            "stderr": (proc.stderr or "")[-4000:],
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "entry": str(target.relative_to(ws)).replace("\\", "/"),
            "exit_code": -1,
            "duration_sec": round(time.time() - start, 2),
            "stdout": "",
            "stderr": f"Execution stopped after {timeout_sec}s timeout (note: for web servers, use Live Web Preview instead).",
        }


# ---------------------------------------------------------------------------
# Live On-Site Web Preview Manager (FastAPI / Flask / Static HTML / Node)
# ---------------------------------------------------------------------------
import socket
import threading
from collections import deque

_preview_procs: dict = {}
_preview_lock = threading.Lock()


def _find_free_port(start: int = 8010, end: int = 8065) -> int:
    for port in range(start, end):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
    return 8070


def _pump_stream(pipe, buf: deque) -> None:
    try:
        for line in iter(pipe.readline, b""):
            buf.append(line.decode("utf-8", errors="replace").rstrip("\r\n"))
    except Exception:
        pass


def _detect_fastapi_asgi(ws: Path) -> Optional[str]:
    for rel in ["app.py", "main.py", "backend/app.py", "backend/main.py", "server.py"]:
        p = ws / rel
        if p.is_file():
            txt = p.read_text(encoding="utf-8", errors="ignore")
            if "fastapi" in txt.lower():
                mod = rel[:-3].replace("/", ".")
                m = re.search(r"(\w+)\s*=\s*FastAPI\s*\(", txt)
                var = m.group(1) if m else "app"
                return f"{mod}:{var}"
    return None


def _detect_flask_entry(ws: Path) -> Optional[str]:
    for rel in ["app.py", "main.py", "backend/app.py", "server.py"]:
        p = ws / rel
        if p.is_file() and "flask" in p.read_text(encoding="utf-8", errors="ignore").lower():
            return rel
    return None


def _write_fastapi_preview_gateway(project_id: str, ws: Path, asgi: str) -> Optional[str]:
    """Create an ASGI gateway in runs/<id>/ (outside workspace ZIP) guaranteeing that
    generated FastAPI apps ALWAYS serve frontend/index.html at '/' and '/static/*'
    alongside all backend /api/* routes."""
    mod_name, attr_name = asgi.split(":", 1)
    gateway_path = DATA_DIR / project_id / "_preview_gateway.py"
    gateway_path.parent.mkdir(parents=True, exist_ok=True)
    code = f'''"""Auto-generated preview gateway ensuring Frontend + Backend run together."""
import importlib
from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

ws = Path({repr(str(ws.resolve()))})
mod = importlib.import_module({repr(mod_name)})
user_app = getattr(mod, {repr(attr_name)})

frontend_dir = ws / "frontend"
root_index = ws / "index.html"
fe_index = frontend_dir / "index.html"
index_file = fe_index if fe_index.is_file() else (root_index if root_index.is_file() else None)

has_root = any(getattr(r, "path", None) == "/" for r in getattr(user_app, "routes", []))
has_static = any(getattr(r, "path", None) == "/static" for r in getattr(user_app, "routes", []))
has_fe = any(getattr(r, "path", None) == "/frontend" for r in getattr(user_app, "routes", []))

gateway = user_app
if not isinstance(user_app, FastAPI):
    gateway = user_app
else:
    user_app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
    if frontend_dir.is_dir():
        if not has_static:
            user_app.mount("/static", StaticFiles(directory=str(frontend_dir)), name="vt_static")
        if not has_fe:
            user_app.mount("/frontend", StaticFiles(directory=str(frontend_dir)), name="vt_frontend")
    if index_file is not None:
        if not has_root:
            @user_app.get("/", response_class=HTMLResponse)
            def _vt_serve_frontend():
                return HTMLResponse(index_file.read_text(encoding="utf-8"))
        @user_app.middleware("http")
        async def _vt_html_and_asset_fallback(request, call_next):
            resp = await call_next(request)
            req_path = request.url.path
            if req_path == "/":
                ct = resp.headers.get("content-type", "")
                if resp.status_code == 404 or "application/json" in ct:
                    return HTMLResponse(index_file.read_text(encoding="utf-8"))
            elif resp.status_code == 404 and not req_path.startswith("/api/"):
                rel = req_path.lstrip("/")
                cand = (frontend_dir / rel) if (frontend_dir / rel).is_file() else (ws / rel)
                if cand.is_file():
                    return FileResponse(str(cand))
                if req_path == "/favicon.ico":
                    from fastapi.responses import Response
                    return Response(status_code=204)
            return resp
    # Also serve /styles.css and /app.js directly if frontend HTML omitted /static/ prefix
    for asset in ("styles.css", "app.js"):
        asset_path = (frontend_dir / asset) if (frontend_dir / asset).is_file() else (ws / asset)
        if asset_path.is_file():
            route_path = "/" + asset
            if not any(getattr(r, "path", None) == route_path for r in user_app.routes):
                def _make_asset(p=asset_path):
                    def _serve():
                        return FileResponse(str(p))
                    return _serve
                user_app.get(route_path)(_make_asset())
'''
    gateway_path.write_text(code, encoding="utf-8")
    return str(gateway_path)


def start_preview_server(project_id: str, restart: bool = False) -> dict:
    """Start generated web app on a free local port for live on-site iframe preview."""
    if restart:
        stop_preview_server(project_id)
    ws = get_workspace_dir(project_id)

    # Deterministically heal safe Python/Pydantic v2 and localhost:8000 traps before boot
    try:
        from backend.contract_verifier import auto_sanitize_generated_files

        cur_files = list_workspace_files(project_id)
        sanitized = auto_sanitize_generated_files(cur_files)
        changed = [sf for cf, sf in zip(cur_files, sanitized) if sf.content != cf.content]
        if changed:
            materialize_files(project_id, changed)
    except Exception:
        pass

    with _preview_lock:
        existing = _preview_procs.get(project_id)
        if existing and existing["proc"].poll() is None:
            return {"ok": True, "url": existing["url"], "port": existing["port"], "mode": existing["mode"]}

    port = _find_free_port()
    safe_env = _build_sandbox_env(ws, {"PORT": str(port)})

    asgi = _detect_fastapi_asgi(ws)
    flask_rel = _detect_flask_entry(ws)
    frontend_index = ws / "frontend" / "index.html"
    root_index = ws / "index.html"

    if asgi:
        gw_path = _write_fastapi_preview_gateway(project_id, ws, asgi)
        safe_env["PYTHONPATH"] = f"{ws}{os.pathsep}{DATA_DIR / project_id}"
        cmd = [sys.executable, "-m", "uvicorn", "_preview_gateway:gateway", "--host", "127.0.0.1", "--port", str(port)]
        has_fe = frontend_index.is_file() or root_index.is_file()
        mode = f"Full-Stack FastAPI + Frontend ({asgi})" if has_fe else f"FastAPI ({asgi})"
    elif flask_rel:
        cmd = [sys.executable, "-m", "flask", "--app", flask_rel, "run", "--host", "127.0.0.1", "--port", str(port)]
        mode = f"Flask ({flask_rel})"
    elif frontend_index.is_file():
        cmd = [sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1", "--directory", str(ws / "frontend")]
        mode = "Static Frontend"
    elif root_index.is_file():
        cmd = [sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1", "--directory", str(ws)]
        mode = "Static HTML"
    else:
        return {"ok": False, "error": "No web frontend or FastAPI/Flask server found in this project. Use 'Run Python App' or 'Run pytest' instead."}

    logs: deque = deque(maxlen=250)
    proc = subprocess.Popen(cmd, cwd=str(ws), env=safe_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.stdout:
        threading.Thread(target=_pump_stream, args=(proc.stdout, logs), daemon=True).start()
    if proc.stderr:
        threading.Thread(target=_pump_stream, args=(proc.stderr, logs), daemon=True).start()

    time.sleep(1.4)
    if proc.poll() is not None:
        return {
            "ok": False,
            "error": "Preview server exited on startup:\n" + ("\n".join(list(logs)[-15:]) or "Check app imports or dependencies."),
        }

    url = f"http://127.0.0.1:{port}"
    with _preview_lock:
        _preview_procs[project_id] = {"proc": proc, "port": port, "url": url, "mode": mode, "logs": logs}
    return {"ok": True, "url": url, "port": port, "mode": mode}


def stop_preview_server(project_id: str) -> dict:
    with _preview_lock:
        info = _preview_procs.pop(project_id, None)
    if info and info["proc"].poll() is None:
        info["proc"].terminate()
        try:
            info["proc"].wait(timeout=3)
        except Exception:
            info["proc"].kill()
        return {"ok": True, "stopped": True}
    return {"ok": True, "stopped": False}


def stop_all_preview_servers() -> int:
    """Cleanly terminate all active preview subprocesses on server shutdown."""
    with _preview_lock:
        ids = list(_preview_procs.keys())
    stopped = 0
    for pid in ids:
        if stop_preview_server(pid).get("stopped"):
            stopped += 1
    return stopped


def verify_live_asgi_runtime(project_id: str, timeout_sec: int = 12) -> List[str]:
    """Spin up generated FastAPI app via TestClient in isolated subprocess and verify routes & UI assets."""
    ws = get_workspace_dir(project_id)
    asgi = _detect_fastapi_asgi(ws)
    if not asgi:
        return []
    _write_fastapi_preview_gateway(project_id, ws, asgi)

    probe_code = """
import json, re, sys
from fastapi.testclient import TestClient

errors = []
try:
    from _preview_gateway import gateway
except Exception as exc:
    print(json.dumps([f"App startup/import failed: {type(exc).__name__}: {exc}"]))
    sys.exit(0)

try:
    with TestClient(gateway, raise_server_exceptions=False) as client:
        r = client.get("/")
        if r.status_code != 200:
            errors.append(f"GET / returned HTTP {r.status_code}: {r.text[:240]}")
        elif "<html" not in r.text.lower() and "<!doctype" not in r.text.lower():
            errors.append("GET / did not return HTML page.")
        else:
            for m in re.finditer(r'(?:src|href)=["\\']([^"\\']+)["\\']', r.text, re.IGNORECASE):
                url = m.group(1)
                if url.startswith(("/static/", "/styles.css", "/app.js", "/frontend/")):
                    ar = client.get(url)
                    if ar.status_code != 200:
                        errors.append(f"Frontend asset {url} returned HTTP {ar.status_code}.")
        for route in getattr(gateway, "routes", []):
            path = getattr(route, "path", "")
            methods = getattr(route, "methods", set()) or set()
            if "GET" in methods and path.startswith("/api/") and "{" not in path:
                gr = client.get(path)
                if gr.status_code >= 500:
                    errors.append(f"GET {path} crashed with HTTP {gr.status_code}: {gr.text[:260]}")
except Exception as exc:
    errors.append(f"Runtime TestClient exception: {type(exc).__name__}: {exc}")

print(json.dumps(errors[:8]))
"""
    safe_env = _build_sandbox_env(ws, {"PYTHONPATH": f"{ws}{os.pathsep}{DATA_DIR / project_id}"})
    try:
        proc = subprocess.run(
            [sys.executable, "-c", probe_code],
            cwd=str(ws),
            env=safe_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
        )
        out = (proc.stdout or "").strip().splitlines()
        if out:
            parsed = json.loads(out[-1])
            if isinstance(parsed, list):
                return [str(x) for x in parsed]
        if proc.returncode != 0 and proc.stderr:
            return [f"Live ASGI probe crashed: {proc.stderr[-300:]}"]
    except subprocess.TimeoutExpired:
        return [f"Live ASGI startup probe timed out after {timeout_sec}s."]
    except Exception:
        return []
    return []


def probe_live_api_summary(project_id: str, timeout_sec: int = 10) -> str:
    """Execute generated FastAPI GET routes via TestClient and summarize real JSON payload shapes."""
    ws = get_workspace_dir(project_id)
    asgi = _detect_fastapi_asgi(ws)
    if not asgi:
        return ""
    _write_fastapi_preview_gateway(project_id, ws, asgi)

    probe_code = """
import json
from fastapi.testclient import TestClient

summary = []
try:
    from _preview_gateway import gateway
    with TestClient(gateway, raise_server_exceptions=False) as client:
        for route in getattr(gateway, "routes", []):
            path = getattr(route, "path", "")
            methods = getattr(route, "methods", set()) or set()
            if "GET" in methods and path.startswith("/api/") and "{" not in path:
                r = client.get(path)
                shape = f"HTTP {r.status_code}"
                try:
                    body = r.json()
                    if isinstance(body, list):
                        keys = list(body[0].keys()) if body and isinstance(body[0], dict) else []
                        shape += f" -> JSON Array(len={len(body)}, item_keys={keys})"
                    elif isinstance(body, dict):
                        sub = {k: (f"list[{len(v)}]" if isinstance(v, list) else type(v).__name__) for k, v in list(body.items())[:8]}
                        shape += f" -> JSON Object(keys={sub})"
                except Exception:
                    ct = r.headers.get("content-type", "")
                    shape += f" -> {ct}"
                summary.append(f"GET {path}: {shape}")
except Exception as exc:
    summary.append(f"Probe failed: {type(exc).__name__}: {exc}")

print("\\n".join(summary[:12]))
"""
    safe_env = _build_sandbox_env(ws, {"PYTHONPATH": f"{ws}{os.pathsep}{DATA_DIR / project_id}"})
    try:
        proc = subprocess.run(
            [sys.executable, "-c", probe_code],
            cwd=str(ws),
            env=safe_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
        )
        return (proc.stdout or "").strip()
    except Exception:
        return ""


def get_preview_status(project_id: str) -> dict:
    with _preview_lock:
        info = _preview_procs.get(project_id)
        if info and info["proc"].poll() is None:
            return {"running": True, "url": info["url"], "port": info["port"], "mode": info["mode"]}
    return {"running": False, "url": None}


def get_preview_logs(project_id: str) -> dict:
    with _preview_lock:
        info = _preview_procs.get(project_id)
        if not info:
            return {"running": False, "logs": []}
        return {"running": info["proc"].poll() is None, "logs": list(info["logs"])}


def active_preview_count() -> int:
    with _preview_lock:
        return sum(1 for info in _preview_procs.values() if info["proc"].poll() is None)
