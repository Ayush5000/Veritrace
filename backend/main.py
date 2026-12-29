"""FastAPI web server powering VeriTrace-MAS dashboard, SSE event streaming, HITL & CoSE-Eval."""

from __future__ import annotations

import asyncio
import html as _html
import json
import logging
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncGenerator, Optional, Tuple

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from backend import db
from backend.benchmark import COSE_EVAL_TASKS, generate_csv_export, generate_latex_table, run_ablation_benchmark
from backend.agents import run_debugger_agent, run_documentation_agent, run_requirements_edit_agent, run_targeted_edit_agent
from backend.config import BASE_DIR, DATA_DIR, FRONTEND_DIR, get_model_for_tier, settings
from backend.contract_verifier import auto_sanitize_generated_files, verify_fullstack_contract
from backend.llm_client import CostTracker, UnifiedLLMClient, test_openai_connection
from backend.orchestrator import get_hitl_controller, start_project_run
from backend.pdf_report import build_comparison_pdf_bytes
from backend.sandbox import (
    active_preview_count,
    build_project_zip,
    cleanup_workspace,
    create_workspace_snapshot,
    delete_workspace_file,
    extract_fastapi_endpoints,
    get_preview_logs,
    get_preview_status,
    list_workspace_files,
    list_workspace_snapshots,
    materialize_files,
    probe_live_api_summary,
    restore_workspace_snapshot,
    run_pytest_sandbox,
    run_python_entrypoint,
    save_workspace_file,
    start_preview_server,
    stop_all_preview_servers,
    stop_preview_server,
    verify_live_asgi_runtime,
)
from backend.schemas import (
    ArchitectureArtifact,
    CreateProjectRequest,
    EditProjectRequest,
    GeneratedFile,
    HITLDecisionRequest,
    ProxyApiRequest,
    RequirementsArtifact,
    RunAppRequest,
    RunBenchmarkRequest,
    SaveFileRequest,
    StageEditRequest,
    UpdateSettingsRequest,
)
from backend.security_shield import analyze_python_files, compute_sha256
from backend.traceability import build_traceability_graph

logger = logging.getLogger("veritrace")
db.init_db()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield
    stopped = stop_all_preview_servers()
    if stopped:
        logger.info("Stopped %d active preview subprocess(es) on shutdown.", stopped)


app = FastAPI(
    title="VeriTrace-MAS",
    description="Adaptive Cost-Aware, Provenance-Verified, Zero-Trust Multi-Agent SE Orchestrator",
    version="1.2.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_and_cache_headers(request: Request, call_next):
    try:
        response = await call_next(request)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Unhandled server error on %s", request.url.path)
        return JSONResponse(status_code=500, content={"detail": f"Internal server error: {type(exc).__name__}"})
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/", response_class=HTMLResponse)
def serve_index() -> HTMLResponse:
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        return HTMLResponse("<h1>VeriTrace-MAS frontend not found.</h1>", status_code=404)
    return HTMLResponse(index_path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Health & Settings (OpenAI API Key Configuration)
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health() -> dict:
    return {
        "status": "ok",
        "service": "VeriTrace SE",
        "llm_provider": settings.llm_provider,
        "has_openai_key": settings.has_valid_key(),
        "fast_model": settings.fast_model,
        "strong_model": settings.strong_model,
    }


@app.get("/api/system-check")
def system_check() -> dict:
    """Verify local runtime packages, database, workspace permissions, and environment health."""
    mods = {}
    for mod in ["fastapi", "uvicorn", "httpx", "pytest", "openai", "pydantic"]:
        try:
            __import__(mod)
            mods[mod] = True
        except ImportError:
            mods[mod] = False
    settings.reload_from_env()
    db_ok = True
    try:
        db.list_projects(limit=1)
    except Exception:
        db_ok = False
    ws_writable = False
    try:
        probe = DATA_DIR / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        ws_writable = True
    except Exception:
        ws_writable = False
    return {
        "ok": all(mods.values()) and db_ok and ws_writable,
        "python_version": sys.version.split()[0],
        "modules": mods,
        "db_connected": db_ok,
        "workspace_writable": ws_writable,
        "active_previews": active_preview_count(),
        "llm_provider": settings.llm_provider,
        "quality_profile": settings.quality_profile,
        "has_openai_key": settings.has_valid_key(),
        "low_cost_mode": settings.low_cost_mode,
    }


@app.get("/api/settings")
def get_settings() -> dict:
    settings.reload_from_env()
    return settings.to_public_dict()


@app.post("/api/settings")
def update_settings(payload: UpdateSettingsRequest) -> dict:
    if payload.llm_provider and payload.llm_provider.strip().lower() in {"openai", "gemini", "claude", "custom"}:
        new_prov = payload.llm_provider.strip().lower()
        changed = new_prov != settings.llm_provider
        settings.llm_provider = new_prov
        if changed:
            settings.apply_provider_defaults(new_prov)
    if payload.openai_api_key is not None:
        settings.openai_api_key = payload.openai_api_key.strip()
    if payload.openai_base_url is not None:
        settings.openai_base_url = payload.openai_base_url.strip()
    if payload.gemini_api_key is not None:
        settings.gemini_api_key = payload.gemini_api_key.strip()
    if payload.anthropic_api_key is not None:
        settings.anthropic_api_key = payload.anthropic_api_key.strip()
    if payload.custom_api_key is not None:
        settings.custom_api_key = payload.custom_api_key.strip()
    if payload.custom_base_url is not None:
        settings.custom_base_url = payload.custom_base_url.strip()
    if payload.fast_model:
        settings.fast_model = payload.fast_model.strip()
    if payload.balanced_model:
        settings.balanced_model = payload.balanced_model.strip()
    if payload.strong_model:
        settings.strong_model = payload.strong_model.strip()
    if payload.quality_profile and payload.quality_profile in {"economy", "balanced", "high_quality"}:
        settings.quality_profile = payload.quality_profile
        settings.low_cost_mode = (payload.quality_profile == "economy")
    elif payload.low_cost_mode is not None:
        settings.low_cost_mode = bool(payload.low_cost_mode)
        settings.quality_profile = "economy" if settings.low_cost_mode else "balanced"
    if payload.default_budget_usd is not None:
        settings.default_budget_usd = float(payload.default_budget_usd)
    if payload.default_max_repair_iters is not None:
        settings.default_max_repair_iters = int(payload.default_max_repair_iters)
    if payload.default_hitl_threshold is not None:
        settings.default_hitl_threshold = float(payload.default_hitl_threshold)
    if payload.default_escalation_threshold is not None:
        settings.default_escalation_threshold = float(payload.default_escalation_threshold)

    if payload.persist_to_env:
        settings.persist_to_env(save_key=True)
    return settings.to_public_dict()


@app.post("/api/settings/test-openai")
def test_openai() -> dict:
    return test_openai_connection()


# ---------------------------------------------------------------------------
# Projects & Multi-Agent Orchestration Runs
# ---------------------------------------------------------------------------
@app.get("/api/projects")
def list_projects() -> list:
    return db.list_projects(limit=60)


@app.post("/api/projects")
def create_and_start_project(req: CreateProjectRequest) -> dict:
    return start_project_run(req)


@app.post("/api/projects/{project_id}/rerun")
def rerun_project(project_id: str, use_demo_mode: bool = Query(False)) -> dict:
    """Re-run an existing (e.g. failed) project with the exact same specification."""
    proj = db.get_project(project_id)
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found.")
    cfg = proj.get("config", {})
    req = CreateProjectRequest(
        title=proj["title"],
        prompt=proj["prompt"],
        existing_code=proj.get("existing_code", ""),
        project_type=cfg.get("project_type", "python_app"),
        project_size=cfg.get("project_size", "medium"),
        tech_stack=cfg.get("tech_stack", {}),
        mode=proj.get("mode", "veritrace_mas"),
        budget_usd=cfg.get("budget_usd"),
        max_repair_iters=cfg.get("max_repair_iters"),
        hitl_enabled=bool(cfg.get("hitl_enabled", True)),
        hitl_threshold=cfg.get("hitl_threshold"),
        quality_profile=cfg.get("quality_profile"),
        use_demo_mode=use_demo_mode,
        enable_security_shield=bool(cfg.get("enable_security_shield", True)),
        enable_traceability_gate=bool(cfg.get("enable_traceability_gate", True)),
        enable_mast_guard=bool(cfg.get("enable_mast_guard", True)),
    )
    return start_project_run(req)


@app.get("/api/projects/{project_id}")
def get_project_detail(project_id: str) -> dict:
    proj = db.get_project(project_id)
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found.")
    proj["artifacts"] = db.get_artifacts(project_id)
    proj["files"] = [f.model_dump() for f in list_workspace_files(project_id)]
    controller = get_hitl_controller(project_id)
    proj["pending_hitl"] = controller.pending_payload if controller else None
    return proj


@app.delete("/api/projects/{project_id}")
def remove_project(project_id: str) -> dict:
    db.delete_project(project_id)
    cleanup_workspace(project_id)
    return {"deleted": project_id}


@app.get("/api/projects/{project_id}/events")
def get_project_events(project_id: str, after_id: int = Query(0, ge=0)) -> list:
    if not db.get_project(project_id):
        raise HTTPException(status_code=404, detail="Project not found.")
    return db.get_events(project_id, after_id=after_id)


@app.get("/api/projects/{project_id}/stream")
async def stream_project_events(project_id: str) -> StreamingResponse:
    """Server-Sent Events (SSE) live stream of agent steps, handoffs, and HITL gates."""
    if not db.get_project(project_id):
        raise HTTPException(status_code=404, detail="Project not found.")

    async def event_generator() -> AsyncGenerator[str, None]:
        last_id = 0
        idle_ticks = 0
        while True:
            events = db.get_events(project_id, after_id=last_id)
            for ev in events:
                last_id = ev["id"]
                idle_ticks = 0
                yield f"data: {json.dumps(ev)}\n\n"
            proj = db.get_project(project_id)
            if not proj:
                break
            status = proj["status"]
            if status in {"completed", "failed", "aborted"} and not events:
                yield f"data: {json.dumps({'event_type': 'stream_end', 'status': status})}\n\n"
                break
            idle_ticks += 1
            if idle_ticks % 10 == 0:
                yield ": keepalive\n\n"
            await asyncio.sleep(0.45)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.post("/api/projects/{project_id}/hitl")
def resolve_hitl_pause(project_id: str, req: HITLDecisionRequest) -> dict:
    controller = get_hitl_controller(project_id)
    if not controller or controller.pending_payload is None:
        raise HTTPException(status_code=409, detail="No active HITL pause waiting for this project.")
    ok = controller.submit_decision(req.model_dump())
    return {"ok": ok, "decision": req.decision}


@app.get("/api/projects/{project_id}/files")
def get_project_files(project_id: str) -> list:
    if not db.get_project(project_id):
        raise HTTPException(status_code=404, detail="Project not found.")
    return [f.model_dump() for f in list_workspace_files(project_id)]


@app.get("/api/projects/{project_id}/download")
def download_project_zip(project_id: str) -> FileResponse:
    proj = db.get_project(project_id)
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found.")
    zip_path = build_project_zip(project_id, proj["title"])
    return FileResponse(path=str(zip_path), filename=zip_path.name, media_type="application/zip")


# ---------------------------------------------------------------------------
# On-Site Testing, Live Web Preview & Targeted Low-Cost Code Editing
# ---------------------------------------------------------------------------
@app.post("/api/projects/{project_id}/run-tests")
def run_project_tests_onsite(project_id: str) -> dict:
    proj = db.get_project(project_id)
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found.")
    res = run_pytest_sandbox(project_id)
    metrics = dict(proj.get("metrics") or {})
    metrics["test_result"] = res.model_dump()
    if res.total > 0:
        metrics["pass_rate"] = round(res.passed / res.total, 3)
    db.update_project(project_id, metrics=metrics)
    db.append_event(project_id, "agent_done", "tester", "onsite_test", f"On-site pytest: {res.passed}/{res.total} passed (failed={res.failed}, errors={res.errors})", res.model_dump())
    return res.model_dump()


def _latest_reqs_arch(project_id: str) -> Tuple[Optional[RequirementsArtifact], Optional[ArchitectureArtifact]]:
    arts = db.get_artifacts(project_id)
    latest_reqs_raw = next((a["content"] for a in reversed(arts) if a["agent_id"] == "requirements"), None)
    latest_arch_raw = next((a["content"] for a in reversed(arts) if a["agent_id"] == "architect"), None)
    return (
        RequirementsArtifact(**latest_reqs_raw) if latest_reqs_raw else None,
        ArchitectureArtifact(**latest_arch_raw) if latest_arch_raw else None,
    )


def _reverify_and_persist(
    project_id: str,
    proj: dict,
    tracker: Optional[CostTracker] = None,
    added_patches: int = 0,
    reqs_art: Optional[RequirementsArtifact] = None,
    arch_art: Optional[ArchitectureArtifact] = None,
) -> dict:
    """Re-run deterministic AST audit, pytest sandbox, and ATG update after any edit/restore."""
    files = list_workspace_files(project_id)
    audit = analyze_python_files(files)
    test_res = run_pytest_sandbox(project_id)
    if reqs_art is None and arch_art is None:
        reqs_art, arch_art = _latest_reqs_arch(project_id)
    atg = build_traceability_graph(reqs_art, arch_art, files, audit, test_res, [])

    metrics = dict(proj.get("metrics") or {})
    if tracker is not None:
        metrics["total_tokens"] = int(metrics.get("total_tokens", 0)) + tracker.total_prompt_tokens + tracker.total_completion_tokens
        metrics["total_cost_usd"] = round(float(metrics.get("total_cost_usd", 0.0)) + tracker.total_cost_usd, 6)
    metrics["test_result"] = test_res.model_dump()
    metrics["static_audit"] = audit.model_dump()
    if added_patches:
        metrics["repair_iterations"] = int(metrics.get("repair_iterations", 0)) + added_patches
    if test_res.total > 0:
        metrics["pass_rate"] = round(test_res.passed / test_res.total, 3)

    sec = dict(proj.get("security") or {})
    sec["static_security_score"] = audit.security_score
    sec["findings_count"] = len(audit.findings)
    sec["findings"] = [f.model_dump() for f in audit.findings]

    db.update_project(project_id, metrics=metrics, security=sec, traceability=atg)
    if get_preview_status(project_id).get("running"):
        start_preview_server(project_id, restart=True)
    return {"files": files, "audit": audit, "test_res": test_res, "atg": atg}


@app.post("/api/projects/{project_id}/fix-tests")
def auto_fix_project_tests(project_id: str) -> dict:
    """Run pytest and automatically invoke DebuggerAgent to fix any failing tests or code bugs."""
    settings.reload_from_env()
    proj = db.get_project(project_id)
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found.")

    files = list_workspace_files(project_id)
    if not files:
        raise HTTPException(status_code=400, detail="Project has no generated files yet.")

    create_workspace_snapshot(project_id, "Before Auto-Fix Tests")
    use_demo = not settings.has_valid_key()
    tracker = CostTracker()
    llm = UnifiedLLMClient(cost_tracker=tracker, use_demo_mode=use_demo)

    audit = analyze_python_files(files)
    test_res = run_pytest_sandbox(project_id)
    patches_applied = 0
    last_summary = "All tests already pass!"

    cfg = proj.get("config", {})
    proj_type = cfg.get("project_type", "python_app")
    reqs_art, arch_art = _latest_reqs_arch(project_id)
    files = auto_sanitize_generated_files(files)
    materialize_files(project_id, files)
    audit = analyze_python_files(files)
    contract_issues = verify_fullstack_contract(files, proj_type)
    live_api_summary = ""
    if proj_type == "fullstack_web" or any("fastapi" in (f.content or "").lower() for f in files if f.path.endswith(".py")):
        contract_issues.extend(verify_live_asgi_runtime(project_id))
        live_api_summary = probe_live_api_summary(project_id)
    test_res = run_pytest_sandbox(project_id)

    for attempt in range(1, 4):
        if test_res.executed and test_res.total > 0 and test_res.failed == 0 and test_res.errors == 0 and audit.passed and not contract_issues:
            break
        tier = "fast" if (attempt == 1 and settings.low_cost_mode) else "strong"
        model = get_model_for_tier(tier)
        patch, _rec = run_debugger_agent(
            llm=llm,
            model=model,
            tier=tier,
            iteration=attempt,
            title=proj["title"],
            prompt=proj["prompt"],
            current_files=files,
            audit=audit,
            test_result=test_res,
            orphan_reqs=[],
            project_type=proj_type,
            contract_issues=contract_issues,
            live_api_summary=live_api_summary,
        )
        if patch.files:
            patched = auto_sanitize_generated_files(patch.files)
            materialize_files(project_id, patched)
        patches_applied += 1
        last_summary = patch.changes_summary
        files = list_workspace_files(project_id)
        audit = analyze_python_files(files)
        contract_issues = verify_fullstack_contract(files, proj_type)
        if proj_type == "fullstack_web":
            contract_issues.extend(verify_live_asgi_runtime(project_id))
        test_res = run_pytest_sandbox(project_id)

    verified = _reverify_and_persist(
        project_id, proj, tracker=tracker, added_patches=patches_applied, reqs_art=reqs_art, arch_art=arch_art
    )
    final_test = verified["test_res"]
    db.append_event(
        project_id,
        "agent_done",
        "debugger",
        "auto_fix_tests",
        f"Auto-Fix Tests ({patches_applied} patch): {final_test.passed}/{final_test.total} passed — {last_summary}",
        final_test.model_dump(),
    )
    return {
        "ok": final_test.failed == 0 and final_test.errors == 0 and final_test.total > 0,
        "patches_applied": patches_applied,
        "summary": last_summary,
        "tokens_used": tracker.total_prompt_tokens + tracker.total_completion_tokens,
        "test_result": final_test.model_dump(),
    }


@app.get("/api/projects/{project_id}/snapshots")
def get_project_snapshots(project_id: str) -> list:
    if not db.get_project(project_id):
        raise HTTPException(status_code=404, detail="Project not found.")
    return list_workspace_snapshots(project_id)


@app.post("/api/projects/{project_id}/snapshots/{snap_id}/restore")
def restore_snapshot_route(project_id: str, snap_id: str) -> dict:
    proj = db.get_project(project_id)
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found.")
    try:
        restored = restore_workspace_snapshot(project_id, snap_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    verified = _reverify_and_persist(project_id, proj)
    db.append_event(project_id, "agent_done", "orchestrator", "snapshot_restore", f"Restored workspace snapshot {snap_id} ({len(restored)} files).")
    return {
        "ok": True,
        "snapshot_id": snap_id,
        "file_count": len(restored),
        "test_result": verified["test_res"].model_dump(),
    }


@app.put("/api/projects/{project_id}/files")
def save_project_file(project_id: str, req: SaveFileRequest) -> dict:
    """Create or save an edited file directly in the workspace and re-run AST/pytest verification."""
    proj = db.get_project(project_id)
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found.")
    create_workspace_snapshot(project_id, f"Before saving {req.path}")
    try:
        saved = save_workspace_file(project_id, req.path, req.content)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    verified = _reverify_and_persist(project_id, proj)
    db.append_event(project_id, "agent_done", "coder", "manual_save", f"Saved {saved.path} | pytest {verified['test_res'].passed}/{verified['test_res'].total}")
    return {
        "ok": True,
        "file": saved.model_dump(),
        "test_result": verified["test_res"].model_dump(),
        "security_score": verified["audit"].security_score,
    }


@app.delete("/api/projects/{project_id}/files")
def delete_project_file(project_id: str, path: str = Query(..., min_length=1)) -> dict:
    proj = db.get_project(project_id)
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found.")
    create_workspace_snapshot(project_id, f"Before deleting {path}")
    try:
        deleted = delete_workspace_file(project_id, path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not deleted:
        raise HTTPException(status_code=404, detail=f"File '{path}' not found.")
    verified = _reverify_and_persist(project_id, proj)
    return {"ok": True, "deleted": path, "test_result": verified["test_res"].model_dump()}


@app.post("/api/projects/{project_id}/run-app")
def run_project_app_onsite(project_id: str, req: RunAppRequest) -> dict:
    if not db.get_project(project_id):
        raise HTTPException(status_code=404, detail="Project not found.")
    return run_python_entrypoint(project_id, entry=req.entry, args=req.args, stdin_text=req.stdin_text)


@app.post("/api/projects/{project_id}/preview/start")
def preview_start(project_id: str, restart: bool = Query(False)) -> dict:
    if not db.get_project(project_id):
        raise HTTPException(status_code=404, detail="Project not found.")
    return start_preview_server(project_id, restart=restart)


@app.post("/api/projects/{project_id}/preview/stop")
def preview_stop(project_id: str) -> dict:
    if not db.get_project(project_id):
        raise HTTPException(status_code=404, detail="Project not found.")
    return stop_preview_server(project_id)


@app.get("/api/projects/{project_id}/preview/status")
def preview_status(project_id: str) -> dict:
    return get_preview_status(project_id)


@app.get("/api/projects/{project_id}/preview/logs")
def preview_logs(project_id: str) -> dict:
    return get_preview_logs(project_id)


@app.get("/api/projects/{project_id}/preview/endpoints")
def preview_endpoints(project_id: str) -> dict:
    if not db.get_project(project_id):
        raise HTTPException(status_code=404, detail="Project not found.")
    return {"endpoints": extract_fastapi_endpoints(project_id)}


@app.post("/api/projects/{project_id}/preview/proxy")
def preview_proxy_request(project_id: str, req: ProxyApiRequest) -> dict:
    """Forward an API test call directly to the running generated preview app server."""
    st = get_preview_status(project_id)
    if not st.get("running") or not st.get("url"):
        started = start_preview_server(project_id, restart=False)
        if not started.get("ok"):
            raise HTTPException(status_code=400, detail=started.get("error", "Preview server not running."))
        st = started
    base_url = str(st["url"]).rstrip("/")
    target_path = "/" + req.path.lstrip("/")
    method = req.method.upper()
    if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
        raise HTTPException(status_code=400, detail="Unsupported HTTP method.")
    try:
        with httpx.Client(timeout=10.0, trust_env=False) as client:
            r = client.request(method, f"{base_url}{target_path}", json=req.body if method in {"POST", "PUT", "PATCH"} else None)
        return {
            "status_code": r.status_code,
            "headers": {"content-type": r.headers.get("content-type", "")},
            "body": r.text[:8000],
        }
    except Exception as exc:
        return {"status_code": 502, "headers": {}, "body": f"Proxy error: {exc}"}


@app.api_route("/preview/{project_id}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
@app.api_route("/preview/{project_id}/{subpath:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def cloud_preview_reverse_proxy(project_id: str, request: Request, subpath: str = "") -> Response:
    """Same-origin reverse proxy so Live App Preview works inside single-port HTTPS cloud deployments."""
    if not db.get_project(project_id):
        raise HTTPException(status_code=404, detail="Project not found.")
    st = get_preview_status(project_id)
    if not st.get("running") or not st.get("url"):
        started = start_preview_server(project_id, restart=False)
        if not started.get("ok"):
            return HTMLResponse(
                f"<h3>Preview unavailable</h3><pre>{_html.escape(str(started.get('error', 'Server not started')))}</pre>",
                status_code=503,
            )
        st = started
    target_base = str(st["url"]).rstrip("/")
    rel = "/" + subpath.lstrip("/") if subpath else "/"
    qs = f"?{request.url.query}" if request.url.query else ""
    target_url = f"{target_base}{rel}{qs}"
    raw_body = await request.body()
    fwd_headers = {k: v for k, v in request.headers.items() if k.lower() not in {"host", "content-length"}}
    try:
        async with httpx.AsyncClient(timeout=20.0, trust_env=False, follow_redirects=True) as client:
            r = await client.request(request.method, target_url, content=raw_body or None, headers=fwd_headers)
    except Exception as exc:
        return HTMLResponse(f"<h3>Preview Proxy Error</h3><pre>{_html.escape(str(exc))}</pre>", status_code=502)

    ct = r.headers.get("content-type", "")
    prefix = f"/preview/{project_id}"
    if "text/html" in ct.lower():
        html_txt = r.text
        shim = (
            f"<script>(function(){{var P={json.dumps(prefix)};var _f=window.fetch;"
            "window.fetch=function(u,o){if(typeof u==='string'&&u.startsWith('/')&&!u.startsWith(P)){u=P+u;}return _f.call(this,u,o);};"
            "})();</script>"
        )
        html_txt = (
            html_txt.replace('href="/static/', f'href="{prefix}/static/')
            .replace("href='/static/", f"href='{prefix}/static/")
            .replace('src="/static/', f'src="{prefix}/static/')
            .replace("src='/static/", f"src='{prefix}/static/")
            .replace('href="/api/', f'href="{prefix}/api/')
            .replace("href='/api/", f"href='{prefix}/api/")
            .replace("url: '/openapi.json'", f"url: '{prefix}/openapi.json'")
            .replace('url: "/openapi.json"', f'url: "{prefix}/openapi.json"')
        )
        if "<head>" in html_txt:
            html_txt = html_txt.replace("<head>", "<head>" + shim, 1)
        elif "<body" in html_txt:
            html_txt = shim + html_txt
        else:
            html_txt = shim + html_txt
        return HTMLResponse(html_txt, status_code=r.status_code)

    resp_headers = {}
    if ct:
        resp_headers["content-type"] = ct
    if "content-disposition" in r.headers:
        resp_headers["content-disposition"] = r.headers["content-disposition"]
    return Response(content=r.content, status_code=r.status_code, headers=resp_headers)


@app.post("/api/projects/{project_id}/stage-edit")
def edit_project_stage(project_id: str, req: StageEditRequest) -> dict:
    """Interactive per-stage editing directly from Flowchart or Traceability Diagram."""
    settings.reload_from_env()
    proj = db.get_project(project_id)
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found.")

    use_demo = req.use_demo_mode or (not settings.has_valid_key())
    tracker = CostTracker()
    llm = UnifiedLLMClient(cost_tracker=tracker, use_demo_mode=use_demo)
    model = get_model_for_tier("fast")

    arts = db.get_artifacts(project_id)
    latest_reqs_raw = next((a["content"] for a in reversed(arts) if a["agent_id"] == "requirements"), None)
    latest_arch_raw = next((a["content"] for a in reversed(arts) if a["agent_id"] == "architect"), None)
    reqs_art = RequirementsArtifact(**latest_reqs_raw) if latest_reqs_raw else None
    arch_art = ArchitectureArtifact(**latest_arch_raw) if latest_arch_raw else None

    current_files = list_workspace_files(project_id)
    create_workspace_snapshot(project_id, f"Before {req.stage} edit")
    changed_summary = ""
    updated_files: list = []

    if req.stage == "requirements" and reqs_art is not None:
        reqs_art, rec = run_requirements_edit_agent(llm, model, reqs_art, req.instruction)
        h = compute_sha256(reqs_art.model_dump())
        db.save_artifact(project_id, "requirements_edit", "requirements", "RequirementsArtifact", reqs_art.model_dump(), h, "verified", rec.model, rec.cost_usd)
        changed_summary = f"Updated requirements ({len(reqs_art.requirements)} items)."
        if req.propagate_to_code and current_files:
            updated_files, code_sum, _ = run_targeted_edit_agent(llm, model, proj["title"], f"Update code & tests for requirement change: {req.instruction}", current_files)
            materialize_files(project_id, updated_files)
            changed_summary += " " + code_sum
    elif req.stage == "architect" and arch_art is not None:
        updated_arch = arch_art.model_copy(update={"data_flow": f"{arch_art.data_flow} | Updated: {req.instruction[:120]}"})
        if not use_demo and reqs_art is not None:
            from backend.agents import run_architect_agent
            updated_arch, rec = run_architect_agent(llm, model, "fast", reqs_art, f"{proj.get('existing_code','')}\nArchitecture Change: {req.instruction}", project_size=proj.get("config", {}).get("project_size", "medium"), project_type=proj.get("config", {}).get("project_type", "python_app"))
        else:
            rec = llm.record_simulated_call("architect", "architecture_edit", model, "fast", 180, 120, 60)
        h = compute_sha256(updated_arch.model_dump())
        db.save_artifact(project_id, "architecture_edit", "architect", "ArchitectureArtifact", updated_arch.model_dump(), h, "verified", rec.model, rec.cost_usd)
        arch_art = updated_arch
        changed_summary = f"Updated architecture plan ({len(arch_art.components)} components)."
        if req.propagate_to_code and current_files:
            updated_files, code_sum, _ = run_targeted_edit_agent(llm, model, proj["title"], f"Update code to match architecture change: {req.instruction}", current_files)
            materialize_files(project_id, updated_files)
            changed_summary += " " + code_sum
    elif req.stage == "documentation" and reqs_art and arch_art:
        all_files = list_workspace_files(project_id)
        audit = analyze_python_files(all_files)
        test_res = run_pytest_sandbox(project_id)
        doc_art, rec = run_documentation_agent(llm, model, "fast", proj["title"], f"{proj['prompt']}\nDocs Note: {req.instruction}", reqs_art, arch_art, all_files, audit, test_res)
        doc_files = [
            GeneratedFile(path="README.md", content=doc_art.readme_md, language="markdown"),
            GeneratedFile(path="docs/DOCUMENTATION.md", content=doc_art.technical_doc_md, language="markdown"),
        ]
        materialize_files(project_id, doc_files)
        updated_files = doc_files
        h = compute_sha256(doc_art.model_dump())
        db.save_artifact(project_id, "documentation_edit", "documentation", "DocumentationArtifact", doc_art.model_dump(), h, "verified", rec.model, rec.cost_usd)
        changed_summary = "Regenerated README.md and docs/DOCUMENTATION.md."
    else:
        if not current_files:
            raise HTTPException(status_code=400, detail="No generated files found to edit yet.")
        target_hint = ["test_app.py"] if req.stage == "tester" else None
        updated_files, changed_summary, rec = run_targeted_edit_agent(llm, model, proj["title"], req.instruction, current_files, target_paths=target_hint)
        materialize_files(project_id, updated_files)

    verified = _reverify_and_persist(
        project_id, proj, tracker=tracker, reqs_art=reqs_art, arch_art=arch_art
    )
    all_files = verified["files"]
    test_res = verified["test_res"]
    atg = verified["atg"]
    db.append_event(project_id, "agent_done", req.stage, "stage_edit", f"[{req.stage}] {changed_summary} | pytest {test_res.passed}/{test_res.total}", {"updated_files": [f.path for f in updated_files]})
    return {
        "ok": True,
        "stage": req.stage,
        "summary": changed_summary,
        "updated_files": [f.path for f in updated_files],
        "tokens_used": tracker.total_prompt_tokens + tracker.total_completion_tokens,
        "test_result": test_res.model_dump(),
        "atg": atg,
    }


@app.post("/api/projects/{project_id}/edit")
def edit_project_onsite(project_id: str, req: EditProjectRequest) -> dict:
    """Apply a targeted change/fix with full runtime context and automatic self-healing repair."""
    settings.reload_from_env()
    proj = db.get_project(project_id)
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found.")

    current_files = list_workspace_files(project_id)
    if not current_files:
        raise HTTPException(status_code=400, detail="Project has no generated files yet.")

    create_workspace_snapshot(project_id, f"Before edit: {req.instruction[:32]}")
    use_demo = req.use_demo_mode or (not settings.has_valid_key())
    tracker = CostTracker()
    llm = UnifiedLLMClient(cost_tracker=tracker, use_demo_mode=use_demo)
    model = get_model_for_tier("fast" if settings.low_cost_mode else "strong")

    proj_type = (proj.get("config") or {}).get("project_type", "python_app")
    pre_test = run_pytest_sandbox(project_id)
    pre_contracts = verify_fullstack_contract(current_files, proj_type)
    live_api_summary = ""
    if proj_type == "fullstack_web" or any("fastapi" in (f.content or "").lower() for f in current_files if f.path.endswith(".py")):
        pre_contracts.extend(verify_live_asgi_runtime(project_id))
        live_api_summary = probe_live_api_summary(project_id)
    pre_logs = "\n".join(get_preview_logs(project_id).get("logs", [])[-25:])

    updated_files, summary, rec = run_targeted_edit_agent(
        llm=llm,
        model=model,
        title=proj["title"],
        instruction=req.instruction,
        workspace_files=current_files,
        target_paths=req.target_files or None,
        pytest_output=f"{pre_test.stdout}\n{pre_test.stderr}",
        preview_logs=pre_logs,
        contract_issues=pre_contracts,
        live_api_summary=live_api_summary,
    )
    if updated_files:
        updated_files = auto_sanitize_generated_files(updated_files)
        materialize_files(project_id, updated_files)

    # Automatic self-healing check after edit: if any test, static audit, contract, or live route broke, repair surgically!
    all_files = list_workspace_files(project_id)
    audit = analyze_python_files(all_files)
    post_contracts = verify_fullstack_contract(all_files, proj_type)
    if proj_type == "fullstack_web" or any("fastapi" in (f.content or "").lower() for f in all_files if f.path.endswith(".py")):
        post_contracts.extend(verify_live_asgi_runtime(project_id))
        live_api_summary = probe_live_api_summary(project_id)
    post_test = run_pytest_sandbox(project_id)

    for attempt in range(1, 3):
        if post_test.executed and post_test.total > 0 and post_test.failed == 0 and post_test.errors == 0 and audit.passed and not post_contracts:
            break
        if use_demo:
            break
        fix_model = get_model_for_tier("strong")
        patch, _prec = run_debugger_agent(
            llm=llm,
            model=fix_model,
            tier="strong",
            iteration=attempt,
            title=proj["title"],
            prompt=proj["prompt"],
            current_files=all_files,
            audit=audit,
            test_result=post_test,
            orphan_reqs=[],
            human_feedback=f"SURGICAL FIX ONLY — preserve all existing layout/features and apply: {req.instruction}",
            project_type=proj_type,
            contract_issues=post_contracts,
            live_api_summary=live_api_summary,
        )
        if patch.files:
            patched = auto_sanitize_generated_files(patch.files)
            materialize_files(project_id, patched)
            updated_files = list({f.path: f for f in (updated_files + patched)}.values())
        all_files = list_workspace_files(project_id)
        audit = analyze_python_files(all_files)
        post_contracts = verify_fullstack_contract(all_files, proj_type)
        if proj_type == "fullstack_web":
            post_contracts.extend(verify_live_asgi_runtime(project_id))
        post_test = run_pytest_sandbox(project_id)

    verified = _reverify_and_persist(project_id, proj, tracker=tracker)
    all_files = verified["files"]
    audit = verified["audit"]
    test_res = verified["test_res"]
    db.append_event(
        project_id,
        "agent_done",
        "coder",
        "targeted_edit",
        f"Edit applied ({model}): {summary} | pytest {test_res.passed}/{test_res.total} passed",
        {"updated_files": [f.path for f in updated_files], "call": rec.to_dict()},
    )
    return {
        "ok": True,
        "summary": summary,
        "updated_files": [f.path for f in updated_files],
        "model_used": model,
        "tokens_used": tracker.total_prompt_tokens + tracker.total_completion_tokens,
        "cost_usd": round(tracker.total_cost_usd, 6),
        "simulated": use_demo,
        "test_result": test_res.model_dump(),
        "security_score": audit.security_score,
        "files": [f.model_dump() for f in all_files],
    }


@app.get("/api/reports/comparison-pdf")
def download_comparison_pdf() -> Response:
    """Generate and stream the Research Paper vs Production Platform comparison PDF."""
    pdf_bytes = build_comparison_pdf_bytes()
    out_path = BASE_DIR / "docs" / "VeriTrace_Research_vs_Production_Report.pdf"
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(pdf_bytes)
    except OSError:
        pass
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="VeriTrace_Research_vs_Production_Report.pdf"'},
    )


# ---------------------------------------------------------------------------
# CoSE-Eval Benchmark & Ablation Lab
# ---------------------------------------------------------------------------
@app.get("/api/benchmarks/tasks")
def get_benchmark_tasks() -> list:
    return COSE_EVAL_TASKS


@app.get("/api/benchmarks/runs")
def get_benchmark_runs() -> list:
    runs = db.list_benchmark_runs(limit=20)
    for r in runs:
        r["latex_table"] = generate_latex_table(r["summary"])
    return runs


@app.post("/api/benchmarks/run")
def execute_benchmark(req: RunBenchmarkRequest) -> dict:
    return run_ablation_benchmark(req)


@app.get("/api/benchmarks/runs/{run_id}/csv", response_class=PlainTextResponse)
def export_benchmark_csv(run_id: str) -> PlainTextResponse:
    for r in db.list_benchmark_runs(limit=50):
        if r["id"] == run_id:
            return PlainTextResponse(
                content=generate_csv_export(r["results"]),
                media_type="text/csv",
                headers={"Content-Disposition": f'attachment; filename="{run_id}.csv"'},
            )
    raise HTTPException(status_code=404, detail="Benchmark run not found.")


# ---------------------------------------------------------------------------
# Built-in Research Paper & Documentation Viewer API
# ---------------------------------------------------------------------------
@app.get("/api/docs/{doc_name}")
def get_research_doc(doc_name: str) -> dict:
    allowed = {
        "paper": "RESEARCH_PAPER_DRAFT.md",
        "literature": "LITERATURE_COMPARISON.md",
        "openai_guide": "OPENAI_SETUP_GUIDE.md",
    }
    if doc_name not in allowed:
        raise HTTPException(status_code=404, detail="Document not found.")
    p = BASE_DIR / "docs" / allowed[doc_name]
    if not p.exists():
        raise HTTPException(status_code=404, detail="Document file missing.")
    return {"name": allowed[doc_name], "content": p.read_text(encoding="utf-8")}
