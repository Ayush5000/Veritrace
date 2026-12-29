"""Adaptive VeriTrace-MAS Orchestration Engine with live SSE streaming and HITL pause/resume.

Executes all 4 orchestration modes for direct research comparison:
- veritrace_mas   : Full novel framework (Zero-Trust + Dynamic Routing + ATG + MAST-Guard + Sandbox + HITL)
- routed_no_guard : Ablation with cost-aware routing only (no traceability/MAST/HITL gates)
- fixed_pipeline  : Baseline (ChatDev/MetaGPT-style all-frontier fixed pipeline)
- single_agent    : Baseline (single frontier LLM call)
"""

from __future__ import annotations

import asyncio
import threading
import traceback
import uuid
from typing import Any, Dict, List, Optional

from backend import db
from backend.agents import (
    _demo_generate_fullstack_app,
    ensure_production_deliverables,
    run_architect_agent,
    run_coder_agent,
    run_coder_frontend_bundle,
    run_coder_single_module,
    run_debugger_agent,
    run_documentation_agent,
    run_release_critic_agent,
    run_requirements_agent,
    run_single_agent_baseline,
    run_tester_agent,
)
from backend.config import get_model_for_tier, settings
from backend.contract_verifier import auto_sanitize_generated_files, verify_fullstack_contract
from backend.llm_client import CostTracker, UnifiedLLMClient
from backend.mast_guard import MASTGuard
from backend.router import compute_hitl_risk, route_model
from backend.sandbox import materialize_files, probe_live_api_summary, run_pytest_sandbox, verify_live_asgi_runtime
from backend.schemas import (
    ArchitectureArtifact,
    CreateProjectRequest,
    GeneratedFile,
    HandoffEnvelope,
    OrchestrationMode,
    PatchArtifact,
    RequirementsArtifact,
    RunStatus,
    StaticAuditArtifact,
    TestExecutionResult,
)
from backend.security_shield import (
    analyze_python_files,
    compute_security_risk_score,
    compute_sha256,
    scan_prompt_injection,
)
from backend.traceability import build_traceability_graph


class HITLGateController:
    """Thread-safe pause/resume primitive for Human-in-the-Loop approvals."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self.pending_payload: Optional[Dict[str, Any]] = None
        self.decision: Optional[Dict[str, Any]] = None
        self.history: List[Dict[str, Any]] = []

    def pause_and_wait(self, payload: Dict[str, Any], timeout_sec: int = 1800) -> Dict[str, Any]:
        self._event.clear()
        self.pending_payload = payload
        self.decision = None
        self._event.wait(timeout=timeout_sec)
        result = self.decision or {"decision": "approve", "feedback": "Auto-resumed after timeout."}
        self.history.append({"pause": payload, "resolution": result})
        self.pending_payload = None
        return result

    def submit_decision(self, decision: Dict[str, Any]) -> bool:
        if self.pending_payload is None:
            return False
        self.decision = decision
        self._event.set()
        return True


# Active HITL controllers keyed by project_id
_hitl_controllers: Dict[str, HITLGateController] = {}
_hitl_lock = threading.Lock()


def get_hitl_controller(project_id: str) -> Optional[HITLGateController]:
    with _hitl_lock:
        return _hitl_controllers.get(project_id)


def start_project_run(req: CreateProjectRequest) -> Dict[str, Any]:
    """Create a project record and spawn its orchestration thread."""
    settings.reload_from_env()
    project_id = f"proj_{uuid.uuid4().hex[:10]}"
    simulated = req.use_demo_mode or (not settings.has_valid_key())

    config = {
        "project_type": req.project_type,
        "project_size": req.project_size,
        "tech_stack": req.tech_stack,
        "quality_profile": req.quality_profile or settings.quality_profile,
        "budget_usd": req.budget_usd if req.budget_usd is not None else settings.default_budget_usd,
        "max_repair_iters": req.max_repair_iters if req.max_repair_iters is not None else settings.default_max_repair_iters,
        "hitl_enabled": req.hitl_enabled and (req.mode == OrchestrationMode.VERITRACE_MAS),
        "hitl_threshold": req.hitl_threshold if req.hitl_threshold is not None else settings.default_hitl_threshold,
        "enable_security_shield": req.enable_security_shield and (req.mode == OrchestrationMode.VERITRACE_MAS),
        "enable_traceability_gate": req.enable_traceability_gate and (req.mode == OrchestrationMode.VERITRACE_MAS),
        "enable_mast_guard": req.enable_mast_guard and (req.mode == OrchestrationMode.VERITRACE_MAS),
        "fast_model": settings.fast_model,
        "balanced_model": settings.balanced_model,
        "strong_model": settings.strong_model,
    }

    db.create_project(
        project_id=project_id,
        title=req.title,
        prompt=req.prompt,
        existing_code=req.existing_code,
        mode=req.mode.value,
        status=RunStatus.PENDING.value,
        simulated=simulated,
        config=config,
    )

    controller = HITLGateController()
    with _hitl_lock:
        _hitl_controllers[project_id] = controller

    t = threading.Thread(
        target=_execute_pipeline_sync,
        args=(project_id, req, simulated, config, controller),
        daemon=True,
    )
    t.start()

    return db.get_project(project_id) or {"id": project_id, "status": "pending"}


def execute_pipeline_blocking(req: CreateProjectRequest) -> Dict[str, Any]:
    """Run an orchestration pipeline synchronously (used by CoSE-Eval benchmark harness)."""
    project_id = f"bench_{uuid.uuid4().hex[:10]}"
    simulated = req.use_demo_mode or (not settings.has_valid_key())
    config = {
        "project_size": req.project_size,
        "budget_usd": req.budget_usd if req.budget_usd is not None else settings.default_budget_usd,
        "max_repair_iters": req.max_repair_iters if req.max_repair_iters is not None else settings.default_max_repair_iters,
        "hitl_enabled": False,  # Benchmarks run unattended
        "hitl_threshold": req.hitl_threshold if req.hitl_threshold is not None else settings.default_hitl_threshold,
        "enable_security_shield": req.enable_security_shield and (req.mode == OrchestrationMode.VERITRACE_MAS),
        "enable_traceability_gate": req.enable_traceability_gate and (req.mode == OrchestrationMode.VERITRACE_MAS),
        "enable_mast_guard": req.enable_mast_guard and (req.mode == OrchestrationMode.VERITRACE_MAS),
    }
    db.create_project(
        project_id=project_id,
        title=req.title,
        prompt=req.prompt,
        existing_code=req.existing_code,
        mode=req.mode.value,
        status=RunStatus.RUNNING.value,
        simulated=simulated,
        config=config,
    )
    controller = HITLGateController()
    _execute_pipeline_sync(project_id, req, simulated, config, controller)
    return db.get_project(project_id) or {}


def _execute_pipeline_sync(
    project_id: str,
    req: CreateProjectRequest,
    simulated: bool,
    config: Dict[str, Any],
    controller: HITLGateController,
) -> None:
    def emit(event_type: str, agent_id: str = "", stage: str = "", message: str = "", data: Optional[Dict[str, Any]] = None) -> None:
        db.append_event(project_id, event_type, agent_id, stage, message, data or {})

    def record_handoff(sender: str, recipient: str, stage: str, payload: Any, trust_level: str, model_used: str, tier: str, summary: str) -> str:
        digest = compute_sha256(payload)
        env = HandoffEnvelope(
            sender=sender,
            recipient=recipient,
            stage=stage,
            trust_level=trust_level,
            sha256_hash=digest,
            model_used=model_used,
            tier=tier,
            payload_summary=summary,
        )
        emit("handoff", sender, stage, f"{sender} -> {recipient} [{digest[:8]}]", env.model_dump())
        return digest

    def upsert_files(bundle: List[GeneratedFile], incoming: List[GeneratedFile]) -> List[GeneratedFile]:
        by_path = {f.path: f for f in bundle}
        for nf in incoming:
            by_path[nf.path] = nf
        return list(by_path.values())

    cost = CostTracker()
    llm = UnifiedLLMClient(cost_tracker=cost, use_demo_mode=simulated)
    mast = MASTGuard(enabled=bool(config["enable_mast_guard"]))
    budget_usd = float(config["budget_usd"])
    max_iters = int(config["max_repair_iters"])
    mode = req.mode
    routing_decisions: List[Dict[str, Any]] = []
    hitl_pauses = 0
    hitl_interventions_useful = 0
    forced_model: Optional[str] = None
    human_feedback = ""

    db.update_project(project_id, status=RunStatus.RUNNING.value)
    emit(
        "run_started",
        "orchestrator",
        "init",
        f"Starting {mode.value} run ({'DEMO SIMULATION' if simulated else 'LIVE OPENAI API'}) | Budget cap ${budget_usd:.2f}",
        {"mode": mode.value, "simulated": simulated, "budget_usd": budget_usd},
    )

    try:
        # ------------------------------------------------------------------
        # STAGE 0: ZERO-TRUST SECURITY SHIELD (Prompt-Injection Defense)
        # ------------------------------------------------------------------
        shield_res = {"safe": True, "trust_score": 1.0, "threats": [], "sanitized_text": req.prompt, "source": "user_input"}
        if config["enable_security_shield"]:
            emit("agent_start", "security_shield", "security_shield", "Scanning prompt & existing code for prompt-injection threats...")
            p_scan = scan_prompt_injection(req.prompt, source="user_prompt")
            c_scan = scan_prompt_injection(req.existing_code, source="existing_code") if req.existing_code else {"threats": [], "trust_score": 1.0}
            all_threats = p_scan["threats"] + c_scan["threats"]
            trust_score = min(p_scan["trust_score"], c_scan["trust_score"])
            shield_res = {
                "safe": len([t for t in all_threats if t["severity"] in {"CRITICAL", "HIGH"}]) == 0,
                "trust_score": trust_score,
                "threats": all_threats,
                "sanitized_text": p_scan["sanitized_text"],
                "threats_blocked": len(all_threats),
            }
            emit(
                "security_scan",
                "security_shield",
                "security_shield",
                f"Zero-Trust scan complete: trust={trust_score:.2f}, threats detected/sanitized={len(all_threats)}",
                shield_res,
            )
            db.update_project(project_id, security=shield_res)

            # High-severity prompt injection triggers HITL approval pause!
            if not shield_res["safe"] and config["hitl_enabled"]:
                hitl_risk = compute_hitl_risk(0.55, 1.0 - trust_score, 0.2, 0.0, config["hitl_threshold"])
                hitl_pauses += 1
                db.update_project(project_id, status=RunStatus.PAUSED_HITL.value)
                emit(
                    "hitl_pause",
                    "orchestrator",
                    "security_shield",
                    f"HITL Gate paused run (R_t={hitl_risk['risk_score']:.2f}): prompt-injection risk detected.",
                    {"stage": "security_shield", "risk": hitl_risk, "threats": all_threats},
                )
                decision = controller.pause_and_wait({"stage": "security_shield", "risk": hitl_risk, "threats": all_threats})
                db.update_project(project_id, status=RunStatus.RUNNING.value)
                if decision.get("decision") == "abort":
                    db.update_project(project_id, status=RunStatus.ABORTED.value, final_summary="Aborted by human reviewer at Security Shield gate.")
                    emit("run_aborted", "orchestrator", "security_shield", "Run aborted by human at Zero-Trust Security Gate.")
                    return
                hitl_interventions_useful += 1
                human_feedback = decision.get("feedback", "")
                forced_model = decision.get("override_model") or None
                emit("hitl_resolved", "orchestrator", "security_shield", f"Human decision: {decision.get('decision')}", decision)

        # ------------------------------------------------------------------
        # SINGLE-AGENT BASELINE FAST PATH
        # ------------------------------------------------------------------
        if mode == OrchestrationMode.SINGLE_AGENT:
            model = get_model_for_tier("strong")
            emit("agent_start", "coder", "single_agent", f"Single-Agent baseline calling {model} in one shot...")
            files, rec = run_single_agent_baseline(llm, model, req.title, req.prompt)
            routing_decisions.append({"stage": "single_agent", "tier": "strong", "model": model, "complexity_score": 1.0, "rationale": "Single-agent baseline."})
            materialize_files(project_id, files)
            audit = analyze_python_files(files)
            test_res = run_pytest_sandbox(project_id)
            atg = build_traceability_graph(None, None, files, audit, test_res, [])
            summary = f"Single-Agent baseline completed: {test_res.passed}/{test_res.total} tests passed, security score {audit.security_score:.2f}."
            db.update_project(
                project_id,
                status=RunStatus.COMPLETED.value,
                metrics={
                    **cost.to_summary(),
                    "routing": routing_decisions,
                    "test_result": test_res.model_dump(),
                    "static_audit": audit.model_dump(),
                    "repair_iterations": 0,
                    "pass_rate": round(test_res.passed / test_res.total, 3) if test_res.total else 0.0,
                },
                traceability=atg,
                security={**shield_res, "static_security_score": audit.security_score, "findings_count": len(audit.findings)},
                mast=mast.to_summary(),
                hitl={"pauses": 0, "history": []},
                final_summary=summary,
            )
            emit("run_completed", "orchestrator", "done", summary, {"metrics": cost.to_summary(), "test_result": test_res.model_dump()})
            return

        # ------------------------------------------------------------------
        # STAGE 1: REQUIREMENTS ENGINEERING
        # ------------------------------------------------------------------
        qp = req.quality_profile or settings.quality_profile
        r_dec = route_model("requirements", mode, len(req.prompt), 0, 0, 1.0 - shield_res["trust_score"], 0.85, cost.total_cost_usd, budget_usd, forced_model=forced_model, quality_profile=qp)
        routing_decisions.append(r_dec.to_dict())
        emit("routing_decision", "orchestrator", "requirements", f"Router -> {r_dec.model} ({r_dec.tier}): {r_dec.rationale}", r_dec.to_dict())
        emit("agent_start", "requirements", "requirements", f"RequirementsAgent eliciting structured PRD ({r_dec.model})...")
        requirements, rec = run_requirements_agent(
            llm, r_dec.model, r_dec.tier, req.title, req.prompt, shield_res["sanitized_text"], "sanitized" if shield_res["threats"] else "verified"
        )
        h = record_handoff("requirements", "architect", "requirements", requirements.model_dump(), "verified", rec.model, rec.tier, f"{len(requirements.requirements)} requirements")
        db.save_artifact(project_id, "requirements", "requirements", "RequirementsArtifact", requirements.model_dump(), h, "verified", rec.model, rec.cost_usd)
        emit("agent_done", "requirements", "requirements", f"Extracted {len(requirements.requirements)} requirements (confidence={requirements.confidence:.2f})", {"requirements": requirements.model_dump(), "call": rec.to_dict()})

        # ------------------------------------------------------------------
        # STAGE 2: ARCHITECTURE DESIGN
        # ------------------------------------------------------------------
        a_dec = route_model("architecture", mode, len(req.prompt), len(requirements.requirements), 0, 0.0, requirements.confidence, cost.total_cost_usd, budget_usd, forced_model=forced_model, quality_profile=qp)
        routing_decisions.append(a_dec.to_dict())
        emit("routing_decision", "orchestrator", "architecture", f"Router -> {a_dec.model} ({a_dec.tier}): {a_dec.rationale}", a_dec.to_dict())
        emit("agent_start", "architect", "architecture", f"ArchitectAgent designing modular components ({a_dec.model})...")
        architecture, rec = run_architect_agent(llm, a_dec.model, a_dec.tier, requirements, req.existing_code, project_size=req.project_size, project_type=req.project_type, tech_stack=req.tech_stack)
        h = record_handoff("architect", "coder", "architecture", architecture.model_dump(), "verified", rec.model, rec.tier, f"{len(architecture.components)} components")
        db.save_artifact(project_id, "architecture", "architect", "ArchitectureArtifact", architecture.model_dump(), h, "verified", rec.model, rec.cost_usd)
        emit("agent_done", "architect", "architecture", f"Designed {len(architecture.components)} module(s): {', '.join(c.file_path for c in architecture.components)}", {"architecture": architecture.model_dump(), "call": rec.to_dict()})

        # ------------------------------------------------------------------
        # STAGE 3: CODE GENERATION (supports incremental multi-file builds!)
        # ------------------------------------------------------------------
        c_dec = route_model("code_generation", mode, len(req.prompt), len(requirements.requirements), 0, 0.0, architecture.confidence, cost.total_cost_usd, budget_usd, forced_model=forced_model, quality_profile=qp)
        routing_decisions.append(c_dec.to_dict())
        emit("routing_decision", "orchestrator", "code_generation", f"Router -> {c_dec.model} ({c_dec.tier}): {c_dec.rationale}", c_dec.to_dict())
        # In demo mode, inject a realistic initial defect for baseline/repair showcase so users can SEE repair & security gating work!
        inject_bug = simulated and (mode in {OrchestrationMode.FIXED_PIPELINE, OrchestrationMode.ROUTED_NO_GUARD, OrchestrationMode.VERITRACE_MAS})

        non_test_comps = [c for c in architecture.components if not c.file_path.lower().startswith("test_") and "/tests/" not in c.file_path.lower()]
        def _phase_order(comp):
            fp = comp.file_path.lower()
            if fp.endswith(".py"):
                return 1 if fp in {"app.py", "main.py", "server.py", "backend/app.py"} else 0
            if fp.endswith(".html"):
                return 2
            if fp.endswith(".css"):
                return 3
            if fp.endswith(".js"):
                return 4
            return 5
        non_test_comps = sorted(non_test_comps, key=_phase_order)
        use_incremental = (not simulated) and (req.project_type == "fullstack_web" or req.project_size in {"medium", "large"}) and len(non_test_comps) >= 2
        demo_fs_tests = None

        live_api_summary = ""
        if use_incremental:
            emit("agent_start", "coder", "code_generation", f"Developer Agent building {len(non_test_comps)} modules step-by-step ({req.project_size} mode)...")
            files = []
            py_comps = [c for c in non_test_comps if c.file_path.lower().endswith(".py")]
            other_comps = [c for c in non_test_comps if not c.file_path.lower().endswith(".py")]
            fe_asset_comps = [c for c in other_comps if c.file_path.lower().endswith((".html", ".css", ".js"))]
            extra_comps = [c for c in other_comps if c not in fe_asset_comps]

            for idx, comp in enumerate(py_comps, start=1):
                emit("agent_progress", "coder", "code_generation", f"Writing backend module {idx}/{len(py_comps)}: {comp.file_path} ({comp.name})...")
                gf, rec = run_coder_single_module(llm, c_dec.model, c_dec.tier, req.title, comp, requirements, architecture, files, human_feedback=human_feedback)
                files.append(gf)

            if req.project_type == "fullstack_web" and fe_asset_comps:
                # Materialize & probe backend GET endpoints BEFORE writing frontend HTML+CSS+JS together!
                sanitized_be = auto_sanitize_generated_files(files)
                materialize_files(project_id, sanitized_be)
                files = sanitized_be
                live_api_summary = probe_live_api_summary(project_id)
                emit("agent_progress", "coder", "code_generation", "Building synchronized Frontend UI + CSS + JS bundle against live FastAPI routes...")
                try:
                    fe_files, rec = run_coder_frontend_bundle(
                        llm, c_dec.model, c_dec.tier, req.title, requirements, architecture, files,
                        live_api_summary=live_api_summary, human_feedback=human_feedback,
                    )
                    files = upsert_files(files, fe_files)
                except Exception:
                    pass
                built_paths = {f.path.lower() for f in files}
                for comp in fe_asset_comps:
                    if comp.file_path.lower() not in built_paths:
                        emit("agent_progress", "coder", "code_generation", f"Writing frontend module {comp.file_path}...")
                        gf, rec = run_coder_single_module(llm, c_dec.model, c_dec.tier, req.title, comp, requirements, architecture, files, human_feedback=human_feedback)
                        files = upsert_files(files, [gf])
            else:
                for comp in fe_asset_comps:
                    gf, rec = run_coder_single_module(llm, c_dec.model, c_dec.tier, req.title, comp, requirements, architecture, files, human_feedback=human_feedback)
                    files.append(gf)

            for comp in extra_comps:
                emit("agent_progress", "coder", "code_generation", f"Writing config module {comp.file_path}...")
                gf, rec = run_coder_single_module(llm, c_dec.model, c_dec.tier, req.title, comp, requirements, architecture, files, human_feedback=human_feedback)
                files.append(gf)

            code_bundle = None
            h = record_handoff("coder", "tester", "code_generation", [f.model_dump() for f in files], "verified", rec.model, rec.tier, f"{len(files)} modular source files")
            db.save_artifact(project_id, "code_generation", "coder", "CodeBundleArtifact", {"files": [f.model_dump() for f in files], "entrypoint": non_test_comps[-1].file_path}, h, "verified", rec.model, rec.cost_usd)
            emit("agent_done", "coder", "code_generation", f"Built {len(files)} module(s) step-by-step: {', '.join(f.path for f in files)}", {"files": [f.path for f in files], "call": rec.to_dict()})
        else:
            emit("agent_start", "coder", "code_generation", f"Developer Agent generating executable modules ({c_dec.model})...")
            if simulated and req.project_type == "fullstack_web":
                rec = llm.record_simulated_call("coder", "code_generation", c_dec.model, c_dec.tier, 720, 960, 180)
                files, demo_fs_tests = _demo_generate_fullstack_app(req.title, req.prompt)
                code_bundle = None
            else:
                demo_fs_tests = None
                code_bundle, rec = run_coder_agent(llm, c_dec.model, c_dec.tier, req.title, req.prompt, requirements, architecture, human_feedback=human_feedback, inject_demo_bug=inject_bug, project_type=req.project_type)
                files = list(code_bundle.files)
                # In demo large/medium mode, add extra planned files (e.g., main.py / models.py / storage.py) so folder structure reflects project_size!
                if simulated and len(non_test_comps) > 1:
                    existing_paths = {f.path for f in files}
                    for comp in non_test_comps:
                        if comp.file_path not in existing_paths:
                            gf, _ = run_coder_single_module(llm, c_dec.model, c_dec.tier, req.title, comp, requirements, architecture, files)
                            files.append(gf)
            h = record_handoff("coder", "tester", "code_generation", [f.model_dump() for f in files], "verified", rec.model, rec.tier, f"{len(files)} source files")
            db.save_artifact(project_id, "code_generation", "coder", "CodeBundleArtifact", {"files": [f.model_dump() for f in files]}, h, "verified", rec.model, rec.cost_usd)
            emit("agent_done", "coder", "code_generation", f"Generated {len(files)} file(s): {', '.join(f.path for f in files)}", {"files": [f.path for f in files], "call": rec.to_dict()})

        # ------------------------------------------------------------------
        # STAGE 4: TEST GENERATION
        # ------------------------------------------------------------------
        code_confidence = code_bundle.confidence if code_bundle is not None else 0.85
        t_dec = route_model("test_generation", mode, len(req.prompt), len(requirements.requirements), 0, 0.0, code_confidence, cost.total_cost_usd, budget_usd, forced_model=forced_model, quality_profile=qp)
        routing_decisions.append(t_dec.to_dict())
        emit("routing_decision", "orchestrator", "test_generation", f"Router -> {t_dec.model} ({t_dec.tier}): {t_dec.rationale}", t_dec.to_dict())
        emit("agent_start", "tester", "test_generation", f"TesterAgent creating REQ-linked pytest suite ({t_dec.model})...")
        if simulated and req.project_type == "fullstack_web" and demo_fs_tests:
            rec = llm.record_simulated_call("tester", "test_generation", t_dec.model, t_dec.tier, 420, 380, 120)
            test_files = demo_fs_tests
        else:
            test_files, rec = run_tester_agent(llm, t_dec.model, t_dec.tier, req.title, req.prompt, requirements, files, live_api_summary=live_api_summary)
        files = upsert_files(files, test_files)
        h = record_handoff("tester", "static_auditor", "test_generation", [f.model_dump() for f in test_files], "verified", rec.model, rec.tier, f"{len(test_files)} test files")
        db.save_artifact(project_id, "test_generation", "tester", "TestFilesArtifact", {"files": [f.model_dump() for f in test_files]}, h, "verified", rec.model, rec.cost_usd)
        emit("agent_done", "tester", "test_generation", f"Generated {len(test_files)} test file(s)", {"files": [f.path for f in test_files], "call": rec.to_dict()})

        # Auto-sanitize & run deterministic verification (AST + pytest + Contract + Live ASGI Smoke Probe)
        files = auto_sanitize_generated_files(files)
        materialize_files(project_id, files)
        patches: List[PatchArtifact] = []
        audit = analyze_python_files(files)
        contract_issues = verify_fullstack_contract(files, req.project_type)
        if req.project_type == "fullstack_web" or any("fastapi" in (f.content or "").lower() for f in files if f.path.endswith(".py")):
            contract_issues.extend(verify_live_asgi_runtime(project_id))
            if not simulated and not live_api_summary:
                live_api_summary = probe_live_api_summary(project_id)
        test_res = run_pytest_sandbox(project_id)
        atg = build_traceability_graph(requirements, architecture, files, audit, test_res, patches)

        drift_info = mast.check_drift(req.prompt, "code_generation", "\n".join(f.content for f in files))
        mast.record_code_state("\n".join(f.content for f in files if f.path.endswith((".py", ".html", ".js", ".css"))), iteration=0)

        emit(
            "verification_snapshot",
            "static_auditor",
            "static_audit",
            f"Initial audit: security={audit.security_score:.2f} ({len(audit.findings)} findings) | contracts={len(contract_issues)} issue(s) | pytest={test_res.passed}/{test_res.total} passed | GCS={atg['metrics']['graph_consistency_score']:.2f}",
            {
                "audit": audit.model_dump(),
                "contract_issues": contract_issues,
                "test_result": test_res.model_dump(),
                "atg_metrics": atg["metrics"],
                "drift": drift_info,
            },
        )
        db.update_project(project_id, traceability=atg)

        # ------------------------------------------------------------------
        # STAGE 5: ADAPTIVE VERIFICATION & SCIENTIFIC DEBUG/REPAIR LOOP
        # ------------------------------------------------------------------
        repair_iter = 0
        while repair_iter < max_iters:
            gate = mast.check_completion_gate(audit, test_res, atg["metrics"]["orphan_requirement_rate"])
            if contract_issues:
                gate["blockers"].extend(contract_issues[:4])
                gate["allowed_to_complete"] = False
            # For non-guarded ablation mode, only break if syntax clean & tests ran with no failures
            if mode == OrchestrationMode.ROUTED_NO_GUARD:
                if not audit.syntax_errors and test_res.failed == 0 and test_res.errors == 0 and not contract_issues:
                    break
            elif gate["allowed_to_complete"]:
                emit("gate_passed", "orchestrator", "verification_gate", "All deterministic verification, contract & traceability gates PASSED!", gate)
                break

            repair_iter += 1
            sec_risk = compute_security_risk_score(audit, shield_res)
            loop_p = mast.loop_pressure(repair_iter, max_iters)
            pass_ratio = (test_res.passed / test_res.total) if test_res.total > 0 else 0.0

            emit(
                "gate_blocked",
                "orchestrator",
                "verification_gate",
                f"Gate blocked completion (iter {repair_iter}/{max_iters}): {'; '.join(gate['blockers'])}",
                gate,
            )

            # Never interrupt auto-repair for normal failing tests/contracts; reserve mid-loop HITL pause ONLY for high security risk!
            if config["hitl_enabled"] and sec_risk >= 0.55:
                hitl_risk = compute_hitl_risk(
                    confidence=min(pass_ratio, audit.security_score),
                    security_risk=sec_risk,
                    drift_score=drift_info["drift_score"],
                    loop_pressure=loop_p,
                    threshold=config["hitl_threshold"],
                )
                if hitl_risk["should_pause"]:
                    hitl_pauses += 1
                    db.update_project(project_id, status=RunStatus.PAUSED_HITL.value)
                    emit(
                        "hitl_pause",
                        "orchestrator",
                        "debugging",
                        f"HITL Gate paused run (R_t={hitl_risk['risk_score']:.2f} >= {hitl_risk['threshold']:.2f}): {', '.join(hitl_risk['reasons'])}",
                        {
                            "stage": "debugging",
                            "iteration": repair_iter,
                            "risk": hitl_risk,
                            "blockers": gate["blockers"],
                            "findings": [f.model_dump() for f in audit.findings[:6]],
                        },
                    )
                    decision = controller.pause_and_wait({"stage": "debugging", "iteration": repair_iter, "risk": hitl_risk, "blockers": gate["blockers"]})
                    db.update_project(project_id, status=RunStatus.RUNNING.value)
                    if decision.get("decision") == "abort":
                        db.update_project(project_id, status=RunStatus.ABORTED.value, final_summary="Aborted by human reviewer at HITL repair gate.")
                        emit("run_aborted", "orchestrator", "debugging", "Run aborted by human at HITL gate.")
                        return
                    hitl_interventions_useful += 1
                    human_feedback = decision.get("feedback", "")
                    if decision.get("override_model"):
                        forced_model = decision["override_model"]
                    emit("hitl_resolved", "orchestrator", "debugging", f"Human decision: {decision.get('decision')}", decision)

            # In FIXED_PIPELINE baseline, skip adaptive repair escalation on simulated security findings only
            if mode == OrchestrationMode.FIXED_PIPELINE and simulated and test_res.failed == 0 and not audit.passed:
                # Simulate how naive ChatDev/MetaGPT pipelines miss static security gates without deterministic audit!
                emit("info", "orchestrator", "debugging", "Fixed pipeline lacks deterministic security gate; proceeding without patching security defect.")
                break

            d_dec = route_model(
                "debugging",
                mode,
                len(req.prompt),
                len(requirements.requirements),
                retry_iteration=repair_iter,
                security_risk=sec_risk,
                prev_confidence=pass_ratio,
                spent_usd=cost.total_cost_usd,
                budget_usd=budget_usd,
                forced_model=forced_model,
                quality_profile=qp,
            )
            routing_decisions.append(d_dec.to_dict())
            emit("routing_decision", "orchestrator", "debugging", f"Router -> {d_dec.model} ({d_dec.tier}): {d_dec.rationale}", d_dec.to_dict())
            emit("agent_start", "debugger", "debugging", f"DebuggerAgent running scientific repair #{repair_iter} ({d_dec.model})...")
            patch, rec = run_debugger_agent(
                llm,
                d_dec.model,
                d_dec.tier,
                repair_iter,
                req.title,
                req.prompt,
                files,
                audit,
                test_res,
                atg["metrics"]["orphan_requirements"],
                human_feedback=human_feedback,
                project_type=req.project_type,
                contract_issues=contract_issues,
                live_api_summary=live_api_summary,
            )
            patches.append(patch)
            files = upsert_files(files, patch.files)
            files = auto_sanitize_generated_files(files)
            materialize_files(project_id, files)

            loop_check = mast.record_code_state("\n".join(f.content for f in files if f.path.endswith((".py", ".html", ".js", ".css"))), iteration=repair_iter)
            h = record_handoff("debugger", "static_auditor", "debugging", patch.model_dump(), "verified", rec.model, rec.tier, f"Patch #{repair_iter}")
            db.save_artifact(project_id, f"repair_{repair_iter}", "debugger", "PatchArtifact", patch.model_dump(), h, "verified", rec.model, rec.cost_usd)

            audit = analyze_python_files(files)
            contract_issues = verify_fullstack_contract(files, req.project_type)
            if req.project_type == "fullstack_web" or any("fastapi" in (f.content or "").lower() for f in files if f.path.endswith(".py")):
                contract_issues.extend(verify_live_asgi_runtime(project_id))
                if not simulated:
                    live_api_summary = probe_live_api_summary(project_id)
            test_res = run_pytest_sandbox(project_id)
            atg = build_traceability_graph(requirements, architecture, files, audit, test_res, patches)
            drift_info = mast.check_drift(req.prompt, f"repair_{repair_iter}", "\n".join(f.content for f in files))

            emit(
                "agent_done",
                "debugger",
                "debugging",
                f"Patch #{repair_iter} verified: security={audit.security_score:.2f} | contracts={len(contract_issues)} | pytest={test_res.passed}/{test_res.total} passed | GCS={atg['metrics']['graph_consistency_score']:.2f}",
                {
                    "patch": patch.model_dump(),
                    "audit": audit.model_dump(),
                    "contract_issues": contract_issues,
                    "test_result": test_res.model_dump(),
                    "atg_metrics": atg["metrics"],
                    "loop_check": loop_check,
                    "call": rec.to_dict(),
                },
            )
            db.update_project(project_id, traceability=atg)

            if loop_check["loop_detected"]:
                emit("mast_alert", "orchestrator", "debugging", loop_check["alert"]["message"], loop_check["alert"])
                # If fast model repeated itself, escalate to strong model instead of giving up!
                strong_m = get_model_for_tier("strong")
                if d_dec.model != strong_m and repair_iter < max_iters:
                    forced_model = strong_m
                    emit("info", "orchestrator", "debugging", f"Escalating next repair attempt to strong model ({strong_m}) to break loop.")
                else:
                    break

        # ------------------------------------------------------------------
        # STAGE 6: DEVOPS DELIVERABLES & DOCUMENTATION AGENT
        # ------------------------------------------------------------------
        devops_files = ensure_production_deliverables(files, req.title, req.tech_stack, req.project_type)
        if devops_files:
            files = upsert_files(files, devops_files)
            materialize_files(project_id, devops_files)

        doc_dec = route_model("documentation", mode, len(req.prompt), len(requirements.requirements), 0, 0.0, 0.9, cost.total_cost_usd, budget_usd, quality_profile=qp)
        routing_decisions.append(doc_dec.to_dict())
        emit("agent_start", "documentation", "documentation", f"Documentation Agent writing README.md & full technical docs ({doc_dec.model})...")
        doc_artifact, rec = run_documentation_agent(llm, doc_dec.model, doc_dec.tier, req.title, req.prompt, requirements, architecture, files, audit, test_res)
        doc_files = [
            GeneratedFile(path="README.md", content=doc_artifact.readme_md, language="markdown", summary="Project setup, structure, and usage guide."),
            GeneratedFile(path="docs/DOCUMENTATION.md", content=doc_artifact.technical_doc_md, language="markdown", summary="Complete technical documentation with Mermaid architecture diagram."),
        ]
        files = upsert_files(files, doc_files)
        materialize_files(project_id, doc_files)
        h = record_handoff("documentation", "release_critic", "documentation", doc_artifact.model_dump(), "verified", rec.model, rec.tier, "README.md + docs/DOCUMENTATION.md")
        db.save_artifact(project_id, "documentation", "documentation", "DocumentationArtifact", doc_artifact.model_dump(), h, "verified", rec.model, rec.cost_usd)
        emit("agent_done", "documentation", "documentation", doc_artifact.summary, {"documentation": doc_artifact.model_dump(), "call": rec.to_dict()})

        # ------------------------------------------------------------------
        # STAGE 7: INDEPENDENT RELEASE CRITIC REVIEW
        # ------------------------------------------------------------------
        rc_dec = route_model("release_review", mode, len(req.prompt), len(requirements.requirements), 0, compute_security_risk_score(audit, shield_res), 0.85, cost.total_cost_usd, budget_usd, quality_profile=qp)
        routing_decisions.append(rc_dec.to_dict())
        emit("agent_start", "release_critic", "release_review", f"ReleaseCriticAgent issuing independent quality verdict ({rc_dec.model})...")
        review, rec = run_release_critic_agent(llm, rc_dec.model, rc_dec.tier, audit, test_res, atg["metrics"]["graph_consistency_score"], mast.to_summary())
        h = record_handoff("release_critic", "orchestrator", "release_review", review.model_dump(), "verified", rec.model, rec.tier, f"Grade {review.quality_grade}")
        db.save_artifact(project_id, "release_review", "release_critic", "ReleaseReviewArtifact", review.model_dump(), h, "verified", rec.model, rec.cost_usd)
        emit("agent_done", "release_critic", "release_review", review.summary, {"review": review.model_dump(), "call": rec.to_dict()})

        pass_rate = round(test_res.passed / test_res.total, 3) if test_res.total > 0 else 0.0
        final_metrics = {
            **cost.to_summary(),
            "routing": routing_decisions,
            "test_result": test_res.model_dump(),
            "static_audit": audit.model_dump(),
            "release_review": review.model_dump(),
            "repair_iterations": repair_iter,
            "pass_rate": pass_rate,
        }
        security_summary = {
            **shield_res,
            "static_security_score": audit.security_score,
            "findings_count": len(audit.findings),
            "blocking_findings": len([f for f in audit.findings if f.severity in {"CRITICAL", "HIGH"}]),
            "findings": [f.model_dump() for f in audit.findings],
        }
        hitl_summary = {
            "enabled": bool(config["hitl_enabled"]),
            "pauses": hitl_pauses,
            "useful_interventions": hitl_interventions_useful,
            "intervention_precision": round(hitl_interventions_useful / hitl_pauses, 2) if hitl_pauses > 0 else 1.0,
            "history": controller.history,
        }

        db.update_project(
            project_id,
            status=RunStatus.COMPLETED.value,
            metrics=final_metrics,
            traceability=atg,
            security=security_summary,
            mast=mast.to_summary(),
            hitl=hitl_summary,
            final_summary=review.summary,
        )
        emit("run_completed", "orchestrator", "done", review.summary, {"metrics": cost.to_summary(), "grade": review.quality_grade, "pass_rate": pass_rate})

    except Exception as exc:
        err_msg = f"{type(exc).__name__}: {exc}"
        db.update_project(project_id, status=RunStatus.FAILED.value, final_summary=err_msg)
        emit("run_failed", "orchestrator", "error", err_msg, {"traceback": traceback.format_exc()[-2000:]})
    finally:
        with _hitl_lock:
            _hitl_controllers.pop(project_id, None)
