"""Typed Pydantic contracts for inter-agent handoffs and API payloads.

Using explicit typed schemas prevents MAST failure modes such as:
- Information withholding between hops
- Role drift / unstructured handoff loss
- Unverified artifact propagation
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class OrchestrationMode(str, Enum):
    VERITRACE_MAS = "veritrace_mas"       # Proposed full adaptive framework
    ROUTED_NO_GUARD = "routed_no_guard"   # Ablation: dynamic routing only
    FIXED_PIPELINE = "fixed_pipeline"     # Baseline: ChatDev/MetaGPT-style all-frontier fixed pipeline
    SINGLE_AGENT = "single_agent"         # Baseline: single frontier LLM call


class RunStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    PAUSED_HITL = "paused_hitl"
    COMPLETED = "completed"
    FAILED = "failed"
    ABORTED = "aborted"


class AgentId(str, Enum):
    ORCHESTRATOR = "orchestrator"
    SECURITY_SHIELD = "security_shield"
    REQUIREMENTS = "requirements"
    ARCHITECT = "architect"
    CODER = "coder"
    STATIC_AUDITOR = "static_auditor"
    TESTER = "tester"
    DEBUGGER = "debugger"
    DOCUMENTATION = "documentation"
    RELEASE_CRITIC = "release_critic"


class RequirementItem(BaseModel):
    id: str
    title: str
    description: str
    priority: str = "high"  # high | medium | low
    acceptance_criteria: List[str] = Field(default_factory=list)
    type: str = "functional"  # functional | non_functional | security


class RequirementsArtifact(BaseModel):
    project_title: str
    summary: str
    requirements: List[RequirementItem]
    assumptions: List[str] = Field(default_factory=list)
    out_of_scope: List[str] = Field(default_factory=list)
    ambiguity_score: float = 0.2
    confidence: float = 0.85


class ArchitectureComponent(BaseModel):
    id: str
    name: str
    file_path: str
    responsibility: str
    public_symbols: List[str] = Field(default_factory=list)
    satisfies_reqs: List[str] = Field(default_factory=list)
    dependencies: List[str] = Field(default_factory=list)


class ArchitectureArtifact(BaseModel):
    architecture_style: str = "modular_python"
    components: List[ArchitectureComponent]
    data_flow: str = ""
    security_controls: List[str] = Field(default_factory=list)
    test_strategy: str = ""
    confidence: float = 0.85


class GeneratedFile(BaseModel):
    path: str
    content: str
    language: str = "python"
    implements_reqs: List[str] = Field(default_factory=list)
    component_id: Optional[str] = None
    summary: str = ""


class CodeBundleArtifact(BaseModel):
    files: List[GeneratedFile]
    entrypoint: str = "main.py"
    run_instructions: str = ""
    confidence: float = 0.8


class SecurityFinding(BaseModel):
    id: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    category: str
    cwe: Optional[str] = None
    file_path: str
    line: int = 1
    message: str
    remediation: str = ""
    source: str = "static_analyzer"  # static_analyzer | prompt_shield | llm_auditor


class StaticAuditArtifact(BaseModel):
    passed: bool
    syntax_errors: List[str] = Field(default_factory=list)
    findings: List[SecurityFinding] = Field(default_factory=list)
    security_score: float = 1.0  # 0..1
    code_quality_notes: List[str] = Field(default_factory=list)
    confidence: float = 0.9


class TestExecutionResult(BaseModel):
    total: int = 0
    passed: int = 0
    failed: int = 0
    errors: int = 0
    exit_code: int = -1
    duration_sec: float = 0.0
    stdout: str = ""
    stderr: str = ""
    failed_test_names: List[str] = Field(default_factory=list)
    executed: bool = False


class PatchArtifact(BaseModel):
    iteration: int
    root_cause_hypothesis: str
    targeted_files: List[str]
    files: List[GeneratedFile]
    changes_summary: str
    confidence: float = 0.78


class ReleaseReviewArtifact(BaseModel):
    approved: bool
    quality_grade: str = "B"
    summary: str
    remaining_risks: List[str] = Field(default_factory=list)
    deployment_notes: str = ""
    confidence: float = 0.85


class DocumentationArtifact(BaseModel):
    readme_md: str
    technical_doc_md: str
    mermaid_architecture: str = ""
    summary: str = ""
    confidence: float = 0.9


class HandoffEnvelope(BaseModel):
    """Provenance-signed wrapper passed between agents in VeriTrace-MAS."""

    sender: str
    recipient: str
    stage: str
    trust_level: str = "verified"  # untrusted | sanitized | verified
    sha256_hash: str
    model_used: str = ""
    tier: str = "fast"
    timestamp: str = Field(default_factory=utc_now_iso)
    payload_summary: str = ""


class CreateProjectRequest(BaseModel):
    title: str = Field(..., min_length=2, max_length=120)
    prompt: str = Field(..., min_length=10, max_length=12000)
    existing_code: str = ""
    project_type: str = "python_app"  # python_app | fullstack_web
    project_size: str = "medium"  # small (1-2 files) | medium (3-5 files) | large (6-10+ modules)
    tech_stack: Dict[str, Any] = Field(default_factory=dict)
    mode: OrchestrationMode = OrchestrationMode.VERITRACE_MAS
    budget_usd: Optional[float] = Field(default=None, ge=0.01, le=50.0)
    max_repair_iters: Optional[int] = Field(default=None, ge=0, le=6)
    hitl_enabled: bool = True
    hitl_threshold: Optional[float] = Field(default=None, ge=0.1, le=1.0)
    quality_profile: Optional[str] = None  # economy | balanced | high_quality
    use_demo_mode: bool = False
    enable_security_shield: bool = True
    enable_traceability_gate: bool = True
    enable_mast_guard: bool = True


class HITLDecisionRequest(BaseModel):
    decision: str  # approve | revise | escalate_model | abort
    feedback: str = ""
    override_model: Optional[str] = None


class UpdateSettingsRequest(BaseModel):
    llm_provider: Optional[str] = None  # openai | gemini | claude | custom
    openai_api_key: Optional[str] = None
    openai_base_url: Optional[str] = None
    gemini_api_key: Optional[str] = None
    anthropic_api_key: Optional[str] = None
    custom_api_key: Optional[str] = None
    custom_base_url: Optional[str] = None
    fast_model: Optional[str] = None
    balanced_model: Optional[str] = None
    strong_model: Optional[str] = None
    quality_profile: Optional[str] = None  # economy | balanced | high_quality
    low_cost_mode: Optional[bool] = None
    default_budget_usd: Optional[float] = None
    default_max_repair_iters: Optional[int] = None
    default_hitl_threshold: Optional[float] = None
    default_escalation_threshold: Optional[float] = None
    persist_to_env: bool = True


class EditProjectRequest(BaseModel):
    instruction: str = Field(..., min_length=4, max_length=4000)
    target_files: List[str] = Field(default_factory=list)
    use_demo_mode: bool = False


class RunAppRequest(BaseModel):
    entry: str = ""
    args: str = ""
    stdin_text: str = ""


class StageEditRequest(BaseModel):
    stage: str  # requirements | architecture | coder | tester | documentation | static_auditor | debugger
    instruction: str = Field(..., min_length=3, max_length=4000)
    propagate_to_code: bool = True
    use_demo_mode: bool = False


class SaveFileRequest(BaseModel):
    path: str = Field(..., min_length=1, max_length=240)
    content: str = ""


class ProxyApiRequest(BaseModel):
    method: str = "GET"
    path: str = "/"
    body: Optional[Any] = None


class RunBenchmarkRequest(BaseModel):
    task_ids: List[str] = Field(default_factory=list)
    modes: List[OrchestrationMode] = Field(
        default_factory=lambda: [
            OrchestrationMode.SINGLE_AGENT,
            OrchestrationMode.FIXED_PIPELINE,
            OrchestrationMode.ROUTED_NO_GUARD,
            OrchestrationMode.VERITRACE_MAS,
        ]
    )
    use_demo_mode: bool = True
    budget_usd_per_task: float = 0.50
    max_repair_iters: int = 2
