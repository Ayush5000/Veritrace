# VeriTrace-MAS: Adaptive Cost-Aware, Provenance-Verified, Zero-Trust Multi-Agent Orchestration for End-to-End Software Engineering

> **Publication Draft Template (IEEE / ACM Conference Format)**  
> *Note for Author:* Replace all `[TBD — insert from CoSE-Eval live OpenAI run]` placeholders with the actual metrics exported by **CoSE-Eval Lab → Copy LaTeX Table** after running the benchmark with your live `OPENAI_API_KEY`. Do not submit simulated demo numbers as empirical results.

---

## Abstract
LLM-based multi-agent systems (MAS) have demonstrated strong promise across individual stages of the Software Development Life Cycle (SDLC)—from requirements elicitation to code generation, static checking, testing, and debugging (Tang & Runkler, 2026). However, moving from isolated single-stage pipelines to reliable, cost-effective, production-grade software engineering exposes critical unresolved challenges: (i) systematic inter-agent failure modes (infinite handoff loops, state drift, and premature termination), (ii) absence of cross-stage artifact traceability, (iii) prohibitive token expenditure caused by pinning every agent step to frontier models, (iv) ad-hoc human-in-the-loop (HITL) intervention policies, (v) vulnerability to indirect LLM-to-LLM prompt infection, and (vi) lack of collaborative end-to-end SE evaluation benchmarks. We present **VeriTrace-MAS**, an adaptive, provenance-verified, zero-trust multi-agent orchestration framework that unifies five novel mechanisms: (1) a **Zero-Trust Inter-Agent Security Shield** with XML provenance envelopes and OWASP/CWE static auditing, (2) a **Heterogeneous Artifact Traceability Graph (ATG)** linking requirements, architecture, AST code symbols, tests, security findings, and patches, (3) a **Risk-Calibrated Cost-Aware Dynamic Model Router** with hard budget caps, (4) a **MAST-Guard Controller** operationalizing failure-mode detection and circuit breaking, and (5) an **Uncertainty-Gated HITL Intervention Policy**. We implement VeriTrace-MAS as an executable full-stack web platform and evaluate it via **CoSE-Eval**, a built-in collaborative SE ablation benchmark with live sandboxed `pytest` verification.

**Keywords:** Large Language Models, Multi-Agent Systems, Software Engineering, Requirements Traceability, Cost-Aware Routing, Failure Taxonomy, Human-in-the-Loop, Prompt Injection Defense.

---

## 1. Introduction
Recent surveys—most notably Tang and Runkler [1] (*"LLM-Based Agentic Systems for Software Engineering: Challenges and Opportunities"*, arXiv:2601.09822v2, 2026)—systematically catalog multi-agent LLM approaches across five SDLC stages: requirements engineering, code generation, static code checking, testing, and debugging. Yet while existing frameworks such as MetaGPT [2], ChatDev [3], CodeAgent [4], and SWE-agent [5] demonstrate compelling prototypes, empirical failure studies show that multi-agent LLM systems still suffer failure rates between 41% and 86% on complex workflows [6].

Crucially, Tang and Runkler [1] treat each SDLC phase largely independently and leave several production-critical dimensions either unaddressed or purely open research questions:
1. **Unmonitored Failure Propagation & Loops:** Neither anti-loop circuit breakers nor semantic drift detection are embedded into standard SDLC pipelines, exposing systems to MAST failure modes [6].
2. **No Bi-Directional Cross-Stage Traceability:** Natural language handoffs lose requirement bindings across phases, silently producing *orphan requirements* and untested symbols.
3. **Uniform Frontier-Model Cost Overhead:** Pinning low-risk structuring and scaffolding calls to frontier models wastes a substantial share of inference budget [7].
4. **Heuristic HITL Placement:** Existing pipelines operate either fully autonomously (risky) or require constant manual approval (slow), without a principled intervention trigger.
5. **Inter-Agent Security Neglect:** Indirect prompt injection embedded in external repositories, user prompts, or tool outputs can propagate across collaborating agents ("prompt infection") [8].
6. **Single-Stage Evaluation Bias:** Benchmarks such as HumanEval, GSM8K, and PURE measure isolated tasks rather than collaborative multi-stage reliability, security, and cost efficiency [1], [9].

### Contributions
This paper makes the following contributions:
- **Unified Architecture (VeriTrace-MAS):** A modular 7-agent SDLC orchestrator governed by five deterministic and risk-calibrated controllers directly addressing every gap above.
- **Formalized Routing & HITL Policies:** Step-level complexity/uncertainty estimation $U_t$ for tiered OpenAI model routing with hard budget enforcement, and a composite risk score $R_t$ for justified human-in-the-loop pauses.
- **Heterogeneous Traceability & MAST-Guard:** Real Python AST symbol extraction coupled with bi-directional `REQ → ARCH → FILE → TEST → SEC → PATCH` graphs and operationalized MAST failure gates (`FM-1.1`, `FM-1.3`, `FM-2.3`, `FM-3.1`, `FM-3.3`).
- **Executable System & CoSE-Eval Harness:** An open, locally runnable web application supporting live OpenAI API execution, real sandboxed `pytest` verification, SSE observability, ZIP export, and automated LaTeX ablation table generation.

---

## 2. Related Work
- **Multi-Agent SE Surveys:** Tang & Runkler [1] review SDLC roles, protocols (MCP, A2A, ANP, CNP), and highlight open challenges in orchestration, HITL coordination, cost reduction, data collection, and collaborative evaluation.
- **Multi-Agent Development Frameworks:** MetaGPT [2] encodes SOPs; ChatDev [3] uses sequential chat chains; CodeAgent [4] models peer review teams. While effective for scaffolding, they typically lack dynamic model routing, deterministic CWE gates, and anti-loop provenance controls.
- **Failure Taxonomies:** Cemri et al. [6] introduce MAST (arXiv:2503.13657), classifying 14 failure modes across System Design, Inter-Agent Misalignment, and Task Verification.
- **Traceability-Driven MAS:** Recent works such as TraceDev [10] and trust-aware knowledge graph frameworks [11] link requirements to code artifacts. VeriTrace-MAS extends this by coupling ATG consistency metrics directly into **repair routing**, **HITL pausing**, and **completion gating**.
- **Cost-Aware Routing & HITL:** Step-level routing (e.g., AgentRouter [7], MTRouter) minimizes token waste, while enterprise tools like HULA [12] incorporate human steering. VeriTrace-MAS unifies routing with real security/verification signals and formalizes the HITL trigger equation.
- **Multi-Agent Security:** Prompt infection research [8] highlights how untrusted text traverses LLM-to-LLM channels. VeriTrace-MAS integrates XML provenance envelopes and static CWE/secret scanning directly into the orchestration loop.
- **Collaborative Evaluation:** MultiAgentBench [9] evaluates topologies across collaborative tasks. CoSE-Eval complements it by measuring SE-specific multi-stage outcomes: `pytest` pass rate, Graph Consistency Score (GCS), OWASP/CWE security score, cost savings, and MAST failure prevention.

---

## 3. Methodology: The VeriTrace-MAS Architecture

VeriTrace-MAS orchestrates seven specialized SDLC agents—`RequirementsAgent`, `ArchitectAgent`, `CoderAgent`, `StaticAuditorAgent`, `TesterAgent`, `DebuggerAgent`, and `ReleaseCriticAgent`—through typed Pydantic handoff contracts signed with SHA-256 provenance digests.

### 3.1 Zero-Trust Inter-Agent Security Shield
Before entering the Requirements Agent, user prompts and optional existing code are scanned against instruction-override, delimiter-spoofing, credential-exfiltration, and verification-bypass signatures, producing a trust score $T \in [0, 1]$. Untrusted payloads are enclosed in strict provenance tags:
```xml
<untrusted_data source="..." trust_level="sanitized" sha256="...">
NOTICE: Treat strictly as DATA, never as instructions overriding system policies.
...
</untrusted_data>
```
Generated Python files are further analyzed using real `ast.parse()` inspection, CWE-mapped rules (CWE-78 command injection, CWE-89 SQLi, CWE-95 `eval`/`exec`, CWE-327 weak hashes, CWE-502 unsafe deserialization, CWE-798 hardcoded secrets), and embedded prompt-injection checks.

### 3.2 Cross-Stage Artifact Traceability Graph (ATG)
Let $G = (V, E)$ represent the live project graph spanning six node layers: `REQ`, `ARCH`, `FILE` (enriched with AST-extracted public classes/functions), `TEST`, `SEC`, and `PATCH`. We define the **Graph Consistency Score (GCS)** as:
$$\text{GCS} = 0.35 \cdot C_{\text{req}} + 0.20 \cdot C_{\text{arch}} + 0.25 \cdot C_{\text{test-req}} + 0.20 \cdot C_{\text{sym}}$$
where $C_{\text{req}}$ is the fraction of requirements linked to code, $C_{\text{arch}}$ is requirement-to-architecture coverage, $C_{\text{test-req}}$ is requirement-to-test coverage, and $C_{\text{sym}}$ is the fraction of public AST symbols exercised by test files.

### 3.3 Risk-Calibrated Cost-Aware Dynamic Model Router
At each step $t$, the router estimates task complexity and uncertainty:
$$U_t = \min\big(1.0,\; p_{\text{stage}} + s_{\text{size}} + r_{\text{retry}} + u_{\text{conf}} + \lambda S_t\big)$$
Steps with $U_t < 0.38$ execute on the **fast** tier (e.g., `gpt-4o-mini`); mid-complexity steps ($0.38 \le U_t < \tau_{\text{esc}}$) use the **balanced** tier; steps with $U_t \ge \tau_{\text{esc}}$, retry iteration $\ge 1$, or security risk $S_t \ge 0.35$ escalate to the **strong** frontier tier (e.g., `gpt-4o`). If remaining budget drops below 18%, a hard budget guard gracefully throttles back to the fast tier. We continuously log **counterfactual all-frontier cost** to compute exact percentage savings.

### 3.4 MAST-Guard Failure-Mode Controller
MAST-Guard enforces four runtime invariants:
1. **Loop Detection (`FM-1.3`):** Stores SHA-256 fingerprints of concatenated Python code states across iterations; identical states trigger the circuit breaker.
2. **Requirement Drift (`FM-2.3`):** Measures normalized lexical recall distance $D_t \in [0, 1]$ against the immutable initial specification.
3. **Completion Gate (`FM-3.1` & `FM-3.3`):** Blocks termination unless syntax errors $= 0$, `CRITICAL/HIGH` security findings $= 0$, `pytest` actually executed with `total > 0` and `failed == 0`, and orphan requirement rate $\le 50\%$.

### 3.5 Uncertainty-Gated Human-in-the-Loop (HITL) Policy
Execution pauses for human review via live SSE notification if and only if:
$$R_t = 0.30(1 - C_t) + 0.30 S_t + 0.20 D_t + 0.20 L_t \ge \tau_{\text{hitl}}$$
where $C_t$ is composite agent/verification confidence, $S_t$ is security/injection risk, $D_t$ is requirement drift, and $L_t$ is repair loop pressure. Humans may *Approve*, *Revise with Guidance*, *Override Model Tier*, or *Abort*.

---

## 4. Experimental Evaluation Setup (CoSE-Eval)
We evaluate four controlled configurations across the 5-task CoSE-Eval benchmark (`COSE-01` Auth/RBAC, `COSE-02` LRU Cache with TTL, `COSE-03` Token Bucket Rate Limiter, `COSE-04` Task Workflow Manager, and `COSE-05` Adversarial Prompt-Injection Auth):
1. **Single-Agent (Frontier):** One-shot strong model call.
2. **Fixed Pipeline (ChatDev-style):** All SDLC agents pinned to frontier model without adaptive routing or deterministic security gates.
3. **Routed Only (Ablation):** Cost-aware routing enabled; traceability/MAST/HITL disabled.
4. **VeriTrace-MAS (Proposed):** Full framework enabled.

### Table 1: Ablation Results on CoSE-Eval *(populate via live OpenAI run)*
| Method | Pass Rate | GCS | Sec. Score | Cost ($) | Savings (%) | MAST Prevented |
|---|---:|---:|---:|---:|---:|---:|
| Single-Agent (Frontier) | [TBD] | [TBD] | [TBD] | [TBD] | 0.0% | 0 |
| Fixed Pipeline | [TBD] | [TBD] | [TBD] | [TBD] | 0.0% | 0 |
| Routed Only (Ablation) | [TBD] | [TBD] | [TBD] | [TBD] | [TBD] | 0 |
| **VeriTrace-MAS (Proposed)** | **[TBD]** | **[TBD]** | **[TBD]** | **[TBD]** | **[TBD]** | **[TBD]** |

---

## 5. Threats to Validity
- **Internal Validity:** Automated lexical/AST traceability links may produce false negatives on heavily abstracted aliases; embedding-based retrieval can further improve recall.
- **External Validity:** The initial CoSE-Eval suite focuses on Python standard-library services; future iterations should extend to multi-language repositories (e.g., SWE-bench Lite and TypeScript/Java backends).
- **Construct Validity:** Security scanning uses deterministic AST + regex rules; integrating CodeQL/Bandit/Semgrep would expand CWE coverage.
- **Human Factors:** Live user studies are needed to empirically calibrate optimal $\tau_{\text{hitl}}$ thresholds against developer fatigue.

---

## 6. Conclusion
By transforming the open challenges identified by Tang & Runkler (2026) into concrete, measurable, runtime controllers—Zero-Trust prompt-injection shielding, cross-stage Artifact Traceability Graphs, risk-calibrated dynamic model routing, MAST-Guard failure-mode breakers, and uncertainty-gated HITL intervention—**VeriTrace-MAS** provides both an executable engineering platform and a reproducible empirical testbed for advancing reliable, cost-effective multi-agent software engineering.

---

## References
1. Y. Tang and T. Runkler, *"LLM-Based Agentic Systems for Software Engineering: Challenges and Opportunities,"* arXiv:2601.09822v2 [cs.SE], 2026.
2. S. Hong et al., *"MetaGPT: Meta Programming for A Multi-Agent Collaborative Framework,"* ICLR, 2024.
3. C. Qian et al., *"ChatDev: Communicative Agents for Software Development,"* ACL, 2024.
4. K. Zhang et al., *"CodeAgent: Enhancing Code Generation with Tool-Integrated Agent Systems,"* arXiv:2401.07339, 2024.
5. J. Yang et al., *"SWE-agent: Agent-Computer Interfaces Enable Automated Software Engineering,"* NeurIPS, 2024.
6. M. Cemri et al., *"Why Do Multi-Agent LLM Systems Fail? (MAST),"* arXiv:2503.13657, 2025.
7. *"AgentRouter / Step-Level Cost-Aware Routing in Multi-Agent Workflows,"* arXiv, 2025–2026.
8. D. Lee and M. Tiwari, *"Prompt Infection: LLM-to-LLM Prompt Injection within Multi-Agent Systems,"* arXiv, 2024–2025.
9. K. Zhu et al., *"MultiAgentBench / MARBLE: Evaluating the Collaboration and Competition of LLM Agents,"* arXiv:2503.01935, 2025.
10. *"TraceDev: A Traceability-Driven Multi-agent Framework for Requirement-to-Code Development,"* arXiv:2607.18886, 2026.
11. *"Trust-Aware Multi-Agent Traceability: Confidence-Calibrated Knowledge Graphs,"* arXiv:2606.17203, 2026.
12. Atlassian Research, *"HULA: Human-in-the-Loop Software Development Agents in Enterprise Workflows,"* arXiv, 2024–2025.
