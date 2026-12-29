# Literature Comparison & Novelty Gap Matrix

This matrix explicitly maps what **Tang & Runkler (2026) (`arXiv:2601.09822v2`)** and major related frameworks cover versus what **VeriTrace-MAS** adds as concrete, executable, publishable improvements.

| Capability / Research Dimension | Tang & Runkler (2026) Survey | MetaGPT / ChatDev | SWE-agent | MAST (2025) | TraceDev / Trust-ATG | **VeriTrace-MAS (Ours)** |
|---|---|---|---|---|---|---|
| Multi-Agent SDLC Roles (Req, Arch, Code, Test, Debug) | Reviewed separately (§3.1–3.5) | ✅ Yes | Single-agent ACI | Analysis only | ✅ Yes | ✅ **7 Specialized Agents + Typed Contracts** |
| Real Sandboxed `pytest` Execution Gate | Discussed (§3.4–3.5) | Partial / manual | ✅ Yes | Offline trace judge | Partial | ✅ **Isolated env + timeout + exit-code gate** |
| **Zero-Trust Prompt-Injection Shield** (LLM-to-LLM) | ❌ **Not covered** | ❌ No | ❌ No | ❌ No | ❌ No | ✅ **Regex + XML provenance envelope + trust score** |
| **Static OWASP/CWE + AST Security Audit** | Reviewed conceptually (§3.3) | ❌ No | ❌ No | ❌ No | ❌ No | ✅ **Real `ast.parse` + CWE rules + secret scan** |
| **Cross-Stage Traceability Graph (ATG)** | ❌ **Isolated per stage** | ❌ No | ❌ No | ❌ No | ✅ Core focus | ✅ **Live REQ→ARCH→FILE→TEST→SEC→PATCH + GCS** |
| **MAST Failure-Mode Circuit Breaker** (`FM-1.3`, `2.3`, `3.1`, `3.3`) | ❌ **Not covered** | ❌ No | ❌ No | Taxonomy / offline judge | Partial | ✅ **Live SHA-256 loop breaker, drift & gates** |
| **Cost-Aware Dynamic Model Routing** + Budget Cap | ⚠ Open challenge (§5) | ❌ Fixed model | ❌ Fixed model | ❌ No | ❌ No | ✅ **Step-level $U_t$ router + counterfactual savings** |
| **Risk-Gated Human-in-the-Loop (HITL)** | ⚠ Open challenge (§5) | Optional manual | ❌ No | ❌ No | ❌ No | ✅ **Equation $R_t \ge \tau_{\text{hitl}}$ live SSE pause/resume** |
| **Collaborative Multi-Agent Benchmark Harness** | ⚠ Open challenge (§5) | ❌ No | SWE-bench only | MAST-Data | Custom | ✅ **Built-in CoSE-Eval + CSV & LaTeX export** |
| **Executable Web Orchestration Studio** | ❌ Concept paper | CLI | CLI | Scripts | Research repo | ✅ **Zero-build FastAPI Web IDE + ZIP export** |

## Summary of Publishable Delta Over Tang & Runkler (2026)
If a reviewer asks *"What did you improve that wasn't in the original paper?"*, you have **five crisp, verifiable answers**:
1. **Security & Trust Layer (Completely Absent in [1]):** Defends against indirect prompt infection across agents and enforces CWE-mapped AST static security auditing inside the loop.
2. **Failure-Mode Resilience (Completely Absent in [1]):** Turns the UC Berkeley MAST taxonomy into *live runtime circuit breakers* (SHA-256 loop detection, drift tracking, and deterministic anti-premature-termination gates).
3. **Cross-Stage Artifact Traceability Graph (Unifying Gap in [1]):** Bridges the siloed SDLC stages of §3.1–3.5 with real AST symbols and a measurable Graph Consistency Score (GCS).
4. **Solved Open Challenges of §5 (Cost & HITL):** Implements a dynamic step-level OpenAI model router with hard budget caps + counterfactual savings tracking, AND an uncertainty/risk-gated HITL intervention policy ($R_t$).
5. **Solved Open Challenge of §5 (Collaborative Benchmarking):** Ships **CoSE-Eval**, a reproducible 4-way ablation suite exporting CSV and IEEE/ACM LaTeX tables directly from the web app.
