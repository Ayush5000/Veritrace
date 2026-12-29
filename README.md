# VeriTrace-MAS

**Adaptive Cost-Aware, Provenance-Verified, Zero-Trust Multi-Agent Orchestrator for Software Engineering**

Built as an executable Final Year Project and publishable research system extending **Tang & Runkler (2026)**, *"LLM-Based Agentic Systems for Software Engineering: Challenges and Opportunities"* (`arXiv:2601.09822v2`).

---

## Novel Contributions Beyond the Paper
1. **Zero-Trust Inter-Agent Security Shield** — Defends against LLM-to-LLM prompt infection with regex sanitization, XML provenance envelopes, SHA-256 artifact hashes, and real AST/OWASP/CWE static code analysis.
2. **Heterogeneous Artifact Traceability Graph (ATG)** — Automatically links `REQ → ARCH → FILE/AST-SYMBOL → TEST → SEC → PATCH` and computes orphan requirement rate and Graph Consistency Score (GCS).
3. **Cost-Aware Dynamic Model Router** — Dynamically routes steps between fast (`gpt-4o-mini`) and strong (`gpt-4o`) OpenAI tiers using complexity/uncertainty score $U_t$, enforces hard USD budget caps, and tracks counterfactual all-frontier savings.
4. **MAST-Guard Failure-Mode Controller** — Operationalizes Cemri et al. (2025) MAST failure modes (`FM-1.3` loops, `FM-2.3` drift, `FM-3.1` premature termination, `FM-3.3` false-positive verification) into live runtime circuit breakers.
5. **Uncertainty-Gated Human-in-the-Loop (HITL)** — Pauses live execution via SSE only when composite risk $R_t = 0.30(1-C_t) + 0.30S_t + 0.20D_t + 0.20L_t \ge \tau_{\text{hitl}}$.
6. **CoSE-Eval Research & Ablation Lab** — Compares *Single-Agent*, *Fixed Pipeline*, *Routed Only*, and *VeriTrace-MAS* with real sandboxed `pytest` execution, SVG charts, CSV export, and camera-ready **LaTeX table generation**.

---

## Quick Start (Windows / macOS / Linux)

### Windows (One Click)
Double-click **`start.bat`** (or run `.\start.ps1` in PowerShell).

### Manual Launch
```bash
python -m pip install -r requirements.txt
python run.py
```
The dashboard opens automatically at **`http://127.0.0.1:8000`**.

---

## Where to Put Your OpenAI API Key
See full details in [`docs/OPENAI_SETUP_GUIDE.md`](docs/OPENAI_SETUP_GUIDE.md).

- **Option A (Web UI):** Open **🔑 OpenAI Settings** in the sidebar → paste your `sk-...` key → click **Save Settings & Write .env** → click **Test Connection**.
- **Option B (`.env` file):** Copy `.env.example` to `.env` in this root folder and set:
  ```env
  OPENAI_API_KEY=sk-proj-your-actual-key-here
  ```
- **Option C (Offline Demo Mode):** Leave Demo Simulation Mode checked to preview all graphs, security shields, HITL gates, and real `pytest` sandbox execution at **$0 API cost**.

---

## Run Unit Tests
```bash
pytest -v
```

---

## Publication Artifacts Included
- [`docs/RESEARCH_PAPER_DRAFT.md`](docs/RESEARCH_PAPER_DRAFT.md) — IEEE/ACM paper draft template with equations and references.
- [`docs/LITERATURE_COMPARISON.md`](docs/LITERATURE_COMPARISON.md) — Side-by-side novelty gap matrix vs. Tang & Runkler (2026) and related SOTA.
- [`docs/OPENAI_SETUP_GUIDE.md`](docs/OPENAI_SETUP_GUIDE.md) — OpenAI API key placement & cost breakdown.

---

## Project Structure
```
veritrace-mas/
├── .env.example          # Copy to .env & put OPENAI_API_KEY here
├── requirements.txt      # Python dependencies (no Node build required!)
├── run.py                # Single-command launcher
├── start.bat / .ps1 / .sh
├── backend/
│   ├── config.py         # Settings, .env persistence, OpenAI pricing table
│   ├── db.py             # SQLite persistence
│   ├── schemas.py        # Typed Pydantic inter-agent contracts
│   ├── llm_client.py     # OpenAI API SDK + cost/counterfactual tracker
│   ├── security_shield.py# Zero-Trust injection shield & AST/CWE analyzer
│   ├── traceability.py   # Cross-stage ATG builder & GCS metrics
│   ├── router.py         # Cost-aware U_t router & HITL R_t gate
│   ├── mast_guard.py     # MAST failure-mode detector & circuit breaker
│   ├── sandbox.py        # Workspace writer, pytest runner, ZIP exporter
│   ├── agents.py         # 7 specialized SDLC agents + baseline
│   ├── orchestrator.py   # Adaptive state machine + SSE + HITL pause/resume
│   ├── benchmark.py      # CoSE-Eval ablation harness + CSV/LaTeX exporter
│   └── main.py           # FastAPI server
├── frontend/
│   ├── index.html        # Multi-view research dashboard
│   ├── styles.css        # Modern dark-mode IDE design system
│   └── app.js            # Interactive DAG, ATG graph, SSE stream, charts
├── tests/test_core.py    # Unit tests for all novel controllers
└── docs/                 # Paper draft, gap matrix, OpenAI setup guide
```
