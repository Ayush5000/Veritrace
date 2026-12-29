"""Zero-dependency pure-Python PDF report generator for VeriTrace SE.

Generates a multi-page comparison PDF detailing:
1. Baseline features & open challenges from Tang & Runkler (2026), arXiv:2601.09822v2.
2. Novel research mechanisms added (Zero-Trust Shield, ATG, U_t Router, MAST-Guard, R_t HITL, CoSE-Eval).
3. Production-ready & market-level engineering upgrades (Interactive IDE, Snapshots, Live App Preview,
   Auto-Fix Debugging, Markdown Docs, API Explorer, and DevOps Deliverables).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List, Tuple


def _ascii_safe(text: str) -> str:
    """Normalize text strictly into printable WinAnsi ASCII for PDF Type1 fonts."""
    replacements = {
        "—": "--",
        "–": "-",
        "→": "->",
        "←": "<-",
        "≥": ">=",
        "≤": "<=",
        "×": "x",
        "•": "-",
        "“": '"',
        "”": '"',
        "‘": "'",
        "’": "'",
        "…": "...",
        "§": "Sec.",
    }
    for k, v in replacements.items():
        text = text.replace(k, v)
    return "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in text)


def _pdf_escape(text: str) -> str:
    safe = _ascii_safe(text)
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class _PDFCanvasBuilder:
    """Lightweight multi-page PDF 1.4 layout & drawing engine (Letter 612x792)."""

    WIDTH = 612.0
    HEIGHT = 792.0
    MARGIN_X = 46.0
    TOP_Y = 742.0
    BOTTOM_Y = 56.0
    CONTENT_W = 612.0 - 92.0

    def __init__(self, doc_title: str) -> None:
        self.doc_title = _ascii_safe(doc_title)
        self.pages: List[List[str]] = []
        self.cmds: List[str] = []
        self.y = self.TOP_Y
        self._new_page()

    def _new_page(self) -> None:
        if self.cmds:
            self.pages.append(self.cmds)
        self.cmds = []
        self.y = self.TOP_Y

    def ensure_space(self, needed: float) -> None:
        if self.y - needed < self.BOTTOM_Y:
            self._new_page()
            self.add_running_header()

    def add_running_header(self) -> None:
        self._rect(0, 766, self.WIDTH, 26, fill=(0.06, 0.09, 0.16))
        self._text(self.MARGIN_X, 775, "VeriTrace SE  |  Research Baseline vs Production Platform Report", size=8.5, font="F2", color=(0.58, 0.72, 0.90))
        self.y = 736.0

    def _rect(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        fill: Tuple[float, float, float] | None = None,
        stroke: Tuple[float, float, float] | None = None,
        line_w: float = 0.8,
    ) -> None:
        if fill is not None:
            self.cmds.append(f"{fill[0]:.3f} {fill[1]:.3f} {fill[2]:.3f} rg {x:.1f} {y:.1f} {w:.1f} {h:.1f} re f")
        if stroke is not None:
            self.cmds.append(f"{line_w:.2f} w {stroke[0]:.3f} {stroke[1]:.3f} {stroke[2]:.3f} RG {x:.1f} {y:.1f} {w:.1f} {h:.1f} re S")

    def _line(self, x1: float, y1: float, x2: float, y2: float, color: Tuple[float, float, float], width: float = 0.8) -> None:
        self.cmds.append(f"{width:.2f} w {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} RG {x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S")

    def _text(
        self,
        x: float,
        y: float,
        text: str,
        size: float = 10.0,
        font: str = "F1",
        color: Tuple[float, float, float] = (0.12, 0.16, 0.23),
    ) -> None:
        self.cmds.append(
            f"BT /{font} {size:.1f} Tf {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg 1 0 0 1 {x:.1f} {y:.1f} Tm ({_pdf_escape(text)}) Tj ET"
        )

    @staticmethod
    def wrap_text(text: str, max_width: float, font_size: float, mono: bool = False) -> List[str]:
        char_factor = 0.60 if mono else 0.50
        max_chars = max(18, int(max_width / (font_size * char_factor)))
        words = _ascii_safe(text).split()
        if not words:
            return [""]
        lines: List[str] = []
        cur = words[0]
        for w in words[1:]:
            if len(cur) + 1 + len(w) <= max_chars:
                cur += " " + w
            else:
                lines.append(cur)
                cur = w
        lines.append(cur)
        return lines

    def cover_banner(self, title: str, subtitle: str, meta_line: str) -> None:
        self._rect(0, 646, self.WIDTH, 146, fill=(0.06, 0.10, 0.19))
        self._rect(0, 642, self.WIDTH, 4, fill=(0.15, 0.52, 0.96))
        self._text(self.MARGIN_X, 748, "ARCHITECTURE, RESEARCH & PRODUCTION CAPABILITY REPORT", size=9.0, font="F2", color=(0.35, 0.75, 0.98))
        self._text(self.MARGIN_X, 718, title, size=20.0, font="F2", color=(1.0, 1.0, 1.0))
        self._text(self.MARGIN_X, 694, subtitle, size=10.5, font="F1", color=(0.82, 0.88, 0.96))
        self._text(self.MARGIN_X, 666, meta_line, size=8.8, font="F3", color=(0.62, 0.74, 0.89))
        self.y = 620.0

    def section_heading(self, num: str, title: str) -> None:
        self.ensure_space(34)
        self.y -= 6
        self._rect(self.MARGIN_X, self.y - 4, 4, 16, fill=(0.15, 0.45, 0.92))
        self._text(self.MARGIN_X + 12, self.y, f"{num}  {title}", size=13.0, font="F2", color=(0.08, 0.14, 0.25))
        self._line(self.MARGIN_X, self.y - 8, self.MARGIN_X + self.CONTENT_W, self.y - 8, (0.84, 0.88, 0.93), 0.7)
        self.y -= 24

    def paragraph(self, text: str, size: float = 9.8, color: Tuple[float, float, float] = (0.18, 0.22, 0.30)) -> None:
        lines = self.wrap_text(text, self.CONTENT_W, size)
        self.ensure_space(len(lines) * 14 + 6)
        for ln in lines:
            self._text(self.MARGIN_X, self.y, ln, size=size, font="F1", color=color)
            self.y -= 14
        self.y -= 4

    def bullet(self, lead: str, body: str, badge_color: Tuple[float, float, float] = (0.15, 0.45, 0.92)) -> None:
        full = f"{lead}: {body}" if lead else body
        lines = self.wrap_text(full, self.CONTENT_W - 18, 9.5)
        self.ensure_space(len(lines) * 13.5 + 5)
        self._rect(self.MARGIN_X + 2, self.y + 1.5, 5, 5, fill=badge_color)
        for idx, ln in enumerate(lines):
            if idx == 0 and lead and ":" in ln:
                part_l, part_r = ln.split(":", 1)
                self._text(self.MARGIN_X + 14, self.y, part_l + ":", size=9.5, font="F2", color=(0.09, 0.14, 0.24))
                offset = len(part_l + ":") * 9.5 * 0.53 + 3
                self._text(self.MARGIN_X + 14 + offset, self.y, part_r, size=9.5, font="F1", color=(0.20, 0.25, 0.33))
            else:
                self._text(self.MARGIN_X + 14, self.y, ln, size=9.5, font="F1", color=(0.20, 0.25, 0.33))
            self.y -= 13.5
        self.y -= 3

    def kpi_strip(self, cards: List[Tuple[str, str, str]]) -> None:
        self.ensure_space(58)
        n = len(cards)
        gap = 10.0
        card_w = (self.CONTENT_W - gap * (n - 1)) / n
        top = self.y
        for i, (label, val, sub) in enumerate(cards):
            x = self.MARGIN_X + i * (card_w + gap)
            self._rect(x, top - 48, card_w, 48, fill=(0.95, 0.97, 1.0), stroke=(0.80, 0.86, 0.95), line_w=0.8)
            self._rect(x, top - 3, card_w, 3, fill=(0.15, 0.45, 0.92))
            self._text(x + 8, top - 16, label, size=7.8, font="F2", color=(0.35, 0.43, 0.55))
            self._text(x + 8, top - 31, val, size=12.0, font="F2", color=(0.07, 0.15, 0.30))
            self._text(x + 8, top - 43, sub, size=7.4, font="F1", color=(0.40, 0.48, 0.58))
        self.y = top - 62

    def comparison_table(self, headers: Tuple[str, str, str], rows: List[Tuple[str, str, str]]) -> None:
        col_w = (128.0, 178.0, self.CONTENT_W - 306.0)
        col_x = (self.MARGIN_X, self.MARGIN_X + col_w[0], self.MARGIN_X + col_w[0] + col_w[1])

        def draw_header() -> None:
            self._rect(self.MARGIN_X, self.y - 18, self.CONTENT_W, 20, fill=(0.09, 0.15, 0.27))
            for idx, h_txt in enumerate(headers):
                self._text(col_x[idx] + 6, self.y - 12, h_txt, size=8.5, font="F2", color=(1.0, 1.0, 1.0))
            self.y -= 20

        self.ensure_space(46)
        draw_header()

        for r_idx, (c1, c2, c3) in enumerate(rows):
            l1 = self.wrap_text(c1, col_w[0] - 10, 8.6)
            l2 = self.wrap_text(c2, col_w[1] - 10, 8.5)
            l3 = self.wrap_text(c3, col_w[2] - 10, 8.5)
            max_lines = max(len(l1), len(l2), len(l3))
            row_h = max(20.0, max_lines * 11.5 + 8.0)

            if self.y - row_h < self.BOTTOM_Y:
                self._new_page()
                self.add_running_header()
                draw_header()

            bg = (0.97, 0.98, 1.0) if r_idx % 2 == 0 else (1.0, 1.0, 1.0)
            self._rect(self.MARGIN_X, self.y - row_h, self.CONTENT_W, row_h, fill=bg, stroke=(0.86, 0.90, 0.95), line_w=0.5)
            self._line(col_x[1], self.y, col_x[1], self.y - row_h, (0.86, 0.90, 0.95), 0.5)
            self._line(col_x[2], self.y, col_x[2], self.y - row_h, (0.86, 0.90, 0.95), 0.5)

            for i, ln in enumerate(l1):
                self._text(col_x[0] + 6, self.y - 12 - i * 11.5, ln, size=8.6, font="F2", color=(0.08, 0.14, 0.25))
            for i, ln in enumerate(l2):
                self._text(col_x[1] + 6, self.y - 12 - i * 11.5, ln, size=8.5, font="F1", color=(0.35, 0.38, 0.44))
            for i, ln in enumerate(l3):
                self._text(col_x[2] + 6, self.y - 12 - i * 11.5, ln, size=8.5, font="F1", color=(0.05, 0.35, 0.22))

            self.y -= row_h
        self.y -= 8

    def page_break(self) -> None:
        self._new_page()
        self.add_running_header()

    def build_bytes(self) -> bytes:
        all_pages = list(self.pages)
        if self.cmds:
            all_pages.append(self.cmds)

        total_pages = len(all_pages)
        # Add clean running footers to every page before assembling
        for idx, p_cmds in enumerate(all_pages, start=1):
            p_cmds.append(f"0.6 w 0.84 0.88 0.93 RG {self.MARGIN_X:.1f} 38.0 m {self.MARGIN_X + self.CONTENT_W:.1f} 38.0 l S")
            footer_l = "VeriTrace SE (Production Multi-Agent SE Platform) - Built on Tang & Runkler (2026)"
            footer_r = f"Page {idx} of {total_pages}"
            p_cmds.append(f"BT /F1 8.0 Tf 0.42 0.48 0.58 rg 1 0 0 1 {self.MARGIN_X:.1f} 26.0 Tm ({_pdf_escape(footer_l)}) Tj ET")
            p_cmds.append(f"BT /F2 8.0 Tf 0.25 0.35 0.50 rg 1 0 0 1 516.0 26.0 Tm ({_pdf_escape(footer_r)}) Tj ET")

        # Assemble PDF objects deterministically with exact byte offsets
        # Obj 1: Catalog, Obj 2: Pages, Obj 3: F1 Helvetica, Obj 4: F2 Helvetica-Bold, Obj 5: F3 Courier
        objects: Dict[int, bytes] = {}
        objects[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
        objects[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
        objects[4] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
        objects[5] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"

        page_obj_ids: List[int] = []
        next_id = 6
        for p_cmds in all_pages:
            stream_bytes = ("\n".join(p_cmds) + "\n").encode("latin-1", errors="replace")
            content_id = next_id
            page_id = next_id + 1
            next_id += 2
            objects[content_id] = (
                f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
                + stream_bytes
                + b"endstream"
            )
            objects[page_id] = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {int(self.WIDTH)} {int(self.HEIGHT)}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
            page_obj_ids.append(page_id)

        kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
        objects[2] = f"<< /Type /Pages /Kids [{kids_str}] /Count {len(page_obj_ids)} >>".encode("ascii")

        max_id = max(objects.keys())
        buf = bytearray(b"%PDF-1.4\n")
        offsets: Dict[int, int] = {}
        for oid in range(1, max_id + 1):
            offsets[oid] = len(buf)
            buf.extend(f"{oid} 0 obj\n".encode("ascii"))
            buf.extend(objects[oid])
            buf.extend(b"\nendobj\n")

        xref_pos = len(buf)
        buf.extend(f"xref\n0 {max_id + 1}\n".encode("ascii"))
        buf.extend(b"0000000000 65535 f \n")
        for oid in range(1, max_id + 1):
            buf.extend(f"{offsets[oid]:010d} 00000 n \n".encode("ascii"))

        buf.extend(
            (
                f"trailer\n<< /Size {max_id + 1} /Root 1 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(buf)


def build_comparison_pdf_bytes() -> bytes:
    """Create the complete Research Paper Baseline vs Production Platform comparison PDF."""
    pdf = _PDFCanvasBuilder("VeriTrace SE - Research Paper vs Production Platform Report")
    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d UTC")

    # ---------------- PAGE 1: EXECUTIVE SUMMARY ----------------
    pdf.cover_banner(
        title="VeriTrace SE: From Research Paper to Production Platform",
        subtitle="Comparative Technical Report: Baseline Paper (Tang & Runkler, 2026) vs. Market-Ready Multi-Agent System",
        meta_line=f"Base Reference: arXiv:2601.09822v2 [cs.SE]  |  System: VeriTrace SE  |  Generated: {date_str}",
    )

    pdf.kpi_strip([
        ("MULTI-PROVIDER AI", "OpenAI / Gemini / Claude", "+ Custom / DeepSeek / Ollama"),
        ("SE SDLC ENGINE", "6 Phases / 9 Agents", "Plan->Design->Build->Verify->Heal->Ship"),
        ("RUNTIME GUARANTEE", "Contract + ASGI Smoke", "AST Interface Check + TestClient Probe"),
        ("PRODUCTION STUDIO", "Full-Stack IDE", "Flagship Presets, Live Preview, Snapshots"),
    ])

    pdf.section_heading("1.", "Executive Overview & Transformation")
    pdf.paragraph(
        "The foundational paper by Yongjian Tang and Thomas Runkler (2026), 'LLM-Based Agentic Systems for Software Engineering: "
        "Challenges and Opportunities' (arXiv:2601.09822v2), is a conceptual survey categorizing LLM multi-agent systems across five "
        "isolated Software Development Life Cycle (SDLC) stages: Requirements Engineering, Code Generation, Static Code Checking, Testing, "
        "and Debugging. While the paper synthesizes academic frameworks, benchmarks, and protocols, it remains non-executable and explicitly "
        "leaves major real-world engineering challenges unresolved."
    )
    pdf.paragraph(
        "VeriTrace SE transforms that conceptual roadmap into an executable, production-hardened, market-ready Multi-Agent Software "
        "Engineering Platform. Beyond solving the research paper's open challenges (cost optimization, risk-gated Human-in-the-Loop control, "
        "security against prompt infection, failure-mode prevention, and cross-stage traceability), VeriTrace SE delivers an end-to-end "
        "product studio comparable to modern AI app builders: stack-driven auto-prompting, interactive editable agent flowcharts, live "
        "on-site full-stack preview, live API endpoint testing, editable code IDE with version snapshots/rollback, automated "
        "self-healing pytest loops, formatted documentation, and container/CI DevOps scaffolding."
    )

    pdf.section_heading("2.", "What Was Covered in the Original Research Paper (Baseline Scope)")
    pdf.bullet("Section 3.1 - Requirements Engineering", "Reviewed elicitation/modeling agents (e.g., MARE, SpecGen, use-story generators) purely in isolation without downstream AST bindings.")
    pdf.bullet("Section 3.2 - Code Generation", "Surveyed CoT planning (CodeCoT, PairCoder) and iterative feedback patterns across generic developer/reviewer roles.")
    pdf.bullet("Section 3.3 - Static Code Checking", "Reviewed conceptual vulnerability detection and LLM peer review (GPTLENS, LLIFT, CodeAgent) without unified runtime blocking gates.")
    pdf.bullet("Section 3.4 - Testing & Quality Assurance", "Surveyed isolated unit-test repair (CoverUp) and API/GUI test agents (WhiteFox, RESTSpecIT, GPTDroid).")
    pdf.bullet("Section 3.5 - Debugging", "Discussed fault localization (AgentFL, AUTOFL) and hypothesis-driven repair (AutoSD, ChatRepair, CigaR).")
    pdf.bullet("Section 4 - Models, Benchmarks & Protocols", "Contrasted proprietary (GPT-5, Gemini-3-pro, Claude-v4.5) vs. open models (LLaMA-4, DeepSeek-V3/R1), single-task benchmarks (PURE, PROMISE, HumanEval, GSM8K, BugBench, Tests4Py), and agent protocols (MCP, A2A, ANP, CNP).")
    pdf.bullet("Section 5 - Five Unresolved Open Challenges", "Identified five open problems WITHOUT working software implementations: (1) deeper SE-specific agent roles & security, (2) human-agent coordination & intervention timing, (3) collecting end-to-end SDLC provenance/runtime data, (4) reducing LLM computational costs, and (5) multi-agent collaborative evaluation.")

    # ---------------- PAGE 2: SIDE-BY-SIDE COMPARISON MATRIX ----------------
    pdf.page_break()
    pdf.section_heading("3.", "Feature-by-Feature Comparison: Research Paper vs. VeriTrace SE")
    pdf.paragraph(
        "The matrix below contrasts what existed conceptually in the baseline paper versus the concrete engineering, research, "
        "and market-ready capabilities built and running in VeriTrace SE today."
    )

    pdf.comparison_table(
        ("Capability Dimension", "Original Paper (Tang & Runkler, 2026)", "VeriTrace SE (Production & Market Upgrade)"),
        [
            ("System Form & Execution",
             "Conceptual literature survey PDF only; no runnable code, API, UI, or database.",
             "Full-stack FastAPI + SQLite + Interactive Web IDE; single-command launcher with clean server shutdown lifespan & health diagnostics."),
            ("SDLC Agent Pipeline",
             "Reviewed 5 stages separately (Req, Code, Static, Test, Debug) with conceptual agent roles.",
             "9 coordinated executable stages: Security Shield -> Requirements -> Architect -> Incremental Developer -> QA Tester -> Static Auditor -> Debugger -> Docs Writer -> Release Critic."),
            ("Prompt Injection & Zero-Trust",
             "NOT COVERED against indirect LLM-to-LLM prompt infection or delimiter spoofing.",
             "Zero-Trust Shield scans prompts/code, assigns trust score T, wraps inputs in SHA-256 XML <untrusted_data> envelopes, and blocks credential exfiltration."),
            ("Static Security Gate",
             "Discussed LLM code review conceptually without deterministic CWE enforcement.",
             "Real Python ast.parse() + regex CWE rules (CWE-78, 89, 95, 327, 502, 798, 74) that block unsafe builds until fixed."),
            ("Auto-Healing Test & Debug Loop",
             "Reviewed ChatRepair/AutoSD concepts offline without runtime escalation guarantees.",
             "Automated pytest sandbox fixes failing tests/code immediately (no premature HITL block), escalates from fast tier to strong gpt-4o on repetition, plus 1-click Auto-Fix endpoint."),
            ("Traceability Across Stages",
             "Each SDLC stage studied in isolation; no cross-stage artifact link model.",
             "Live Artifact Traceability Graph (REQ->ARCH->FILE/AST-SYM->TEST->SEC->PATCH) computing Graph Consistency Score (GCS) & orphan rates."),
            ("Cost Optimization (Sec. 5)",
             "Listed as an unsolved future research challenge.",
             "Dynamic step router U_t + Low-Cost Economy Mode (~90% cheaper fast-tier routing, $0 AST documentation, targeted surgical file edits, hard USD budget cap)."),
            ("Human-in-the-Loop (Sec. 5)",
             "Asked when humans should intervene without a quantitative policy.",
             "Risk equation R_t = 0.30(1-C_t) + 0.30*S_t + 0.20*D_t + 0.20*L_t triggers live SSE approval modals ONLY on persistent failures or high security risk."),
            ("Multi-Provider LLM Engine",
             "Listed GPT-5, Gemini-3-pro, Claude-v4.5 and open models only in static survey tables.",
             "Unified REST runtime supporting OpenAI, Google Gemini, Anthropic Claude, and Custom endpoints with Balanced Pro / High Quality / Economy profiles."),
            ("Collaborative Evaluation (Sec. 5)",
             "Noted lack of collaborative benchmarks; cited isolated HumanEval/PURE.",
             "Built-in CoSE-Eval benchmark engine evaluating pass rate, GCS, security score, cost savings, and MAST preventions with CSV & LaTeX table export."),
        ],
    )

    # ---------------- PAGE 3: MARKET-LEVEL & PRODUCTION FEATURES ----------------
    pdf.page_break()
    pdf.section_heading("4.", "Market-Ready Product & Production Engineering Upgrades")
    pdf.paragraph(
        "To make VeriTrace SE competitive in the modern AI software engineering market (alongside commercial AI builders) while keeping "
        "its verified multi-agent backbone, the following production and UX capabilities were engineered:"
    )

    pdf.comparison_table(
        ("Product Area", "Gap in Basic Prototypes", "Production Feature Built in VeriTrace SE"),
        [
            ("Stack Builder & Auto-Prompt",
             "Blank prompt boxes forcing users to manually write technical stack specifications.",
             "Side-by-side Frontend, Backend, Database, Auth & DevOps dropdowns/chips that dynamically compose a structured engineering prompt in real time with runtime compatibility checks."),
            ("Interactive Flowcharts & Stage Editing",
             "Static non-clickable workflow diagrams with zero inspectability or steering.",
             "Both Workflow DAG and Traceability SVG are fully clickable: inspect WHAT was built, HOW/WHERE from, edit any stage prompt inline, and propagate updates to code/tests."),
            ("Live Full-Stack App Preview",
             "Generated code dumped as text; users must manually extract ZIP, install packages, and boot servers.",
             "Automatic uvicorn ASGI Preview Gateway serves frontend/index.html at '/' alongside backend /api/* routes inside an embedded iframe (Desktop/Tablet/Mobile viewports), Swagger /docs link, live logs, and built-in API Endpoint Explorer."),
            ("SDLC Lifecycle & SE Steering",
             "No structured software lifecycle view or engineering term controls.",
             "6-Phase SDLC Stepper (Requirements -> Architecture -> Code -> Testing -> Security -> DevOps) with SE technical-term update chips and pre-built Flagship Real-World Presets (Hospital, Campus, FinTech)."),
            ("Full-Stack Contract & ASGI Probe",
             "Separate files generated with mismatched routes, missing DOM IDs, or startup DB bugs.",
             "Deterministic build order + AST/regex Contract Verifier (API routes, DOM IDs, inline handlers, relative fetch URLs) + live subprocess TestClient(app) ASGI smoke test before handoff."),
            ("Live Code IDE & Snapshot Rollback",
             "Read-only code preview with no safe undo if an edit breaks functionality.",
             "Editable file IDE (Ctrl+S save + instant pytest), + New File creation, file deletion, and automatic Version Snapshots before every AI edit/fix with 1-click Rollback."),
            ("Production Backend Reliability",
             "Windows proxy/HTTP2 errors, lost site-packages in subprocesses, orphan child servers, generic crashes.",
             "Proxy-immune HTTP/1.1 multi-provider REST client with 4x retry, isolated pytest config, FastAPI lifespan child process cleanup, post-edit 2-pass Debugger self-healing, and /api/system-check telemetry."),
            ("Auto Documentation & DevOps",
             "Manual setup instructions missing dependencies, CI, or container configuration.",
             "Zero-token AST Docs Writer generates formatted Markdown README.md & docs/DOCUMENTATION.md with Mermaid diagrams; DevOps scaffolder outputs matched requirements.txt, .gitignore, Dockerfile, docker-compose.yml, and GitHub CI workflow."),
        ],
    )

    # ---------------- PAGE 4: TECHNICAL ARCHITECTURE & VERIFICATION ----------------
    pdf.page_break()
    pdf.section_heading("5.", "Runtime Resilience & Verification Safeguards")
    pdf.paragraph(
        "Production software requires deterministic verification rather than trusting unvalidated LLM text outputs. Every generated "
        "artifact in VeriTrace SE passes through hardened runtime safeguards:"
    )

    pdf.bullet("1. Multi-Provider Network & Model Resilience", "Hot-reloads .env settings per run without server restart, connects cleanly to OpenAI, Google Gemini, Anthropic Claude, or Custom endpoints via HTTP/1.1 (trust_env=False) with 4x retry, reasoning-model handling, and 1-shot JSON repair.")
    pdf.bullet("2. Isolated Sandbox & Live Execution", "Strips sensitive secrets (OPENAI_*, API_KEY, TOKEN, AWS_*) from child environments while preserving Python site-packages paths so pytest, uvicorn, and FastAPI run cleanly with strict timeouts and path-traversal sanitization.")
    pdf.bullet("3. Automatic Error Recovery & Escalation", "Incremental step-by-step multi-file builder passes extracted @app routes and HTML DOM IDs between backend and frontend files to avoid interface mismatches; if pytest fails, DebuggerAgent repairs code or tests immediately and escalates to strong models on repeated failures.")
    pdf.bullet("4. Non-Blocking Version Control & Snapshots", "Every AI edit, manual file save, stage update, and Auto-Fix automatically records a timestamped JSON snapshot outside workspace/ (up to 15 retained), letting engineers restore prior states in one click and restart live previews.")
    pdf.bullet("5. Exportable Production Deliverables", "Every project ZIP packages clean application code, pytest test suites, formatted README & technical docs with Mermaid graphs, matched requirements.txt, .gitignore, and optional Dockerfile / docker-compose.yml / GitHub Actions CI.")

    pdf.section_heading("6.", "Quick Verification & Deployment Summary")
    pdf.kpi_strip([
        ("BACKEND RUNTIME", "FastAPI + Uvicorn", "Lifespan Cleanup + Security Headers"),
        ("SANDBOX VERIFIER", "AST + Pytest Gate", "Real CWE Audit & TestClient Checks"),
        ("USER PROTECTION", "15 Auto-Snapshots", "1-Click Restore + Targeted Undo"),
        ("EXPORT ARTIFACTS", "ZIP + Tech Docs", "Code + Tests + Docker/CI + PDF Report"),
    ])
    pdf.paragraph(
        "Conclusion: Compared to Tang & Runkler (2026), VeriTrace SE advances multi-agent software engineering from an academic survey of "
        "disconnected SDLC stages into a fault-tolerant, verifiable, cost-controlled, interactive development studio ready for practical real-world workflows."
    )

    return pdf.build_bytes()
