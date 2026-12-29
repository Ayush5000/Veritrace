"""Cross-Stage Artifact Traceability Graph (ATG) & Consistency Scorer.

Addresses a major gap in Tang & Runkler (2026) (which reviews SDLC stages in isolation):
Builds a live bi-directional graph linking:
  REQ-* -> ARCH-* -> FILE:* / FUNC:* -> SEC-* -> TEST-* -> PATCH-*

Computes publishable metrics:
- Requirement Coverage Rate
- Orphan Requirement Rate
- Untested Symbol Rate
- Graph Consistency Score (GCS)
"""

from __future__ import annotations

import ast
import re
from typing import Any, Dict, List, Optional, Set

from backend.schemas import (
    ArchitectureArtifact,
    GeneratedFile,
    PatchArtifact,
    RequirementsArtifact,
    StaticAuditArtifact,
    TestExecutionResult,
)


def extract_python_symbols(content: str) -> List[str]:
    """Parse Python AST to extract top-level classes and functions."""
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []
    symbols: List[str] = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and not node.name.startswith("_"):
            symbols.append(node.name)
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            symbols.append(node.name)
    return symbols


def _tokenize(text: str) -> Set[str]:
    words = re.findall(r"[a-zA-Z][a-zA-Z0-9_]{2,}", (text or "").lower())
    stop = {
        "the", "and", "for", "with", "that", "this", "from", "into", "will",
        "must", "should", "can", "are", "was", "were", "have", "has", "not",
        "use", "using", "def", "class", "return", "none", "true", "false", "self",
    }
    return {w for w in words if w not in stop}


def build_traceability_graph(
    requirements: Optional[RequirementsArtifact],
    architecture: Optional[ArchitectureArtifact],
    files: List[GeneratedFile],
    audit: Optional[StaticAuditArtifact],
    test_result: Optional[TestExecutionResult],
    patches: Optional[List[PatchArtifact]] = None,
) -> Dict[str, Any]:
    """Build complete ATG nodes, edges, and quantitative consistency metrics."""
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    seen_nodes: Set[str] = set()

    def add_node(node_id: str, kind: str, label: str, status: str = "ok", meta: Optional[Dict[str, Any]] = None) -> None:
        if node_id in seen_nodes:
            return
        seen_nodes.add(node_id)
        nodes.append({"id": node_id, "kind": kind, "label": label, "status": status, "meta": meta or {}})

    def add_edge(src: str, dst: str, relation: str) -> None:
        if src in seen_nodes and dst in seen_nodes:
            edges.append({"source": src, "target": dst, "relation": relation})

    req_ids: Set[str] = set()
    req_tokens: Dict[str, Set[str]] = {}
    if requirements:
        for req in requirements.requirements:
            req_ids.add(req.id)
            req_tokens[req.id] = _tokenize(f"{req.title} {req.description}")
            add_node(
                req.id,
                "requirement",
                f"{req.id}: {req.title[:36]}",
                status="pending",
                meta={"priority": req.priority, "type": req.type},
            )

    # Architecture components
    arch_covered_reqs: Set[str] = set()
    if architecture:
        for comp in architecture.components:
            add_node(
                comp.id,
                "architecture",
                comp.name[:34],
                status="ok",
                meta={"file_path": comp.file_path, "symbols": comp.public_symbols},
            )
            for rid in comp.satisfies_reqs:
                if rid in req_ids:
                    add_edge(rid, comp.id, "designed_by")
                    arch_covered_reqs.add(rid)

    # Source & test files + AST symbols
    code_covered_reqs: Set[str] = set()
    tested_reqs: Set[str] = set()
    all_source_symbols: List[str] = []
    tested_symbols: Set[str] = set()
    test_file_blob = ""

    source_files = [f for f in files if not _is_test_file(f.path)]
    test_files = [f for f in files if _is_test_file(f.path)]

    for tf in test_files:
        test_file_blob += "\n" + (tf.content or "")

    test_blob_lower = test_file_blob.lower()

    for sf in source_files:
        fid = f"FILE:{sf.path}"
        symbols = extract_python_symbols(sf.content) if sf.path.endswith(".py") else []
        add_node(
            fid,
            "code",
            sf.path,
            status="ok",
            meta={"symbols": symbols, "lines": len((sf.content or "").splitlines())},
        )
        all_source_symbols.extend(symbols)

        # Explicit component link
        if sf.component_id and sf.component_id in seen_nodes:
            add_edge(sf.component_id, fid, "implemented_in")
        elif architecture:
            for comp in architecture.components:
                if comp.file_path == sf.path:
                    add_edge(comp.id, fid, "implemented_in")

        # Explicit requirement links
        linked_any = False
        for rid in sf.implements_reqs:
            if rid in req_ids:
                add_edge(rid, fid, "implemented_by")
                code_covered_reqs.add(rid)
                linked_any = True

        # Fallback lexical/semantic overlap matching if file didn't explicitly tag REQ IDs
        if not linked_any and req_tokens:
            file_toks = _tokenize(f"{sf.path} {sf.summary} {' '.join(symbols)} {sf.content[:1500]}")
            for rid, rtoks in req_tokens.items():
                if not rtoks:
                    continue
                overlap = len(file_toks & rtoks) / max(1, len(rtoks))
                if overlap >= 0.25 or rid.lower() in (sf.content or "").lower():
                    add_edge(rid, fid, "inferred_link")
                    code_covered_reqs.add(rid)

        for sym in symbols:
            if sym.lower() in test_blob_lower:
                tested_symbols.add(sym)

    # Test nodes
    test_overall_status = "pending"
    if test_result and test_result.executed:
        test_overall_status = "ok" if (test_result.failed == 0 and test_result.errors == 0 and test_result.total > 0) else "error"

    for tf in test_files:
        tid = f"TEST:{tf.path}"
        test_funcs = [s for s in extract_python_symbols(tf.content) if s.startswith("test_")]
        add_node(
            tid,
            "test",
            tf.path,
            status=test_overall_status,
            meta={"tests": test_funcs, "executed": bool(test_result and test_result.executed)},
        )
        # Link test file to source files and reqs
        tf_lower = (tf.content or "").lower()
        for sf in source_files:
            stem = sf.path.replace(".py", "").replace("/", ".").split(".")[-1].lower()
            if stem and stem in tf_lower:
                add_edge(f"FILE:{sf.path}", tid, "verified_by")
        for rid in tf.implements_reqs:
            if rid in req_ids:
                add_edge(rid, tid, "tested_by")
                tested_reqs.add(rid)
        for rid, rtoks in req_tokens.items():
            if rid in tested_reqs:
                continue
            if rid.lower() in tf_lower:
                add_edge(rid, tid, "tested_by")
                tested_reqs.add(rid)
            elif rtoks:
                tf_toks = _tokenize(tf.content[:2000])
                if len(tf_toks & rtoks) / max(1, len(rtoks)) >= 0.30:
                    add_edge(rid, tid, "inferred_test")
                    tested_reqs.add(rid)

    # Security findings
    if audit:
        for finding in audit.findings[:20]:
            sev_status = "error" if finding.severity in {"CRITICAL", "HIGH"} else "warn"
            add_node(
                finding.id,
                "security",
                f"{finding.id} ({finding.severity})",
                status=sev_status,
                meta={"cwe": finding.cwe, "message": finding.message, "file": finding.file_path},
            )
            add_edge(f"FILE:{finding.file_path}", finding.id, "flagged")

    # Patches
    for patch in patches or []:
        pid = f"PATCH-{patch.iteration}"
        add_node(
            pid,
            "patch",
            f"Patch Iter {patch.iteration}",
            status="ok",
            meta={"summary": patch.changes_summary},
        )
        for tpath in patch.targeted_files:
            add_edge(pid, f"FILE:{tpath}", "repairs")

    # Update requirement node statuses based on coverage
    for n in nodes:
        if n["kind"] == "requirement":
            rid = n["id"]
            if rid in code_covered_reqs and rid in tested_reqs and test_overall_status == "ok":
                n["status"] = "ok"
            elif rid in code_covered_reqs:
                n["status"] = "warn"
            else:
                n["status"] = "error"

    # Quantitative metrics
    n_req = len(req_ids)
    orphan_reqs = sorted(list(req_ids - code_covered_reqs))
    untested_reqs = sorted(list(req_ids - tested_reqs))
    req_coverage = round((len(code_covered_reqs) / n_req) if n_req > 0 else 1.0, 3)
    arch_coverage = round((len(arch_covered_reqs) / n_req) if n_req > 0 else 1.0, 3)
    test_req_coverage = round((len(tested_reqs) / n_req) if n_req > 0 else 1.0, 3)
    sym_coverage = round((len(tested_symbols) / len(all_source_symbols)) if all_source_symbols else 1.0, 3)

    # Composite Graph Consistency Score (GCS) in [0, 1]
    gcs = round(
        0.35 * req_coverage
        + 0.20 * arch_coverage
        + 0.25 * test_req_coverage
        + 0.20 * sym_coverage,
        3,
    )

    return {
        "nodes": nodes,
        "edges": edges,
        "metrics": {
            "total_requirements": n_req,
            "requirement_coverage": req_coverage,
            "architecture_coverage": arch_coverage,
            "test_requirement_coverage": test_req_coverage,
            "symbol_test_coverage": sym_coverage,
            "orphan_requirement_rate": round(1.0 - req_coverage, 3),
            "orphan_requirements": orphan_reqs,
            "untested_requirements": untested_reqs,
            "graph_consistency_score": gcs,
        },
    }


def _is_test_file(path: str) -> bool:
    name = path.replace("\\", "/").split("/")[-1].lower()
    return name.startswith("test_") or name.endswith("_test.py") or "/tests/" in path.replace("\\", "/").lower()
