"""Deterministic Full-Stack Contract Verifier & Auto-Sanitizer.

Catches runtime frontend <-> backend mismatches BEFORE a build completes:
1. Uninstalled third-party imports in Python modules / tests.
2. FastAPI startup-only init_db() traps that break TestClient(app).
3. Hardcoded localhost:8000 / 127.0.0.1:8000 URLs in frontend JS/HTML (wrong preview port).
4. Missing DOM element IDs referenced by frontend document.getElementById(...).
5. Unmatched frontend fetch('/api/...') routes vs actual FastAPI decorators.
6. Inline HTML onclick handlers missing definitions in frontend JS, or uncompiled JSX/ES imports.
"""

from __future__ import annotations

import ast
import re
import sys
from typing import Any, Dict, List, Set, Tuple

from backend.schemas import GeneratedFile

SAFE_THIRD_PARTY_IMPORTS: Set[str] = {
    "fastapi",
    "uvicorn",
    "pydantic",
    "starlette",
    "httpx",
    "pytest",
    "dotenv",
    "python_dotenv",
    "anyio",
    "typing_extensions",
}


def _stdlib_names() -> Set[str]:
    names = getattr(sys, "stdlib_module_names", None)
    if names:
        return set(names)
    return {
        "abc", "argparse", "ast", "asyncio", "base64", "collections", "contextlib",
        "copy", "csv", "dataclasses", "datetime", "decimal", "enum", "functools",
        "hashlib", "hmac", "html", "http", "importlib", "inspect", "io", "itertools",
        "json", "logging", "math", "os", "pathlib", "random", "re", "secrets",
        "shlex", "shutil", "socket", "sqlite3", "statistics", "string", "subprocess",
        "sys", "tempfile", "threading", "time", "traceback", "typing", "unittest",
        "urllib", "uuid", "warnings", "weakref", "zipfile",
    }


def _normalize_route_pattern(path: str) -> str:
    clean = path.split("?", 1)[0].strip()
    if not clean.startswith("/"):
        clean = "/" + clean
    clean = re.sub(r"\$\{[^}]+\}", "{_}", clean)
    clean = re.sub(r"\{[^}]+\}", "{_}", clean)
    return clean.rstrip("/") or "/"


def _routes_match(js_pattern: str, backend_patterns: Set[str]) -> bool:
    if js_pattern in backend_patterns:
        return True
    js_parts = [p for p in js_pattern.strip("/").split("/") if p]
    for bp in backend_patterns:
        b_parts = [p for p in bp.strip("/").split("/") if p]
        if len(js_parts) != len(b_parts):
            continue
        if all(jp == bp_i or jp == "{_}" or bp_i == "{_}" for jp, bp_i in zip(js_parts, b_parts)):
            return True
    return False


def extract_backend_api_contract(files: List[GeneratedFile]) -> Dict[str, Any]:
    """Extract FastAPI routes, Pydantic request schemas, and SQLite tables for frontend alignment."""
    routes: List[Dict[str, str]] = []
    schemas: List[Dict[str, Any]] = []
    for gf in files:
        if not gf.path.endswith(".py") or gf.path.startswith("test_"):
            continue
        content = gf.content or ""
        try:
            tree = ast.parse(content)
        except SyntaxError:
            continue

        # Detect APIRouter prefixes in the same file
        router_prefixes: Dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                cname = getattr(node.value.func, "id", "") or getattr(node.value.func, "attr", "")
                if cname == "APIRouter":
                    pref = ""
                    for kw in node.value.keywords:
                        if kw.arg == "prefix" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            pref = kw.value.value.rstrip("/")
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            router_prefixes[tgt.id] = pref

        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                base_names = [getattr(b, "id", "") or getattr(b, "attr", "") for b in node.bases]
                if "BaseModel" in base_names:
                    fields = []
                    for stmt in node.body:
                        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                            fields.append(stmt.target.id)
                    schemas.append({"name": node.name, "fields": fields})

            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                        method = dec.func.attr.upper()
                        if method in {"GET", "POST", "PUT", "PATCH", "DELETE"} and dec.args:
                            a0 = dec.args[0]
                            if isinstance(a0, ast.Constant) and isinstance(a0.value, str):
                                owner = getattr(dec.func.value, "id", "app")
                                pref = router_prefixes.get(owner, "")
                                full_path = (pref + a0.value) if not a0.value.startswith(pref or "\x00") else a0.value
                                args = [a.arg for a in node.args.args if a.arg not in {"request", "req"}]
                                routes.append({
                                    "method": method,
                                    "path": full_path,
                                    "handler": node.name,
                                    "params": ", ".join(args[:5]),
                                    "file": gf.path,
                                })
    return {"routes": routes, "schemas": schemas}


def _compute_line_byte_starts(raw: bytes) -> List[int]:
    starts = [0]
    for line in raw.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    return starts


def _span_offsets(line_starts: List[int], node: ast.AST) -> Optional[Tuple[int, int]]:
    ln = getattr(node, "lineno", None)
    col = getattr(node, "col_offset", None)
    eln = getattr(node, "end_lineno", None)
    ecol = getattr(node, "end_col_offset", None)
    if ln is None or col is None or eln is None or ecol is None:
        return None
    if ln - 1 >= len(line_starts) or eln - 1 >= len(line_starts):
        return None
    return line_starts[ln - 1] + col, line_starts[eln - 1] + ecol


def _sanitize_python_runtime_traps(content: str) -> str:
    """Fix deterministic Python/Pydantic v2 and Windows UTF-8 runtime traps via AST."""
    if not content.strip():
        return content
    raw = content.encode("utf-8")
    try:
        tree = ast.parse(raw)
    except SyntaxError:
        return content

    line_starts = _compute_line_byte_starts(raw)
    replacements: List[Tuple[int, int, bytes]] = []
    invalid_v2_kwargs = {"pre", "always", "each_item", "whole", "allow_reuse"}

    for node in ast.walk(tree):
        # 1. Fix Pydantic v1 kwargs inside @field_validator / @model_validator decorators
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if not isinstance(dec, ast.Call):
                    continue
                fname = (
                    dec.func.id
                    if isinstance(dec.func, ast.Name)
                    else (dec.func.attr if isinstance(dec.func, ast.Attribute) else "")
                )
                if fname not in {"field_validator", "model_validator"}:
                    continue
                kw_names = {kw.arg for kw in dec.keywords if kw.arg}
                if not (kw_names & invalid_v2_kwargs):
                    continue
                span = _span_offsets(line_starts, dec)
                func_span = _span_offsets(line_starts, dec.func)
                if not span or not func_span:
                    continue
                parts: List[str] = []
                for arg in dec.args:
                    aspan = _span_offsets(line_starts, arg)
                    if aspan:
                        parts.append(raw[aspan[0]:aspan[1]].decode("utf-8"))
                has_mode = "mode" in kw_names
                saw_pre_true = False
                for kw in dec.keywords:
                    if kw.arg == "pre" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        saw_pre_true = True
                        continue
                    if kw.arg in invalid_v2_kwargs:
                        continue
                    vspan = _span_offsets(line_starts, kw.value)
                    if not vspan:
                        continue
                    val_src = raw[vspan[0]:vspan[1]].decode("utf-8")
                    parts.append(f"{kw.arg}={val_src}" if kw.arg else f"**{val_src}")
                if saw_pre_true and not has_mode:
                    parts.append('mode="before"')
                fn_src = raw[func_span[0]:func_span[1]].decode("utf-8")
                replacements.append((span[0], span[1], f"{fn_src}({', '.join(parts)})".encode("utf-8")))

        # 2. Ensure UTF-8 encoding on single-arg open(path) & zero-arg Path.read_text() (prevents Windows cp1252 crashes)
        if isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "open"
                and len(node.args) == 1
                and not node.keywords
            ):
                span = _span_offsets(line_starts, node)
                aspan = _span_offsets(line_starts, node.args[0])
                if span and aspan:
                    arg_src = raw[aspan[0]:aspan[1]].decode("utf-8")
                    replacements.append((span[0], span[1], f'open({arg_src}, encoding="utf-8")'.encode("utf-8")))
            elif (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "read_text"
                and not node.args
                and not node.keywords
            ):
                span = _span_offsets(line_starts, node)
                val_span = _span_offsets(line_starts, node.func.value)
                if span and val_span:
                    recv_src = raw[val_span[0]:val_span[1]].decode("utf-8")
                    replacements.append((span[0], span[1], f'{recv_src}.read_text(encoding="utf-8")'.encode("utf-8")))

    if not replacements:
        return content

    # Keep non-overlapping innermost-safe spans and apply in reverse byte order
    replacements.sort(key=lambda r: (r[0], -r[1]))
    filtered: List[Tuple[int, int, bytes]] = []
    for s, e, rep in replacements:
        if any(not (e <= fs or s >= fe) for fs, fe, _ in filtered):
            continue
        filtered.append((s, e, rep))

    buf = bytearray(raw)
    for s, e, rep in sorted(filtered, key=lambda r: r[0], reverse=True):
        buf[s:e] = rep

    candidate = bytes(buf).decode("utf-8", errors="replace")
    try:
        ast.parse(candidate)
        return candidate
    except SyntaxError:
        return content


def auto_sanitize_generated_files(files: List[GeneratedFile]) -> List[GeneratedFile]:
    """Deterministically fix common safe LLM output traps before running verification."""
    out: List[GeneratedFile] = []
    for gf in files:
        content = gf.content or ""
        low = gf.path.lower()

        # 1. Strip hardcoded localhost:8000 / 127.0.0.1:8000 base URLs so preview port (8010+) receives API calls
        if low.endswith((".js", ".html")):
            content = re.sub(
                r"https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0):8000(?=/|$|['\"`])",
                "",
                content,
                flags=re.IGNORECASE,
            )

        # 2. Fix Python/Pydantic v2 runtime traps & Windows UTF-8 encoding
        if low.endswith(".py"):
            content = _sanitize_python_runtime_traps(content)

        # 3. If FastAPI defines init_db() only inside startup/lifespan, also ensure module-level init_db() call exists
        if low in {"app.py", "main.py", "backend/app.py"} and "fastapi" in content.lower():
            if re.search(r"^def\s+init_db\s*\(\s*\)", content, flags=re.MULTILINE):
                # Check if init_db() is called at top level (0 indentation)
                if not re.search(r"^init_db\s*\(\s*\)", content, flags=re.MULTILINE):
                    idx_route = content.find("@app.")
                    if idx_route != -1:
                        content = (
                            content[:idx_route]
                            + "\n# Auto-ensured top-level DB init for TestClient & ASGI workers\ntry:\n    init_db()\nexcept Exception:\n    pass\n\n"
                            + content[idx_route:]
                        )

        out.append(gf.model_copy(update={"content": content}))
    return out


def verify_fullstack_contract(files: List[GeneratedFile], project_type: str = "python_app") -> List[str]:
    """Validate cross-file Python imports and Frontend <-> Backend contracts."""
    issues: List[str] = []
    local_py_modules: Set[str] = set()
    for gf in files:
        if gf.path.endswith(".py"):
            stem = gf.path[:-3].replace("/", ".").split(".")[0]
            local_py_modules.add(stem)
            local_py_modules.add(gf.path[:-3].replace("/", "."))

    stdlib = _stdlib_names()
    allowed_roots = stdlib | SAFE_THIRD_PARTY_IMPORTS | local_py_modules

    # 1. Check all Python imports resolve to stdlib, installed sandbox deps, or workspace modules
    for gf in files:
        if not gf.path.endswith(".py"):
            continue
        try:
            tree = ast.parse(gf.content or "")
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            mod_name = ""
            if isinstance(node, ast.Import):
                for alias in node.names:
                    mod_name = alias.name.split(".")[0]
                    if mod_name not in allowed_roots:
                        issues.append(
                            f"Missing dependency '{alias.name}' imported in {gf.path}:{node.lineno}. Replace with stdlib/workspace module or FastAPI."
                        )
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                mod_name = node.module.split(".")[0]
                if mod_name not in allowed_roots:
                    issues.append(
                        f"Missing dependency '{node.module}' imported in {gf.path}:{node.lineno}. Replace with stdlib/workspace module or FastAPI."
                    )
            elif isinstance(node, ast.Call):
                fname = (
                    node.func.id
                    if isinstance(node.func, ast.Name)
                    else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
                )
                if fname in {"field_validator", "model_validator"}:
                    bad_kw = [kw.arg for kw in node.keywords if kw.arg in {"pre", "always", "each_item", "whole", "allow_reuse"}]
                    if bad_kw:
                        issues.append(
                            f"Pydantic v2 TypeError in {gf.path}:{node.lineno}: @{fname} does not accept v1 kwarg(s) {bad_kw}. Use mode='before'."
                        )

    if project_type != "fullstack_web" and not any(gf.path.endswith(".html") for gf in files):
        return issues[:12]

    # 2. Validate FastAPI app presence and root route
    contract = extract_backend_api_contract(files)
    routes = contract["routes"]
    backend_patterns = {_normalize_route_pattern(r["path"]) for r in routes}
    has_fastapi_file = any("fastapi" in (gf.content or "").lower() for gf in files if gf.path.endswith(".py"))
    if has_fastapi_file and "/" not in backend_patterns:
        issues.append("FastAPI backend is missing '@app.get(\"/\", response_class=HTMLResponse)' route to serve frontend UI.")

    # 3. Inspect HTML files for DOM IDs, local asset references, JSX traps, and inline onclick handlers
    html_files = [gf for gf in files if gf.path.lower().endswith(".html")]
    js_files = [gf for gf in files if gf.path.lower().endswith(".js")]
    html_ids: Set[str] = set()
    inline_handlers: Set[Tuple[str, str]] = set()
    inline_scripts = ""
    file_paths_low = {gf.path.lower() for gf in files}

    for hf in html_files:
        h = hf.content or ""
        html_ids.update(re.findall(r'\bid\s*=\s*["\']([^"\']+)["\']', h))
        for fn in re.findall(r'\bon(?:click|submit|change|input)\s*=\s*["\']\s*([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(', h):
            if fn not in {"alert", "confirm", "prompt", "fetch", "console", "window", "document", "event", "history", "location"}:
                inline_handlers.add((hf.path, fn))
        # Validate <script src="..."> and <link rel="stylesheet" href="..."> local assets
        for tag in re.findall(r"<(?:script|link)\b[^>]+>", h, flags=re.IGNORECASE):
            if tag.lower().startswith("<link") and "stylesheet" not in tag.lower():
                continue
            m_src = re.search(r'\b(?:src|href)\s*=\s*["\']([^"\']+)["\']', tag, flags=re.IGNORECASE)
            if not m_src:
                continue
            src = m_src.group(1)
            if src.startswith(("http://", "https://", "//", "#", "data:", "/api/")):
                continue
            clean_asset = src.lstrip("./")
            if clean_asset.startswith("static/"):
                candidate = "frontend/" + clean_asset[len("static/"):]
            elif clean_asset.startswith("frontend/"):
                candidate = clean_asset
            else:
                candidate = "frontend/" + clean_asset
            if candidate.lower() not in file_paths_low and clean_asset.lower() not in file_paths_low:
                issues.append(f"Broken local asset '{src}' in {hf.path} (target file not found in workspace).")
        for m in re.finditer(r"<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)</script>", h, flags=re.IGNORECASE):
            inline_scripts += "\n" + m.group(1)

    # 4. Inspect JS code (external + inline) for JSX/bundler traps, duplicate top-level decls, missing DOM IDs, missing routes, missing handlers
    all_js = "\n".join((jf.content or "") for jf in js_files) + "\n" + inline_scripts
    if re.search(r"^\s*import\s+.*from\s+['\"][^./]", all_js, flags=re.MULTILINE):
        issues.append("Frontend JS uses Node/bundler bare 'import ... from' which fails in plain browsers without Vite build.")
    if re.search(r"\bhttp://(?:localhost|127\.0\.0\.1):8000", all_js, flags=re.IGNORECASE):
        issues.append("Frontend JS hardcodes port 8000 instead of relative '/api/...' paths.")

    # Detect duplicate top-level const/let declarations that cause immediate JS SyntaxError on load
    seen_top_decls: Set[str] = set()
    dup_top_decls: Set[str] = set()
    for m_decl in re.finditer(r"^(?:const|let)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=", all_js, flags=re.MULTILINE):
        nm = m_decl.group(1)
        if nm in seen_top_decls:
            dup_top_decls.add(nm)
        seen_top_decls.add(nm)
    for nm in sorted(dup_top_decls):
        issues.append(f"Frontend JS SyntaxError risk: top-level identifier '{nm}' declared multiple times with const/let.")

    # Extract JS defined functions (function foo, async function foo, const foo =, window.foo =)
    defined_fns: Set[str] = set(re.findall(r"\b(?:async\s+)?function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(", all_js))
    defined_fns.update(re.findall(r"\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[a-zA-Z_$][\w$]*)\s*=>", all_js))
    defined_fns.update(re.findall(r"\bwindow\.([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=", all_js))
    for hf_path, fn_name in sorted(inline_handlers):
        if fn_name not in defined_fns:
            issues.append(f"HTML {hf_path} calls '{fn_name}(...)' inline handler, which is not defined in frontend JS.")

    # Check document.getElementById("...") calls against HTML IDs
    if html_files:
        for dom_id in sorted(set(re.findall(r'getElementById\(\s*["\']([^"\']+)["\']\s*\)', all_js))):
            if dom_id not in html_ids:
                issues.append(f"Frontend JS calls getElementById('{dom_id}'), but id='{dom_id}' does not exist in HTML.")

        # Detect empty <select id="..."> elements never populated by JS, and dead search bars
        for hf in html_files:
            h = hf.content or ""
            for attrs, body in re.findall(r"<select\b([^>]*)>([\s\S]*?)</select>", h, flags=re.IGNORECASE):
                m_id = re.search(r'\bid\s*=\s*["\']([^"\']+)["\']', attrs)
                if not m_id or "<option" in body.lower():
                    continue
                sel_id = m_id.group(1)
                populated_in_js = (
                    sel_id in all_js
                    and any(tok in all_js for tok in ("innerHTML", "appendChild", "insertAdjacentHTML", "Option", "createElement"))
                )
                if not populated_in_js:
                    issues.append(
                        f"HTML <select id='{sel_id}'> in {hf.path} has 0 <option> tags and is never populated by JS (form cannot be submitted)."
                    )
            for tag in re.findall(r"<input\b[^>]+>", h, flags=re.IGNORECASE):
                m_id = re.search(r'\bid\s*=\s*["\']([^"\']+)["\']', tag)
                if not m_id:
                    continue
                inp_id = m_id.group(1)
                if ("search" in inp_id.lower() or 'type="search"' in tag.lower()) and inp_id not in all_js and "oninput=" not in tag.lower() and "onkeyup=" not in tag.lower():
                    issues.append(
                        f"HTML search input id='{inp_id}' in {hf.path} is not wired to any JS event listener."
                    )

    # Check fetch("/api/...") URLs against backend FastAPI routes
    if backend_patterns:
        fetch_urls = re.findall(
            r'fetch\(\s*[`"\'](?:https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d+)?)?(/[^`"\']+)[`"\']',
            all_js,
            flags=re.IGNORECASE,
        )
        for url in sorted(set(fetch_urls)):
            if url.startswith("/static"):
                continue
            norm_u = _normalize_route_pattern(url)
            if norm_u.startswith("/{_}"):
                continue
            if not _routes_match(norm_u, backend_patterns):
                issues.append(
                    f"Frontend JS calls fetch('{url}') which does NOT match any FastAPI route ({sorted(backend_patterns)})."
                )

    return issues[:12]
