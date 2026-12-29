"""OpenAI API client with token/cost accounting, counterfactual baseline tracking, and Demo simulator."""

from __future__ import annotations

import json
import re
import socket
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from backend.config import estimate_cost_usd, get_model_for_tier, is_reasoning_model, settings

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore

try:
    from openai import OpenAI
except ImportError:  # pragma: no cover - handled gracefully
    OpenAI = None  # type: ignore


def _diagnose_connection_error(exc: Exception, base_url: str = "") -> str:
    """Turn generic APIConnectionError into an actionable root-cause message."""
    target_url = base_url.strip() or "https://api.openai.com/v1"
    host = urlparse(target_url).hostname or "api.openai.com"
    port = urlparse(target_url).port or (443 if target_url.startswith("https") else 80)
    cause = getattr(exc, "__cause__", None)
    hints: List[str] = []

    try:
        socket.getaddrinfo(host, port)
    except OSError as dns_err:
        hints.append(f"DNS lookup failed for {host}: {dns_err} (check internet / Wi-Fi / firewall)")

    cause_str = f"{cause!r}" if cause else str(exc)
    if "CERTIFICATE_VERIFY_FAILED" in cause_str or "ssl" in cause_str.lower():
        hints.append("SSL/TLS error detected — check your Windows system date/time, antivirus HTTPS scanning, or corporate proxy.")
    elif "UnsupportedProtocol" in cause_str or "missing an 'http://'" in cause_str.lower():
        hints.append("Malformed proxy or base URL (missing http:// or https://). Check HTTP_PROXY/HTTPS_PROXY/OPENAI_BASE_URL.")
    elif "timed out" in cause_str.lower() or "timeout" in cause_str.lower():
        hints.append("Connection timed out — try switching network/hotspot or disabling VPN/firewall.")
    elif "refused" in cause_str.lower():
        hints.append(f"Connection refused by {host}:{port} — verify OPENAI_BASE_URL in .env.")

    if not hints:
        hints.append("Could not reach OpenAI server (check internet, firewall/VPN, proxy env vars, or system clock).")

    return f"OpenAI connection failed ({host}): {cause_str} | Hint: {' '.join(hints)}"


def _build_openai_client(timeout: float = 110.0, max_retries: int = 2):
    settings.reload_from_env()
    if OpenAI is None:
        raise RuntimeError("The 'openai' Python package is not installed. Run: pip install -r requirements.txt")

    if settings.llm_provider == "custom":
        base = (settings.custom_base_url or "").strip().strip('"').strip("'")
        key = (settings.custom_api_key or settings.openai_api_key or "ollama").strip().strip('"').strip("'")
        if not base or not (base.startswith("http://") or base.startswith("https://")):
            raise RuntimeError("Invalid Custom Base URL. Enter e.g. https://api.deepseek.com/v1 or http://127.0.0.1:11434/v1.")
        resolved_base = base
    else:
        if not settings.has_valid_key():
            raise RuntimeError("OpenAI API key is missing or still placeholder. Add OPENAI_API_KEY in .env or API Settings.")
        base = (settings.openai_base_url or "").strip().strip('"').strip("'")
        if base:
            if not (base.startswith("http://") or base.startswith("https://")):
                raise RuntimeError(f"Invalid OPENAI_BASE_URL '{base}'. Leave it blank for official OpenAI.")
            resolved_base = base
        else:
            resolved_base = "https://api.openai.com/v1"
        key = settings.openai_api_key.strip().strip('"').strip("'")

    kwargs: Dict[str, Any] = {
        "api_key": key,
        "base_url": resolved_base,
        "timeout": timeout,
        "max_retries": max_retries,
    }
    if httpx is not None:
        kwargs["http_client"] = httpx.Client(
            timeout=timeout,
            http2=False,
            follow_redirects=True,
            trust_env=False,
        )
    return OpenAI(**kwargs)


def _http_post_json(url: str, headers: Dict[str, str], payload: Dict[str, Any], timeout: float = 110.0) -> Dict[str, Any]:
    """HTTP/1.1 proxy-safe POST helper for Gemini and Anthropic Claude REST APIs."""
    if httpx is None:
        raise RuntimeError("httpx package is required. Run: pip install -r requirements.txt")
    last_err: Optional[Exception] = None
    for attempt in range(4):
        try:
            with httpx.Client(timeout=timeout, http2=False, follow_redirects=True, trust_env=False) as client:
                r = client.post(url, headers=headers, json=payload)
            if r.status_code in {401, 403}:
                raise RuntimeError(f"API Authentication failed ({r.status_code}): Check your API key in .env / API Settings. {r.text[:240]}")
            if r.status_code == 429 or r.status_code >= 500:
                if attempt < 3:
                    time.sleep(2.0 * (attempt + 1))
                    continue
                raise RuntimeError(f"Provider returned HTTP {r.status_code}: {r.text[:260]}")
            if r.status_code >= 400:
                raise RuntimeError(f"Provider error ({r.status_code}): {r.text[:320]}")
            return r.json()
        except RuntimeError:
            raise
        except Exception as exc:
            last_err = exc
            if attempt < 3:
                time.sleep(2.0 * (attempt + 1))
                continue
            raise RuntimeError(_diagnose_connection_error(exc, url)) from exc
    raise RuntimeError(f"Provider request failed after retries: {last_err}")


def format_gemini_payload(system_prompt: str, user_prompt: str, temperature: float = 0.2, json_mode: bool = True) -> Dict[str, Any]:
    gen_cfg: Dict[str, Any] = {"temperature": temperature, "maxOutputTokens": 8192}
    if json_mode:
        gen_cfg["responseMimeType"] = "application/json"
    return {
        "system_instruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": gen_cfg,
    }


def format_claude_payload(model: str, system_prompt: str, user_prompt: str, temperature: float = 0.2) -> Dict[str, Any]:
    return {
        "model": model,
        "max_tokens": 8192,
        "temperature": temperature,
        "system": system_prompt + "\n\nRespond strictly with a single valid JSON object and NO markdown prose outside JSON.",
        "messages": [{"role": "user", "content": user_prompt}],
    }


class LLMCallRecord:
    def __init__(
        self,
        agent_id: str,
        stage: str,
        model: str,
        tier: str,
        prompt_tokens: int,
        completion_tokens: int,
        cost_usd: float,
        counterfactual_frontier_cost_usd: float,
        latency_ms: int,
        simulated: bool,
    ) -> None:
        self.agent_id = agent_id
        self.stage = stage
        self.model = model
        self.tier = tier
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens
        self.cost_usd = cost_usd
        self.counterfactual_frontier_cost_usd = counterfactual_frontier_cost_usd
        self.latency_ms = latency_ms
        self.simulated = simulated

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "stage": self.stage,
            "model": self.model,
            "tier": self.tier,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.prompt_tokens + self.completion_tokens,
            "cost_usd": round(self.cost_usd, 6),
            "counterfactual_frontier_cost_usd": round(self.counterfactual_frontier_cost_usd, 6),
            "latency_ms": self.latency_ms,
            "simulated": self.simulated,
        }


class CostTracker:
    """Tracks live spend vs. counterfactual all-frontier baseline spend."""

    def __init__(self) -> None:
        self.records: List[LLMCallRecord] = []

    def add(self, rec: LLMCallRecord) -> None:
        self.records.append(rec)

    @property
    def total_cost_usd(self) -> float:
        return round(sum(r.cost_usd for r in self.records), 6)

    @property
    def counterfactual_cost_usd(self) -> float:
        return round(sum(r.counterfactual_frontier_cost_usd for r in self.records), 6)

    @property
    def total_prompt_tokens(self) -> int:
        return sum(r.prompt_tokens for r in self.records)

    @property
    def total_completion_tokens(self) -> int:
        return sum(r.completion_tokens for r in self.records)

    @property
    def savings_pct(self) -> float:
        cf = self.counterfactual_cost_usd
        if cf <= 0:
            return 0.0
        return round(max(0.0, ((cf - self.total_cost_usd) / cf) * 100.0), 2)

    def to_summary(self) -> Dict[str, Any]:
        return {
            "total_calls": len(self.records),
            "prompt_tokens": self.total_prompt_tokens,
            "completion_tokens": self.total_completion_tokens,
            "total_tokens": self.total_prompt_tokens + self.total_completion_tokens,
            "total_cost_usd": self.total_cost_usd,
            "counterfactual_all_frontier_usd": self.counterfactual_cost_usd,
            "cost_savings_usd": round(max(0.0, self.counterfactual_cost_usd - self.total_cost_usd), 6),
            "cost_savings_pct": self.savings_pct,
            "calls": [r.to_dict() for r in self.records],
        }


def extract_json_object(raw_text: str) -> Dict[str, Any]:
    """Robustly parse a JSON object from an LLM response (handles markdown fences)."""
    text = (raw_text or "").strip()
    if not text:
        raise ValueError("Empty LLM response when expecting JSON.")

    # Direct parse
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # Fenced ```json ... ```
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.DOTALL | re.IGNORECASE)
    if fence:
        try:
            parsed = json.loads(fence.group(1))
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    # Outer brace extraction
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        candidate = text[start : end + 1]
        parsed = json.loads(candidate)
        if isinstance(parsed, dict):
            return parsed

    raise ValueError(f"Could not extract valid JSON object from model output: {text[:240]}")


class UnifiedLLMClient:
    """Executes multi-provider LLM calls (OpenAI, Gemini, Claude, Custom) with JSON repair & cost tracking."""

    def __init__(self, cost_tracker: CostTracker, use_demo_mode: bool = False) -> None:
        settings.reload_from_env()
        self.cost_tracker = cost_tracker
        self.provider = settings.llm_provider
        self.use_demo_mode = use_demo_mode or (not settings.has_valid_key())
        self._client = None

    def _get_openai_client(self):
        if self._client is None:
            self._client = _build_openai_client(timeout=110.0, max_retries=2)
        return self._client

    def _raw_provider_completion(
        self, model: str, system_prompt: str, user_prompt: str, temperature: float
    ) -> Tuple[str, int, int]:
        """Dispatch structured completion to active provider (OpenAI / Gemini / Claude / Custom)."""
        prov = settings.llm_provider
        if prov == "gemini":
            key = settings.gemini_api_key
            if not key:
                raise RuntimeError("GEMINI_API_KEY is missing. Add it in API Settings or .env.")
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"
            headers = {"Content-Type": "application/json"}
            try:
                data = _http_post_json(url, headers, format_gemini_payload(system_prompt, user_prompt, temperature, json_mode=True))
            except RuntimeError as exc:
                if "responseMimeType" in str(exc) or "400" in str(exc):
                    data = _http_post_json(url, headers, format_gemini_payload(system_prompt, user_prompt, temperature, json_mode=False))
                else:
                    raise
            cands = data.get("candidates") or []
            parts = ((cands[0].get("content") or {}).get("parts") or []) if cands else []
            text = "".join(str(p.get("text", "")) for p in parts) or "{}"
            um = data.get("usageMetadata") or {}
            return text, int(um.get("promptTokenCount", 0) or 0), int(um.get("candidatesTokenCount", 0) or 0)

        if prov == "claude":
            key = settings.anthropic_api_key
            if not key:
                raise RuntimeError("ANTHROPIC_API_KEY is missing. Add it in API Settings or .env.")
            url = "https://api.anthropic.com/v1/messages"
            headers = {
                "x-api-key": key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            }
            data = _http_post_json(url, headers, format_claude_payload(model, system_prompt, user_prompt, temperature))
            blocks = data.get("content") or []
            text = "".join(str(b.get("text", "")) for b in blocks if isinstance(b, dict)) or "{}"
            usage = data.get("usage") or {}
            return text, int(usage.get("input_tokens", 0) or 0), int(usage.get("output_tokens", 0) or 0)

        # Default: OpenAI or Custom OpenAI-compatible
        client = self._get_openai_client()
        kwargs: Dict[str, Any] = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "response_format": {"type": "json_object"},
        }
        if not is_reasoning_model(model):
            kwargs["temperature"] = temperature
            kwargs["max_tokens"] = 8192
        else:
            kwargs["max_completion_tokens"] = 8192

        resp = None
        last_err: Optional[Exception] = None
        for attempt in range(4):
            try:
                resp = client.chat.completions.create(**kwargs)
                break
            except Exception as exc:
                last_err = exc
                err_name = type(exc).__name__
                err_l = str(exc).lower()
                if "response_format" in err_l and "response_format" in kwargs:
                    kwargs.pop("response_format", None)
                    continue
                if "temperature" in err_l and "temperature" in kwargs:
                    kwargs.pop("temperature", None)
                    continue
                if "max_tokens" in err_l and "max_tokens" in kwargs:
                    kwargs.pop("max_tokens", None)
                    continue
                if "max_completion_tokens" in err_l and "max_completion_tokens" in kwargs:
                    kwargs.pop("max_completion_tokens", None)
                    continue
                if "insufficient_quota" in err_l:
                    raise RuntimeError(
                        "API Quota Exhausted (429): Your API account has $0 credit balance. Check provider billing."
                    ) from exc
                if err_name == "AuthenticationError":
                    raise RuntimeError("Invalid API Key (401): Check your key in .env or API Settings.") from exc
                if err_name in {"APIConnectionError", "APITimeoutError", "InternalServerError", "RateLimitError"} and attempt < 3:
                    time.sleep(2.0 * (attempt + 1))
                    continue
                if err_name == "APIConnectionError":
                    base = settings.custom_base_url if prov == "custom" else settings.openai_base_url
                    raise RuntimeError(_diagnose_connection_error(exc, base)) from exc
                raise
        if resp is None:
            raise RuntimeError(f"LLM API call failed after retries: {last_err}")

        content = resp.choices[0].message.content or "{}"
        usage = resp.usage
        return content, int(getattr(usage, "prompt_tokens", 0) or 0), int(getattr(usage, "completion_tokens", 0) or 0)

    def call_json(
        self,
        agent_id: str,
        stage: str,
        model: str,
        tier: str,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.2,
    ) -> Tuple[Dict[str, Any], LLMCallRecord]:
        """Call active LLM provider requesting structured JSON output (with 1-shot JSON repair)."""
        t0 = time.time()
        content, p_tok, c_tok = self._raw_provider_completion(model, system_prompt, user_prompt, temperature)

        try:
            parsed = extract_json_object(content)
        except Exception:
            repaired_text, r_p, r_c = self._raw_provider_completion(
                model,
                "Fix and return ONLY valid JSON preserving all content. No markdown prose.",
                content[:22000],
                0.0,
            )
            p_tok += r_p
            c_tok += r_c
            parsed = extract_json_object(repaired_text)

        latency_ms = int((time.time() - t0) * 1000)
        strong_model = get_model_for_tier("strong")
        actual_cost = estimate_cost_usd(model, p_tok, c_tok)
        cf_cost = estimate_cost_usd(strong_model, p_tok, c_tok)

        rec = LLMCallRecord(
            agent_id=agent_id,
            stage=stage,
            model=model,
            tier=tier,
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
            cost_usd=actual_cost,
            counterfactual_frontier_cost_usd=cf_cost,
            latency_ms=latency_ms,
            simulated=False,
        )
        self.cost_tracker.add(rec)
        return parsed, rec

    def record_simulated_call(
        self,
        agent_id: str,
        stage: str,
        model: str,
        tier: str,
        prompt_tokens: int,
        completion_tokens: int,
        latency_ms: int = 180,
    ) -> LLMCallRecord:
        strong_model = get_model_for_tier("strong")
        actual_cost = estimate_cost_usd(model, prompt_tokens, completion_tokens)
        cf_cost = estimate_cost_usd(strong_model, prompt_tokens, completion_tokens)
        rec = LLMCallRecord(
            agent_id=agent_id,
            stage=stage,
            model=model,
            tier=tier,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cost_usd=actual_cost,
            counterfactual_frontier_cost_usd=cf_cost,
            latency_ms=latency_ms,
            simulated=True,
        )
        self.cost_tracker.add(rec)
        return rec


def test_openai_connection() -> Dict[str, Any]:
    """Connectivity & auth diagnostic test for the currently active LLM provider."""
    try:
        settings.reload_from_env()
        prov = settings.llm_provider
        model = settings.fast_model
        if prov == "gemini":
            if not settings.gemini_api_key:
                return {"ok": False, "error": "GEMINI_API_KEY is missing. Paste your Gemini API key and click Save."}
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={settings.gemini_api_key}"
            data = _http_post_json(
                url,
                {"Content-Type": "application/json"},
                {"contents": [{"role": "user", "parts": [{"text": "Reply with OK"}]}], "generationConfig": {"maxOutputTokens": 16}},
                timeout=20.0,
            )
            cands = data.get("candidates") or []
            parts = ((cands[0].get("content") or {}).get("parts") or []) if cands else []
            reply = "".join(str(p.get("text", "")) for p in parts).strip() or "OK"
            return {"ok": True, "provider": "gemini", "model": model, "reply": reply}

        if prov == "claude":
            if not settings.anthropic_api_key:
                return {"ok": False, "error": "ANTHROPIC_API_KEY is missing. Paste your Claude API key and click Save."}
            data = _http_post_json(
                "https://api.anthropic.com/v1/messages",
                {"x-api-key": settings.anthropic_api_key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
                {"model": model, "max_tokens": 16, "messages": [{"role": "user", "content": "Reply with OK"}]},
                timeout=20.0,
            )
            blocks = data.get("content") or []
            reply = "".join(str(b.get("text", "")) for b in blocks if isinstance(b, dict)).strip() or "OK"
            return {"ok": True, "provider": "claude", "model": model, "reply": reply}

        client = _build_openai_client(timeout=20.0, max_retries=1)
        resp = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": "Reply with OK"}],
            max_completion_tokens=20,
        )
        return {
            "ok": True,
            "provider": prov,
            "model": model,
            "reply": (resp.choices[0].message.content or "").strip() or "OK",
        }
    except Exception as exc:
        err_name = type(exc).__name__
        err_l = str(exc).lower()
        if err_name == "APIConnectionError":
            base = settings.custom_base_url if settings.llm_provider == "custom" else settings.openai_base_url
            return {"ok": False, "error": _diagnose_connection_error(exc, base)}
        if "insufficient_quota" in err_l:
            return {"ok": False, "error": "Quota exhausted (429): Your API account has $0 credit balance."}
        if err_name == "AuthenticationError":
            return {"ok": False, "error": "Invalid API key (401). Double-check your key and click Save."}
        return {"ok": False, "error": f"{err_name}: {exc}"}
