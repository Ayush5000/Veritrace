"""Configuration, .env management, and Multi-Provider LLM model/pricing registry."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - optional fallback
    def load_dotenv(*_args, **_kwargs) -> bool:
        return False

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_PATH = BASE_DIR / ".env"
DATA_DIR = BASE_DIR / "runs"
DB_PATH = DATA_DIR / "veritrace_mas.sqlite3"
FRONTEND_DIR = BASE_DIR / "frontend"

# Load .env if present
load_dotenv(dotenv_path=ENV_PATH, override=False)
DATA_DIR.mkdir(parents=True, exist_ok=True)


# Multi-provider catalog for OpenAI, Google Gemini, Anthropic Claude, and Custom OpenAI-compatible
PROVIDER_MODELS: Dict[str, Dict[str, object]] = {
    "openai": {
        "label": "OpenAI",
        "fast": "gpt-4o-mini",
        "balanced": "gpt-4.1-mini",
        "strong": "gpt-4o",
        "models": [
            "gpt-4o-mini",
            "gpt-4o",
            "gpt-4.1-mini",
            "gpt-4.1",
            "gpt-4.1-nano",
            "o3-mini",
            "o4-mini",
            "gpt-5-mini",
            "gpt-5",
        ],
    },
    "gemini": {
        "label": "Google Gemini",
        "fast": "gemini-2.5-flash",
        "balanced": "gemini-2.5-flash",
        "strong": "gemini-2.5-pro",
        "models": [
            "gemini-2.5-flash",
            "gemini-2.5-pro",
            "gemini-2.0-flash",
            "gemini-1.5-pro",
        ],
    },
    "claude": {
        "label": "Anthropic Claude",
        "fast": "claude-3-5-haiku-latest",
        "balanced": "claude-sonnet-4-20250514",
        "strong": "claude-sonnet-4-20250514",
        "models": [
            "claude-3-5-haiku-latest",
            "claude-sonnet-4-20250514",
            "claude-3-7-sonnet-latest",
            "claude-opus-4-20250514",
        ],
    },
    "custom": {
        "label": "Custom (Groq / DeepSeek / OpenRouter / Ollama)",
        "fast": "deepseek-chat",
        "balanced": "deepseek-chat",
        "strong": "deepseek-reasoner",
        "models": [
            "deepseek-chat",
            "deepseek-reasoner",
            "llama-3.3-70b-versatile",
            "qwen2.5-coder:32b",
            "gpt-4o-mini",
            "gpt-4o",
        ],
    },
}

# Standard USD pricing per 1,000,000 tokens (input, output)
MODEL_PRICING_PER_1M: Dict[str, Dict[str, float]] = {
    "gpt-4o-mini": {"input": 0.15, "output": 0.60, "tier": 1},
    "gpt-4.1-mini": {"input": 0.40, "output": 1.60, "tier": 1},
    "gpt-4.1-nano": {"input": 0.10, "output": 0.40, "tier": 1},
    "gpt-4o": {"input": 2.50, "output": 10.00, "tier": 2},
    "gpt-4.1": {"input": 2.00, "output": 8.00, "tier": 2},
    "o3-mini": {"input": 1.10, "output": 4.40, "tier": 2},
    "o4-mini": {"input": 1.10, "output": 4.40, "tier": 2},
    "gpt-5": {"input": 1.25, "output": 10.00, "tier": 3},
    "gpt-5-mini": {"input": 0.25, "output": 2.00, "tier": 1},
    # Gemini
    "gemini-2.5-flash": {"input": 0.15, "output": 0.60, "tier": 1},
    "gemini-2.0-flash": {"input": 0.10, "output": 0.40, "tier": 1},
    "gemini-2.5-pro": {"input": 1.25, "output": 10.00, "tier": 2},
    "gemini-1.5-pro": {"input": 1.25, "output": 5.00, "tier": 2},
    # Claude
    "claude-3-5-haiku-latest": {"input": 0.80, "output": 4.00, "tier": 1},
    "claude-sonnet-4-20250514": {"input": 3.00, "output": 15.00, "tier": 2},
    "claude-3-7-sonnet-latest": {"input": 3.00, "output": 15.00, "tier": 2},
    "claude-opus-4-20250514": {"input": 15.00, "output": 75.00, "tier": 3},
    # Custom / DeepSeek / Open
    "deepseek-chat": {"input": 0.27, "output": 1.10, "tier": 1},
    "deepseek-reasoner": {"input": 0.55, "output": 2.19, "tier": 2},
    "llama-3.3-70b-versatile": {"input": 0.59, "output": 0.79, "tier": 1},
    "qwen2.5-coder:32b": {"input": 0.0, "output": 0.0, "tier": 1},
}

DEFAULT_PRICING = {"input": 2.00, "output": 8.00, "tier": 2}


def estimate_cost_usd(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    """Compute exact USD cost for a model call given token counts."""
    pricing = MODEL_PRICING_PER_1M.get(model)
    if pricing is None:
        for key, val in MODEL_PRICING_PER_1M.items():
            if model.startswith(key):
                pricing = val
                break
    if pricing is None:
        pricing = DEFAULT_PRICING
    input_cost = (prompt_tokens / 1_000_000.0) * pricing["input"]
    output_cost = (completion_tokens / 1_000_000.0) * pricing["output"]
    return round(input_cost + output_cost, 8)


def is_reasoning_model(model: str) -> bool:
    """Check whether a model rejects custom temperature / uses reasoning params."""
    m = model.lower()
    return m.startswith("o1") or m.startswith("o3") or m.startswith("o4") or m.startswith("gpt-5")


def _is_placeholder_or_short(key: str) -> bool:
    k = (key or "").strip()
    if not k:
        return True
    if "your-" in k.lower() or k.lower() in {"placeholder", "none", "demo"}:
        return True
    return len(k) < 12


def _mask(key: str) -> str:
    k = (key or "").strip()
    if _is_placeholder_or_short(k):
        return ""
    if len(k) <= 10:
        return "***"
    return f"{k[:6]}...{k[-4:]}"


@dataclass
class RuntimeSettings:
    """Mutable multi-provider runtime settings controlled via .env or Settings UI."""

    llm_provider: str = field(default_factory=lambda: os.getenv("LLM_PROVIDER", "openai").strip().lower() or "openai")
    openai_api_key: str = field(default_factory=lambda: os.getenv("OPENAI_API_KEY", "").strip())
    openai_base_url: str = field(default_factory=lambda: os.getenv("OPENAI_BASE_URL", "").strip())
    gemini_api_key: str = field(default_factory=lambda: os.getenv("GEMINI_API_KEY", "").strip())
    anthropic_api_key: str = field(default_factory=lambda: os.getenv("ANTHROPIC_API_KEY", "").strip())
    custom_api_key: str = field(default_factory=lambda: os.getenv("CUSTOM_API_KEY", "").strip())
    custom_base_url: str = field(default_factory=lambda: os.getenv("CUSTOM_BASE_URL", "").strip())
    fast_model: str = field(default_factory=lambda: os.getenv("FAST_MODEL", "gpt-4o-mini").strip())
    balanced_model: str = field(default_factory=lambda: os.getenv("BALANCED_MODEL", "gpt-4.1-mini").strip())
    strong_model: str = field(default_factory=lambda: os.getenv("STRONG_MODEL", "gpt-4o").strip())
    quality_profile: str = field(default_factory=lambda: os.getenv("QUALITY_PROFILE", "balanced").strip().lower() or "balanced")
    low_cost_mode: bool = field(
        default_factory=lambda: os.getenv("LOW_COST_MODE", "false").strip().lower() in {"1", "true", "yes"}
    )
    default_budget_usd: float = field(default_factory=lambda: float(os.getenv("DEFAULT_BUDGET_USD", "1.50")))
    default_max_repair_iters: int = field(default_factory=lambda: int(os.getenv("DEFAULT_MAX_REPAIR_ITERS", "3")))
    default_hitl_threshold: float = field(default_factory=lambda: float(os.getenv("DEFAULT_HITL_THRESHOLD", "0.62")))
    default_escalation_threshold: float = field(
        default_factory=lambda: float(os.getenv("DEFAULT_ROUTER_ESCALATION_THRESHOLD", "0.72"))
    )
    host: str = field(default_factory=lambda: os.getenv("HOST", "127.0.0.1").strip())
    port: int = field(default_factory=lambda: int(os.getenv("PORT", "8000")))

    def reload_from_env(self) -> None:
        """Hot-reload .env values so edits made while server is running take effect."""
        load_dotenv(dotenv_path=ENV_PATH, override=True)
        prov = os.getenv("LLM_PROVIDER", self.llm_provider or "openai").strip().lower()
        self.llm_provider = prov if prov in PROVIDER_MODELS else "openai"
        self.openai_api_key = os.getenv("OPENAI_API_KEY", "").strip().strip('"').strip("'")
        self.openai_base_url = os.getenv("OPENAI_BASE_URL", "").strip().strip('"').strip("'")
        self.gemini_api_key = os.getenv("GEMINI_API_KEY", "").strip().strip('"').strip("'")
        self.anthropic_api_key = os.getenv("ANTHROPIC_API_KEY", "").strip().strip('"').strip("'")
        self.custom_api_key = os.getenv("CUSTOM_API_KEY", "").strip().strip('"').strip("'")
        self.custom_base_url = os.getenv("CUSTOM_BASE_URL", "").strip().strip('"').strip("'")
        if os.getenv("FAST_MODEL"):
            self.fast_model = os.getenv("FAST_MODEL", self.fast_model).strip()
        if os.getenv("BALANCED_MODEL"):
            self.balanced_model = os.getenv("BALANCED_MODEL", self.balanced_model).strip()
        if os.getenv("STRONG_MODEL"):
            self.strong_model = os.getenv("STRONG_MODEL", self.strong_model).strip()
        if os.getenv("QUALITY_PROFILE"):
            qp = os.getenv("QUALITY_PROFILE", "balanced").strip().lower()
            if qp in {"economy", "balanced", "high_quality"}:
                self.quality_profile = qp
        if os.getenv("LOW_COST_MODE") is not None:
            self.low_cost_mode = os.getenv("LOW_COST_MODE", "false").strip().lower() in {"1", "true", "yes"}

    def active_api_key(self) -> str:
        if self.llm_provider == "gemini":
            return self.gemini_api_key
        if self.llm_provider == "claude":
            return self.anthropic_api_key
        if self.llm_provider == "custom":
            return self.custom_api_key or self.openai_api_key
        return self.openai_api_key

    def has_valid_key(self) -> bool:
        if self.llm_provider == "custom" and self.custom_base_url:
            return not _is_placeholder_or_short(self.active_api_key()) or "localhost" in self.custom_base_url or "127.0.0.1" in self.custom_base_url
        return not _is_placeholder_or_short(self.active_api_key())

    def masked_key(self) -> str:
        return _mask(self.active_api_key())

    def apply_provider_defaults(self, provider: str) -> None:
        cfg = PROVIDER_MODELS.get(provider)
        if not cfg:
            return
        allowed: List[str] = list(cfg["models"])  # type: ignore[arg-type]
        if self.fast_model not in allowed:
            self.fast_model = str(cfg["fast"])
        if self.balanced_model not in allowed:
            self.balanced_model = str(cfg["balanced"])
        if self.strong_model not in allowed:
            self.strong_model = str(cfg["strong"])

    def persist_to_env(self, save_key: bool = True) -> None:
        """Persist updated configuration safely to local .env file."""
        lines = [
            "# Auto-updated by VeriTrace SE Settings UI",
            f"LLM_PROVIDER={self.llm_provider}",
            f"OPENAI_API_KEY={self.openai_api_key if save_key else ''}",
            f"OPENAI_BASE_URL={self.openai_base_url}",
            f"GEMINI_API_KEY={self.gemini_api_key if save_key else ''}",
            f"ANTHROPIC_API_KEY={self.anthropic_api_key if save_key else ''}",
            f"CUSTOM_API_KEY={self.custom_api_key if save_key else ''}",
            f"CUSTOM_BASE_URL={self.custom_base_url}",
            f"FAST_MODEL={self.fast_model}",
            f"BALANCED_MODEL={self.balanced_model}",
            f"STRONG_MODEL={self.strong_model}",
            f"QUALITY_PROFILE={self.quality_profile}",
            f"LOW_COST_MODE={'true' if self.low_cost_mode else 'false'}",
            f"DEFAULT_BUDGET_USD={self.default_budget_usd}",
            f"DEFAULT_MAX_REPAIR_ITERS={self.default_max_repair_iters}",
            f"DEFAULT_HITL_THRESHOLD={self.default_hitl_threshold}",
            f"DEFAULT_ROUTER_ESCALATION_THRESHOLD={self.default_escalation_threshold}",
            f"HOST={self.host}",
            f"PORT={self.port}",
            "",
        ]
        ENV_PATH.write_text("\n".join(lines), encoding="utf-8")

    def to_public_dict(self) -> Dict[str, object]:
        prov_cfg = PROVIDER_MODELS.get(self.llm_provider, PROVIDER_MODELS["openai"])
        return {
            "llm_provider": self.llm_provider,
            "provider_label": prov_cfg["label"],
            "has_api_key": self.has_valid_key(),
            "masked_api_key": self.masked_key(),
            "env_file_path": str(ENV_PATH),
            "openai_base_url": self.openai_base_url,
            "custom_base_url": self.custom_base_url,
            "providers_status": {
                "openai": {"has_key": not _is_placeholder_or_short(self.openai_api_key), "masked": _mask(self.openai_api_key)},
                "gemini": {"has_key": not _is_placeholder_or_short(self.gemini_api_key), "masked": _mask(self.gemini_api_key)},
                "claude": {"has_key": not _is_placeholder_or_short(self.anthropic_api_key), "masked": _mask(self.anthropic_api_key)},
                "custom": {"has_key": not _is_placeholder_or_short(self.custom_api_key), "masked": _mask(self.custom_api_key), "base_url": self.custom_base_url},
            },
            "provider_models": PROVIDER_MODELS,
            "fast_model": self.fast_model,
            "balanced_model": self.balanced_model,
            "strong_model": self.strong_model,
            "quality_profile": self.quality_profile,
            "low_cost_mode": self.low_cost_mode,
            "default_budget_usd": self.default_budget_usd,
            "default_max_repair_iters": self.default_max_repair_iters,
            "default_hitl_threshold": self.default_hitl_threshold,
            "default_escalation_threshold": self.default_escalation_threshold,
            "available_models": list(MODEL_PRICING_PER_1M.keys()),
            "pricing_per_1m": MODEL_PRICING_PER_1M,
        }


settings = RuntimeSettings()


def get_model_for_tier(tier: str, override_model: Optional[str] = None) -> str:
    if override_model:
        return override_model
    t = tier.lower()
    if t == "fast":
        return settings.fast_model
    if t == "balanced":
        return settings.balanced_model
    return settings.strong_model

