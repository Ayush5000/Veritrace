"""Single-command launcher for VeriTrace-MAS.

Usage:
    python run.py
"""

from __future__ import annotations

import shutil
import threading
import time
import webbrowser
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def ensure_env_file() -> None:
    env_file = BASE_DIR / ".env"
    example_file = BASE_DIR / ".env.example"
    if not env_file.exists() and example_file.exists():
        shutil.copyfile(example_file, env_file)
        print(f"[Setup] Created {env_file} from .env.example")
        print("[Setup] Paste your OpenAI API key into .env OR inside the Web UI Settings tab.")


def open_browser(url: str) -> None:
    time.sleep(1.2)
    try:
        webbrowser.open(url)
    except Exception:
        pass


def main() -> None:
    ensure_env_file()
    import uvicorn
    from backend.config import settings

    url = f"http://{settings.host}:{settings.port}"
    print("=" * 64)
    print("  VeriTrace-MAS — Adaptive Multi-Agent SE Orchestrator")
    print("=" * 64)
    print(f"  Web Dashboard : {url}")
    print(f"  API Docs      : {url}/docs")
    print(f"  .env location : {BASE_DIR / '.env'}")
    print(
        f"  OpenAI Key    : {'CONFIGURED (' + settings.masked_key() + ')' if settings.has_valid_key() else 'NOT SET (Demo Simulation Mode available)'}"
    )
    print("=" * 64)

    threading.Thread(target=open_browser, args=(url,), daemon=True).start()
    uvicorn.run("backend.main:app", host=settings.host, port=settings.port, reload=False)


if __name__ == "__main__":
    main()
