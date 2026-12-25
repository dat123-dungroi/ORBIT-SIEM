"""Lightweight .env loader for optional multi-VM lab deployment & verification scripts (stdlib only)."""
import os
from pathlib import Path


def load_env(env_path: str = ".env") -> None:
    """Load key=value pairs from repo root .env (or deploy/.env) without overriding existing env vars."""
    here = Path(__file__).resolve().parent
    candidates = [here.parent / env_path, here / env_path]
    for path in candidates:
        if path.exists():
            for raw_line in path.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip().strip('"').strip("'")
                if key:
                    os.environ.setdefault(key, val)
            return


def require_env(key: str) -> str:
    """Return required environment variable or raise a clear setup error."""
    val = os.environ.get(key, "").strip()
    if not val:
        raise RuntimeError(
            f"Missing required environment variable '{key}'. "
            "Copy .env.example to .env at repository root and fill in your lab credentials."
        )
    return val
