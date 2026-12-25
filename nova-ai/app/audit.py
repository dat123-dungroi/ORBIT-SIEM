import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from app.config import get_settings

SECRET_PATTERNS = [
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),
    re.compile(r"(?i)(api[_-]?key|token|password|secret)\s*[:=]\s*\S+"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*"),
]


def scrub_secrets(text: str) -> str:
    if not text:
        return ""
    res = str(text)
    for pat in SECRET_PATTERNS:
        res = pat.sub("[REDACTED]", res)
    return res


def log_audit_event(
    *,
    username: str,
    client_ip: str,
    conversation_id: Optional[str],
    prompt_preview: str,
    tools_called: List[str],
    status: str,
    duration_ms: int,
    error: Optional[str] = None,
) -> None:
    path = get_settings().audit_log_path
    os.makedirs(os.path.dirname(path), exist_ok=True)
    record: Dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "username": username,
        "client_ip": client_ip,
        "conversation_id": conversation_id,
        "prompt_preview": scrub_secrets(prompt_preview)[:200],
        "tools_called": tools_called,
        "status": status,
        "duration_ms": duration_ms,
        "error": scrub_secrets(error)[:300] if error else None,
    }
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception:
        pass
