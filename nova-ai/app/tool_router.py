import asyncio
import json
import time
from typing import Any, Callable, Coroutine, Dict, List, Optional, Tuple
from google.genai import types
from app.config import get_settings
from app.schemas.models import ToolActivity, ToolResult
from app.security.permissions import is_tool_allowed

ToolHandler = Callable[..., Coroutine[Any, Any, Dict[str, Any]]]


class ToolRouter:
    def __init__(self) -> None:
        self._handlers: Dict[str, ToolHandler] = {}
        self._declarations: List[types.FunctionDeclaration] = []

    def register(self, name: str, description: str, parameters: Dict[str, Any], handler: ToolHandler) -> None:
        if not is_tool_allowed(name):
            raise ValueError(f"Security violation: Tool '{name}' is not in the Read-Only allowlist.")
        self._handlers[name] = handler
        self._declarations.append(
            types.FunctionDeclaration(name=name, description=description, parameters=parameters)
        )

    def get_gemini_tools(self) -> List[types.Tool]:
        if not self._declarations:
            return []
        return [types.Tool(function_declarations=self._declarations)]

    async def execute(self, name: str, args: Optional[Dict[str, Any]]) -> Tuple[ToolResult, ToolActivity]:
        start = time.monotonic()
        if not is_tool_allowed(name):
            dur = int((time.monotonic() - start) * 1000)
            return (
                ToolResult(tool_name=name, ok=False, error="Tool denied by Read-Only security policy.", duration_ms=dur),
                ToolActivity(tool_name=name, status="denied", summary="Bi tu choi theo chinh sach Read-Only", duration_ms=dur),
            )

        handler = self._handlers.get(name)
        if not handler:
            dur = int((time.monotonic() - start) * 1000)
            return (
                ToolResult(tool_name=name, ok=False, error=f"Tool '{name}' not registered.", duration_ms=dur),
                ToolActivity(tool_name=name, status="error", summary="Cong cu chua duoc dang ky", duration_ms=dur),
            )

        settings = get_settings()
        safe_args = args if isinstance(args, dict) else {}
        try:
            data = await asyncio.wait_for(handler(**safe_args), timeout=float(settings.tool_timeout_seconds))
            serialized = json.dumps(data, ensure_ascii=False, default=str)
            if len(serialized) > settings.max_tool_output_chars:
                data = {
                    "truncated": True,
                    "note": "Output truncated to protect model context limits.",
                    "preview": serialized[: settings.max_tool_output_chars],
                }
            dur = int((time.monotonic() - start) * 1000)
            return (
                ToolResult(tool_name=name, ok=True, data=data, duration_ms=dur),
                ToolActivity(tool_name=name, status="success", summary=f"Da truy van {name}", duration_ms=dur),
            )
        except asyncio.TimeoutError:
            dur = int((time.monotonic() - start) * 1000)
            return (
                ToolResult(tool_name=name, ok=False, error="Tool timed out.", duration_ms=dur),
                ToolActivity(tool_name=name, status="error", summary=f"Timeout khi chay {name}", duration_ms=dur),
            )
        except Exception as exc:
            dur = int((time.monotonic() - start) * 1000)
            return (
                ToolResult(tool_name=name, ok=False, error=f"Tool error: {type(exc).__name__}", duration_ms=dur),
                ToolActivity(tool_name=name, status="error", summary=f"Loi khi chay {name}", duration_ms=dur),
            )


_router = ToolRouter()


def get_tool_router() -> ToolRouter:
    return _router
