import asyncio
import time
from typing import Any, Dict, List, Optional
from google.genai import types
from app.audit import log_audit_event
from app.config import get_settings
from app.conversation import get_conversation_store
from app.gemini_client import GeminiClient, GeminiClientError
from app.schemas.models import ChatResponse, ToolActivity
from app.tool_router import get_tool_router

_semaphore: Optional[asyncio.Semaphore] = None


def get_semaphore() -> asyncio.Semaphore:
    global _semaphore
    if _semaphore is None:
        _semaphore = asyncio.Semaphore(get_settings().max_concurrent_ai_tasks)
    return _semaphore


class NovaWafAgent:
    def __init__(self) -> None:
        self.settings = get_settings()
        self.gemini = GeminiClient()
        self.router = get_tool_router()
        self.store = get_conversation_store()

    async def handle_message(
        self,
        *,
        username: str,
        client_ip: str,
        message: str,
        conversation_id: Optional[str] = None,
    ) -> ChatResponse:
        start = time.monotonic()
        sem = get_semaphore()

        try:
            await asyncio.wait_for(sem.acquire(), timeout=2.0)
        except asyncio.TimeoutError:
            return ChatResponse(
                ok=False,
                conversation_id=conversation_id or "",
                reply="NOVA dang xu ly toi da so tac vu dong thoi. Vui long thu lai sau vai giay.",
                model=self.gemini.last_used_model,
                status="rate_limited",
                degraded=True,
                error_code="CONCURRENCY_LIMIT",
                duration_ms=int((time.monotonic() - start) * 1000),
            )

        conv_id = conversation_id
        tool_activities: List[ToolActivity] = []
        status_str = "success"
        err_msg: Optional[str] = None

        try:
            if conv_id:
                existing = self.store.get_conversation(conv_id)
                if not existing:
                    conv_id = self.store.create_conversation(username, message)
                    history_msgs = []
                else:
                    history_msgs = existing["messages"][-12:]
            else:
                conv_id = self.store.create_conversation(username, message)
                history_msgs = []

            self.store.add_message(conv_id, "user", message)

            contents: List[types.Content] = []
            for m in history_msgs:
                role = "user" if m["role"] == "user" else "model"
                contents.append(types.Content(role=role, parts=[types.Part.from_text(text=m["content"])]))
            contents.append(types.Content(role="user", parts=[types.Part.from_text(text=message)]))

            tools = self.router.get_gemini_tools()
            reply_text = ""

            for _ in range(self.settings.max_tool_rounds + 1):
                response = await self.gemini.generate(contents=contents, tools=tools)
                if not response.candidates:
                    reply_text = "Xin loi, mo hinh khong tra ve ket qua hop le."
                    break

                cand = response.candidates[0].content
                contents.append(cand)

                fn_calls = [p.function_call for p in (cand.parts or []) if p.function_call]
                if not fn_calls:
                    reply_text = response.text or "Khong co noi dung phan hoi."
                    break

                fn_response_parts: List[types.Part] = []
                for fc in fn_calls:
                    t_args = dict(fc.args) if fc.args else {}
                    t_res, t_act = await self.router.execute(fc.name, t_args)
                    tool_activities.append(t_act)
                    payload: Dict[str, Any] = {"ok": t_res.ok, "data": t_res.data} if t_res.ok else {"ok": False, "error": t_res.error}
                    fn_response_parts.append(
                        types.Part.from_function_response(name=fc.name, response=payload)
                    )
                contents.append(types.Content(role="user", parts=fn_response_parts))

            if not reply_text:
                reply_text = "Da dat gioi han vong goi cong cu. Vui long thu dat cau hoi cu the hon."

            self.store.add_message(
                conv_id,
                "assistant",
                reply_text,
                [a.model_dump() for a in tool_activities],
            )
            dur = int((time.monotonic() - start) * 1000)
            return ChatResponse(
                ok=True,
                conversation_id=conv_id,
                reply=reply_text,
                model=self.gemini.last_used_model,
                status="success",
                degraded=False,
                tool_activities=tool_activities,
                duration_ms=dur,
            )

        except GeminiClientError as exc:
            status_str = "degraded"
            err_msg = str(exc)
            dur = int((time.monotonic() - start) * 1000)
            return ChatResponse(
                ok=False,
                conversation_id=conv_id or "",
                reply=str(exc),
                model=self.gemini.last_used_model,
                status="degraded",
                degraded=True,
                error_code=exc.error_code,
                tool_activities=tool_activities,
                duration_ms=dur,
            )
        except Exception as exc:
            status_str = "error"
            err_msg = str(exc)
            dur = int((time.monotonic() - start) * 1000)
            return ChatResponse(
                ok=False,
                conversation_id=conv_id or "",
                reply="Tro ly NOVA gap loi noi bo tam thoi. Cac chuc nang WAF/SOC van hoat dong binh thuong.",
                model=self.gemini.last_used_model,
                status="error",
                degraded=True,
                error_code="INTERNAL_ERROR",
                tool_activities=tool_activities,
                duration_ms=dur,
            )
        finally:
            sem.release()
            log_audit_event(
                username=username,
                client_ip=client_ip,
                conversation_id=conv_id,
                prompt_preview=message,
                tools_called=[a.tool_name for a in tool_activities],
                status=status_str,
                duration_ms=int((time.monotonic() - start) * 1000),
                error=err_msg,
            )
