import asyncio
import requests
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from typing import Optional
from app.security.authentication import AuthUser
from app.security.authorization import require_viewer

NOVA_BASE_URL = "http://127.0.0.1:8001"
router = APIRouter(prefix="/api/nova", tags=["NOVA AI Proxy"])


class NovaChatIn(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    conversation_id: Optional[str] = None


def _safe_req(method: str, path: str, json_body=None, timeout: float = 10.0):
    return requests.request(method, f"{NOVA_BASE_URL}{path}", json=json_body, timeout=timeout)


@router.get("/health")
async def nova_health(user: AuthUser = Depends(require_viewer)):
    try:
        r = await asyncio.to_thread(_safe_req, "GET", "/health", None, 2.5)
        if r.status_code == 200:
            data = r.json()
            data["degraded"] = not data.get("api_key_configured", False)
            return data
        return {
            "ok": False,
            "service": "nova-waf",
            "status": "degraded",
            "degraded": True,
            "message": f"NOVA tra ve HTTP {r.status_code}. He thong WAF/SOC van hoat dong binh thuong.",
        }
    except Exception:
        return {
            "ok": False,
            "service": "nova-waf",
            "status": "offline",
            "degraded": True,
            "api_key_configured": False,
            "message": "Dich vu NOVA hien dang tat hoac khong phan hoi. Cac chuc nang WAF/SOC, Dashboard va Block/Unblock van hoat dong binh thuong.",
        }


@router.post("/chat")
async def nova_chat(payload: NovaChatIn, user: AuthUser = Depends(require_viewer)):
    try:
        body = {
            "message": payload.message,
            "conversation_id": payload.conversation_id,
            "username": user.username,
        }
        r = await asyncio.to_thread(_safe_req, "POST", "/chat", body, 60.0)
        if r.status_code == 200:
            return r.json()
        return {
            "ok": False,
            "conversation_id": payload.conversation_id or "",
            "reply": f"NOVA tam thoi gian doan (HTTP {r.status_code}). He thong WAF/SOC van hoat dong binh thuong.",
            "model": "unknown",
            "status": "degraded",
            "degraded": True,
            "error_code": f"HTTP_{r.status_code}",
            "tool_activities": [],
        }
    except requests.exceptions.Timeout:
        return {
            "ok": False,
            "conversation_id": payload.conversation_id or "",
            "reply": "NOVA phan hoi qua thoi gian cho (Timeout). Cac chuc nang WAF/SOC van hoat dong binh thuong.",
            "model": "unknown",
            "status": "degraded",
            "degraded": True,
            "error_code": "PROXY_TIMEOUT",
            "tool_activities": [],
        }
    except Exception:
        return {
            "ok": False,
            "conversation_id": payload.conversation_id or "",
            "reply": "Dich vu NOVA hien dang offline hoac khong the ket noi. Cac chuc nang WAF/SOC, Dashboard va Block/Unblock van hoat dong binh thuong.",
            "model": "unknown",
            "status": "offline",
            "degraded": True,
            "error_code": "NOVA_OFFLINE",
            "tool_activities": [],
        }


@router.get("/conversations")
async def nova_conversations(limit: int = 30, user: AuthUser = Depends(require_viewer)):
    try:
        r = await asyncio.to_thread(_safe_req, "GET", f"/conversations?limit={limit}", None, 3.0)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return {"ok": False, "degraded": True, "count": 0, "conversations": []}


@router.get("/conversations/{conversation_id}")
async def nova_get_conversation(conversation_id: str, user: AuthUser = Depends(require_viewer)):
    try:
        r = await asyncio.to_thread(_safe_req, "GET", f"/conversations/{conversation_id}", None, 3.0)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return {"ok": False, "degraded": True, "conversation": None}


@router.delete("/conversations/{conversation_id}")
async def nova_delete_conversation(conversation_id: str, user: AuthUser = Depends(require_viewer)):
    try:
        r = await asyncio.to_thread(_safe_req, "DELETE", f"/conversations/{conversation_id}", None, 3.0)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return {"ok": False, "degraded": True}
