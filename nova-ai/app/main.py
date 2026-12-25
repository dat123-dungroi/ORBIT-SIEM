from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, HTTPException
from app.agent import NovaWafAgent
from app.config import get_settings
from app.conversation import get_conversation_store
from app.schemas.models import ChatRequest
from app.security.permissions import ALLOWED_TOOLS
from app.tools.waf_tools import register_all_tools

_agent: NovaWafAgent | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _agent
    register_all_tools()
    _agent = NovaWafAgent()
    yield


app = FastAPI(title="WAF-NOVA Isolated AI Assistant", version="1.0.0", lifespan=lifespan)


@app.get("/health")
def health():
    s = get_settings()
    configured = bool((s.gemini_api_key or "").strip())
    return {
        "ok": True,
        "service": "nova-waf",
        "mode": "read-only",
        "model": s.gemini_model,
        "api_key_configured": configured,
        "status": "online" if configured else "degraded_no_api_key",
        "allowed_tools_count": len(ALLOWED_TOOLS),
    }


@app.post("/chat")
async def chat(req: ChatRequest, request: Request):
    assert _agent is not None
    client_ip = request.client.host if request.client else "127.0.0.1"
    return await _agent.handle_message(
        username=req.username,
        client_ip=client_ip,
        message=req.message,
        conversation_id=req.conversation_id,
    )


@app.get("/conversations")
def list_conversations(limit: int = 30):
    items = get_conversation_store().list_conversations(limit=limit)
    return {"ok": True, "count": len(items), "conversations": items}


@app.get("/conversations/{conversation_id}")
def get_conversation(conversation_id: str):
    conv = get_conversation_store().get_conversation(conversation_id)
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    return {"ok": True, "conversation": conv}


@app.delete("/conversations/{conversation_id}")
def delete_conversation(conversation_id: str):
    deleted = get_conversation_store().delete_conversation(conversation_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Conversation not found")
    return {"ok": True, "deleted": conversation_id}
