from fastapi import APIRouter, Depends, Query
from app.models.response import BlockRequest, UnblockRequest
from app.security.authentication import AuthUser
from app.security.authorization import require_operator, require_viewer
from app.services import response_service

router = APIRouter(prefix="/api/responses", tags=["Responses"])

@router.get("")
def list_responses(limit: int = Query(default=50, ge=1, le=200), user: AuthUser = Depends(require_viewer)):
    items = response_service.list_responses(limit=limit)
    return {"ok": True, "count": len(items), "responses": items}

@router.get("/blocked-ips")
def get_blocked_ips(user: AuthUser = Depends(require_viewer)):
    return response_service.list_blocked_ips()

@router.post("/block")
def block_ip(payload: BlockRequest, user: AuthUser = Depends(require_operator)):
    res = response_service.block_ip(payload.model_dump(), actor=user.username)
    return {"ok": True, "response": res}

@router.post("/unblock")
def unblock_ip(payload: UnblockRequest, user: AuthUser = Depends(require_operator)):
    res = response_service.unblock_ip(payload.model_dump(), actor=user.username)
    return {"ok": True, "response": res}

@router.get("/{response_id}")
def get_response(response_id: str, user: AuthUser = Depends(require_viewer)):
    return {"ok": True, "response": response_service.get_response(response_id)}
