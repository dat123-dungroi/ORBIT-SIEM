from fastapi import APIRouter, Depends, Query
from typing import Optional
from app.models.incident import IncidentCreate, IncidentUpdate, IncidentNoteCreate
from app.security.authentication import AuthUser
from app.security.authorization import require_operator, require_viewer
from app.services import incident_service

router = APIRouter(prefix="/api/incidents", tags=["Incidents"])

@router.get("")
def list_incidents(
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    user: AuthUser = Depends(require_viewer),
):
    items = incident_service.list_incidents(status=status, severity=severity, limit=limit)
    return {"ok": True, "count": len(items), "incidents": items}

@router.post("")
def create_incident(payload: IncidentCreate, user: AuthUser = Depends(require_operator)):
    inc = incident_service.create_or_merge_incident(payload.model_dump(), actor=user.username)
    return {"ok": True, "incident": inc}

@router.get("/{incident_id}")
def get_incident(incident_id: str, user: AuthUser = Depends(require_viewer)):
    return {"ok": True, "incident": incident_service.get_incident(incident_id)}

@router.get("/{incident_id}/detail")
def get_incident_detail(incident_id: str, user: AuthUser = Depends(require_viewer)):
    return incident_service.get_incident_detail(incident_id)

@router.patch("/{incident_id}")
def update_incident(incident_id: str, payload: IncidentUpdate, user: AuthUser = Depends(require_operator)):
    inc = incident_service.update_incident(incident_id, payload.model_dump(exclude_none=True), actor=user.username)
    return {"ok": True, "incident": inc}

@router.post("/{incident_id}/notes")
def add_incident_note(incident_id: str, payload: IncidentNoteCreate, user: AuthUser = Depends(require_operator)):
    note = incident_service.add_incident_note(incident_id, payload.content, actor=user.username)
    return {"ok": True, "note": note}

@router.get("/{incident_id}/actions")
def get_incident_actions(incident_id: str, user: AuthUser = Depends(require_viewer)):
    actions = incident_service.get_incident_actions(incident_id)
    return {"ok": True, "count": len(actions), "actions": actions}
