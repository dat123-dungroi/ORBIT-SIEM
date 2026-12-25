from typing import Optional
from fastapi import APIRouter, Depends, Query
from app.models.alert import AlertUpdateRequest, AlertAcknowledgeRequest, AlertLinkIncidentRequest
from app.security.authentication import AuthUser
from app.security.authorization import require_operator, require_viewer
from app.services import alert_service

router = APIRouter(prefix="/api/alerts", tags=["Alert Management"])


@router.get("")
def list_alerts(
    range: str = Query(default="all", pattern="^(15m|1h|24h|7d|30d|all)$"),
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    rule_id: Optional[str] = Query(default=None, max_length=32),
    source_ip: Optional[str] = Query(default=None, max_length=64),
    assigned_to: Optional[str] = Query(default=None, max_length=64),
    acknowledged: Optional[bool] = Query(default=None),
    incident_id: Optional[str] = Query(default=None, max_length=64),
    q: Optional[str] = Query(default=None, max_length=200),
    sort: str = Query(default="desc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1, le=500),
    page_size: int = Query(default=25, ge=10, le=100),
    user: AuthUser = Depends(require_viewer),
):
    return alert_service.list_alerts(
        time_range=range,
        status=status,
        severity=severity,
        rule_id=rule_id,
        source_ip=source_ip,
        assigned_to=assigned_to,
        acknowledged=acknowledged,
        incident_id=incident_id,
        q=q,
        sort=sort,
        page=page,
        page_size=page_size,
    )


@router.get("/{alert_id}")
def get_alert_detail(alert_id: str, user: AuthUser = Depends(require_viewer)):
    return alert_service.get_alert_detail(alert_id)


@router.get("/{alert_id}/actions")
def get_alert_history(alert_id: str, user: AuthUser = Depends(require_viewer)):
    actions = alert_service.get_alert_actions(alert_id)
    return {"ok": True, "count": len(actions), "actions": actions}


@router.patch("/{alert_id}")
def update_alert(alert_id: str, payload: AlertUpdateRequest, user: AuthUser = Depends(require_operator)):
    alert = alert_service.update_alert(alert_id, payload.model_dump(exclude_none=True), actor=user.username)
    return {"ok": True, "alert": alert}


@router.post("/{alert_id}/acknowledge")
def acknowledge_alert(
    alert_id: str,
    payload: Optional[AlertAcknowledgeRequest] = None,
    user: AuthUser = Depends(require_operator),
):
    note = payload.note if payload else None
    alert = alert_service.acknowledge_alert(alert_id, actor=user.username, note=note)
    return {"ok": True, "alert": alert}


@router.post("/{alert_id}/link-incident")
def link_alert_incident(
    alert_id: str,
    payload: AlertLinkIncidentRequest,
    user: AuthUser = Depends(require_operator),
):
    alert = alert_service.link_alert_to_incident(
        alert_id,
        payload.incident_id,
        actor=user.username,
        note=payload.note,
    )
    return {"ok": True, "alert": alert}
