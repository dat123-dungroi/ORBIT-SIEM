from typing import Optional
from fastapi import APIRouter, Depends, Query
from app.models.detection import RuleUpdateRequest, RuleDryRunRequest
from app.security.authentication import AuthUser
from app.security.authorization import require_operator, require_viewer
from app.services.elasticsearch_service import es_service
from app.services.detection_service import run_detection_cycle, dry_run_rule
from app.services.rule_manager import (
    get_active_rules_config,
    get_rule_telemetry,
    update_rule,
    list_rule_history,
    list_rule_audit,
    rollback_rules,
)

router = APIRouter(prefix="/api/detections", tags=["Detection Engineering"])


@router.post("/run")
def trigger_detection(lookback_minutes: int = Query(default=10, ge=1, le=1440), user: AuthUser = Depends(require_operator)):
    res = run_detection_cycle(lookback_minutes=lookback_minutes)
    return {"ok": True, "triggered": len(res), "results": res}


@router.get("/alerts")
def list_alerts(
    limit: int = Query(default=50, ge=1, le=200),
    severity: Optional[str] = Query(default=None),
    rule_id: Optional[str] = Query(default=None),
    user: AuthUser = Depends(require_viewer),
):
    filters = []
    if severity:
        filters.append({"term": {"severity": severity.lower()}})
    if rule_id:
        filters.append({"term": {"rule_id": rule_id.upper()}})
    q = {
        "size": limit,
        "sort": [{"@timestamp": "desc"}],
        "query": {"bool": {"filter": filters}} if filters else {"match_all": {}},
    }
    res = es_service.search("soc-alerts", q)
    items = [h["_source"] for h in res.get("hits", {}).get("hits", [])]
    return {"ok": True, "count": len(items), "alerts": items}


@router.get("/rules")
def get_rules(user: AuthUser = Depends(require_viewer)):
    cfg = get_active_rules_config()
    telemetry = get_rule_telemetry()
    return {"ok": True, "config": cfg, "telemetry": telemetry, "user_role": user.role, "username": user.username}


@router.get("/rules/history")
def get_rules_history(limit: int = Query(default=30, ge=1, le=100), user: AuthUser = Depends(require_viewer)):
    items = list_rule_history(limit=limit)
    return {"ok": True, "count": len(items), "history": items}


@router.get("/rules/audit")
def get_rules_audit(
    rule_id: Optional[str] = Query(default=None, max_length=16),
    limit: int = Query(default=50, ge=1, le=200),
    user: AuthUser = Depends(require_viewer),
):
    actions = list_rule_audit(rule_id=rule_id, limit=limit)
    return {"ok": True, "count": len(actions), "actions": actions}


@router.put("/rules/{rule_id}")
def edit_rule(rule_id: str, payload: RuleUpdateRequest, user: AuthUser = Depends(require_operator)):
    result = update_rule(rule_id.upper(), payload, actor=user.username)
    return {"ok": True, **result}


@router.post("/rules/rollback/{version}")
def rollback_rule_version(version: int, user: AuthUser = Depends(require_operator)):
    result = rollback_rules(version, actor=user.username)
    return {"ok": True, **result}


@router.post("/rules/{rule_id}/test")
def test_rule_dry_run(
    rule_id: str,
    payload: Optional[RuleDryRunRequest] = None,
    lookback_minutes: int = Query(default=60, ge=1, le=43200),
    user: AuthUser = Depends(require_operator),
):
    lb = payload.lookback_minutes if payload else lookback_minutes
    ov = payload.override if payload else None
    return dry_run_rule(rule_id.upper(), lookback_minutes=lb, override=ov)
