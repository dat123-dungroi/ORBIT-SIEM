import os
import paramiko
from lab_env import load_env, require_env

load_env()
SIEM_HOST = os.getenv('SIEM_HOST', '192.168.26.155')
SIEM_USER = os.getenv('SIEM_SSH_USER', 'ubuntu')
SIEM_PASS = require_env('SIEM_SSH_PASS')

siem = paramiko.SSHClient()
siem.set_missing_host_key_policy(paramiko.AutoAddPolicy())
siem.connect(SIEM_HOST, username=SIEM_USER, password=SIEM_PASS)

FILES = {}

FILES["/opt/soc-platform/app/api/incidents.py"] = '''from fastapi import APIRouter, Depends, Query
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
'''

FILES["/opt/soc-platform/app/api/investigations.py"] = '''from fastapi import APIRouter, Depends, Query, HTTPException
from app.policies.allowlist import validate_ip
from app.security.authentication import AuthUser
from app.security.authorization import require_viewer
from app.services.elasticsearch_service import es_service
from app.services.event_dedup import canonical_events_filter, deduplicate_events
from app.services.response_service import _exec_waf_agent

router = APIRouter(prefix="/api/investigations", tags=["Investigations"])

@router.get("/ip/{ip}")
def investigate_ip(ip: str, limit: int = Query(default=100, ge=1, le=500), user: AuthUser = Depends(require_viewer)):
    valid_ip = validate_ip(ip)
    if not valid_ip:
        raise HTTPException(status_code=400, detail="Invalid IP address")

    q = {
        "size": min(limit * 2, 1000),
        "sort": [{"@timestamp": "desc"}],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"source.ip": valid_ip}},
                    canonical_events_filter(),
                ]
            }
        },
    }
    res = es_service.search("filebeat-*", q)
    raw_events = []
    for h in res.get("hits", {}).get("hits", []):
        s = h["_source"]
        s["_es_id"] = h["_id"]
        raw_events.append(s)
    events = deduplicate_events(raw_events)[:limit]
    events.reverse()

    q_inc = {"size": 50, "sort": [{"updated_at": "desc"}], "query": {"term": {"source_ip": valid_ip}}}
    incs = [h["_source"] for h in es_service.search("soc-incidents", q_inc).get("hits", {}).get("hits", [])]

    q_rsp = {"size": 50, "sort": [{"@timestamp": "desc"}], "query": {"term": {"source_ip": valid_ip}}}
    rsps = [h["_source"] for h in es_service.search("soc-response-events", q_rsp).get("hits", {}).get("hits", [])]

    waf_status = _exec_waf_agent(["status", valid_ip], retries=0)

    attack_types = sorted(list({
        (e.get("attack") or {}).get("type") for e in events
        if (e.get("attack") or {}).get("type") not in (None, "benign", "waf_enforced_block", "anomaly_threshold")
    }))
    urls = list(dict.fromkeys([(e.get("url") or {}).get("path", "/") for e in events]))[:50]
    rules = list(dict.fromkeys([
        str((e.get("waf") or {}).get("rule_id")) for e in events
        if (e.get("waf") or {}).get("rule_id") not in (None, "-", "403_ENFORCED")
    ]))
    targets = list(dict.fromkeys([(e.get("destination") or {}).get("domain") for e in events if (e.get("destination") or {}).get("domain")]))
    alerts_count = sum(1 for e in events if (e.get("waf") or {}).get("action") in ("BLOCK", "ALERT"))

    return {
        "ok": True,
        "ip": valid_ip,
        "dedup_mode": "per_source_fingerprint",
        "first_seen": events[0]["@timestamp"] if events else None,
        "last_seen": events[-1]["@timestamp"] if events else None,
        "total_events": len(events),
        "total_alerts": alerts_count,
        "attack_types": attack_types,
        "target_websites": targets,
        "urls": urls,
        "matched_rules": rules,
        "currently_blocked_on_waf": waf_status.get("blocked", False),
        "waf_block_info": waf_status.get("info"),
        "incidents": incs,
        "response_history": rsps,
        "timeline": [
            {
                "timestamp": e.get("@timestamp"),
                "dataset": (e.get("event") or {}).get("dataset"),
                "method": ((e.get("http") or {}).get("request") or {}).get("method"),
                "url": (e.get("url") or {}).get("path"),
                "status_code": ((e.get("http") or {}).get("response") or {}).get("status_code"),
                "waf_action": (e.get("waf") or {}).get("action"),
                "attack_type": (e.get("attack") or {}).get("type"),
                "rule_id": (e.get("waf") or {}).get("rule_id"),
                "severity": (e.get("waf") or {}).get("severity"),
                "transaction_id": (e.get("transaction") or {}).get("id"),
            }
            for e in events
        ],
    }

@router.get("/website")
def investigate_website(domain: str = Query(default="juiceshop.lab.local"), limit: int = Query(default=100, ge=1, le=500), user: AuthUser = Depends(require_viewer)):
    q = {
        "size": min(limit * 2, 1000),
        "sort": [{"@timestamp": "desc"}],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"destination.domain": domain}},
                    canonical_events_filter(),
                ]
            }
        },
    }
    res = es_service.search("filebeat-*", q)
    raw_events = []
    for h in res.get("hits", {}).get("hits", []):
        s = h["_source"]
        s["_es_id"] = h["_id"]
        raw_events.append(s)
    events = deduplicate_events(raw_events)[:limit]
    source_ips = list(dict.fromkeys([(e.get("source") or {}).get("ip") for e in events if (e.get("source") or {}).get("ip")]))
    blocked = sum(1 for e in events if (e.get("waf") or {}).get("action") == "BLOCK")
    alerted = sum(1 for e in events if (e.get("waf") or {}).get("action") == "ALERT")
    attack_types = sorted(list({
        (e.get("attack") or {}).get("type") for e in events
        if (e.get("attack") or {}).get("type") not in (None, "benign", "waf_enforced_block", "anomaly_threshold")
    }))
    return {
        "ok": True,
        "website": domain,
        "dedup_mode": "per_source_fingerprint",
        "total_events": len(events),
        "blocked_count": blocked,
        "alerted_count": alerted,
        "source_ips": source_ips,
        "attack_types": attack_types,
    }
'''

FILES["/opt/soc-platform/app/api/overview.py"] = '''from fastapi import APIRouter, Depends, Query
from app.security.authentication import AuthUser
from app.security.authorization import require_viewer
from app.services.overview_service import get_overview_data

router = APIRouter(prefix="/api/overview", tags=["SOC Overview"])


@router.get("")
def soc_overview(
    range: str = Query(default="24h", pattern="^(15m|1h|24h|7d|30d)$"),
    user: AuthUser = Depends(require_viewer),
):
    return get_overview_data(time_range=range)
'''

FILES["/opt/soc-platform/app/api/events.py"] = '''from typing import Optional
from fastapi import APIRouter, Depends, Query
from app.security.authentication import AuthUser
from app.security.authorization import require_viewer
from app.services.event_service import search_events, get_event_detail

router = APIRouter(prefix="/api/events", tags=["Event Explorer"])


@router.get("")
def list_events(
    range: str = Query(default="24h", pattern="^(15m|1h|24h|7d|30d|all)$"),
    from_iso: Optional[str] = Query(default=None),
    to_iso: Optional[str] = Query(default=None),
    source_ip: Optional[str] = Query(default=None, max_length=64),
    status_code: Optional[int] = Query(default=None, ge=100, le=599),
    rule_id: Optional[str] = Query(default=None, max_length=64),
    action: Optional[str] = Query(default=None, max_length=16),
    dataset: str = Query(default="canonical", pattern=r"^(canonical|all|waf\\.modsecurity|waf\\.nginx_access|waf\\.nginx_error)$"),
    domain: Optional[str] = Query(default=None, max_length=255),
    attack_type: Optional[str] = Query(default=None, max_length=120),
    q: Optional[str] = Query(default=None, max_length=200),
    sort: str = Query(default="desc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1, le=1000),
    page_size: int = Query(default=25, ge=10, le=100),
    user: AuthUser = Depends(require_viewer),
):
    return search_events(
        time_range=range,
        from_iso=from_iso,
        to_iso=to_iso,
        source_ip=source_ip,
        status_code=status_code,
        rule_id=rule_id,
        action=action,
        dataset=dataset,
        domain=domain,
        attack_type=attack_type,
        q=q,
        sort=sort,
        page=page,
        page_size=page_size,
    )


@router.get("/{event_id}")
def read_event_detail(
    event_id: str,
    user: AuthUser = Depends(require_viewer),
):
    return get_event_detail(event_id)
'''

FILES["/opt/soc-platform/app/api/alerts.py"] = '''from typing import Optional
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
'''

FILES["/opt/soc-platform/app/api/detections.py"] = '''from typing import Optional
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
'''

FILES["/opt/soc-platform/app/api/responses.py"] = '''from fastapi import APIRouter, Depends, Query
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
'''

FILES["/opt/soc-platform/app/main.py"] = '''import asyncio
import logging
from datetime import datetime, timezone
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends
from fastapi.responses import HTMLResponse
from app.api import incidents, investigations, responses, overview, detections, events, alerts
from app.security.authentication import AuthUser
from app.security.authorization import require_operator, require_viewer
from app.services.detection_service import run_detection_cycle
from app.services.health_service import get_system_health, get_public_health
from app.services.response_service import cleanup_expired_blocks

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler("/opt/soc-platform/logs/soc-backend.log"),
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger("soc-backend")

_det_state = {
    "status": "starting",
    "interval_seconds": 10,
    "last_run_at": None,
    "last_triggered": 0,
    "failed_cycles": 0,
    "last_error": None,
}

async def _detection_loop():
    while True:
        try:
            res = await asyncio.to_thread(run_detection_cycle, 10)
            _det_state["status"] = "running"
            _det_state["last_run_at"] = datetime.now(timezone.utc).isoformat()
            _det_state["last_triggered"] = len(res) if isinstance(res, list) else 0
            _det_state["last_error"] = None
        except Exception as e:
            _det_state["status"] = "degraded"
            _det_state["failed_cycles"] = int(_det_state.get("failed_cycles", 0)) + 1
            _det_state["last_error"] = type(e).__name__
            logger.error(f"Detection loop error: {e}")
        await asyncio.sleep(10)

async def _ttl_cleanup_loop():
    while True:
        try:
            await asyncio.to_thread(cleanup_expired_blocks)
        except Exception as e:
            logger.error(f"TTL cleanup error: {e}")
        await asyncio.sleep(60)

@asynccontextmanager
async def lifespan(app: FastAPI):
    t1 = asyncio.create_task(_detection_loop())
    t2 = asyncio.create_task(_ttl_cleanup_loop())
    yield
    t1.cancel()
    t2.cancel()

app = FastAPI(title="ORBIT SIEM — SOC Operations Backend", version="2.2.0", lifespan=lifespan)
app.include_router(incidents.router)
app.include_router(investigations.router)
app.include_router(responses.router)
app.include_router(overview.router)
app.include_router(detections.router)
app.include_router(events.router)
app.include_router(alerts.router)

@app.get("/api/health")
def health():
    return get_public_health(_det_state)

@app.get("/api/health/details")
def health_details(user: AuthUser = Depends(require_operator)):
    return get_system_health(_det_state)

@app.get("/api/auth/whoami")
def whoami(user: AuthUser = Depends(require_viewer)):
    return {"ok": True, "username": user.username, "role": user.role}

@app.get("/ui", response_class=HTMLResponse)
def soc_ui():
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><title>ORBIT SIEM</title>
<style>
  body { background:#0f172a; color:#e2e8f0; font-family:system-ui,sans-serif; margin:20px; }
  h1,h2 { color:#38bdf8; }
  .card { background:#1e293b; border:1px solid #334155; border-radius:8px; padding:16px; margin-bottom:20px; }
  input,select,button { padding:8px 12px; border-radius:4px; border:1px solid #475569; background:#0f172a; color:#f8fafc; margin-right:6px; }
  button { background:#0284c7; cursor:pointer; font-weight:600; border:none; }
  button.danger { background:#dc2626; }
  button.success { background:#16a34a; }
  table { width:100%; border-collapse:collapse; margin-top:10px; font-size:13px; }
  th,td { border-bottom:1px solid #334155; padding:8px; text-align:left; }
  th { color:#94a3b8; }
  .badge { padding:2px 8px; border-radius:4px; font-size:11px; font-weight:700; }
  .critical { background:#991b1b; color:#fecaca; }
  .high { background:#9a3412; color:#fed7aa; }
  .medium { background:#854d0e; color:#fef08a; }
</style>
</head>
<body>
  <h1>ORBIT SIEM — Operations &amp; Response</h1>
  <div class="card">
    <label>SOC API Key: <input id="apiKey" type="password" placeholder="Paste X-SOC-API-Key" size="40"/></label>
    <button onclick="loadAll()">Connect & Refresh</button>
    <button onclick="runDetect()">Run Detection Now</button>
    <span id="statusMsg"></span>
  </div>
  <div class="card">
    <h2>📋 Active Incidents</h2>
    <table id="incTable"><thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>Status</th><th>Source IP</th><th>Events</th><th>Response</th><th>Actions</th></tr></thead><tbody></tbody></table>
  </div>
  <div class="card">
    <h2>🚫 Active WAF Blocklist</h2>
    <table id="blkTable"><thead><tr><th>IP</th><th>Incident</th><th>Reason</th><th>Expires</th><th>Action</th></tr></thead><tbody></tbody></table>
  </div>
<script>
const hdrs = () => ({'Content-Type':'application/json','X-SOC-API-Key':document.getElementById('apiKey').value});
async function loadAll(){
  const r = await fetch('/api/incidents?limit=30',{headers:hdrs()});
  if(!r.ok){document.getElementById('statusMsg').innerText='Auth Error';return;}
  document.getElementById('statusMsg').innerText='Connected';
  const d = await r.json();
  document.querySelector('#incTable tbody').innerHTML = d.incidents.map(i=>`<tr>
    <td>${i.incident_id}</td><td>${i.title}</td>
    <td><span class="badge ${i.severity}">${i.severity.toUpperCase()}</span></td>
    <td>${i.status}</td><td>${i.source_ip}</td><td>${i.event_count}</td><td>${i.response_status}</td>
    <td>
      <button onclick="chgStatus('${i.incident_id}','INVESTIGATING')">Investigate</button>
      <button class="danger" onclick="blk('${i.incident_id}','${i.source_ip}','${i.severity}')">Block IP</button>
      <button class="success" onclick="chgStatus('${i.incident_id}','RESOLVED')">Resolve</button>
      <button onclick="chgStatus('${i.incident_id}','CLOSED')">Close</button>
    </td></tr>`).join('');
  const b = await (await fetch('/api/responses/blocked-ips',{headers:hdrs()})).json();
  document.querySelector('#blkTable tbody').innerHTML = (b.blocked_ips||[]).map(x=>`<tr>
    <td>${x.ip}</td><td>${x.incident_id}</td><td>${x.reason}</td><td>${x.expires_at}</td>
    <td><button onclick="unblk('${x.ip}','${x.incident_id}')">Unblock</button></td></tr>`).join('');
}
async function chgStatus(id,st){
  await fetch('/api/incidents/'+id,{method:'PATCH',headers:hdrs(),body:JSON.stringify({status:st})});
  loadAll();
}
async function blk(id,ip,sev){
  if(!confirm('Confirm BLOCK '+ip+' on WAF?')) return;
  await fetch('/api/responses/block',{method:'POST',headers:hdrs(),body:JSON.stringify({incident_id:id,source_ip:ip,waf_target:'192.168.26.152',reason:'Manual SOC block',severity:sev,ttl_minutes:15,idempotency_key:'ui-blk-'+id+'-'+Date.now()})});
  loadAll();
}
async function unblk(ip,id){
  if(!confirm('Confirm UNBLOCK '+ip+' on WAF?')) return;
  await fetch('/api/responses/unblock',{method:'POST',headers:hdrs(),body:JSON.stringify({incident_id:id,source_ip:ip,waf_target:'192.168.26.152',reason:'Manual SOC unblock',idempotency_key:'ui-unblk-'+ip+'-'+Date.now()})});
  loadAll();
}
async function runDetect(){
  await fetch('/api/detections/run',{method:'POST',headers:hdrs()});
  loadAll();
}
</script>
</body></html>"""
'''

SYSTEMD_UNIT = """[Unit]
Description=Python SOC Backend API & Detection Service
After=network.target elasticsearch.service

[Service]
Type=simple
User=ubuntu
WorkingDirectory=/opt/soc-platform
ExecStart=/opt/soc-platform/venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
"""

sftp = siem.open_sftp()
for path, content in FILES.items():
    with sftp.file(path, "w") as f:
        f.write(content)
with sftp.file("/tmp/soc-backend.service", "w") as f:
    f.write(SYSTEMD_UNIT)
sftp.close()

cmd = f"""
echo '{SIEM_PASS}' | sudo -S cp /tmp/soc-backend.service /etc/systemd/system/soc-backend.service
sudo systemctl daemon-reload
sudo systemctl enable soc-backend
sudo systemctl restart soc-backend
sleep 2
sudo systemctl status soc-backend --no-pager | head -n 15
curl -s http://localhost:8000/api/health
"""
stdin, stdout, stderr = siem.exec_command(cmd)
print("OUT:\n", stdout.read().decode())
print("ERR:\n", stderr.read().decode())
siem.close()
