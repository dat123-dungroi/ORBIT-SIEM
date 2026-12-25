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

FILES["/opt/soc-platform/app/services/elasticsearch_service.py"] = '''import requests
from typing import Dict, Any, Optional
from app.config import settings

class ElasticsearchService:
    def __init__(self):
        self.base_url = settings.ES_URL.rstrip("/")
        self.auth = (settings.ES_USER, settings.ES_PASS)
        self.verify = settings.ES_CA_CERT if settings.ES_CA_CERT else True
        self.timeout = 10

    def ping(self) -> bool:
        try:
            r = requests.get(f"{self.base_url}/", auth=self.auth, verify=self.verify, timeout=self.timeout)
            return r.status_code == 200
        except Exception:
            return False

    def search(self, index: str, query: Dict[str, Any]) -> Dict[str, Any]:
        r = requests.post(
            f"{self.base_url}/{index}/_search",
            auth=self.auth,
            verify=self.verify,
            json=query,
            timeout=self.timeout,
        )
        r.raise_for_status()
        return r.json()

    def index_doc(self, index: str, doc: Dict[str, Any], doc_id: Optional[str] = None, refresh: str = "wait_for") -> Dict[str, Any]:
        url = f"{self.base_url}/{index}/_doc/{doc_id}" if doc_id else f"{self.base_url}/{index}/_doc"
        method = requests.put if doc_id else requests.post
        r = method(url, auth=self.auth, verify=self.verify, json=doc, params={"refresh": refresh}, timeout=self.timeout)
        r.raise_for_status()
        return r.json()

    def get_doc(self, index: str, doc_id: str) -> Optional[Dict[str, Any]]:
        r = requests.get(f"{self.base_url}/{index}/_doc/{doc_id}", auth=self.auth, verify=self.verify, timeout=self.timeout)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        data = r.json()
        return data.get("_source") if data.get("found") else None

    def update_doc(self, index: str, doc_id: str, partial: Dict[str, Any], refresh: str = "wait_for") -> Dict[str, Any]:
        r = requests.post(
            f"{self.base_url}/{index}/_update/{doc_id}",
            auth=self.auth,
            verify=self.verify,
            json={"doc": partial},
            params={"refresh": refresh},
            timeout=self.timeout,
        )
        r.raise_for_status()
        return r.json()

es_service = ElasticsearchService()
'''

FILES["/opt/soc-platform/app/services/incident_service.py"] = '''import threading
import uuid
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional
import requests
from fastapi import HTTPException
from app.services.elasticsearch_service import es_service
from app.policies.severity import max_severity
from app.models.incident import VALID_STATUSES, VALID_SEVERITIES

INCIDENT_INDEX = "soc-incidents"
ACTION_INDEX = "soc-incident-actions"
ALERT_INDEX = "soc-alerts"
RESPONSE_INDEX = "soc-response-events"
LOG_INDEX = "filebeat-*"
OPEN_STATUSES = {"NEW", "INVESTIGATING", "CONTAINED"}

ALLOWED_TRANSITIONS = {
    "NEW": {"INVESTIGATING", "CONTAINED", "FALSE_POSITIVE"},
    "INVESTIGATING": {"CONTAINED", "RESOLVED", "FALSE_POSITIVE"},
    "CONTAINED": {"RESOLVED", "INVESTIGATING", "FALSE_POSITIVE"},
    "RESOLVED": {"CLOSED", "INVESTIGATING"},
    "CLOSED": set(),
    "FALSE_POSITIVE": set(),
}

_lock = threading.Lock()
_inc_schema_ensured = False


def ensure_incident_schema() -> None:
    """Online non-destructive additive mapping for resolution & closing metadata on soc-incidents."""
    global _inc_schema_ensured
    if _inc_schema_ensured:
        return
    try:
        requests.put(
            f"{es_service.base_url}/{INCIDENT_INDEX}/_mapping",
            auth=es_service.auth,
            verify=es_service.verify,
            json={
                "properties": {
                    "resolution": {"type": "text"},
                    "closing_reason": {"type": "keyword"},
                    "closed_at": {"type": "date"},
                    "closed_by": {"type": "keyword"},
                }
            },
            timeout=10,
        )
        _inc_schema_ensured = True
    except Exception:
        pass

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

def record_action(incident_id: str, action_type: str, actor: str, prev_val: str = "", new_val: str = "", details: str = "", response_id: str = "", status: str = "SUCCESS"):
    action_doc = {
        "@timestamp": now_iso(),
        "action_id": f"ACT-{uuid.uuid4().hex[:10].upper()}",
        "incident_id": incident_id,
        "action_type": action_type,
        "actor": actor,
        "previous_value": str(prev_val or ""),
        "new_value": str(new_val or ""),
        "details": details,
        "response_id": response_id,
        "status": status,
    }
    es_service.index_doc(ACTION_INDEX, action_doc, doc_id=action_doc["action_id"])
    return action_doc

def _next_incident_id() -> str:
    year = datetime.now(timezone.utc).year
    try:
        res = es_service.search(INCIDENT_INDEX, {"size": 0, "track_total_hits": True})
        total = res.get("hits", {}).get("total", {}).get("value", 0)
    except Exception:
        total = 0
    return f"INC-{year}-{total + 1:06d}"

def find_open_incident_by_dedup(dedup_key: str) -> Optional[Dict[str, Any]]:
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat()
    q = {
        "size": 1,
        "sort": [{"updated_at": "desc"}],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"dedup_key": dedup_key}},
                    {"terms": {"status": list(OPEN_STATUSES)}},
                    {"range": {"last_seen": {"gte": cutoff}}},
                ]
            }
        }
    }
    res = es_service.search(INCIDENT_INDEX, q)
    hits = res.get("hits", {}).get("hits", [])
    return hits[0]["_source"] if hits else None

def create_or_merge_incident(payload: Dict[str, Any], actor: str = "detection-engine") -> Dict[str, Any]:
    source_ip = payload["source_ip"]
    target = payload.get("target", "192.168.26.154")
    attack_types = list(dict.fromkeys([a for a in payload.get("attack_types", []) if a]))
    # Vector-scoped correlation key (never bare source_ip|target across unrelated events)
    if len(attack_types) == 1:
        dedup_key = f"{source_ip}|{target}|{attack_types[0]}"
    elif len(attack_types) >= 2:
        dedup_key = f"{source_ip}|{target}|multi:{'+'.join(sorted(attack_types[:3]))}"
    else:
        dedup_key = f"{source_ip}|{target}|generic"

    with _lock:
        existing = find_open_incident_by_dedup(dedup_key)
        now = now_iso()

        if existing:
            inc_id = existing["incident_id"]
            merged_attacks = list(dict.fromkeys(existing.get("attack_types", []) + attack_types))
            merged_det_rules = list(dict.fromkeys(existing.get("detection_rules", []) + payload.get("detection_rules", [])))
            merged_alerts = list(dict.fromkeys(existing.get("alert_ids", []) + payload.get("alert_ids", [])))
            merged_ev = list(dict.fromkeys(existing.get("evidence_event_ids", []) + payload.get("evidence_event_ids", [])))[:500]
            merged_waf_rules = list(dict.fromkeys(existing.get("waf_rule_ids", []) + payload.get("waf_rule_ids", [])))
            merged_urls = list(dict.fromkeys(existing.get("urls", []) + payload.get("urls", [])))[:50]

            new_sev = max_severity(existing.get("severity", "low"), payload.get("severity", "low"))
            new_last_seen = max(existing.get("last_seen", now), payload.get("last_seen") or now)
            true_ev_count = len(merged_ev) if merged_ev else max(existing.get("event_count", 0), payload.get("event_count", 1))

            new_title = existing.get("title", payload["title"])
            if new_sev != existing.get("severity"):
                new_title = payload["title"]

            updates = {
                "title": new_title,
                "severity": new_sev,
                "attack_types": merged_attacks,
                "detection_rules": merged_det_rules,
                "alert_ids": merged_alerts,
                "evidence_event_ids": merged_ev,
                "waf_rule_ids": merged_waf_rules,
                "urls": merged_urls,
                "last_seen": new_last_seen,
                "event_count": true_ev_count,
                "alert_count": len(merged_alerts),
                "updated_at": now,
            }
            es_service.update_doc(INCIDENT_INDEX, inc_id, updates)
            if new_sev != existing.get("severity"):
                record_action(inc_id, "SEVERITY_ESCALATED", actor, existing.get("severity"), new_sev, "Merged alert escalated incident severity")
            record_action(inc_id, "ALERT_MERGED", actor, "", ",".join(payload.get("alert_ids", [])), f"Deduplicated into existing open incident {inc_id}")
            existing.update(updates)
            return existing

        inc_id = _next_incident_id()
        first_seen = payload.get("first_seen") or now
        last_seen = payload.get("last_seen") or now
        try:
            fs_dt = datetime.fromisoformat(first_seen.replace("Z", "+00:00"))
            cr_dt = datetime.fromisoformat(now.replace("Z", "+00:00"))
            mttd = max(0.0, (cr_dt - fs_dt).total_seconds())
        except Exception:
            mttd = 0.0

        inc_doc = {
            "incident_id": inc_id,
            "dedup_key": dedup_key,
            "title": payload["title"],
            "severity": payload["severity"].lower(),
            "status": "NEW",
            "source_ip": source_ip,
            "target": target,
            "attack_types": attack_types,
            "detection_rules": payload.get("detection_rules", []),
            "alert_ids": payload.get("alert_ids", []),
            "evidence_event_ids": payload.get("evidence_event_ids", [])[:100],
            "waf_rule_ids": payload.get("waf_rule_ids", []),
            "urls": payload.get("urls", [])[:50],
            "first_seen": first_seen,
            "last_seen": last_seen,
            "event_count": payload.get("event_count", 1),
            "alert_count": len(payload.get("alert_ids", [])),
            "response_status": "not_required",
            "response_id": None,
            "assigned_to": None,
            "notes": payload.get("notes") or "",
            "created_at": now,
            "updated_at": now,
            "contained_at": None,
            "resolved_at": None,
            "mttd_seconds": round(mttd, 2),
            "mttr_seconds": None,
        }
        es_service.index_doc(INCIDENT_INDEX, inc_doc, doc_id=inc_id)
        record_action(inc_id, "INCIDENT_CREATED", actor, "", "NEW", f"Created from rules {inc_doc['detection_rules']}")
        return inc_doc

def list_incidents(status: Optional[str] = None, severity: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
    filters = []
    if status:
        filters.append({"term": {"status": status.upper()}})
    if severity:
        filters.append({"term": {"severity": severity.lower()}})
    q = {
        "size": limit,
        "sort": [{"updated_at": "desc"}],
        "query": {"bool": {"filter": filters}} if filters else {"match_all": {}},
    }
    res = es_service.search(INCIDENT_INDEX, q)
    return [h["_source"] for h in res.get("hits", {}).get("hits", [])]

def get_incident(incident_id: str) -> Dict[str, Any]:
    doc = es_service.get_doc(INCIDENT_INDEX, incident_id)
    if not doc:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return doc

def get_incident_actions(incident_id: str) -> List[Dict[str, Any]]:
    get_incident(incident_id)
    q = {
        "size": 100,
        "sort": [{"@timestamp": "asc"}],
        "query": {"term": {"incident_id": incident_id}},
    }
    res = es_service.search(ACTION_INDEX, q)
    return [h["_source"] for h in res.get("hits", {}).get("hits", [])]

def update_incident(incident_id: str, updates: Dict[str, Any], actor: str) -> Dict[str, Any]:
    ensure_incident_schema()
    with _lock:
        inc = get_incident(incident_id)
        patch = {}
        now = now_iso()

        if updates.get("status") is not None:
            new_status = updates["status"].upper()
            if new_status not in VALID_STATUSES:
                raise HTTPException(status_code=400, detail=f"Invalid status: {new_status}")
            curr_status = inc["status"]
            if new_status != curr_status:
                allowed = ALLOWED_TRANSITIONS.get(curr_status, set())
                if new_status not in allowed:
                    raise HTTPException(status_code=400, detail=f"Transition {curr_status} -> {new_status} is not allowed")
                patch["status"] = new_status
                if new_status == "CONTAINED" and not inc.get("contained_at"):
                    patch["contained_at"] = now
                if new_status in ("RESOLVED", "CLOSED", "FALSE_POSITIVE") and not inc.get("resolved_at"):
                    patch["resolved_at"] = now
                    try:
                        cr_dt = datetime.fromisoformat(inc["created_at"].replace("Z", "+00:00"))
                        rs_dt = datetime.fromisoformat(now.replace("Z", "+00:00"))
                        patch["mttr_seconds"] = round(max(0.0, (rs_dt - cr_dt).total_seconds()), 2)
                    except Exception:
                        pass
                if new_status in ("CLOSED", "FALSE_POSITIVE"):
                    patch["closed_at"] = now
                    patch["closed_by"] = actor
                detail_msg = f"Status updated by {actor}"
                if updates.get("closing_reason"):
                    detail_msg += f" (Reason: {updates['closing_reason']})"
                record_action(incident_id, "STATUS_CHANGED", actor, curr_status, new_status, detail_msg)

        if updates.get("severity") is not None:
            new_sev = updates["severity"].lower()
            if new_sev not in VALID_SEVERITIES:
                raise HTTPException(status_code=400, detail=f"Invalid severity: {new_sev}")
            if new_sev != inc["severity"]:
                patch["severity"] = new_sev
                record_action(incident_id, "SEVERITY_CHANGED", actor, inc["severity"], new_sev, f"Severity updated by {actor}")

        if "assigned_to" in updates and updates["assigned_to"] is not None:
            new_assignee = updates["assigned_to"].strip() or None
            if new_assignee != inc.get("assigned_to"):
                patch["assigned_to"] = new_assignee
                record_action(incident_id, "ASSIGNED", actor, inc.get("assigned_to") or "unassigned", new_assignee or "unassigned", f"Assigned to {new_assignee or 'unassigned'}")

        if updates.get("notes") is not None:
            new_notes = updates["notes"].strip()
            if new_notes != (inc.get("notes") or ""):
                patch["notes"] = new_notes
                record_action(incident_id, "NOTE_UPDATED", actor, "", "", new_notes)

        if updates.get("resolution") is not None:
            new_res = updates["resolution"].strip()
            if new_res != (inc.get("resolution") or ""):
                patch["resolution"] = new_res
                record_action(incident_id, "RESOLUTION_UPDATED", actor, "", "", new_res)

        if updates.get("closing_reason") is not None:
            new_cr = updates["closing_reason"].strip()
            if new_cr != (inc.get("closing_reason") or ""):
                patch["closing_reason"] = new_cr
                record_action(incident_id, "CLOSING_REASON_SET", actor, inc.get("closing_reason") or "", new_cr, f"Closing reason set by {actor}")

        if patch:
            patch["updated_at"] = now
            es_service.update_doc(INCIDENT_INDEX, incident_id, patch)
            inc.update(patch)
        return inc


def add_incident_note(incident_id: str, content: str, actor: str) -> Dict[str, Any]:
    ensure_incident_schema()
    with _lock:
        get_incident(incident_id)
        clean = content.strip()
        if len(clean) < 2:
            raise HTTPException(status_code=400, detail="Investigation note content is too short")
        now = now_iso()
        act = record_action(incident_id, "INVESTIGATION_NOTE", actor, "", "", clean)
        es_service.update_doc(INCIDENT_INDEX, incident_id, {"notes": clean, "updated_at": now})
        return act


def get_incident_detail(incident_id: str) -> Dict[str, Any]:
    """Comprehensive forensic Incident case file aggregating real data across all SIEM indices."""
    from app.services.event_service import _summarize_hit
    from app.services.response_service import _exec_waf_agent
    from app.services.rule_manager import get_active_rules_config

    ensure_incident_schema()
    inc = dict(get_incident(incident_id))
    inc.setdefault("resolution", "")
    inc.setdefault("closing_reason", "")
    inc.setdefault("closed_at", None)
    inc.setdefault("closed_by", None)
    inc.setdefault("notes", "")
    inc.setdefault("assigned_to", None)
    allowed_next = sorted(list(ALLOWED_TRANSITIONS.get(inc.get("status", "NEW"), set())))

    # 1. Related Alerts (soc-alerts matching incident_id or alert_ids)
    alr_should: List[Dict[str, Any]] = [{"term": {"incident_id": incident_id}}]
    if inc.get("alert_ids"):
        alr_should.append({"terms": {"alert_id": inc["alert_ids"][:100]}})
    related_alerts: List[Dict[str, Any]] = []
    try:
        alr_res = es_service.search(ALERT_INDEX, {
            "size": 100,
            "sort": [{"@timestamp": "desc"}],
            "query": {"bool": {"should": alr_should, "minimum_should_match": 1}},
        })
        for h in alr_res.get("hits", {}).get("hits", []):
            a = dict(h["_source"])
            a["acknowledged"] = bool(a.get("acknowledged", False))
            related_alerts.append(a)
    except Exception:
        pass

    # 2. Attack Timeline (real filebeat-* events resolved from evidence_event_ids)
    ev_ids = (inc.get("evidence_event_ids") or [])[:60]
    attack_timeline: List[Dict[str, Any]] = []
    if ev_ids:
        try:
            ev_res = es_service.search(LOG_INDEX, {
                "size": len(ev_ids),
                "sort": [{"@timestamp": "asc"}],
                "query": {"ids": {"values": ev_ids}},
                "_source": ["@timestamp", "event", "source", "destination", "http", "url", "waf", "attack", "transaction", "log", "user_agent"],
            })
            attack_timeline = [_summarize_hit(h) for h in ev_res.get("hits", {}).get("hits", [])]
        except Exception:
            pass

    # 3. Attacker Information + live WAF blocklist status
    src_ip = inc.get("source_ip") or ""
    waf_status = {"blocked": False, "info": None}
    other_incidents_count = 0
    if src_ip:
        try:
            waf_status = _exec_waf_agent(["status", src_ip], retries=0)
        except Exception:
            pass
        try:
            cnt_res = es_service.search(INCIDENT_INDEX, {
                "size": 0,
                "track_total_hits": True,
                "query": {"term": {"source_ip": src_ip}},
            })
            other_incidents_count = max(0, cnt_res.get("hits", {}).get("total", {}).get("value", 0) - 1)
        except Exception:
            pass

    attacker_info = {
        "source_ip": src_ip,
        "currently_blocked_on_waf": bool(waf_status.get("blocked", False)),
        "waf_block_info": waf_status.get("info"),
        "first_seen": inc.get("first_seen"),
        "last_seen": inc.get("last_seen"),
        "event_count": inc.get("event_count", 0),
        "alert_count": len(related_alerts) or inc.get("alert_count", 0),
        "attack_types": inc.get("attack_types") or [],
        "other_incidents_count": other_incidents_count,
    }

    # 4. Affected Assets + Enriched Detection Rules (MITRE ATT&CK)
    domains = list(dict.fromkeys(
        ([inc["target"]] if inc.get("target") else [])
        + [e["destination_domain"] for e in attack_timeline if e.get("destination_domain")]
    ))
    rules_map: Dict[str, Dict[str, Any]] = {}
    try:
        for r in get_active_rules_config().get("rules", []):
            rules_map[r["id"]] = r
    except Exception:
        pass
    enriched_rules = []
    for rid in (inc.get("detection_rules") or []):
        rm = rules_map.get(rid) or {}
        enriched_rules.append({
            "id": rid,
            "name": rm.get("name", rid),
            "severity": rm.get("severity", inc.get("severity")),
            "mitre_attack": rm.get("mitre_attack"),
        })
    affected_assets = {
        "primary_target": inc.get("target"),
        "targeted_domains": domains,
        "targeted_urls": inc.get("urls") or [],
        "waf_rule_ids": inc.get("waf_rule_ids") or [],
        "detection_rules": enriched_rules,
    }

    # 5. Response History (soc-response-events: incident-scoped + same-IP context)
    response_history: List[Dict[str, Any]] = []
    try:
        rsp_should: List[Dict[str, Any]] = [{"term": {"incident_id": incident_id}}]
        if src_ip:
            rsp_should.append({"term": {"source_ip": src_ip}})
        rsp_res = es_service.search(RESPONSE_INDEX, {
            "size": 40,
            "sort": [{"@timestamp": "desc"}],
            "query": {"bool": {"should": rsp_should, "minimum_should_match": 1}},
        })
        for h in rsp_res.get("hits", {}).get("hits", []):
            rd = dict(h["_source"])
            rd["scope"] = "incident" if rd.get("incident_id") == incident_id else "source_ip"
            response_history.append(rd)
    except Exception:
        pass

    # 6. Audit Trail & Investigation Notes (soc-incident-actions)
    actions = get_incident_actions(incident_id)
    investigation_notes = [
        {
            "action_id": a.get("action_id"),
            "timestamp": a.get("@timestamp"),
            "author": a.get("actor"),
            "type": a.get("action_type"),
            "content": a.get("details"),
        }
        for a in actions
        if a.get("action_type") in ("INVESTIGATION_NOTE", "NOTE_UPDATED", "RESOLUTION_UPDATED")
    ]

    return {
        "ok": True,
        "incident": inc,
        "allowed_transitions": allowed_next,
        "related_alerts": related_alerts,
        "attacker": attacker_info,
        "affected_assets": affected_assets,
        "attack_timeline": attack_timeline,
        "response_history": response_history,
        "investigation_notes": investigation_notes,
        "actions": actions,
    }
'''

FILES["/opt/soc-platform/app/services/response_service.py"] = '''import subprocess
import json
import base64
import uuid
import requests
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional
from fastapi import HTTPException
from app.config import settings
from app.policies.allowlist import validate_ip, is_allowlisted
from app.services.elasticsearch_service import es_service
from app.services.incident_service import get_incident, record_action, now_iso

RESPONSE_INDEX = "soc-response-events"
INCIDENT_INDEX = "soc-incidents"

def _exec_waf_agent(args: List[str], retries: int = 1) -> Dict[str, Any]:
    ssh_cmd = [
        "ssh",
        "-i", settings.WAF_SSH_KEY,
        "-o", "StrictHostKeyChecking=no",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=5",
        f"{settings.WAF_USER}@{settings.WAF_HOST}",
        *args,
    ]
    last_err = ""
    for _ in range(retries + 1):
        try:
            proc = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=15)
            out = proc.stdout.strip()
            if out:
                try:
                    return json.loads(out)
                except json.JSONDecodeError:
                    last_err = f"Invalid JSON from WAF Agent: {out}"
            else:
                last_err = proc.stderr.strip() or f"SSH exited with code {proc.returncode}"
        except subprocess.TimeoutExpired:
            last_err = "SSH execution to WAF Agent timed out"
        except Exception as e:
            last_err = str(e)
    return {"ok": False, "status": "FAILED", "error": last_err}

def _find_by_idempotency(idem_key: str) -> Optional[Dict[str, Any]]:
    q = {"size": 1, "query": {"term": {"idempotency_key": idem_key}}}
    res = es_service.search(RESPONSE_INDEX, q)
    hits = res.get("hits", {}).get("hits", [])
    return hits[0]["_source"] if hits else None

def _probe_waf_connectivity() -> Optional[int]:
    try:
        r = requests.get(f"http://{settings.WAF_HOST}/", headers={"Host": "lab.local"}, timeout=3)
        return r.status_code
    except Exception:
        return None

def list_blocked_ips() -> Dict[str, Any]:
    return _exec_waf_agent(["list"], retries=0)

def get_response(response_id: str) -> Dict[str, Any]:
    doc = es_service.get_doc(RESPONSE_INDEX, response_id)
    if not doc:
        raise HTTPException(status_code=404, detail=f"Response {response_id} not found")
    return doc

def list_responses(limit: int = 50) -> List[Dict[str, Any]]:
    q = {"size": limit, "sort": [{"@timestamp": "desc"}], "query": {"match_all": {}}}
    res = es_service.search(RESPONSE_INDEX, q)
    return [h["_source"] for h in res.get("hits", {}).get("hits", [])]

def block_ip(req_data: Dict[str, Any], actor: str) -> Dict[str, Any]:
    # 1. Idempotency check
    existing = _find_by_idempotency(req_data["idempotency_key"])
    if existing:
        return existing

    # 2. Verify Incident exists in ES (do not blindly trust client severity/IP)
    inc = get_incident(req_data["incident_id"])
    valid_ip = validate_ip(req_data["source_ip"])
    if not valid_ip:
        raise HTTPException(status_code=400, detail="Invalid IP address format")
    if valid_ip != inc.get("source_ip"):
        raise HTTPException(status_code=400, detail=f"IP {valid_ip} does not match Incident source_ip {inc.get('source_ip')}")

    # 3. Allowlist check
    blocked_allow, allow_reason = is_allowlisted(valid_ip)
    if blocked_allow:
        raise HTTPException(status_code=403, detail=allow_reason)

    # 4. Managed WAF check
    policy = settings.get_policy()
    if req_data["waf_target"] not in policy.get("managed_waf_targets", []):
        raise HTTPException(status_code=400, detail="Unknown or unmanaged WAF target")

    resp_id = f"RSP-{uuid.uuid4().hex[:10].upper()}"
    now = now_iso()
    expires_at = None if req_data["ttl_minutes"] == 0 else (datetime.now(timezone.utc) + timedelta(minutes=req_data["ttl_minutes"])).isoformat()

    resp_doc = {
        "@timestamp": now,
        "response_id": resp_id,
        "idempotency_key": req_data["idempotency_key"],
        "incident_id": inc["incident_id"],
        "source_ip": valid_ip,
        "waf_target": req_data["waf_target"],
        "action": "block",
        "status": "REQUESTED",
        "reason": req_data["reason"],
        "severity": inc["severity"],
        "ttl_minutes": req_data["ttl_minutes"],
        "expires_at": expires_at,
        "requested_by": actor,
        "requested_at": now,
        "applied_at": None,
        "verified_at": None,
        "unblocked_at": None,
        "verification_detail": None,
        "waf_blocklist_present": False,
        "waf_probe_http_code": None,
        "error_message": None,
    }
    es_service.index_doc(RESPONSE_INDEX, resp_doc, doc_id=resp_id)
    record_action(inc["incident_id"], "BLOCK_REQUESTED", actor, "", valid_ip, req_data["reason"], response_id=resp_id)

    # 5. Execute via SSH Forced Command on WAF Agent
    reason_b64 = base64.b64encode(req_data["reason"].encode("utf-8")).decode("ascii")
    agent_res = _exec_waf_agent(["block", valid_ip, str(req_data["ttl_minutes"]), inc["incident_id"], reason_b64], retries=1)

    if not agent_res.get("ok"):
        status = agent_res.get("status", "FAILED")
        err = agent_res.get("error", "Unknown WAF agent error")
        patch = {"status": status, "error_message": err}
        es_service.update_doc(RESPONSE_INDEX, resp_id, patch)
        es_service.update_doc(INCIDENT_INDEX, inc["incident_id"], {"response_status": status, "response_id": resp_id, "updated_at": now_iso()})
        record_action(inc["incident_id"], "BLOCK_FAILED", "waf-agent", "REQUESTED", status, err, response_id=resp_id, status="FAILED")
        resp_doc.update(patch)
        return resp_doc

    # 6. Double Verification (WAF status check + controlled probe)
    status_res = _exec_waf_agent(["status", valid_ip], retries=0)
    probe_code = _probe_waf_connectivity()
    verified = bool(status_res.get("ok") and status_res.get("blocked") and status_res.get("waf_blocklist_present"))

    ver_time = now_iso()
    final_status = "VERIFIED" if verified else "APPLIED"
    patch = {
        "status": final_status,
        "applied_at": ver_time,
        "verified_at": ver_time if verified else None,
        "waf_blocklist_present": status_res.get("waf_blocklist_present", False),
        "waf_probe_http_code": probe_code,
        "verification_detail": f"WAF Agent confirmed deny entry in blocklist.conf; nginx reload ok; SIEM probe HTTP={probe_code}",
    }
    es_service.update_doc(RESPONSE_INDEX, resp_id, patch)
    resp_doc.update(patch)

    # 7. Update Incident to CONTAINED when verified
    inc_patch = {
        "response_status": final_status,
        "response_id": resp_id,
        "updated_at": ver_time,
    }
    if verified and inc.get("status") in ("NEW", "INVESTIGATING"):
        inc_patch["status"] = "CONTAINED"
        inc_patch["contained_at"] = ver_time
        record_action(inc["incident_id"], "STATUS_CHANGED", "response-service", inc["status"], "CONTAINED", f"Auto-contained after verified block {resp_id}", response_id=resp_id)

    es_service.update_doc(INCIDENT_INDEX, inc["incident_id"], inc_patch)
    record_action(inc["incident_id"], "BLOCK_VERIFIED", "waf-agent", "REQUESTED", final_status, patch["verification_detail"], response_id=resp_id)
    return resp_doc

def unblock_ip(req_data: Dict[str, Any], actor: str) -> Dict[str, Any]:
    existing = _find_by_idempotency(req_data["idempotency_key"])
    if existing:
        return existing

    valid_ip = validate_ip(req_data["source_ip"])
    if not valid_ip:
        raise HTTPException(status_code=400, detail="Invalid IP address format")

    inc_id = req_data.get("incident_id")
    if inc_id:
        get_incident(inc_id)

    resp_id = f"RSP-{uuid.uuid4().hex[:10].upper()}"
    now = now_iso()
    resp_doc = {
        "@timestamp": now,
        "response_id": resp_id,
        "idempotency_key": req_data["idempotency_key"],
        "incident_id": inc_id or "MANUAL",
        "source_ip": valid_ip,
        "waf_target": req_data["waf_target"],
        "action": "unblock",
        "status": "REQUESTED",
        "reason": req_data["reason"],
        "severity": "info",
        "ttl_minutes": 0,
        "expires_at": None,
        "requested_by": actor,
        "requested_at": now,
        "applied_at": None,
        "verified_at": None,
        "unblocked_at": None,
        "verification_detail": None,
        "waf_blocklist_present": True,
        "waf_probe_http_code": None,
        "error_message": None,
    }
    es_service.index_doc(RESPONSE_INDEX, resp_doc, doc_id=resp_id)
    if inc_id:
        record_action(inc_id, "UNBLOCK_REQUESTED", actor, "", valid_ip, req_data["reason"], response_id=resp_id)

    agent_res = _exec_waf_agent(["unblock", valid_ip], retries=1)
    if not agent_res.get("ok"):
        status = agent_res.get("status", "FAILED")
        err = agent_res.get("error", "Unblock failed")
        es_service.update_doc(RESPONSE_INDEX, resp_id, {"status": status, "error_message": err})
        if inc_id:
            record_action(inc_id, "UNBLOCK_FAILED", "waf-agent", "REQUESTED", status, err, response_id=resp_id, status="FAILED")
        resp_doc["status"] = status
        resp_doc["error_message"] = err
        return resp_doc

    status_res = _exec_waf_agent(["status", valid_ip], retries=0)
    verified = bool(status_res.get("ok") and not status_res.get("waf_blocklist_present"))
    ver_time = now_iso()
    final_status = "VERIFIED" if verified else "FAILED"
    patch = {
        "status": final_status,
        "applied_at": ver_time,
        "verified_at": ver_time if verified else None,
        "unblocked_at": ver_time if verified else None,
        "waf_blocklist_present": status_res.get("waf_blocklist_present", True),
        "verification_detail": "Verified IP removed from /etc/nginx/soc/blocklist.conf and Nginx reloaded",
    }
    es_service.update_doc(RESPONSE_INDEX, resp_id, patch)
    resp_doc.update(patch)
    if inc_id:
        es_service.update_doc(INCIDENT_INDEX, inc_id, {"response_status": "UNBLOCKED", "updated_at": ver_time})
        record_action(inc_id, "UNBLOCK_VERIFIED", "waf-agent", "REQUESTED", final_status, patch["verification_detail"], response_id=resp_id)
    return resp_doc

def cleanup_expired_blocks():
    res = _exec_waf_agent(["cleanup-expired"], retries=0)
    for ip in res.get("expired_removed", []):
        now = now_iso()
        resp_id = f"RSP-{uuid.uuid4().hex[:10].upper()}"
        doc = {
            "@timestamp": now,
            "response_id": resp_id,
            "idempotency_key": f"ttl-expire-{ip}-{now[:16]}",
            "incident_id": "TTL_EXPIRED",
            "source_ip": ip,
            "waf_target": settings.WAF_HOST,
            "action": "unblock_ttl_expired",
            "status": "VERIFIED",
            "reason": "Block TTL expired automatically",
            "severity": "info",
            "ttl_minutes": 0,
            "requested_by": "soc-ttl-reaper",
            "requested_at": now,
            "applied_at": now,
            "verified_at": now,
            "unblocked_at": now,
            "waf_blocklist_present": False,
            "verification_detail": "Automatic TTL expiration cleanup verified",
        }
        es_service.index_doc(RESPONSE_INDEX, doc, doc_id=resp_id)
'''

FILES["/opt/soc-platform/app/services/event_dedup.py"] = '''from typing import Dict, Any, List

PROTOCOL_ENFORCEMENT_LABELS = {
    "Protocol Violation / Bad Host",
    "Session / Cookie Violation",
}
RECON_LABELS = {
    "Scanner / Bad Bot Detection",
}
BLOCKLIST_LABELS = {
    "SOC IP Blocklist Enforced",
}


def canonical_events_filter() -> Dict[str, Any]:
    """Source-aware 1-request-1-event filter across ModSecurity, Nginx Access, and Nginx Error."""
    return {
        "bool": {
            "should": [
                {"term": {"event.dataset": "waf.modsecurity"}},
                {
                    "bool": {
                        "filter": [
                            {"term": {"event.dataset": "waf.nginx_access"}},
                            {"term": {"waf.action": "ALLOW"}},
                        ]
                    }
                },
                {
                    "bool": {
                        "filter": [
                            {"term": {"event.dataset": "waf.nginx_error"}},
                            {"term": {"waf.rule_id": "SOC_BLOCKLIST"}},
                        ]
                    }
                },
            ],
            "minimum_should_match": 1,
        }
    }


def canonical_attacks_filter() -> Dict[str, Any]:
    """Canonical filter for WAF BLOCK/ALERT and SOC Blocklist events without 3-stream duplication."""
    return {
        "bool": {
            "should": [
                {
                    "bool": {
                        "filter": [
                            {"term": {"event.dataset": "waf.modsecurity"}},
                            {"terms": {"waf.action": ["BLOCK", "ALERT"]}},
                        ]
                    }
                },
                {
                    "bool": {
                        "filter": [
                            {"term": {"event.dataset": "waf.nginx_error"}},
                            {"term": {"waf.rule_id": "SOC_BLOCKLIST"}},
                        ]
                    }
                },
            ],
            "minimum_should_match": 1,
        }
    }


def crs_classification_filter() -> Dict[str, Any]:
    """Canonical attack filter excluding meta-rule / generic enforcement labels."""
    return {
        "bool": {
            "filter": [canonical_attacks_filter()],
            "must_not": [
                {"terms": {"attack.type": ["anomaly_threshold", "waf_enforced_block", "benign"]}}
            ],
        }
    }


def event_fingerprint(ev: Dict[str, Any]) -> str:
    """Collision-free per-source event fingerprint using ModSec transaction.id or Filebeat inode+offset.
    Never collapses distinct HTTP requests occurring within the same second."""
    ds = (ev.get("event") or {}).get("dataset") or ""
    tx_id = (ev.get("transaction") or {}).get("id")
    log_obj = ev.get("log") or {}
    file_obj = log_obj.get("file") or {}
    file_id = file_obj.get("inode") or file_obj.get("path") or ""
    offset = log_obj.get("offset")
    es_id = ev.get("_es_id") or ""

    if ds == "waf.modsecurity":
        if tx_id:
            return f"modsec|tx|{tx_id}"
        if file_id and offset is not None:
            return f"modsec|off|{file_id}|{offset}"
    if ds == "waf.nginx_access":
        if file_id and offset is not None:
            return f"access|off|{file_id}|{offset}"
    if ds == "waf.nginx_error":
        if file_id and offset is not None:
            return f"error|off|{file_id}|{offset}"
    if es_id:
        return f"es|{es_id}"
    return f"obj|{id(ev)}"


def deduplicate_events(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    out: List[Dict[str, Any]] = []
    for ev in events:
        fp = event_fingerprint(ev)
        if fp not in seen:
            seen.add(fp)
            out.append(ev)
    return out


def classify_crs_group(attack_label: str) -> str:
    if attack_label in PROTOCOL_ENFORCEMENT_LABELS:
        return "Protocol Enforcement"
    if attack_label in RECON_LABELS:
        return "Reconnaissance / Scanner"
    if attack_label in BLOCKLIST_LABELS:
        return "SOC Active Blocklist"
    return "Exploit Signature"
'''

FILES["/opt/soc-platform/app/services/rule_manager.py"] = '''import glob
import json
import os
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import requests
from fastapi import HTTPException
from app.config import RULES_FILE, settings
from app.models.detection import RulesConfigModel, RuleUpdateRequest
from app.services.elasticsearch_service import es_service

HISTORY_DIR = os.path.join(os.path.dirname(RULES_FILE), "history")
MAX_HISTORY_FILES = 30
DETECTION_AUDIT_INDEX = "soc-detection-actions"
ALERT_INDEX = "soc-alerts"

_rules_lock = threading.RLock()
_last_good_config: Optional[Dict[str, Any]] = None
_audit_index_ensured = False

DEFAULT_LOGIC_EXPLANATIONS: Dict[str, str] = {
    "DET-001": "Scans canonical waf.modsecurity events grouped by source.ip; triggers when attack.type == 'sql_injection' count within window_minutes >= threshold.",
    "DET-002": "Scans canonical waf.modsecurity events grouped by source.ip; triggers when repeated attack.type == 'sql_injection' bursts reach >= threshold inside a tight window_minutes (default 5 in 1m).",
    "DET-003": "Groups canonical waf.modsecurity events by source.ip over window_minutes and counts distinct meaningful attack classes (excluding benign, anomaly_threshold, waf_enforced_block); triggers when distinct classes >= distinct_threshold.",
    "DET-004": "Correlates sequenced kill-chain activity per source.ip within window_minutes: requires at least one reconnaissance event (scanner or protocol_violation) timestamped at or before an exploitation event (sql_injection, xss, lfi, rfi, rce, php_injection).",
    "DET-005": "High-priority exploitation detector per source.ip over window_minutes: triggers immediately on >= 1 confirmed rce/php_injection/java_injection event OR when combined high-risk exploit attempts (sqli/xss/lfi/rfi/rce/php/java) reach >= high_volume_threshold. Eligible for automated WAF blocking when severity=critical and confidence >= policy threshold.",
    "DET-006": "Detects potential WAF bypass or Detect-Only exposure per source.ip over window_minutes: triggers when >= threshold waf.modsecurity events have waf.action == 'ALERT' AND backend http.response.status_code in (200, 500).",
}

DEFAULT_FP_NOTES: Dict[str, str] = {
    "DET-001": "Single SQLi hits may occasionally fire on free-text search or CMS fields containing SQL keywords (e.g. 'select', 'union', quotes). Inspect raw ModSecurity section B/H in Event Explorer; if benign, apply a targeted OWASP CRS rule exclusion for that parameter.",
    "DET-002": "Burst SQLi threshold (5/min) strongly filters casual typos, but automated authorized vulnerability scanners (e.g. ZAP/Nuclei) will trigger it. Verify scanner IP and allowlist authorized internal test windows.",
    "DET-003": "Multi-vector correlation (3+ distinct attack categories) has very low false-positive rate in normal user traffic; main false-positive source is internal pentest or DAST tooling.",
    "DET-004": "Normal browsers sending non-standard Host headers followed by an innocent CRS hit can resemble recon + exploit. Confirm whether the reconnaissance event was a real scanner/bad-bot rule (913xxx) vs benign protocol violation (920xxx).",
    "DET-005": "CRITICAL rule eligible for automated WAF blocking (TTL 15m). Verify RCE rule hits (932xxx) against raw request payload before widening exclusions; never allowlist attacker subnets.",
    "DET-006": "Fires whenever ModSecurity logs an ALERT that still returned HTTP 200/500 from the application. Expected if CRS Paranoia Level or anomaly threshold allows low-score matches through; review response impact and tighten CRS threshold if exploit payload succeeded.",
}

RULE_THRESHOLD_META: Dict[str, Dict[str, Any]] = {
    "DET-001": {"threshold_field": "threshold", "threshold_label": "Min SQLi Events", "auto_block_capable": False},
    "DET-002": {"threshold_field": "threshold", "threshold_label": "SQLi Burst Threshold", "auto_block_capable": False},
    "DET-003": {"threshold_field": "distinct_threshold", "threshold_label": "Distinct Attack Classes", "auto_block_capable": False},
    "DET-004": {"threshold_field": "threshold", "threshold_label": "Min Correlated Sequence", "auto_block_capable": False},
    "DET-005": {"threshold_field": "high_volume_threshold", "threshold_label": "High-Volume Burst Threshold", "auto_block_capable": True},
    "DET-006": {"threshold_field": "threshold", "threshold_label": "Min Backend Hit Alerts", "auto_block_capable": False},
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ensure_detection_audit_index() -> None:
    global _audit_index_ensured
    if _audit_index_ensured:
        return
    try:
        chk = requests.head(
            f"{es_service.base_url}/{DETECTION_AUDIT_INDEX}",
            auth=es_service.auth,
            verify=es_service.verify,
            timeout=5,
        )
        if chk.status_code == 404:
            requests.put(
                f"{es_service.base_url}/{DETECTION_AUDIT_INDEX}",
                auth=es_service.auth,
                verify=es_service.verify,
                json={
                    "settings": {"number_of_shards": 1, "number_of_replicas": 0},
                    "mappings": {
                        "dynamic": "false",
                        "properties": {
                            "@timestamp": {"type": "date"},
                            "action_id": {"type": "keyword"},
                            "rule_id": {"type": "keyword"},
                            "action_type": {"type": "keyword"},
                            "actor": {"type": "keyword"},
                            "previous_version": {"type": "integer"},
                            "new_version": {"type": "integer"},
                            "changes_summary": {"type": "text"},
                            "change_note": {"type": "text"},
                        },
                    },
                },
                timeout=10,
            )
        _audit_index_ensured = True
    except Exception:
        pass


def _record_rule_audit(
    rule_id: str,
    action_type: str,
    actor: str,
    prev_ver: int,
    new_ver: int,
    changes_summary: str,
    change_note: str = "",
) -> None:
    try:
        _ensure_detection_audit_index()
        aid = f"DACT-{uuid.uuid4().hex[:10].upper()}"
        es_service.index_doc(DETECTION_AUDIT_INDEX, {
            "@timestamp": _now_iso(),
            "action_id": aid,
            "rule_id": rule_id,
            "action_type": action_type,
            "actor": actor,
            "previous_version": prev_ver,
            "new_version": new_ver,
            "changes_summary": changes_summary,
            "change_note": change_note,
        }, doc_id=aid)
    except Exception:
        pass


def _enrich_rule_defaults(rule: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(rule)
    rid = out.get("id", "")
    if not (out.get("logic_explanation") or "").strip():
        out["logic_explanation"] = DEFAULT_LOGIC_EXPLANATIONS.get(rid, "")
    if not (out.get("false_positive_notes") or "").strip():
        out["false_positive_notes"] = DEFAULT_FP_NOTES.get(rid, "")
    return out


def _atomic_write_json(path: str, data: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, path)


def _archive_snapshot(cfg: Dict[str, Any], change_note: str = "") -> str:
    os.makedirs(HISTORY_DIR, exist_ok=True)
    ver = int(cfg.get("version", 1))
    ts_slug = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    fname = f"rules_v{ver:04d}_{ts_slug}.json"
    fpath = os.path.join(HISTORY_DIR, fname)
    snapshot = dict(cfg)
    snapshot["archived_at"] = _now_iso()
    if change_note:
        snapshot["change_note"] = change_note
    _atomic_write_json(fpath, snapshot)

    files = sorted(glob.glob(os.path.join(HISTORY_DIR, "rules_v*.json")))
    if len(files) > MAX_HISTORY_FILES:
        for old_f in files[: len(files) - MAX_HISTORY_FILES]:
            try:
                os.remove(old_f)
            except OSError:
                pass
    return fname


def get_active_rules_config() -> Dict[str, Any]:
    """Safely load & validate rules.json with last-known-good fallback and logic/FP enrichment."""
    global _last_good_config
    with _rules_lock:
        try:
            with open(RULES_FILE, "r", encoding="utf-8") as f:
                raw = json.load(f)
            validated = RulesConfigModel.model_validate(raw).model_dump()
            validated["rules"] = [_enrich_rule_defaults(r) for r in validated.get("rules", [])]
            _last_good_config = validated
            return validated
        except Exception:
            if _last_good_config is not None:
                return json.loads(json.dumps(_last_good_config))
            raise


def get_rule_telemetry() -> Dict[str, Dict[str, Any]]:
    """Live alert hit counts & last trigger time per detection rule from soc-alerts."""
    stats: Dict[str, Dict[str, Any]] = {}
    try:
        policy = settings.get_policy()
        auto_blk_enabled = bool(policy.get("auto_block_enabled", False))
        min_sev = str(policy.get("auto_block_min_severity", "critical")).lower()
        min_conf = int(policy.get("confidence_threshold", 80))
    except Exception:
        auto_blk_enabled, min_sev, min_conf = True, "critical", 80

    try:
        res = es_service.search(ALERT_INDEX, {
            "size": 0,
            "aggs": {
                "by_rule": {
                    "terms": {"field": "rule_id", "size": 20},
                    "aggs": {
                        "last_triggered": {"max": {"field": "@timestamp"}},
                        "active_alerts": {
                            "filter": {"terms": {"status": ["OPEN", "ACKNOWLEDGED", "INVESTIGATING"]}}
                        },
                    },
                }
            },
        })
        for b in res.get("aggregations", {}).get("by_rule", {}).get("buckets", []):
            rid = b["key"]
            stats[rid] = {
                "total_alerts": b["doc_count"],
                "active_alerts": b.get("active_alerts", {}).get("doc_count", 0),
                "last_triggered_at": b.get("last_triggered", {}).get("value_as_string"),
            }
    except Exception:
        pass

    cfg = get_active_rules_config()
    enriched: Dict[str, Dict[str, Any]] = {}
    for r in cfg.get("rules", []):
        rid = r["id"]
        meta = RULE_THRESHOLD_META.get(rid, {"threshold_field": "threshold", "threshold_label": "Threshold", "auto_block_capable": False})
        s = stats.get(rid, {"total_alerts": 0, "active_alerts": 0, "last_triggered_at": None})
        auto_eligible = bool(
            auto_blk_enabled
            and r.get("enabled", True)
            and str(r.get("severity", "")).lower() == min_sev
            and int(r.get("confidence", 0)) >= min_conf
        )
        enriched[rid] = {
            **s,
            "threshold_field": meta["threshold_field"],
            "threshold_label": meta["threshold_label"],
            "auto_block_eligible": auto_eligible,
        }
    return enriched


def update_rule(rule_id: str, patch_req: RuleUpdateRequest, actor: str) -> Dict[str, Any]:
    global _last_good_config
    with _rules_lock:
        current = get_active_rules_config()
        rules = current.get("rules", [])
        target_idx = next((i for i, r in enumerate(rules) if r["id"] == rule_id), None)
        if target_idx is None:
            raise HTTPException(status_code=404, detail=f"Detection rule {rule_id} not found")

        patch_data = patch_req.model_dump(exclude_none=True)
        change_note = patch_data.pop("change_note", "") or f"Updated {rule_id} by {actor}"
        if not patch_data:
            raise HTTPException(status_code=400, detail="No valid rule fields provided to update")

        old_rule = current["rules"][target_idx]
        diff_parts = []
        for k, v in patch_data.items():
            if old_rule.get(k) != v:
                diff_parts.append(f"{k}: {old_rule.get(k)} -> {v}")
        changes_summary = "; ".join(diff_parts) if diff_parts else "Rule metadata saved"

        action_type = "RULE_UPDATED"
        if list(patch_data.keys()) == ["enabled"]:
            action_type = "RULE_ENABLED" if patch_data["enabled"] else "RULE_DISABLED"

        updated_cfg = json.loads(json.dumps(current))
        updated_cfg["rules"][target_idx].update(patch_data)
        prev_ver = int(current.get("version", 1))
        updated_cfg["version"] = prev_ver + 1
        updated_cfg["updated_at"] = _now_iso()
        updated_cfg["updated_by"] = actor

        try:
            validated = RulesConfigModel.model_validate(updated_cfg).model_dump()
            validated["rules"] = [_enrich_rule_defaults(r) for r in validated["rules"]]
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Invalid rule configuration: {exc}") from exc

        archived_file = _archive_snapshot(current, change_note=f"Pre-update snapshot before v{validated['version']}: {change_note}")
        _atomic_write_json(RULES_FILE, validated)
        _last_good_config = validated
        _record_rule_audit(rule_id, action_type, actor, prev_ver, validated["version"], changes_summary, change_note)
        return {
            "config": validated,
            "updated_rule": validated["rules"][target_idx],
            "previous_version_archived": archived_file,
        }


def list_rule_history(limit: int = 30) -> List[Dict[str, Any]]:
    with _rules_lock:
        os.makedirs(HISTORY_DIR, exist_ok=True)
        files = sorted(glob.glob(os.path.join(HISTORY_DIR, "rules_v*.json")), reverse=True)[:limit]
        items: List[Dict[str, Any]] = []
        for fpath in files:
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    snap = json.load(f)
                rules = snap.get("rules", [])
                items.append({
                    "version": snap.get("version"),
                    "filename": os.path.basename(fpath),
                    "updated_at": snap.get("updated_at"),
                    "archived_at": snap.get("archived_at"),
                    "updated_by": snap.get("updated_by"),
                    "change_note": snap.get("change_note", ""),
                    "rules_total": len(rules),
                    "rules_enabled": sum(1 for r in rules if r.get("enabled", True)),
                })
            except Exception:
                continue
        return items


def list_rule_audit(rule_id: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
    _ensure_detection_audit_index()
    try:
        q: Dict[str, Any] = {
            "size": limit,
            "sort": [{"@timestamp": "desc"}],
            "query": {"term": {"rule_id": rule_id.upper()}} if rule_id else {"match_all": {}},
        }
        res = es_service.search(DETECTION_AUDIT_INDEX, q)
        return [h["_source"] for h in res.get("hits", {}).get("hits", [])]
    except Exception:
        return []


def rollback_rules(target_version: int, actor: str) -> Dict[str, Any]:
    global _last_good_config
    with _rules_lock:
        os.makedirs(HISTORY_DIR, exist_ok=True)
        matches = sorted(glob.glob(os.path.join(HISTORY_DIR, f"rules_v{target_version:04d}_*.json")), reverse=True)
        if not matches:
            raise HTTPException(status_code=404, detail=f"Archived rules version {target_version} not found")

        with open(matches[0], "r", encoding="utf-8") as f:
            snap_raw = json.load(f)

        current = get_active_rules_config()
        prev_ver = int(current.get("version", 1))
        restored_candidate = {
            "version": prev_ver + 1,
            "updated_at": _now_iso(),
            "updated_by": actor,
            "scan_interval_seconds": snap_raw.get("scan_interval_seconds", 10),
            "rules": snap_raw.get("rules", []),
        }
        try:
            validated = RulesConfigModel.model_validate(restored_candidate).model_dump()
            validated["rules"] = [_enrich_rule_defaults(r) for r in validated["rules"]]
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Archived version {target_version} failed validation: {exc}") from exc

        archived_current = _archive_snapshot(current, change_note=f"Pre-rollback snapshot before restoring v{target_version}")
        _atomic_write_json(RULES_FILE, validated)
        _last_good_config = validated
        _record_rule_audit(
            "ALL",
            "RULE_ROLLED_BACK",
            actor,
            prev_ver,
            validated["version"],
            f"Restored rules snapshot from v{target_version} into v{validated['version']}",
            f"Rollback from v{prev_ver} to v{target_version}",
        )
        return {
            "config": validated,
            "rolled_back_from_version": prev_ver,
            "restored_rules_from_version": target_version,
            "previous_version_archived": archived_current,
        }
'''

FILES["/opt/soc-platform/app/services/detection_service.py"] = '''import hashlib
import json
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional
from fastapi import HTTPException
from app.config import settings
from app.models.detection import RuleUpdateRequest, RulesConfigModel
from app.services.elasticsearch_service import es_service
from app.services.event_dedup import canonical_attacks_filter, deduplicate_events
from app.services.incident_service import create_or_merge_incident, now_iso
from app.services.response_service import block_ip, list_blocked_ips
from app.services.rule_manager import get_active_rules_config
from app.policies.response_policy import evaluate_auto_block

ALERT_INDEX = "soc-alerts"
LOG_INDEX = "filebeat-*"


def _alert_exists(alert_id: str) -> bool:
    return es_service.get_doc(ALERT_INDEX, alert_id) is not None


def _save_and_escalate(alert_doc: Dict[str, Any]) -> Dict[str, Any]:
    if _alert_exists(alert_doc["alert_id"]):
        return {"created": False, "alert_id": alert_doc["alert_id"]}

    inc = create_or_merge_incident({
        "title": f"{alert_doc['rule_name']} from {alert_doc['source_ip']}",
        "severity": alert_doc["severity"],
        "source_ip": alert_doc["source_ip"],
        "target": alert_doc["target"],
        "attack_types": alert_doc["attack_types"],
        "detection_rules": [alert_doc["rule_id"]],
        "alert_ids": [alert_doc["alert_id"]],
        "evidence_event_ids": alert_doc["evidence_event_ids"],
        "waf_rule_ids": alert_doc["waf_rule_ids"],
        "urls": alert_doc["evidence_urls"],
        "first_seen": alert_doc["first_seen"],
        "last_seen": alert_doc["last_seen"],
        "event_count": alert_doc["event_count"],
    }, actor="detection-engine")

    alert_doc["incident_id"] = inc["incident_id"]
    es_service.index_doc(ALERT_INDEX, alert_doc, doc_id=alert_doc["alert_id"])

    # Evaluate automated response policy
    blocked_info = list_blocked_ips()
    curr_count = blocked_info.get("count", 0)
    should_block, reason = evaluate_auto_block(inc, alert_doc["confidence"], settings.WAF_HOST, curr_count)
    if should_block:
        block_ip({
            "incident_id": inc["incident_id"],
            "source_ip": inc["source_ip"],
            "waf_target": settings.WAF_HOST,
            "reason": f"Auto-response: {alert_doc['rule_id']} ({alert_doc['rule_name']})",
            "severity": inc["severity"],
            "ttl_minutes": settings.get_policy().get("default_ttl_minutes", 15),
            "idempotency_key": f"auto-{inc['incident_id']}-{alert_doc['rule_id']}",
        }, actor="soc-auto-response")

    return {"created": True, "alert_id": alert_doc["alert_id"], "incident_id": inc["incident_id"], "auto_blocked": should_block, "policy_reason": reason}


def _fetch_canonical_attack_events(lookback_minutes: int, size: int = 1000) -> List[Dict[str, Any]]:
    now_dt = datetime.now(timezone.utc)
    cutoff = (now_dt - timedelta(minutes=lookback_minutes)).isoformat()
    q = {
        "size": size,
        "sort": [{"@timestamp": "asc"}],
        "query": {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": cutoff}}},
                    canonical_attacks_filter(),
                ]
            }
        },
    }
    res = es_service.search(LOG_INDEX, q)
    raw_evs = []
    for h in res.get("hits", {}).get("hits", []):
        s = h["_source"]
        s["_es_id"] = h["_id"]
        raw_evs.append(s)
    return deduplicate_events(raw_evs)


def evaluate_rules(
    events: List[Dict[str, Any]],
    rules_cfg: Dict[str, Any],
    now_dt: datetime,
    only_rule_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Pure, side-effect-free rule evaluation over canonical deduplicated events."""
    rules_by_id = {r["id"]: r for r in rules_cfg.get("rules", [])}
    by_ip: Dict[str, List[Dict[str, Any]]] = {}
    for ev in events:
        ip = (ev.get("source") or {}).get("ip")
        if ip:
            by_ip.setdefault(ip, []).append(ev)

    candidates: List[Dict[str, Any]] = []

    def _rule_active(rid: str) -> Optional[Dict[str, Any]]:
        if only_rule_id and rid != only_rule_id:
            return None
        r = rules_by_id.get(rid)
        if not r or not r.get("enabled", True):
            return None
        return r

    for ip, evs in by_ip.items():
        # ModSecurity events are primary for attack signatures; keep blocklist events separate from CRS signature checks
        modsec_evs = [e for e in evs if (e.get("event") or {}).get("dataset") == "waf.modsecurity"]
        if not modsec_evs:
            continue

        # DET-001: Single SQLi Detection
        r1 = _rule_active("DET-001")
        if r1:
            win = int(r1.get("window_minutes") or 10)
            thr = int(r1.get("threshold") or 1)
            c = (now_dt - timedelta(minutes=win)).isoformat()
            sqli_evs = [e for e in modsec_evs if e["@timestamp"] >= c and (e.get("attack") or {}).get("type") == "sql_injection"]
            if len(sqli_evs) >= thr:
                aid = "ALR-DET001-" + hashlib.md5(f"{ip}|{sqli_evs[-1]['@timestamp']}".encode()).hexdigest()[:10].upper()
                candidates.append({
                    "@timestamp": now_iso(),
                    "alert_id": aid,
                    "rule_id": "DET-001",
                    "rule_name": r1["name"],
                    "severity": r1["severity"],
                    "confidence": r1["confidence"],
                    "source_ip": ip,
                    "target": (sqli_evs[-1].get("destination") or {}).get("domain", "192.168.26.154"),
                    "attack_types": ["sql_injection"],
                    "event_count": len(sqli_evs),
                    "first_seen": sqli_evs[0]["@timestamp"],
                    "last_seen": sqli_evs[-1]["@timestamp"],
                    "description": f"Detected SQL Injection attempt ({len(sqli_evs)} events in {win}m) from {ip}",
                    "evidence_event_ids": [e["_es_id"] for e in sqli_evs[:20]],
                    "evidence_urls": list(dict.fromkeys([(e.get("url") or {}).get("path", "/") for e in sqli_evs])),
                    "waf_rule_ids": list(dict.fromkeys([str((e.get("waf") or {}).get("rule_id", "")) for e in sqli_evs])),
                    "status": "OPEN",
                })

        # DET-002: Repeated SQLi
        r2 = _rule_active("DET-002")
        if r2:
            win = int(r2.get("window_minutes") or 1)
            thr = int(r2.get("threshold") or 5)
            c = (now_dt - timedelta(minutes=win)).isoformat()
            sqli_win = [e for e in modsec_evs if e["@timestamp"] >= c and (e.get("attack") or {}).get("type") == "sql_injection"]
            if len(sqli_win) >= thr:
                aid = "ALR-DET002-" + hashlib.md5(f"{ip}|{sqli_win[-1]['@timestamp']}".encode()).hexdigest()[:10].upper()
                candidates.append({
                    "@timestamp": now_iso(),
                    "alert_id": aid,
                    "rule_id": "DET-002",
                    "rule_name": r2["name"],
                    "severity": r2["severity"],
                    "confidence": r2["confidence"],
                    "source_ip": ip,
                    "target": (sqli_win[-1].get("destination") or {}).get("domain", "192.168.26.154"),
                    "attack_types": ["sql_injection"],
                    "event_count": len(sqli_win),
                    "first_seen": sqli_win[0]["@timestamp"],
                    "last_seen": sqli_win[-1]["@timestamp"],
                    "description": f"Repeated SQL Injection ({len(sqli_win)} attempts in {win}m, threshold {thr}) from {ip}",
                    "evidence_event_ids": [e["_es_id"] for e in sqli_win[:30]],
                    "evidence_urls": list(dict.fromkeys([(e.get("url") or {}).get("path", "/") for e in sqli_win])),
                    "waf_rule_ids": list(dict.fromkeys([str((e.get("waf") or {}).get("rule_id", "")) for e in sqli_win])),
                    "status": "OPEN",
                })

        # DET-003: Multi-Vector Attack
        r3 = _rule_active("DET-003")
        if r3:
            win = int(r3.get("window_minutes") or 5)
            dthr = int(r3.get("distinct_threshold") or 3)
            c = (now_dt - timedelta(minutes=win)).isoformat()
            evs_win = [e for e in modsec_evs if e["@timestamp"] >= c]
            atk_types_win = set(
                (e.get("attack") or {}).get("type") for e in evs_win
                if (e.get("attack") or {}).get("type") not in (None, "benign", "waf_enforced_block", "anomaly_threshold")
            )
            if len(atk_types_win) >= dthr:
                aid = "ALR-DET003-" + hashlib.md5(f"{ip}|{evs_win[-1]['@timestamp']}|{','.join(sorted(atk_types_win))}".encode()).hexdigest()[:10].upper()
                candidates.append({
                    "@timestamp": now_iso(),
                    "alert_id": aid,
                    "rule_id": "DET-003",
                    "rule_name": r3["name"],
                    "severity": r3["severity"],
                    "confidence": r3["confidence"],
                    "source_ip": ip,
                    "target": (evs_win[-1].get("destination") or {}).get("domain", "192.168.26.154"),
                    "attack_types": sorted(list(atk_types_win)),
                    "event_count": len(evs_win),
                    "first_seen": evs_win[0]["@timestamp"],
                    "last_seen": evs_win[-1]["@timestamp"],
                    "description": f"Multi-vector attack ({', '.join(sorted(atk_types_win))}) in {win}m from {ip}",
                    "evidence_event_ids": [e["_es_id"] for e in evs_win[:30]],
                    "evidence_urls": list(dict.fromkeys([(e.get("url") or {}).get("path", "/") for e in evs_win])),
                    "waf_rule_ids": list(dict.fromkeys([str((e.get("waf") or {}).get("rule_id", "")) for e in evs_win])),
                    "status": "OPEN",
                })

        # DET-004: Reconnaissance Followed by Exploitation
        r4 = _rule_active("DET-004")
        if r4:
            win = int(r4.get("window_minutes") or 10)
            c = (now_dt - timedelta(minutes=win)).isoformat()
            evs_win = [e for e in modsec_evs if e["@timestamp"] >= c]
            recon_evs = [e for e in evs_win if (e.get("attack") or {}).get("type") in ("scanner", "protocol_violation")]
            exploit_evs = [e for e in evs_win if (e.get("attack") or {}).get("type") in ("sql_injection", "xss", "lfi", "rfi", "rce", "php_injection")]
            if recon_evs and exploit_evs and recon_evs[0]["@timestamp"] <= exploit_evs[-1]["@timestamp"]:
                aid = "ALR-DET004-" + hashlib.md5(f"{ip}|{recon_evs[0]['@timestamp']}|{exploit_evs[-1]['@timestamp']}".encode()).hexdigest()[:10].upper()
                combined = recon_evs + exploit_evs
                candidates.append({
                    "@timestamp": now_iso(),
                    "alert_id": aid,
                    "rule_id": "DET-004",
                    "rule_name": r4["name"],
                    "severity": r4["severity"],
                    "confidence": r4["confidence"],
                    "source_ip": ip,
                    "target": (combined[-1].get("destination") or {}).get("domain", "192.168.26.154"),
                    "attack_types": list(dict.fromkeys([(e.get("attack") or {}).get("type") for e in combined if (e.get("attack") or {}).get("type")])),
                    "event_count": len(combined),
                    "first_seen": recon_evs[0]["@timestamp"],
                    "last_seen": exploit_evs[-1]["@timestamp"],
                    "description": f"Reconnaissance followed by web exploitation in {win}m from {ip}",
                    "evidence_event_ids": [e["_es_id"] for e in combined[:30]],
                    "evidence_urls": list(dict.fromkeys([(e.get("url") or {}).get("path", "/") for e in combined])),
                    "waf_rule_ids": list(dict.fromkeys([str((e.get("waf") or {}).get("rule_id", "")) for e in combined])),
                    "status": "OPEN",
                })

        # DET-005: Critical Exploitation Attempt
        r5 = _rule_active("DET-005")
        if r5:
            win = int(r5.get("window_minutes") or 2)
            hv_thr = int(r5.get("high_volume_threshold") or 10)
            c = (now_dt - timedelta(minutes=win)).isoformat()
            evs_win = [e for e in modsec_evs if e["@timestamp"] >= c]
            rce_evs = [e for e in evs_win if (e.get("attack") or {}).get("type") in ("rce", "php_injection", "java_injection")]
            high_risk_win = [e for e in evs_win if (e.get("attack") or {}).get("type") in ("sql_injection", "lfi", "rfi", "rce", "php_injection", "java_injection", "xss")]
            if len(rce_evs) >= 1 or len(high_risk_win) >= hv_thr:
                crit_evs = rce_evs if rce_evs else high_risk_win
                aid = "ALR-DET005-" + hashlib.md5(f"{ip}|{crit_evs[-1]['@timestamp']}".encode()).hexdigest()[:10].upper()
                candidates.append({
                    "@timestamp": now_iso(),
                    "alert_id": aid,
                    "rule_id": "DET-005",
                    "rule_name": r5["name"],
                    "severity": r5["severity"],
                    "confidence": r5["confidence"],
                    "source_ip": ip,
                    "target": (crit_evs[-1].get("destination") or {}).get("domain", "192.168.26.154"),
                    "attack_types": list(dict.fromkeys([(e.get("attack") or {}).get("type") for e in crit_evs if (e.get("attack") or {}).get("type")])),
                    "event_count": len(crit_evs),
                    "first_seen": crit_evs[0]["@timestamp"],
                    "last_seen": crit_evs[-1]["@timestamp"],
                    "description": f"Critical exploitation confirmed ({len(crit_evs)} events in {win}m) from {ip}",
                    "evidence_event_ids": [e["_es_id"] for e in crit_evs[:30]],
                    "evidence_urls": list(dict.fromkeys([(e.get("url") or {}).get("path", "/") for e in crit_evs])),
                    "waf_rule_ids": list(dict.fromkeys([str((e.get("waf") or {}).get("rule_id", "")) for e in crit_evs])),
                    "status": "OPEN",
                })

        # DET-006: Suspicious Requests Reaching Backend
        r6 = _rule_active("DET-006")
        if r6:
            win = int(r6.get("window_minutes") or 10)
            thr = int(r6.get("threshold") or 1)
            c = (now_dt - timedelta(minutes=win)).isoformat()
            bypass_evs = [
                e for e in modsec_evs
                if e["@timestamp"] >= c
                and (e.get("waf") or {}).get("action") == "ALERT"
                and ((e.get("http") or {}).get("response") or {}).get("status_code") in (200, 500)
            ]
            if len(bypass_evs) >= thr:
                aid = "ALR-DET006-" + hashlib.md5(f"{ip}|{bypass_evs[-1]['@timestamp']}".encode()).hexdigest()[:10].upper()
                candidates.append({
                    "@timestamp": now_iso(),
                    "alert_id": aid,
                    "rule_id": "DET-006",
                    "rule_name": r6["name"],
                    "severity": r6["severity"],
                    "confidence": r6["confidence"],
                    "source_ip": ip,
                    "target": (bypass_evs[-1].get("destination") or {}).get("domain", "192.168.26.154"),
                    "attack_types": list(dict.fromkeys([(e.get("attack") or {}).get("type") for e in bypass_evs if (e.get("attack") or {}).get("type")])),
                    "event_count": len(bypass_evs),
                    "first_seen": bypass_evs[0]["@timestamp"],
                    "last_seen": bypass_evs[-1]["@timestamp"],
                    "description": f"Suspicious request reached backend ({len(bypass_evs)} events in {win}m) from {ip}",
                    "evidence_event_ids": [e["_es_id"] for e in bypass_evs[:20]],
                    "evidence_urls": list(dict.fromkeys([(e.get("url") or {}).get("path", "/") for e in bypass_evs])),
                    "waf_rule_ids": list(dict.fromkeys([str((e.get("waf") or {}).get("rule_id", "")) for e in bypass_evs])),
                    "status": "OPEN",
                })

    return candidates


def run_detection_cycle(lookback_minutes: int = 10) -> List[Dict[str, Any]]:
    rules_cfg = get_active_rules_config()
    enabled_windows = [int(r.get("window_minutes") or 10) for r in rules_cfg.get("rules", []) if r.get("enabled", True)]
    effective_lookback = min(max([lookback_minutes] + enabled_windows), 60)
    events = _fetch_canonical_attack_events(effective_lookback, size=1000)
    now_dt = datetime.now(timezone.utc)
    candidates = evaluate_rules(events, rules_cfg, now_dt)
    return [_save_and_escalate(doc) for doc in candidates]


def dry_run_rule(rule_id: str, lookback_minutes: int = 60, override: Optional[RuleUpdateRequest] = None) -> Dict[str, Any]:
    """Strictly read-only simulation of a single rule against real Elasticsearch data. Zero side effects."""
    active_cfg = get_active_rules_config()
    sim_cfg = json.loads(json.dumps(active_cfg))
    idx = next((i for i, r in enumerate(sim_cfg["rules"]) if r["id"] == rule_id), None)
    if idx is None:
        raise HTTPException(status_code=404, detail=f"Detection rule {rule_id} not found")

    if override is not None:
        patch_data = override.model_dump(exclude_none=True)
        patch_data.pop("change_note", None)
        sim_cfg["rules"][idx].update(patch_data)

    # Force enabled in simulation copy and align evaluation window to requested lookback if larger
    sim_cfg["rules"][idx]["enabled"] = True
    try:
        RulesConfigModel.model_validate(sim_cfg)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Invalid override parameters: {exc}") from exc

    effective_rule = sim_cfg["rules"][idx]
    fetch_window = max(lookback_minutes, int(effective_rule.get("window_minutes") or 10))
    events = _fetch_canonical_attack_events(fetch_window, size=2000)

    # Evaluate against the requested lookback window while respecting the rule's own configured window
    now_dt = datetime.now(timezone.utc)
    if lookback_minutes > int(effective_rule.get("window_minutes") or 10):
        # Allow testing historical data across the lookback window when requested
        sim_eval_cfg = json.loads(json.dumps(sim_cfg))
        sim_eval_cfg["rules"][idx]["window_minutes"] = lookback_minutes
        matches = evaluate_rules(events, sim_eval_cfg, now_dt, only_rule_id=rule_id)
    else:
        matches = evaluate_rules(events, sim_cfg, now_dt, only_rule_id=rule_id)

    return {
        "ok": True,
        "dry_run": True,
        "side_effects": "none",
        "rule_id": rule_id,
        "lookback_minutes": lookback_minutes,
        "events_scanned": len(events),
        "matched_alerts_count": len(matches),
        "effective_rule": effective_rule,
        "would_trigger": matches,
    }
'''

FILES["/opt/soc-platform/app/services/overview_service.py"] = '''from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Tuple
from fastapi import HTTPException
from app.services.elasticsearch_service import es_service
from app.services.event_dedup import (
    canonical_events_filter,
    canonical_attacks_filter,
    crs_classification_filter,
    classify_crs_group,
)
from app.services.response_service import list_blocked_ips

RANGE_CONFIG: Dict[str, Tuple[timedelta, str]] = {
    "15m": (timedelta(minutes=15), "1m"),
    "1h": (timedelta(hours=1), "5m"),
    "24h": (timedelta(hours=24), "1h"),
    "7d": (timedelta(days=7), "6h"),
    "30d": (timedelta(days=30), "12h"),
}

SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def get_overview_data(time_range: str = "24h") -> Dict[str, Any]:
    if time_range not in RANGE_CONFIG:
        raise HTTPException(status_code=400, detail=f"Unsupported range '{time_range}'. Valid: {list(RANGE_CONFIG.keys())}")

    delta, bucket_interval = RANGE_CONFIG[time_range]
    now_dt = datetime.now(timezone.utc)
    from_dt = now_dt - delta
    from_iso = from_dt.isoformat()
    to_iso = now_dt.isoformat()

    # 1. Single-pass Elasticsearch aggregation on filebeat-* with canonical 3-stream dedup
    ev_query = {
        "size": 0,
        "track_total_hits": True,
        "query": {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": from_iso, "lte": to_iso}}},
                    canonical_events_filter(),
                ]
            }
        },
        "aggs": {
            "by_action": {"terms": {"field": "waf.action", "size": 10}},
            "traffic_trends": {
                "date_histogram": {
                    "field": "@timestamp",
                    "fixed_interval": bucket_interval,
                    "min_doc_count": 0,
                    "extended_bounds": {"min": from_iso, "max": to_iso},
                },
                "aggs": {
                    "actions": {"terms": {"field": "waf.action", "size": 5}}
                },
            },
            "crs_distribution": {
                "filter": crs_classification_filter(),
                "aggs": {
                    "categories": {"terms": {"field": "waf.attack_type", "size": 20}}
                },
            },
            "top_attack_ips": {
                "filter": canonical_attacks_filter(),
                "aggs": {
                    "ips": {
                        "terms": {"field": "source.ip", "size": 10},
                        "aggs": {
                            "actions": {"terms": {"field": "waf.action", "size": 5}},
                            "categories": {"terms": {"field": "waf.attack_type", "size": 10}},
                            "severities": {"terms": {"field": "waf.severity", "size": 5}},
                        },
                    }
                },
            },
            "top_targets": {
                "terms": {"field": "destination.domain", "size": 10},
                "aggs": {
                    "actions": {"terms": {"field": "waf.action", "size": 5}}
                },
            },
        },
    }
    ev_res = es_service.search("filebeat-*", ev_query)
    total_norm_events = ev_res.get("hits", {}).get("total", {}).get("value", 0)
    ev_aggs = ev_res.get("aggregations", {})

    action_counts = {"ALLOW": 0, "BLOCK": 0, "ALERT": 0}
    for b in ev_aggs.get("by_action", {}).get("buckets", []):
        k = str(b["key"]).upper()
        if k in action_counts:
            action_counts[k] = b["doc_count"]

    blocked_cnt = action_counts["BLOCK"]
    alerted_cnt = action_counts["ALERT"]
    allowed_cnt = action_counts["ALLOW"]
    blocked_alerted_total = blocked_cnt + alerted_cnt

    # Traffic trends (preserve all spikes)
    trends = []
    for b in ev_aggs.get("traffic_trends", {}).get("buckets", []):
        row = {"timestamp": b["key_as_string"], "ALLOW": 0, "BLOCK": 0, "ALERT": 0, "total": b["doc_count"]}
        for ab in b.get("actions", {}).get("buckets", []):
            ak = str(ab["key"]).upper()
            if ak in row:
                row[ak] = ab["doc_count"]
        trends.append(row)

    # OWASP CRS Rule Category Distribution
    crs_total = ev_aggs.get("crs_distribution", {}).get("doc_count", 0)
    crs_items = []
    for b in ev_aggs.get("crs_distribution", {}).get("categories", {}).get("buckets", []):
        cnt = b["doc_count"]
        pct = round((cnt / crs_total) * 100.0, 2) if crs_total > 0 else 0.0
        crs_items.append({
            "category": b["key"],
            "group": classify_crs_group(b["key"]),
            "count": cnt,
            "percentage": pct,
        })

    # Security Action Distribution
    action_items = []
    for act in ("ALLOW", "BLOCK", "ALERT"):
        cnt = action_counts[act]
        pct = round((cnt / total_norm_events) * 100.0, 2) if total_norm_events > 0 else 0.0
        action_items.append({"action": act, "count": cnt, "percentage": pct})

    # Live WAF blocklist (real state from WAF Agent)
    waf_blk = list_blocked_ips()
    active_blocked_list = waf_blk.get("blocked_ips", [])
    active_blocked_set = {x.get("ip") for x in active_blocked_list if x.get("ip")}

    # Top Attack Source IPs
    top_ips = []
    for b in ev_aggs.get("top_attack_ips", {}).get("ips", {}).get("buckets", []):
        ip = b["key"]
        act_map = {str(x["key"]).upper(): x["doc_count"] for x in b.get("actions", {}).get("buckets", [])}
        cats = [
            x["key"] for x in b.get("categories", {}).get("buckets", [])
            if x["key"] not in ("Benign / Normal Traffic", "Inbound Anomaly Threshold Block", "WAF Enforced Block")
        ]
        sevs = [str(x["key"]).upper() for x in b.get("severities", {}).get("buckets", [])]
        max_sev = max(sevs, key=lambda s: SEV_ORDER.get(s, 0)) if sevs else "MEDIUM"
        top_ips.append({
            "ip": ip,
            "event_count": b["doc_count"],
            "blocked_count": act_map.get("BLOCK", 0),
            "alerted_count": act_map.get("ALERT", 0),
            "attack_categories": cats[:6],
            "max_severity": max_sev,
            "currently_blocked": ip in active_blocked_set,
            "geoip": None,
        })

    # Top Target Websites
    top_targets = []
    for b in ev_aggs.get("top_targets", {}).get("buckets", []):
        act_map = {str(x["key"]).upper(): x["doc_count"] for x in b.get("actions", {}).get("buckets", [])}
        blk = act_map.get("BLOCK", 0)
        alr = act_map.get("ALERT", 0)
        top_targets.append({
            "hostname": b["key"],
            "total_requests": b["doc_count"],
            "blocked_requests": blk,
            "alerted_requests": alr,
            "attack_events": blk + alr,
        })

    # 2. Correlated Alerts (Entity: Alert, index: soc-alerts)
    alr_query = {
        "size": 0,
        "track_total_hits": True,
        "query": {"range": {"@timestamp": {"gte": from_iso, "lte": to_iso}}},
        "aggs": {"by_severity": {"terms": {"field": "severity", "size": 10}}},
    }
    alr_res = es_service.search("soc-alerts", alr_query)
    corr_alerts_total = alr_res.get("hits", {}).get("total", {}).get("value", 0)
    alr_sev = {str(b["key"]).lower(): b["doc_count"] for b in alr_res.get("aggregations", {}).get("by_severity", {}).get("buckets", [])}
    crit_alerts = alr_sev.get("critical", 0)
    high_alerts = alr_sev.get("high", 0)

    # 3. Incidents (Entity: Incident, index: soc-incidents)
    inc_query = {
        "size": 8,
        "track_total_hits": True,
        "sort": [{"updated_at": "desc"}],
        "query": {"match_all": {}},
        "aggs": {
            "by_status": {"terms": {"field": "status", "size": 10}},
            "created_in_range": {"filter": {"range": {"created_at": {"gte": from_iso, "lte": to_iso}}}},
        },
    }
    inc_res = es_service.search("soc-incidents", inc_query)
    inc_total = inc_res.get("hits", {}).get("total", {}).get("value", 0)
    inc_aggs = inc_res.get("aggregations", {})
    status_counts = {"NEW": 0, "INVESTIGATING": 0, "CONTAINED": 0, "RESOLVED": 0, "CLOSED": 0, "FALSE_POSITIVE": 0}
    for b in inc_aggs.get("by_status", {}).get("buckets", []):
        sk = str(b["key"]).upper()
        if sk in status_counts:
            status_counts[sk] = b["doc_count"]
    open_inc_total = status_counts["NEW"] + status_counts["INVESTIGATING"] + status_counts["CONTAINED"]
    inc_created_in_range = inc_aggs.get("created_in_range", {}).get("doc_count", 0)

    recent_incidents = []
    for h in inc_res.get("hits", {}).get("hits", []):
        s = h["_source"]
        recent_incidents.append({
            "incident_id": s.get("incident_id"),
            "title": s.get("title"),
            "severity": s.get("severity"),
            "status": s.get("status"),
            "source_ip": s.get("source_ip"),
            "target": s.get("target"),
            "event_count": s.get("event_count", 0),
            "alert_count": s.get("alert_count", 0),
            "updated_at": s.get("updated_at"),
        })

    # 4. Verified IP Blocks (Entity: Response, index: soc-response-events + live WAF blocklist)
    rsp_query = {
        "size": 0,
        "track_total_hits": True,
        "query": {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": from_iso, "lte": to_iso}}},
                    {"term": {"action": "block"}},
                    {"term": {"status": "VERIFIED"}},
                ]
            }
        },
        "aggs": {"unique_ips": {"cardinality": {"field": "source_ip"}}},
    }
    rsp_res = es_service.search("soc-response-events", rsp_query)
    verified_block_actions = rsp_res.get("hits", {}).get("total", {}).get("value", 0)
    unique_blocked_ips_range = rsp_res.get("aggregations", {}).get("unique_ips", {}).get("value", 0)

    # Raw multi-stream total in range (all 3 streams preserved in ES without losing evidence)
    raw_all_res = es_service.search(
        "filebeat-*",
        {"size": 0, "track_total_hits": True, "query": {"range": {"@timestamp": {"gte": from_iso, "lte": to_iso}}}},
    )
    raw_all_total = raw_all_res.get("hits", {}).get("total", {}).get("value", 0)
    unclassified_enforced = max(0, blocked_alerted_total - crs_total)

    return {
        "ok": True,
        "time_range": time_range,
        "from_iso": from_iso,
        "to_iso": to_iso,
        "bucket_interval": bucket_interval,
        "reconciliation": {
            "counting_model": "cross_source_canonical_1_request_1_event",
            "canonical_dedup_applied": True,
            "raw_total_events_all_streams": raw_all_total,
            "normalized_canonical_events": total_norm_events,
            "events_sum_check": (allowed_cnt + blocked_cnt + alerted_cnt) == total_norm_events,
            "blocked_alerted_total": blocked_alerted_total,
            "crs_classified_total": crs_total,
            "unclassified_enforced_blocks": unclassified_enforced,
            "crs_gap_explanation": (
                f"{unclassified_enforced} enforced HTTP 403 blocks (e.g. historical 403_ENFORCED without an OWASP CRS rule ID in raw log) "
                "are included in Blocked/Alerted but excluded from OWASP CRS Rule Distribution slices."
                if unclassified_enforced > 0 else "All intercepted events are classified into OWASP CRS or SOC Blocklist categories."
            ),
        },
        "kpis": {
            "normalized_events": {
                "value": total_norm_events,
                "entity": "Event",
                "counting_model": "cross_source_canonical_1_request_1_event",
                "raw_all_streams_count": raw_all_total,
                "source": "filebeat-* (waf.modsecurity + ALLOW waf.nginx_access + SOC_BLOCKLIST waf.nginx_error)",
                "definition": "Canonical 1-request-1-event count across ModSecurity, Nginx Access (ALLOW), and Nginx Error (SOC_BLOCKLIST); all raw logs remain preserved in Elasticsearch.",
            },
            "blocked_and_alerted": {
                "value": blocked_alerted_total,
                "blocked": blocked_cnt,
                "alerted": alerted_cnt,
                "allowed": allowed_cnt,
                "entity": "Event",
                "source": "filebeat-* (waf.action: BLOCK vs ALERT)",
                "definition": "Security events intercepted by WAF: strictly separated into BLOCK (403 enforced) and ALERT (rule matched, passed).",
            },
            "correlated_alerts": {
                "value": corr_alerts_total,
                "entity": "Alert",
                "source": "soc-alerts",
                "definition": "Unique correlated alerts generated by Detection Engine rules DET-001..DET-006 in selected window.",
            },
            "high_severity_alerts": {
                "value": crit_alerts + high_alerts,
                "critical": crit_alerts,
                "high": high_alerts,
                "entity": "Alert",
                "source": "soc-alerts (severity: critical + high)",
                "definition": "Correlated alerts with High or Critical severity requiring analyst triage.",
            },
            "open_incidents": {
                "value": open_inc_total,
                "label": "Open Incidents (Current Queue)",
                "scope": "current_active_queue",
                "time_range_filtered": False,
                "new": status_counts["NEW"],
                "investigating": status_counts["INVESTIGATING"],
                "contained": status_counts["CONTAINED"],
                "created_in_range": inc_created_in_range,
                "entity": "Incident",
                "source": "soc-incidents (current active queue, independent of time filter)",
                "definition": "Current open incident queue (NEW, INVESTIGATING, CONTAINED) regardless of creation time; created_in_range shows incidents opened within the selected window.",
            },
            "verified_ip_blocks": {
                "active_blocked_ips": len(active_blocked_set),
                "verified_actions_in_range": verified_block_actions,
                "unique_ips_in_range": unique_blocked_ips_range,
                "unit": "active_ips / verified_actions",
                "entity": "Response",
                "source": "WAF /etc/nginx/soc/blocklist.conf & soc-response-events",
                "definition": "Active IPs currently blocked on WAF plus verified block actions executed in selected window.",
            },
        },
        "traffic_trends": trends,
        "crs_rule_distribution": {
            "title": "OWASP CRS Rule Distribution",
            "classified_total": crs_total,
            "total": crs_total,
            "unclassified_enforced_blocks": unclassified_enforced,
            "note": (
                f"{unclassified_enforced} unclassified 403_ENFORCED blocks without CRS rule IDs are excluded from category slices."
                if unclassified_enforced > 0 else ""
            ),
            "items": crs_items,
        },
        "security_action_distribution": {
            "total": total_norm_events,
            "items": action_items,
        },
        "top_attack_source_ips": top_ips,
        "top_target_websites": top_targets,
        "incident_status_distribution": {
            "total": inc_total,
            "counts": status_counts,
        },
        "recent_incidents": recent_incidents,
    }
'''

FILES["/opt/soc-platform/app/services/health_service.py"] = '''from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import requests
from app.services.elasticsearch_service import es_service
from app.services.rule_manager import get_active_rules_config

STALE_THRESHOLD_SECONDS = 900  # 15 minutes without fresh logs -> STALE
NOVA_HEALTH_URL = "http://127.0.0.1:8001/health"


def _parse_iso(ts_str: str) -> datetime:
    s = ts_str.strip().replace("Z", "+00:00")
    if "." in s:
        head, rest = s.split(".", 1)
        tz_pos = max(rest.find("+"), rest.find("-"))
        if tz_pos >= 0:
            frac, tz = rest[:tz_pos], rest[tz_pos:]
        else:
            frac, tz = rest, ""
        s = f"{head}.{frac[:6].ljust(6, '0')}{tz}"
    return datetime.fromisoformat(s)


def _format_age(age_seconds: Optional[int]) -> Optional[str]:
    if age_seconds is None:
        return None
    if age_seconds < 60:
        return f"{age_seconds}s"
    mins, secs = divmod(age_seconds, 60)
    if mins < 60:
        return f"{mins}m {secs}s"
    hrs, mins = divmod(mins, 60)
    if hrs < 24:
        return f"{hrs}h {mins}m {secs}s"
    days, hrs = divmod(hrs, 24)
    return f"{days}d {hrs}h {mins}m"


def _probe_stream(dataset: str, now_dt: datetime) -> Dict[str, Any]:
    try:
        q = {
            "size": 1,
            "track_total_hits": True,
            "sort": [{"@timestamp": "desc"}],
            "query": {"term": {"event.dataset": dataset}},
            "_source": ["@timestamp", "event.ingested"],
        }
        res = es_service.search("filebeat-*", q)
        total = res.get("hits", {}).get("total", {}).get("value", 0)
        hits = res.get("hits", {}).get("hits", [])
        if total == 0 or not hits:
            return {
                "status": "STALE",
                "data_state": "NO_DATA",
                "doc_count": 0,
                "last_event_at": None,
                "last_ingested_at": None,
                "age_seconds": None,
                "age_human": None,
                "ingestion_latency_ms": None,
            }
        src = hits[0]["_source"]
        ts_str = src.get("@timestamp")
        ing_str = (src.get("event") or {}).get("ingested")
        age_sec: Optional[int] = None
        latency_ms: Optional[int] = None
        if ts_str:
            dt = _parse_iso(ts_str)
            age_sec = max(0, int((now_dt - dt).total_seconds()))
            if ing_str:
                try:
                    ing_dt = _parse_iso(ing_str)
                    latency_ms = max(0, int((ing_dt - dt).total_seconds() * 1000))
                except Exception:
                    latency_ms = None
        st = "HEALTHY" if (age_sec is not None and age_sec <= STALE_THRESHOLD_SECONDS) else "STALE"
        return {
            "status": st,
            "data_state": "ACTIVE" if st == "HEALTHY" else "STALE",
            "doc_count": total,
            "last_event_at": ts_str,
            "last_ingested_at": ing_str,
            "age_seconds": age_sec,
            "age_human": _format_age(age_sec),
            "ingestion_latency_ms": latency_ms,
        }
    except Exception as exc:
        return {
            "status": "DOWN",
            "data_state": "ERROR",
            "doc_count": 0,
            "last_event_at": None,
            "last_ingested_at": None,
            "age_seconds": None,
            "age_human": None,
            "ingestion_latency_ms": None,
            "error": type(exc).__name__,
        }


def _count_index(index_name: str) -> int:
    try:
        r = es_service.search(index_name, {"size": 0, "track_total_hits": True})
        return r.get("hits", {}).get("total", {}).get("value", 0)
    except Exception:
        return 0


def get_system_health(det_state: Dict[str, Any]) -> Dict[str, Any]:
    now_dt = datetime.now(timezone.utc)
    reasons: List[str] = []

    # 1. Elasticsearch connectivity & storage health
    es_ok = es_service.ping()
    if es_ok:
        try:
            r = requests.get(
                f"{es_service.base_url}/_cluster/health",
                auth=es_service.auth,
                verify=es_service.verify,
                timeout=2.5,
            )
            ch = r.json() if r.status_code == 200 else {}
            c_status = ch.get("status", "unknown")
            es_state = "HEALTHY" if c_status == "green" else ("DEGRADED" if c_status == "yellow" else "DOWN")
            if es_state == "DEGRADED":
                reasons.append("Elasticsearch cluster status is YELLOW (single-node replica unassigned)")
            elif es_state == "DOWN":
                reasons.append(f"Elasticsearch cluster status is {c_status.upper()}")
            indices_summary = {
                "filebeat-*": _count_index("filebeat-*"),
                "soc-alerts": _count_index("soc-alerts"),
                "soc-incidents": _count_index("soc-incidents"),
                "soc-incident-actions": _count_index("soc-incident-actions"),
                "soc-response-events": _count_index("soc-response-events"),
            }
            es_comp = {
                "status": es_state,
                "connected": True,
                "cluster_status": c_status,
                "cluster_note": (
                    "Single-node cluster: replica shards remain unassigned by design (not a service failure)."
                    if c_status == "yellow" and ch.get("number_of_nodes", 1) == 1 else ""
                ),
                "nodes": ch.get("number_of_nodes", 1),
                "active_shards": ch.get("active_shards", 0),
                "unassigned_shards": ch.get("unassigned_shards", 0),
                "indices": indices_summary,
            }
        except Exception as exc:
            es_comp = {"status": "DEGRADED", "connected": True, "cluster_status": "unknown", "error": type(exc).__name__}
            reasons.append("Elasticsearch cluster health endpoint returned an error")
    else:
        es_comp = {"status": "DOWN", "connected": False, "cluster_status": "offline", "nodes": 0, "indices": {}}
        reasons.append("Elasticsearch is unreachable")

    # 2. Separate Ingestion Pipelines (ModSecurity vs Nginx Access/Error)
    if es_ok:
        modsec_comp = _probe_stream("waf.modsecurity", now_dt)
        nginx_acc = _probe_stream("waf.nginx_access", now_dt)
        nginx_err = _probe_stream("waf.nginx_error", now_dt)
        ng_ages = [x["age_seconds"] for x in (nginx_acc, nginx_err) if x["age_seconds"] is not None]
        ng_last = max([x["last_event_at"] for x in (nginx_acc, nginx_err) if x["last_event_at"]], default=None)
        ng_status = "HEALTHY" if (nginx_acc["status"] == "HEALTHY" or nginx_err["status"] == "HEALTHY") else (
            "DOWN" if (nginx_acc["status"] == "DOWN" and nginx_err["status"] == "DOWN") else "STALE"
        )
        nginx_comp = {
            "status": ng_status,
            "access_docs": nginx_acc["doc_count"],
            "error_docs": nginx_err["doc_count"],
            "last_event_at": ng_last,
            "age_seconds": min(ng_ages) if ng_ages else None,
            "age_human": _format_age(min(ng_ages)) if ng_ages else None,
            "ingestion_latency_ms": nginx_acc.get("ingestion_latency_ms") if nginx_acc.get("ingestion_latency_ms") is not None else nginx_err.get("ingestion_latency_ms"),
            "access": nginx_acc,
            "error": nginx_err,
        }
    else:
        modsec_comp = {"status": "DOWN", "data_state": "ES_OFFLINE", "doc_count": 0, "last_event_at": None, "age_seconds": None, "age_human": None}
        nginx_comp = {"status": "DOWN", "access_docs": 0, "error_docs": 0, "last_event_at": None, "age_seconds": None, "age_human": None}

    if modsec_comp["status"] == "STALE":
        reasons.append(f"ModSecurity ingestion is STALE (last event {modsec_comp['age_human']} / {modsec_comp['age_seconds']}s ago)")
    elif modsec_comp["status"] == "DOWN":
        reasons.append("ModSecurity ingestion pipeline unavailable")

    if nginx_comp["status"] == "STALE":
        reasons.append(f"Nginx log ingestion is STALE (last event {nginx_comp['age_human']} / {nginx_comp['age_seconds']}s ago)")

    # 3. Backend API & Detection Engine
    try:
        rcfg = get_active_rules_config()
        rules_total = len(rcfg.get("rules", []))
        rules_enabled = sum(1 for r in rcfg.get("rules", []) if r.get("enabled", True))
        rules_version = rcfg.get("version", 1)
    except Exception:
        rules_total, rules_enabled, rules_version = 0, 0, 0

    det_run_age: Optional[int] = None
    if det_state.get("last_run_at"):
        try:
            rdt = _parse_iso(det_state["last_run_at"])
            det_run_age = max(0, int((now_dt - rdt).total_seconds()))
        except Exception:
            det_run_age = None

    det_raw = det_state.get("status", "starting")
    failed_cycles = int(det_state.get("failed_cycles", 0))
    if det_raw == "running" and (det_run_age is None or det_run_age <= 60) and not det_state.get("last_error"):
        det_status = "HEALTHY"
    elif det_raw == "starting":
        det_status = "DEGRADED"
        reasons.append("Detection loop is initializing")
    elif det_run_age is not None and det_run_age > 60:
        det_status = "DOWN"
        reasons.append(f"Detection loop has not completed a cycle in {det_run_age}s")
    else:
        det_status = "DEGRADED"
        reasons.append(f"Detection loop reported error: {det_state.get('last_error')}")

    backend_comp = {
        "status": "HEALTHY" if det_status == "HEALTHY" else det_status,
        "api_status": "HEALTHY",
        "detection_status": det_status,
        "rules_loaded": rules_total,
        "rules_enabled": rules_enabled,
        "rules_version": rules_version,
        "interval_seconds": det_state.get("interval_seconds", 10),
        "last_run_at": det_state.get("last_run_at"),
        "last_run_age_seconds": det_run_age,
        "failed_cycles": failed_cycles,
        "last_error": det_state.get("last_error"),
    }

    # 4. NOVA AI Assistant (fault-isolated probe)
    try:
        nr = requests.get(NOVA_HEALTH_URL, timeout=1.5)
        if nr.status_code == 200:
            nd = nr.json()
            if nd.get("ok") and nd.get("api_key_configured"):
                nova_comp = {"status": "HEALTHY", "service_state": "online", "model": nd.get("model"), "mode": nd.get("mode", "read-only"), "allowed_tools_count": nd.get("allowed_tools_count", 9)}
            else:
                nova_comp = {"status": "DEGRADED", "service_state": nd.get("status", "degraded"), "model": nd.get("model"), "mode": nd.get("mode", "read-only")}
                reasons.append("NOVA AI is running in degraded mode (missing API key)")
        else:
            nova_comp = {"status": "DEGRADED", "service_state": f"http_{nr.status_code}"}
            reasons.append(f"NOVA AI returned HTTP {nr.status_code}")
    except Exception:
        nova_comp = {"status": "DOWN", "service_state": "offline", "mode": "fault-isolated"}
        reasons.append("NOVA AI service is offline (SIEM/SOC core unaffected)")

    # 5. Honest Overall Status: NEVER HEALTHY if services are down or log ingestion is stale
    if not es_ok or es_comp["status"] == "DOWN" or det_status == "DOWN":
        overall = "DOWN"
    elif modsec_comp["status"] != "HEALTHY" and nginx_comp["status"] != "HEALTHY":
        overall = "STALE"
    elif (
        es_comp["status"] != "HEALTHY"
        or modsec_comp["status"] != "HEALTHY"
        or nginx_comp["status"] != "HEALTHY"
        or det_status != "HEALTHY"
        or nova_comp["status"] != "HEALTHY"
    ):
        overall = "DEGRADED"
    else:
        overall = "HEALTHY"

    # Legacy-compatible ingestion summary alongside full 5-component telemetry
    latest_any = max([x for x in (modsec_comp.get("last_event_at"), nginx_comp.get("last_event_at")) if x], default=None)
    raw_total = es_comp.get("indices", {}).get("filebeat-*", 0)

    return {
        "ok": es_ok,
        "service": "soc-backend",
        "elasticsearch_connected": es_ok,
        "overall_status": overall,
        "checked_at": now_dt.isoformat(),
        "reasons": reasons,
        "components": {
            "modsecurity_ingestion": modsec_comp,
            "nginx_ingestion": nginx_comp,
            "elasticsearch": es_comp,
            "backend_api": backend_comp,
            "nova_ai": nova_comp,
            # Backward-compatible summary aliases
            "ingestion": {
                "status": "active" if (modsec_comp["status"] == "HEALTHY" or nginx_comp["status"] == "HEALTHY") else "stale",
                "last_event_at": latest_any,
                "total_events": raw_total,
            },
            "storage": {
                "status": es_comp.get("cluster_status", "offline"),
                "connected": es_ok,
                "nodes": es_comp.get("nodes", 0),
            },
            "detection": {
                "status": "running" if det_status == "HEALTHY" else det_status.lower(),
                "interval_seconds": backend_comp["interval_seconds"],
                "rules_loaded": rules_total,
                "rules_enabled": rules_enabled,
                "rules_version": rules_version,
                "last_run_at": backend_comp["last_run_at"],
                "failed_cycles": failed_cycles,
                "last_error": backend_comp["last_error"],
            },
        },
    }


def get_public_health(det_state: Dict[str, Any]) -> Dict[str, Any]:
    """Minimal safe public health payload: liveness and coarse status only, zero internal topology."""
    full = get_system_health(det_state)
    return {
        "ok": full["ok"],
        "service": full["service"],
        "elasticsearch_connected": full["elasticsearch_connected"],
        "overall_status": full["overall_status"],
        "checked_at": full["checked_at"],
    }
'''

FILES["/opt/soc-platform/app/services/event_service.py"] = '''import ipaddress
import math
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional
from fastapi import HTTPException
from app.services.elasticsearch_service import es_service
from app.services.event_dedup import canonical_events_filter, event_fingerprint

LOG_INDEX = "filebeat-*"
ALERT_INDEX = "soc-alerts"
INCIDENT_INDEX = "soc-incidents"
MAX_ES_WINDOW = 10000

RANGE_DELTAS: Dict[str, Optional[timedelta]] = {
    "15m": timedelta(minutes=15),
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
    "all": None,
}

VALID_DATASETS = {"canonical", "all", "waf.modsecurity", "waf.nginx_access", "waf.nginx_error"}
VALID_ACTIONS = {"ALLOW", "BLOCK", "ALERT"}


def _parse_iso(ts_str: str) -> datetime:
    s = ts_str.strip().replace("Z", "+00:00")
    if "." in s:
        head, rest = s.split(".", 1)
        tz_pos = max(rest.find("+"), rest.find("-"))
        if tz_pos >= 0:
            frac, tz = rest[:tz_pos], rest[tz_pos:]
        else:
            frac, tz = rest, ""
        s = f"{head}.{frac[:6].ljust(6, '0')}{tz}"
    return datetime.fromisoformat(s)


def _escape_wildcard(val: str) -> str:
    return val.replace("\\\\", "\\\\\\\\").replace("*", "\\\\*").replace("?", "\\\\?")


def _validate_ip_or_cidr(val: str) -> str:
    try:
        net = ipaddress.ip_network(val.strip(), strict=False)
        return val.strip() if "/" in val else str(net.network_address)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid source_ip filter '{val}': expected valid IPv4/IPv6 or CIDR") from exc


def _is_valid_ip_or_cidr(val: str) -> bool:
    try:
        ipaddress.ip_network(val.strip(), strict=False)
        return True
    except ValueError:
        return False


def _compute_latency_ms(ts_str: Optional[str], ing_str: Optional[str]) -> Optional[int]:
    if not ts_str or not ing_str:
        return None
    try:
        dt = _parse_iso(ts_str)
        ing_dt = _parse_iso(ing_str)
        return max(0, int((ing_dt - dt).total_seconds() * 1000))
    except Exception:
        return None


def _summarize_hit(hit: Dict[str, Any]) -> Dict[str, Any]:
    s = hit.get("_source") or {}
    ev = s.get("event") or {}
    src = s.get("source") or {}
    dst = s.get("destination") or {}
    http = s.get("http") or {}
    req = http.get("request") or {}
    rsp = http.get("response") or {}
    url = s.get("url") or {}
    waf = s.get("waf") or {}
    atk = s.get("attack") or {}
    tx = s.get("transaction") or {}
    ua = s.get("user_agent") or {}
    s_with_id = dict(s)
    s_with_id["_es_id"] = hit.get("_id")

    all_rules = waf.get("all_rule_ids")
    if not isinstance(all_rules, list):
        all_rules = [str(waf.get("rule_id"))] if waf.get("rule_id") not in (None, "", "-") else []

    return {
        "event_id": hit.get("_id"),
        "index": hit.get("_index"),
        "timestamp": s.get("@timestamp"),
        "ingested_at": ev.get("ingested"),
        "ingestion_latency_ms": _compute_latency_ms(s.get("@timestamp"), ev.get("ingested")),
        "dataset": ev.get("dataset"),
        "source_ip": src.get("ip"),
        "source_port": src.get("port"),
        "destination_domain": dst.get("domain"),
        "destination_ip": dst.get("ip"),
        "method": req.get("method"),
        "url_path": url.get("path") or url.get("original") or "/",
        "status_code": rsp.get("status_code"),
        "waf_action": waf.get("action"),
        "waf_severity": waf.get("severity"),
        "rule_id": waf.get("rule_id"),
        "all_rule_ids": all_rules,
        "attack_type": waf.get("attack_type") or atk.get("type"),
        "attack_code": atk.get("type"),
        "rule_message": waf.get("msg"),
        "transaction_id": tx.get("id") or ev.get("id"),
        "user_agent": ua.get("original"),
        "fingerprint": event_fingerprint(s_with_id),
        "linked_alerts": [],
        "linked_incidents": [],
    }


def _batch_lookup_correlations(event_ids: List[str]) -> Dict[str, Dict[str, List[Dict[str, Any]]]]:
    """Single-query batch correlation from filebeat-* event IDs -> soc-alerts & soc-incidents."""
    out: Dict[str, Dict[str, List[Dict[str, Any]]]] = {
        eid: {"alerts": [], "incidents": []} for eid in event_ids
    }
    if not event_ids:
        return out

    # 1. Lookup Alerts referencing any of these event_ids
    try:
        alr_res = es_service.search(ALERT_INDEX, {
            "size": 200,
            "sort": [{"@timestamp": "desc"}],
            "query": {"terms": {"evidence_event_ids": event_ids}},
            "_source": ["alert_id", "rule_id", "rule_name", "severity", "confidence", "status", "incident_id", "source_ip", "target", "attack_types", "waf_rule_ids", "event_count", "description", "@timestamp", "evidence_event_ids"],
        })
        for h in alr_res.get("hits", {}).get("hits", []):
            a = h.get("_source") or {}
            a_summary = {
                "alert_id": a.get("alert_id"),
                "rule_id": a.get("rule_id"),
                "rule_name": a.get("rule_name"),
                "severity": a.get("severity"),
                "confidence": a.get("confidence"),
                "status": a.get("status"),
                "incident_id": a.get("incident_id"),
                "source_ip": a.get("source_ip"),
                "target": a.get("target"),
                "attack_types": a.get("attack_types") or [],
                "waf_rule_ids": a.get("waf_rule_ids") or [],
                "event_count": a.get("event_count"),
                "description": a.get("description"),
                "timestamp": a.get("@timestamp"),
            }
            for eid in (a.get("evidence_event_ids") or []):
                if eid in out:
                    out[eid]["alerts"].append(a_summary)
    except Exception:
        pass

    # 2. Lookup Incidents referencing any of these event_ids OR referenced by linked alerts
    inc_ids_from_alerts = list({
        a["incident_id"]
        for eid in out
        for a in out[eid]["alerts"]
        if a.get("incident_id")
    })
    inc_should: List[Dict[str, Any]] = [{"terms": {"evidence_event_ids": event_ids}}]
    if inc_ids_from_alerts:
        inc_should.append({"terms": {"incident_id": inc_ids_from_alerts}})

    try:
        inc_res = es_service.search(INCIDENT_INDEX, {
            "size": 200,
            "sort": [{"updated_at": "desc"}],
            "query": {"bool": {"should": inc_should, "minimum_should_match": 1}},
            "_source": ["incident_id", "title", "severity", "status", "source_ip", "target", "response_status", "event_count", "alert_count", "updated_at", "evidence_event_ids"],
        })
        inc_by_id: Dict[str, Dict[str, Any]] = {}
        for h in inc_res.get("hits", {}).get("hits", []):
            inc = h.get("_source") or {}
            inc_summary = {
                "incident_id": inc.get("incident_id"),
                "title": inc.get("title"),
                "severity": inc.get("severity"),
                "status": inc.get("status"),
                "source_ip": inc.get("source_ip"),
                "target": inc.get("target"),
                "response_status": inc.get("response_status"),
                "event_count": inc.get("event_count"),
                "alert_count": inc.get("alert_count"),
                "updated_at": inc.get("updated_at"),
            }
            if inc.get("incident_id"):
                inc_by_id[inc["incident_id"]] = inc_summary
            for eid in (inc.get("evidence_event_ids") or []):
                if eid in out:
                    if not any(x["incident_id"] == inc_summary["incident_id"] for x in out[eid]["incidents"]):
                        out[eid]["incidents"].append(inc_summary)
        # Ensure incidents referenced via alert.incident_id are also linked
        for eid in out:
            for a in out[eid]["alerts"]:
                iid = a.get("incident_id")
                if iid and iid in inc_by_id:
                    if not any(x["incident_id"] == iid for x in out[eid]["incidents"]):
                        out[eid]["incidents"].append(inc_by_id[iid])
    except Exception:
        pass

    return out


def search_events(
    time_range: str = "24h",
    from_iso: Optional[str] = None,
    to_iso: Optional[str] = None,
    source_ip: Optional[str] = None,
    status_code: Optional[int] = None,
    rule_id: Optional[str] = None,
    action: Optional[str] = None,
    dataset: str = "canonical",
    domain: Optional[str] = None,
    attack_type: Optional[str] = None,
    q: Optional[str] = None,
    sort: str = "desc",
    page: int = 1,
    page_size: int = 25,
) -> Dict[str, Any]:
    if time_range not in RANGE_DELTAS:
        raise HTTPException(status_code=400, detail=f"Unsupported range '{time_range}'. Valid: {list(RANGE_DELTAS.keys())}")
    if dataset not in VALID_DATASETS:
        raise HTTPException(status_code=400, detail=f"Unsupported dataset '{dataset}'. Valid: {sorted(VALID_DATASETS)}")
    if sort not in ("asc", "desc"):
        raise HTTPException(status_code=400, detail="sort must be 'asc' or 'desc'")

    offset = (page - 1) * page_size
    if offset + page_size > MAX_ES_WINDOW:
        raise HTTPException(
            status_code=400,
            detail=f"Requested pagination offset ({offset + page_size}) exceeds Elasticsearch {MAX_ES_WINDOW}-document window. Narrow your time range or filters.",
        )

    filters: List[Dict[str, Any]] = []
    now_dt = datetime.now(timezone.utc)
    resolved_from: Optional[str] = None
    resolved_to: Optional[str] = None

    # Time filter (explicit ISO bounds take precedence over preset range)
    if from_iso or to_iso:
        ts_range: Dict[str, str] = {}
        if from_iso:
            try:
                _parse_iso(from_iso)
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Invalid from_iso timestamp: {from_iso}") from exc
            ts_range["gte"] = from_iso
            resolved_from = from_iso
        if to_iso:
            try:
                _parse_iso(to_iso)
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Invalid to_iso timestamp: {to_iso}") from exc
            ts_range["lte"] = to_iso
            resolved_to = to_iso
        filters.append({"range": {"@timestamp": ts_range}})
    else:
        delta = RANGE_DELTAS[time_range]
        if delta is not None:
            resolved_from = (now_dt - delta).isoformat()
            resolved_to = now_dt.isoformat()
            filters.append({"range": {"@timestamp": {"gte": resolved_from, "lte": resolved_to}}})

    # Stream mode / dataset filter
    if dataset == "canonical":
        filters.append(canonical_events_filter())
    elif dataset != "all":
        filters.append({"term": {"event.dataset": dataset}})

    # Structured SOC filters
    validated_ip: Optional[str] = None
    if source_ip and source_ip.strip():
        validated_ip = _validate_ip_or_cidr(source_ip)
        filters.append({"term": {"source.ip": validated_ip}})

    if status_code is not None:
        filters.append({"term": {"http.response.status_code": status_code}})

    clean_rule: Optional[str] = None
    if rule_id and rule_id.strip():
        clean_rule = rule_id.strip()
        filters.append({
            "bool": {
                "should": [
                    {"term": {"waf.rule_id": clean_rule}},
                    {"term": {"waf.all_rule_ids": clean_rule}},
                ],
                "minimum_should_match": 1,
            }
        })

    clean_action: Optional[str] = None
    if action and action.strip():
        clean_action = action.strip().upper()
        if clean_action not in VALID_ACTIONS:
            raise HTTPException(status_code=400, detail=f"Invalid action '{action}'. Valid: {sorted(VALID_ACTIONS)}")
        filters.append({"term": {"waf.action": clean_action}})

    clean_domain: Optional[str] = None
    if domain and domain.strip():
        clean_domain = domain.strip()
        filters.append({"term": {"destination.domain": clean_domain}})

    clean_attack: Optional[str] = None
    if attack_type and attack_type.strip():
        clean_attack = attack_type.strip()
        filters.append({
            "bool": {
                "should": [
                    {"term": {"attack.type": clean_attack}},
                    {"term": {"waf.attack_type": clean_attack}},
                ],
                "minimum_should_match": 1,
            }
        })

    # Safe free-text search across URL, raw message, WAF msg/rule/category, domain, tx id, and optional IP
    clean_q: Optional[str] = None
    if q and q.strip():
        clean_q = q.strip()[:200]
        wc = f"*{_escape_wildcard(clean_q)}*"
        should_clauses: List[Dict[str, Any]] = [
            {"match": {"message": {"query": clean_q, "operator": "and"}}},
            {"wildcard": {"url.path": {"value": wc, "case_insensitive": True}}},
            {"wildcard": {"waf.attack_type": {"value": wc, "case_insensitive": True}}},
            {"wildcard": {"waf.msg": {"value": wc, "case_insensitive": True}}},
            {"wildcard": {"waf.rule_id": {"value": wc, "case_insensitive": True}}},
            {"wildcard": {"destination.domain": {"value": wc, "case_insensitive": True}}},
            {"term": {"transaction.id": clean_q}},
            {"term": {"waf.all_rule_ids": clean_q}},
        ]
        if _is_valid_ip_or_cidr(clean_q):
            should_clauses.append({"term": {"source.ip": clean_q}})
        filters.append({"bool": {"should": should_clauses, "minimum_should_match": 1}})

    es_query: Dict[str, Any] = {
        "from": offset,
        "size": page_size,
        "track_total_hits": True,
        "sort": [{"@timestamp": sort}, {"_doc": sort}],
        "_source": [
            "@timestamp", "event", "source", "destination", "http",
            "url", "waf", "attack", "transaction", "log", "user_agent",
        ],
        "query": {"bool": {"filter": filters}} if filters else {"match_all": {}},
        "aggs": {
            "by_action": {"terms": {"field": "waf.action", "size": 10}},
            "by_dataset": {"terms": {"field": "event.dataset", "size": 10}},
            "top_status_codes": {"terms": {"field": "http.response.status_code", "size": 10}},
            "top_rules": {"terms": {"field": "waf.rule_id", "size": 12}},
        },
    }

    res = es_service.search(LOG_INDEX, es_query)
    total = res.get("hits", {}).get("total", {}).get("value", 0)
    hits = res.get("hits", {}).get("hits", [])
    rows = [_summarize_hit(h) for h in hits]

    # Attach exact linked alerts & incidents in one batched lookup
    page_ids = [r["event_id"] for r in rows if r.get("event_id")]
    corr_map = _batch_lookup_correlations(page_ids)
    for r in rows:
        c = corr_map.get(r["event_id"])
        if c:
            r["linked_alerts"] = c["alerts"]
            r["linked_incidents"] = c["incidents"]

    aggs = res.get("aggregations") or {}
    action_facets = {"ALLOW": 0, "BLOCK": 0, "ALERT": 0}
    for b in aggs.get("by_action", {}).get("buckets", []):
        k = str(b["key"]).upper()
        if k in action_facets:
            action_facets[k] = b["doc_count"]
    dataset_facets = {b["key"]: b["doc_count"] for b in aggs.get("by_dataset", {}).get("buckets", [])}
    status_facets = [{"code": b["key"], "count": b["doc_count"]} for b in aggs.get("top_status_codes", {}).get("buckets", [])]
    rule_facets = [
        {"rule_id": b["key"], "count": b["doc_count"]}
        for b in aggs.get("top_rules", {}).get("buckets", [])
        if b["key"] not in ("-", "")
    ]

    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
    max_nav_pages = max(1, min(total_pages, MAX_ES_WINDOW // page_size))

    return {
        "ok": True,
        "page": page,
        "page_size": page_size,
        "total": total,
        "total_pages": total_pages,
        "max_navigable_pages": max_nav_pages,
        "has_prev": page > 1,
        "has_next": page < max_nav_pages,
        "sort": sort,
        "stream_mode": dataset,
        "from_iso": resolved_from,
        "to_iso": resolved_to,
        "applied_filters": {
            "range": time_range,
            "from_iso": from_iso,
            "to_iso": to_iso,
            "source_ip": validated_ip,
            "status_code": status_code,
            "rule_id": clean_rule,
            "action": clean_action,
            "dataset": dataset,
            "domain": clean_domain,
            "attack_type": clean_attack,
            "q": clean_q,
        },
        "facets": {
            "actions": action_facets,
            "datasets": dataset_facets,
            "status_codes": status_facets,
            "top_rules": rule_facets,
        },
        "events": rows,
    }


def _build_parsed_ecs_groups(src: Dict[str, Any], index_name: str, doc_id: str) -> List[Dict[str, Any]]:
    ev = src.get("event") or {}
    net_src = src.get("source") or {}
    net_dst = src.get("destination") or {}
    http = src.get("http") or {}
    req = http.get("request") or {}
    rsp = http.get("response") or {}
    url = src.get("url") or {}
    waf = src.get("waf") or {}
    atk = src.get("attack") or {}
    tx = src.get("transaction") or {}
    log_obj = src.get("log") or {}
    log_file = log_obj.get("file") or {}
    ua = src.get("user_agent") or {}
    host = src.get("host") or {}
    observer = src.get("observer") or {}

    def _clean(pairs: List[tuple]) -> List[Dict[str, Any]]:
        out = []
        for k, v in pairs:
            if v is not None and v != "" and v != []:
                out.append({"field": k, "value": v})
        return out

    groups = [
        {
            "group": "Event & Telemetry",
            "fields": _clean([
                ("@timestamp", src.get("@timestamp")),
                ("event.ingested", ev.get("ingested")),
                ("ingestion_latency_ms", _compute_latency_ms(src.get("@timestamp"), ev.get("ingested"))),
                ("event.dataset", ev.get("dataset")),
                ("event.kind", ev.get("kind")),
                ("event.action", ev.get("action")),
                ("event.category", ev.get("category")),
                ("event.type", ev.get("type")),
                ("event.outcome", ev.get("outcome")),
                ("event.severity", ev.get("severity")),
                ("transaction.id", tx.get("id") or ev.get("id")),
            ]),
        },
        {
            "group": "WAF & OWASP CRS Detection",
            "fields": _clean([
                ("waf.action", waf.get("action")),
                ("waf.severity", waf.get("severity")),
                ("waf.rule_id", waf.get("rule_id")),
                ("waf.all_rule_ids", waf.get("all_rule_ids")),
                ("waf.attack_type", waf.get("attack_type")),
                ("attack.type", atk.get("type")),
                ("waf.msg", waf.get("msg")),
                ("waf.mode", waf.get("mode")),
            ]),
        },
        {
            "group": "Network & HTTP Transaction",
            "fields": _clean([
                ("source.ip", net_src.get("ip")),
                ("source.port", net_src.get("port")),
                ("destination.domain", net_dst.get("domain")),
                ("destination.ip", net_dst.get("ip")),
                ("destination.port", net_dst.get("port")),
                ("http.request.method", req.get("method")),
                ("url.path", url.get("path")),
                ("url.original", url.get("original")),
                ("http.response.status_code", rsp.get("status_code")),
                ("user_agent.original", ua.get("original")),
            ]),
        },
        {
            "group": "Log Provenance & Storage",
            "fields": _clean([
                ("_index", index_name),
                ("_id", doc_id),
                ("log.file.path", log_file.get("path")),
                ("log.file.inode", log_file.get("inode")),
                ("log.offset", log_obj.get("offset")),
                ("host.name", host.get("name")),
                ("observer.name", observer.get("name")),
            ]),
        },
    ]
    return [g for g in groups if g["fields"]]


def get_event_detail(event_id: str) -> Dict[str, Any]:
    res = es_service.search(LOG_INDEX, {"size": 1, "query": {"ids": {"values": [event_id]}}})
    hits = res.get("hits", {}).get("hits", [])
    if not hits:
        raise HTTPException(status_code=404, detail=f"Security event '{event_id}' not found")

    hit = hits[0]
    src = hit.get("_source") or {}
    summary = _summarize_hit(hit)
    corr = _batch_lookup_correlations([event_id]).get(event_id, {"alerts": [], "incidents": []})
    summary["linked_alerts"] = corr["alerts"]
    summary["linked_incidents"] = corr["incidents"]

    # Fetch companion multi-stream logs sharing the same ModSecurity transaction.id (if present)
    companions: List[Dict[str, Any]] = []
    tx_id = summary.get("transaction_id")
    if tx_id:
        try:
            comp_res = es_service.search(LOG_INDEX, {
                "size": 6,
                "sort": [{"@timestamp": "asc"}],
                "query": {"term": {"transaction.id": tx_id}},
                "_source": ["@timestamp", "event", "waf", "http", "url", "source", "destination", "transaction", "log"],
            })
            for ch in comp_res.get("hits", {}).get("hits", []):
                if ch.get("_id") != event_id:
                    companions.append(_summarize_hit(ch))
        except Exception:
            pass

    return {
        "ok": True,
        "event": summary,
        "raw_log": src.get("message") or "",
        "parsed_ecs": _build_parsed_ecs_groups(src, hit.get("_index", ""), event_id),
        "raw_json": {
            "_index": hit.get("_index"),
            "_id": event_id,
            "_source": src,
        },
        "linked_alerts": corr["alerts"],
        "linked_incidents": corr["incidents"],
        "companion_events": companions,
    }
'''

FILES["/opt/soc-platform/app/services/alert_service.py"] = '''import ipaddress
import math
import threading
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional
import requests
from fastapi import HTTPException
from app.models.alert import VALID_ALERT_STATUSES, VALID_ALERT_SEVERITIES
from app.services.elasticsearch_service import es_service
from app.services.event_service import _summarize_hit
from app.services.rule_manager import get_active_rules_config

ALERT_INDEX = "soc-alerts"
ALERT_ACTION_INDEX = "soc-alert-actions"
INCIDENT_INDEX = "soc-incidents"
LOG_INDEX = "filebeat-*"
MAX_ES_WINDOW = 10000

ACTIVE_ALERT_STATUSES = ["OPEN", "ACKNOWLEDGED", "INVESTIGATING"]
RANGE_DELTAS: Dict[str, Optional[timedelta]] = {
    "15m": timedelta(minutes=15),
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
    "all": None,
}

_alert_lock = threading.Lock()
_schema_ensured = False


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _escape_wildcard(val: str) -> str:
    return val.replace("\\\\", "\\\\\\\\").replace("*", "\\\\*").replace("?", "\\\\?")


def _validate_ip_or_cidr(val: str) -> str:
    try:
        net = ipaddress.ip_network(val.strip(), strict=False)
        return val.strip() if "/" in val else str(net.network_address)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid source_ip filter '{val}'") from exc


def _is_valid_ip_or_cidr(val: str) -> bool:
    try:
        ipaddress.ip_network(val.strip(), strict=False)
        return True
    except ValueError:
        return False


def ensure_alert_schemas() -> None:
    """Idempotently add additive triage fields to soc-alerts and create soc-alert-actions audit index.
    Never modifies or deletes existing documents."""
    global _schema_ensured
    if _schema_ensured:
        return
    with _alert_lock:
        if _schema_ensured:
            return
        try:
            # 1. Additive mapping update on soc-alerts (safe online op; zero reindex)
            requests.put(
                f"{es_service.base_url}/{ALERT_INDEX}/_mapping",
                auth=es_service.auth,
                verify=es_service.verify,
                json={
                    "properties": {
                        "assigned_to": {"type": "keyword"},
                        "acknowledged": {"type": "boolean"},
                        "acknowledged_by": {"type": "keyword"},
                        "acknowledged_at": {"type": "date"},
                        "notes": {"type": "text"},
                        "triage_reason": {"type": "text"},
                        "updated_at": {"type": "date"},
                    }
                },
                timeout=10,
            )
            # 2. Ensure soc-alert-actions immutable audit index exists
            chk = requests.head(
                f"{es_service.base_url}/{ALERT_ACTION_INDEX}",
                auth=es_service.auth,
                verify=es_service.verify,
                timeout=5,
            )
            if chk.status_code == 404:
                requests.put(
                    f"{es_service.base_url}/{ALERT_ACTION_INDEX}",
                    auth=es_service.auth,
                    verify=es_service.verify,
                    json={
                        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
                        "mappings": {
                            "dynamic": "false",
                            "properties": {
                                "@timestamp": {"type": "date"},
                                "action_id": {"type": "keyword"},
                                "alert_id": {"type": "keyword"},
                                "action_type": {"type": "keyword"},
                                "actor": {"type": "keyword"},
                                "previous_value": {"type": "keyword"},
                                "new_value": {"type": "keyword"},
                                "details": {"type": "text"},
                                "status": {"type": "keyword"},
                            },
                        },
                    },
                    timeout=10,
                )
            _schema_ensured = True
        except Exception:
            pass


def _normalize_alert(doc: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(doc)
    out.setdefault("status", "OPEN")
    out.setdefault("severity", "medium")
    out["acknowledged"] = bool(out.get("acknowledged", False))
    out.setdefault("acknowledged_by", None)
    out.setdefault("acknowledged_at", None)
    out.setdefault("assigned_to", None)
    out.setdefault("notes", "")
    out.setdefault("updated_at", out.get("@timestamp"))
    out.setdefault("evidence_event_ids", [])
    out.setdefault("evidence_urls", [])
    out.setdefault("waf_rule_ids", [])
    out.setdefault("attack_types", [])
    out.setdefault("incident_id", None)
    return out


def record_alert_action(
    alert_id: str,
    action_type: str,
    actor: str,
    prev_val: str = "",
    new_val: str = "",
    details: str = "",
    status: str = "SUCCESS",
) -> Dict[str, Any]:
    ensure_alert_schemas()
    doc = {
        "@timestamp": now_iso(),
        "action_id": f"ALACT-{uuid.uuid4().hex[:10].upper()}",
        "alert_id": alert_id,
        "action_type": action_type,
        "actor": actor,
        "previous_value": str(prev_val or ""),
        "new_value": str(new_val or ""),
        "details": details,
        "status": status,
    }
    es_service.index_doc(ALERT_ACTION_INDEX, doc, doc_id=doc["action_id"])
    return doc


def get_alert_raw(alert_id: str) -> Dict[str, Any]:
    doc = es_service.get_doc(ALERT_INDEX, alert_id)
    if not doc:
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found")
    return _normalize_alert(doc)


def get_alert_actions(alert_id: str) -> List[Dict[str, Any]]:
    ensure_alert_schemas()
    alert = get_alert_raw(alert_id)
    history: List[Dict[str, Any]] = [
        {
            "@timestamp": alert.get("@timestamp"),
            "action_id": f"ORIGIN-{alert_id}",
            "alert_id": alert_id,
            "action_type": "ALERT_GENERATED",
            "actor": "detection-engine",
            "previous_value": "",
            "new_value": "OPEN",
            "details": f"Generated by {alert.get('rule_id')} ({alert.get('rule_name')}) with {alert.get('event_count', 0)} evidence event(s)",
            "status": "SUCCESS",
        }
    ]
    try:
        res = es_service.search(ALERT_ACTION_INDEX, {
            "size": 100,
            "sort": [{"@timestamp": "asc"}],
            "query": {"term": {"alert_id": alert_id}},
        })
        history.extend(h["_source"] for h in res.get("hits", {}).get("hits", []))
    except Exception:
        pass
    return history


def list_alerts(
    time_range: str = "all",
    status: Optional[str] = None,
    severity: Optional[str] = None,
    rule_id: Optional[str] = None,
    source_ip: Optional[str] = None,
    assigned_to: Optional[str] = None,
    acknowledged: Optional[bool] = None,
    incident_id: Optional[str] = None,
    q: Optional[str] = None,
    sort: str = "desc",
    page: int = 1,
    page_size: int = 25,
) -> Dict[str, Any]:
    ensure_alert_schemas()
    if time_range not in RANGE_DELTAS:
        raise HTTPException(status_code=400, detail=f"Unsupported range '{time_range}'")
    if sort not in ("asc", "desc"):
        raise HTTPException(status_code=400, detail="sort must be 'asc' or 'desc'")

    offset = (page - 1) * page_size
    if offset + page_size > MAX_ES_WINDOW:
        raise HTTPException(status_code=400, detail="Requested page exceeds 10,000 result window")

    base_filters: List[Dict[str, Any]] = []
    now_dt = datetime.now(timezone.utc)
    delta = RANGE_DELTAS[time_range]
    if delta is not None:
        base_filters.append({"range": {"@timestamp": {"gte": (now_dt - delta).isoformat(), "lte": now_dt.isoformat()}}})

    if severity and severity.strip():
        sevs = [s.strip().lower() for s in severity.split(",") if s.strip()]
        invalid = [s for s in sevs if s not in VALID_ALERT_SEVERITIES]
        if invalid:
            raise HTTPException(status_code=400, detail=f"Invalid severity filter: {invalid}")
        base_filters.append({"terms": {"severity": sevs}})

    if rule_id and rule_id.strip():
        base_filters.append({"term": {"rule_id": rule_id.strip().upper()}})

    validated_ip: Optional[str] = None
    if source_ip and source_ip.strip():
        validated_ip = _validate_ip_or_cidr(source_ip)
        base_filters.append({"term": {"source_ip": validated_ip}})

    if assigned_to and assigned_to.strip():
        at = assigned_to.strip()
        if at.lower() == "unassigned":
            base_filters.append({"bool": {"must_not": [{"exists": {"field": "assigned_to"}}]}})
        else:
            base_filters.append({"term": {"assigned_to": at}})

    if acknowledged is not None:
        if acknowledged:
            base_filters.append({"term": {"acknowledged": True}})
        else:
            base_filters.append({"bool": {"must_not": [{"term": {"acknowledged": True}}]}})

    if incident_id and incident_id.strip():
        base_filters.append({"term": {"incident_id": incident_id.strip()}})

    clean_q: Optional[str] = None
    if q and q.strip():
        clean_q = q.strip()[:200]
        wc = f"*{_escape_wildcard(clean_q)}*"
        should_c: List[Dict[str, Any]] = [
            {"wildcard": {"alert_id": {"value": wc, "case_insensitive": True}}},
            {"wildcard": {"rule_id": {"value": wc, "case_insensitive": True}}},
            {"wildcard": {"rule_name.keyword": {"value": wc, "case_insensitive": True}}},
            {"wildcard": {"target": {"value": wc, "case_insensitive": True}}},
            {"wildcard": {"incident_id": {"value": wc, "case_insensitive": True}}},
            {"wildcard": {"waf_rule_ids": {"value": wc, "case_insensitive": True}}},
            {"wildcard": {"attack_types": {"value": wc, "case_insensitive": True}}},
            {"match": {"description": {"query": clean_q, "operator": "and"}}},
        ]
        if _is_valid_ip_or_cidr(clean_q):
            should_c.append({"term": {"source_ip": clean_q}})
        base_filters.append({"bool": {"should": should_c, "minimum_should_match": 1}})

    # Queue status filter (applied to hits; status counts computed over base_filters for accurate tab badges!)
    hit_filters = list(base_filters)
    clean_status: Optional[str] = None
    if status and status.strip():
        clean_status = status.strip().upper()
        if clean_status == "ACTIVE":
            hit_filters.append({"terms": {"status": ACTIVE_ALERT_STATUSES}})
        elif clean_status in VALID_ALERT_STATUSES:
            hit_filters.append({"term": {"status": clean_status}})
        elif clean_status != "ALL":
            raise HTTPException(status_code=400, detail=f"Invalid alert status '{status}'")

    # 1. Paginated filtered alert hits
    res = es_service.search(ALERT_INDEX, {
        "from": offset,
        "size": page_size,
        "track_total_hits": True,
        "sort": [{"@timestamp": sort}, {"alert_id": "desc"}],
        "query": {"bool": {"filter": hit_filters}} if hit_filters else {"match_all": {}},
        "aggs": {
            "by_severity": {"terms": {"field": "severity", "size": 10}},
            "by_rule": {"terms": {"field": "rule_id", "size": 15}},
            "ack_true": {"filter": {"term": {"acknowledged": True}}},
        },
    })
    total = res.get("hits", {}).get("total", {}).get("value", 0)
    alerts = [_normalize_alert(h["_source"]) for h in res.get("hits", {}).get("hits", [])]

    # 2. Tab counts across base_filters (unfiltered by status tab)
    tab_res = es_service.search(ALERT_INDEX, {
        "size": 0,
        "track_total_hits": True,
        "query": {"bool": {"filter": base_filters}} if base_filters else {"match_all": {}},
        "aggs": {"by_status": {"terms": {"field": "status", "size": 10}}},
    })
    status_counts = {s: 0 for s in VALID_ALERT_STATUSES}
    for b in tab_res.get("aggregations", {}).get("by_status", {}).get("buckets", []):
        sk = str(b["key"]).upper()
        if sk in status_counts:
            status_counts[sk] = b["doc_count"]
    status_counts["ACTIVE"] = status_counts["OPEN"] + status_counts["ACKNOWLEDGED"] + status_counts["INVESTIGATING"]
    status_counts["ALL"] = tab_res.get("hits", {}).get("total", {}).get("value", 0)

    aggs = res.get("aggregations") or {}
    sev_counts = {b["key"]: b["doc_count"] for b in aggs.get("by_severity", {}).get("buckets", [])}
    rule_counts = {b["key"]: b["doc_count"] for b in aggs.get("by_rule", {}).get("buckets", [])}
    ack_true = aggs.get("ack_true", {}).get("doc_count", 0)

    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
    max_nav_pages = max(1, min(total_pages, MAX_ES_WINDOW // page_size))

    return {
        "ok": True,
        "page": page,
        "page_size": page_size,
        "total": total,
        "total_pages": total_pages,
        "max_navigable_pages": max_nav_pages,
        "has_prev": page > 1,
        "has_next": page < max_nav_pages,
        "sort": sort,
        "facets": {
            "status_counts": status_counts,
            "by_severity": sev_counts,
            "by_rule": rule_counts,
            "acknowledged_count": ack_true,
            "unacknowledged_count": max(0, total - ack_true),
        },
        "alerts": alerts,
    }


def get_alert_detail(alert_id: str) -> Dict[str, Any]:
    ensure_alert_schemas()
    alert = get_alert_raw(alert_id)

    # 1. Resolve raw evidence events from filebeat-* via evidence_event_ids
    ev_ids = (alert.get("evidence_event_ids") or [])[:50]
    evidence_events: List[Dict[str, Any]] = []
    if ev_ids:
        try:
            ev_res = es_service.search(LOG_INDEX, {
                "size": len(ev_ids),
                "sort": [{"@timestamp": "desc"}],
                "query": {"ids": {"values": ev_ids}},
                "_source": ["@timestamp", "event", "source", "destination", "http", "url", "waf", "attack", "transaction", "log", "user_agent"],
            })
            evidence_events = [_summarize_hit(h) for h in ev_res.get("hits", {}).get("hits", [])]
        except Exception:
            pass

    # 2. Read-only linked incident summary (never mutated by alert triage)
    linked_incident: Optional[Dict[str, Any]] = None
    inc_id = alert.get("incident_id")
    if inc_id:
        inc_doc = es_service.get_doc(INCIDENT_INDEX, inc_id)
        if inc_doc:
            linked_incident = {
                "incident_id": inc_doc.get("incident_id"),
                "title": inc_doc.get("title"),
                "severity": inc_doc.get("severity"),
                "status": inc_doc.get("status"),
                "source_ip": inc_doc.get("source_ip"),
                "target": inc_doc.get("target"),
                "response_status": inc_doc.get("response_status"),
                "event_count": inc_doc.get("event_count"),
                "alert_count": inc_doc.get("alert_count"),
                "updated_at": inc_doc.get("updated_at"),
            }

    # 3. Rule context & MITRE mapping from active rules.json
    rule_meta: Optional[Dict[str, Any]] = None
    try:
        rcfg = get_active_rules_config()
        rule_meta = next((r for r in rcfg.get("rules", []) if r.get("id") == alert.get("rule_id")), None)
    except Exception:
        pass

    # 4. Change history
    actions = get_alert_actions(alert_id)

    return {
        "ok": True,
        "alert": alert,
        "evidence_events": evidence_events,
        "linked_incident": linked_incident,
        "detection_rule": rule_meta,
        "change_history": actions,
    }


def update_alert(alert_id: str, updates: Dict[str, Any], actor: str) -> Dict[str, Any]:
    """Mutates ONLY soc-alerts and logs to soc-alert-actions.
    Strictly isolated from soc-incidents — NEVER alters Incident state."""
    ensure_alert_schemas()
    with _alert_lock:
        alert = get_alert_raw(alert_id)
        patch: Dict[str, Any] = {}
        now = now_iso()
        reason = (updates.get("reason") or "").strip()

        if updates.get("status") is not None:
            new_st = updates["status"].upper()
            if new_st not in VALID_ALERT_STATUSES:
                raise HTTPException(status_code=400, detail=f"Invalid alert status '{new_st}'")
            if new_st != alert["status"]:
                patch["status"] = new_st
                record_alert_action(
                    alert_id, "ALERT_STATUS_CHANGED", actor,
                    alert["status"], new_st,
                    reason or f"Alert status changed to {new_st} (Incident state untouched)",
                )
            if new_st == "ACKNOWLEDGED" and not alert.get("acknowledged"):
                patch["acknowledged"] = True
                patch["acknowledged_by"] = actor
                patch["acknowledged_at"] = now
                record_alert_action(
                    alert_id, "ALERT_ACKNOWLEDGED", actor,
                    "false", "true",
                    reason or f"Acknowledged by {actor}",
                )

        if updates.get("acknowledged") is not None:
            new_ack = bool(updates["acknowledged"])
            if new_ack != bool(alert.get("acknowledged", False)):
                patch["acknowledged"] = new_ack
                if new_ack:
                    patch["acknowledged_by"] = actor
                    patch["acknowledged_at"] = now
                    if alert["status"] == "OPEN" and "status" not in patch:
                        patch["status"] = "ACKNOWLEDGED"
                        record_alert_action(
                            alert_id, "ALERT_STATUS_CHANGED", actor,
                            "OPEN", "ACKNOWLEDGED",
                            reason or "Auto-moved to ACKNOWLEDGED on acknowledgement",
                        )
                else:
                    patch["acknowledged_by"] = None
                    patch["acknowledged_at"] = None
                record_alert_action(
                    alert_id, "ALERT_ACKNOWLEDGED", actor,
                    str(bool(alert.get("acknowledged", False))).lower(),
                    str(new_ack).lower(),
                    reason or f"Acknowledgement set to {new_ack} by {actor}",
                )

        if updates.get("severity") is not None:
            new_sev = updates["severity"].lower()
            if new_sev not in VALID_ALERT_SEVERITIES:
                raise HTTPException(status_code=400, detail=f"Invalid alert severity '{new_sev}'")
            if new_sev != alert["severity"]:
                patch["severity"] = new_sev
                record_alert_action(
                    alert_id, "ALERT_SEVERITY_CHANGED", actor,
                    alert["severity"], new_sev,
                    reason or f"Alert severity updated by {actor} (Incident severity untouched)",
                )

        if "assigned_to" in updates and updates["assigned_to"] is not None:
            new_assignee = updates["assigned_to"].strip() or None
            if new_assignee != alert.get("assigned_to"):
                patch["assigned_to"] = new_assignee
                record_alert_action(
                    alert_id, "ALERT_ASSIGNED", actor,
                    alert.get("assigned_to") or "unassigned",
                    new_assignee or "unassigned",
                    reason or f"Assignee updated by {actor}",
                )

        if updates.get("notes") is not None:
            new_notes = updates["notes"].strip()
            if new_notes != (alert.get("notes") or ""):
                patch["notes"] = new_notes
                record_alert_action(
                    alert_id, "ALERT_NOTE_UPDATED", actor,
                    "", "",
                    new_notes,
                )

        if reason:
            patch["triage_reason"] = reason

        if patch:
            patch["updated_at"] = now
            es_service.update_doc(ALERT_INDEX, alert_id, patch)
            alert.update(patch)
        return alert


def acknowledge_alert(alert_id: str, actor: str, note: Optional[str] = None) -> Dict[str, Any]:
    return update_alert(
        alert_id,
        {"acknowledged": True, "reason": note or f"Acknowledged by {actor}"},
        actor=actor,
    )


def link_alert_to_incident(alert_id: str, incident_id: str, actor: str, note: Optional[str] = None) -> Dict[str, Any]:
    """Explicitly links an Alert to an existing Incident without changing Incident status."""
    ensure_alert_schemas()
    with _alert_lock:
        alert = get_alert_raw(alert_id)
        inc_doc = es_service.get_doc(INCIDENT_INDEX, incident_id)
        if not inc_doc:
            raise HTTPException(status_code=404, detail=f"Target Incident '{incident_id}' not found")
        prev_inc = alert.get("incident_id") or "unlinked"
        if prev_inc != incident_id:
            now = now_iso()
            es_service.update_doc(ALERT_INDEX, alert_id, {"incident_id": incident_id, "updated_at": now})
            record_alert_action(
                alert_id,
                "ALERT_INCIDENT_LINKED",
                actor,
                prev_inc,
                incident_id,
                note or f"Linked alert {alert_id} to {incident_id} (Incident state untouched)",
            )
            alert["incident_id"] = incident_id
            alert["updated_at"] = now
        return alert
'''

sftp = siem.open_sftp()
for path, content in FILES.items():
    with sftp.file(path, "w") as f:
        f.write(content)
sftp.close()
print("PART 2 SERVICES WRITTEN OK")
siem.close()
