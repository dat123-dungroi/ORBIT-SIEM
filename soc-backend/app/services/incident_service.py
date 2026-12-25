import threading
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
