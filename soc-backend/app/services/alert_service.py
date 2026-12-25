import ipaddress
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
    return val.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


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
