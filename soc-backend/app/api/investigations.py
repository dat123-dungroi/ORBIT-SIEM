from fastapi import APIRouter, Depends, Query, HTTPException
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
