import hashlib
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
