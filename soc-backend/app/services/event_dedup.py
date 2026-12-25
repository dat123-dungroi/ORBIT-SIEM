from typing import Dict, Any, List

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
