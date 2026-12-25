from datetime import datetime, timezone, timedelta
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
