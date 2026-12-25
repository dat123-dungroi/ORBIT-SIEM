import ipaddress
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
    return val.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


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
