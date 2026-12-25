from datetime import datetime, timezone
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
