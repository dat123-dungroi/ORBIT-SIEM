import asyncio
import ipaddress
import requests
from typing import Any, Dict, Optional
from app.config import get_settings
from app.tool_router import get_tool_router


def _soc_get(path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    s = get_settings()
    r = requests.get(
        f"{s.soc_backend_url.rstrip('/')}{path}",
        headers={"X-SOC-API-Key": s.soc_readonly_key},
        params=params,
        timeout=8,
    )
    r.raise_for_status()
    return r.json()


def _es_search(index: str, query: Dict[str, Any]) -> Dict[str, Any]:
    s = get_settings()
    r = requests.post(
        f"{s.es_url.rstrip('/')}/{index}/_search",
        auth=(s.es_user, s.es_pass),
        verify=s.es_ca_cert if s.es_ca_cert else True,
        json=query,
        timeout=8,
    )
    r.raise_for_status()
    return r.json()


async def get_soc_overview() -> Dict[str, Any]:
    def _run():
        health = requests.get(f"{get_settings().soc_backend_url}/api/health", timeout=5).json()
        incs = _soc_get("/api/incidents", {"limit": 50}).get("incidents", [])
        alrs = _soc_get("/api/detections/alerts", {"limit": 20}).get("alerts", [])
        blks = _soc_get("/api/responses/blocked-ips")
        ev_cnt = _es_search("filebeat-*", {"size": 0, "track_total_hits": True}).get("hits", {}).get("total", {}).get("value", 0)
        open_incs = [i for i in incs if i.get("status") in ("NEW", "INVESTIGATING", "CONTAINED")]
        crit_incs = [i for i in incs if i.get("severity") == "critical"]
        return {
            "soc_health": health,
            "total_waf_events": ev_cnt,
            "total_recent_alerts": len(alrs),
            "total_incidents": len(incs),
            "open_incidents": len(open_incs),
            "critical_incidents": len(crit_incs),
            "currently_blocked_ips": blks.get("blocked_ips", []),
        }
    return await asyncio.to_thread(_run)


async def list_incidents(status: Optional[str] = None, severity: Optional[str] = None, limit: int = 20) -> Dict[str, Any]:
    params: Dict[str, Any] = {"limit": min(max(int(limit), 1), 50)}
    if status:
        params["status"] = status
    if severity:
        params["severity"] = severity
    return await asyncio.to_thread(_soc_get, "/api/incidents", params)


async def get_incident_details(incident_id: str) -> Dict[str, Any]:
    def _run():
        inc = _soc_get(f"/api/incidents/{incident_id}")
        acts = _soc_get(f"/api/incidents/{incident_id}/actions")
        return {"incident": inc.get("incident"), "actions": acts.get("actions", [])}
    return await asyncio.to_thread(_run)


async def investigate_ip(ip: str, limit: int = 40) -> Dict[str, Any]:
    try:
        valid_ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return {"ok": False, "error": "Invalid IP address format"}
    return await asyncio.to_thread(_soc_get, f"/api/investigations/ip/{valid_ip}", {"limit": min(max(int(limit), 1), 100)})


async def investigate_website(domain: str = "192.168.26.152", limit: int = 50) -> Dict[str, Any]:
    return await asyncio.to_thread(_soc_get, "/api/investigations/website", {"domain": domain, "limit": min(max(int(limit), 1), 100)})


async def search_waf_events(
    source_ip: Optional[str] = None,
    attack_type: Optional[str] = None,
    waf_action: Optional[str] = None,
    rule_id: Optional[str] = None,
    limit: int = 20,
) -> Dict[str, Any]:
    def _run():
        filters = []
        if source_ip:
            filters.append({"term": {"source.ip": source_ip.strip()}})
        if attack_type:
            filters.append({"term": {"attack.type": attack_type.strip()}})
        if waf_action:
            filters.append({"term": {"waf.action": waf_action.strip().upper()}})
        if rule_id:
            filters.append({"term": {"waf.rule_id": str(rule_id).strip()}})
        q = {
            "size": min(max(int(limit), 1), 50),
            "sort": [{"@timestamp": "desc"}],
            "query": {"bool": {"filter": filters}} if filters else {"match_all": {}},
        }
        res = _es_search("filebeat-*", q)
        items = []
        for h in res.get("hits", {}).get("hits", []):
            s = h["_source"]
            items.append({
                "timestamp": s.get("@timestamp"),
                "dataset": s.get("event", {}).get("dataset"),
                "source_ip": s.get("source", {}).get("ip"),
                "target": s.get("destination", {}).get("domain"),
                "method": s.get("http", {}).get("request", {}).get("method"),
                "url": s.get("url", {}).get("path"),
                "status_code": s.get("http", {}).get("response", {}).get("status_code"),
                "waf_action": s.get("waf", {}).get("action"),
                "attack_type": s.get("attack", {}).get("type"),
                "rule_id": s.get("waf", {}).get("rule_id"),
                "all_rule_ids": s.get("waf", {}).get("all_rule_ids"),
                "waf_msg": s.get("waf", {}).get("msg"),
                "transaction_id": s.get("transaction", {}).get("id"),
            })
        return {"ok": True, "count": len(items), "events": items}
    return await asyncio.to_thread(_run)


async def get_recent_alerts(limit: int = 20) -> Dict[str, Any]:
    return await asyncio.to_thread(_soc_get, "/api/detections/alerts", {"limit": min(max(int(limit), 1), 50)})


async def get_blocked_ips() -> Dict[str, Any]:
    return await asyncio.to_thread(_soc_get, "/api/responses/blocked-ips")


async def get_response_history(limit: int = 20) -> Dict[str, Any]:
    return await asyncio.to_thread(_soc_get, "/api/responses", {"limit": min(max(int(limit), 1), 50)})


def register_all_tools() -> None:
    router = get_tool_router()
    router.register(
        "get_soc_overview",
        "Lay tong quan tinh hinh he thong WAF SOC: tong so su kien, alerts, incidents dang mo/critical, danh sach IP dang bi chan.",
        {"type": "OBJECT", "properties": {}},
        get_soc_overview,
    )
    router.register(
        "list_incidents",
        "Liet ke danh sach su co (Incidents) cua SOC, co the loc theo status (NEW, INVESTIGATING, CONTAINED, RESOLVED, CLOSED) va severity (low, medium, high, critical).",
        {
            "type": "OBJECT",
            "properties": {
                "status": {"type": "STRING", "description": "Trang thai su co"},
                "severity": {"type": "STRING", "description": "Muc do nghiem trong"},
                "limit": {"type": "INTEGER", "description": "So luong toi da (mac dinh 20)"},
            },
        },
        list_incidents,
    )
    router.register(
        "get_incident_details",
        "Xem chi tiet mot Incident theo ma incident_id (vi du INC-2026-000002) kem toan bo lich su hanh dong Audit Trail.",
        {
            "type": "OBJECT",
            "properties": {"incident_id": {"type": "STRING", "description": "Ma Incident"}},
            "required": ["incident_id"],
        },
        get_incident_details,
    )
    router.register(
        "investigate_ip",
        "Dieu tra toan dien mot dia chi IP nguon: first/last seen, tong event/alert, loai tan cong, URL, ModSecurity rules, timeline va trang thai chan hien tai tren WAF.",
        {
            "type": "OBJECT",
            "properties": {
                "ip": {"type": "STRING", "description": "Dia chi IP can dieu tra"},
                "limit": {"type": "INTEGER", "description": "So su kien timeline toi da"},
            },
            "required": ["ip"],
        },
        investigate_ip,
    )
    router.register(
        "investigate_website",
        "Dieu tra luu luong va tan cong nham vao mot website muc tieu.",
        {
            "type": "OBJECT",
            "properties": {
                "domain": {"type": "STRING", "description": "Ten mien hoac IP website muc tieu"},
                "limit": {"type": "INTEGER", "description": "So luong toi da"},
            },
        },
        investigate_website,
    )
    router.register(
        "search_waf_events",
        "Tim kiem chi tiet log WAF ModSecurity/Nginx da chuan hoa theo source_ip, attack_type (sql_injection, xss, lfi, rce, protocol_violation...), waf_action (BLOCK, ALERT, ALLOW), hoac rule_id.",
        {
            "type": "OBJECT",
            "properties": {
                "source_ip": {"type": "STRING"},
                "attack_type": {"type": "STRING"},
                "waf_action": {"type": "STRING"},
                "rule_id": {"type": "STRING"},
                "limit": {"type": "INTEGER"},
            },
        },
        search_waf_events,
    )
    router.register(
        "get_recent_alerts",
        "Lay danh sach cac canh bao (Alerts) gan nhat tu Detection Engine (DET-001 den DET-006).",
        {"type": "OBJECT", "properties": {"limit": {"type": "INTEGER"}}},
        get_recent_alerts,
    )
    router.register(
        "get_blocked_ips",
        "Kiem tra danh sach cac dia chi IP dang bi chan thuc te tren WAF blocklist.",
        {"type": "OBJECT", "properties": {}},
        get_blocked_ips,
    )
    router.register(
        "get_response_history",
        "Xem lich su cac hanh dong phan ung (block, unblock, TTL expire) va trang thai xac minh.",
        {"type": "OBJECT", "properties": {"limit": {"type": "INTEGER"}}},
        get_response_history,
    )
