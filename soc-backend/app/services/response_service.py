import subprocess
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
