import os
import paramiko
import json
import time
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'deploy'))
from lab_env import load_env, require_env

load_env()
SIEM_HOST = os.getenv('SIEM_HOST', '192.168.26.155')
SIEM_USER = os.getenv('SIEM_SSH_USER', 'ubuntu')
SIEM_PASS = require_env('SIEM_SSH_PASS')
KALI_HOST = os.getenv('KALI_HOST', '192.168.26.135')
KALI_USER = os.getenv('KALI_SSH_USER', 'kali')
KALI_PASS = require_env('KALI_SSH_PASS')

siem = paramiko.SSHClient()
siem.set_missing_host_key_policy(paramiko.AutoAddPolicy())
siem.connect(SIEM_HOST, username=SIEM_USER, password=SIEM_PASS)

# 1. Create pytest suite on SIEM (/opt/soc-platform/tests/)
TEST_SECURITY_PY = '''from fastapi.testclient import TestClient
from app.main import app
from app.config import settings

client = TestClient(app)

def test_health_public():
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["elasticsearch_connected"] is True
    assert "overall_status" in body
    # Public health MUST NOT expose internal topology (indices, shards, components)
    assert "components" not in body
    assert "reasons" not in body

def test_health_details_requires_operator():
    assert client.get("/api/health/details").status_code == 401
    assert client.get("/api/health/details", headers={"X-SOC-API-Key": settings.SOC_READONLY_KEY}).status_code == 403
    r_ok = client.get("/api/health/details", headers={"X-SOC-API-Key": settings.SOC_API_KEY})
    assert r_ok.status_code == 200
    assert "components" in r_ok.json()
    assert "modsecurity_ingestion" in r_ok.json()["components"]

def test_event_fingerprint_no_same_second_collision():
    from app.services.event_dedup import event_fingerprint, deduplicate_events
    ev1 = {"_es_id": "a1", "@timestamp": "2026-12-25T12:00:00.000Z", "event": {"dataset": "waf.nginx_access"}, "source": {"ip": "192.168.26.135"}, "url": {"path": "/"}, "log": {"file": {"inode": "131134"}, "offset": 100}}
    ev2 = {"_es_id": "a2", "@timestamp": "2026-12-25T12:00:00.000Z", "event": {"dataset": "waf.nginx_access"}, "source": {"ip": "192.168.26.135"}, "url": {"path": "/"}, "log": {"file": {"inode": "131134"}, "offset": 240}}
    ev2_dup = dict(ev2, _es_id="a2_dup")
    assert event_fingerprint(ev1) != event_fingerprint(ev2)
    assert len(deduplicate_events([ev1, ev2, ev2_dup])) == 2

def test_unauthenticated_rejected():
    r = client.get("/api/incidents")
    assert r.status_code == 401
    r2 = client.post("/api/responses/block", json={})
    assert r2.status_code == 401

def test_readonly_cannot_mutate():
    hdrs = {"X-SOC-API-Key": settings.SOC_READONLY_KEY}
    r = client.get("/api/incidents", headers=hdrs)
    assert r.status_code == 200
    r2 = client.post("/api/responses/block", headers=hdrs, json={
        "incident_id": "INC-2026-000001", "source_ip": "192.168.26.135",
        "waf_target": "192.168.26.152", "reason": "test", "severity": "critical",
        "ttl_minutes": 10, "idempotency_key": "test-ro-1"
    })
    assert r2.status_code == 403

def test_command_injection_and_invalid_ip_rejected():
    hdrs = {"X-SOC-API-Key": settings.SOC_API_KEY}
    r = client.get("/api/investigations/ip/1.2.3.4;id", headers=hdrs)
    assert r.status_code == 400
    r2 = client.post("/api/responses/block", headers=hdrs, json={
        "incident_id": "INC-NONEXISTENT", "source_ip": "192.168.26.135;cat /etc/passwd",
        "waf_target": "192.168.26.152", "reason": "inj", "severity": "critical",
        "ttl_minutes": 10, "idempotency_key": "test-inj-1"
    })
    assert r2.status_code in (400, 404)

def test_event_explorer_rbac_pagination_and_validation():
    # Unauthenticated rejected
    assert client.get("/api/events").status_code == 401
    # Viewer & Operator both allowed to read paginated events
    ro_hdrs = {"X-SOC-API-Key": settings.SOC_READONLY_KEY}
    r_ro = client.get("/api/events?range=30d&page=1&page_size=10", headers=ro_hdrs)
    assert r_ro.status_code == 200
    body = r_ro.json()
    assert body["ok"] is True
    assert len(body["events"]) <= 10
    assert body["page"] == 1 and body["page_size"] == 10
    # Invalid source_ip rejected with 400
    assert client.get("/api/events?source_ip=not-an-ip;id", headers=ro_hdrs).status_code == 400
    # Oversized page_size rejected with 422
    assert client.get("/api/events?page_size=500", headers=ro_hdrs).status_code == 422
    # Non-existent event detail returns 404
    assert client.get("/api/events/nonexistent_event_id_xyz", headers=ro_hdrs).status_code == 404
    # Existing event detail returns raw_log, parsed_ecs, and raw_json
    if body["events"]:
        eid = body["events"][0]["event_id"]
        rd = client.get(f"/api/events/{eid}", headers=ro_hdrs)
        assert rd.status_code == 200
        det = rd.json()
        assert det["ok"] is True
        assert "raw_log" in det and "parsed_ecs" in det and "raw_json" in det

def test_alert_management_rbac_and_incident_isolation():
    # Unauthenticated rejected
    assert client.get("/api/alerts").status_code == 401
    ro_hdrs = {"X-SOC-API-Key": settings.SOC_READONLY_KEY}
    op_hdrs = {"X-SOC-API-Key": settings.SOC_API_KEY}

    # Viewer can read paginated alerts
    r_list = client.get("/api/alerts?range=all&page=1&page_size=10", headers=ro_hdrs)
    assert r_list.status_code == 200
    data = r_list.json()
    assert data["ok"] is True and len(data["alerts"]) <= 10
    assert data["total"] > 0

    # Pick an alert linked to an Incident to prove strict Incident isolation
    target = next((a for a in data["alerts"] if a.get("incident_id")), data["alerts"][0])
    aid = target["alert_id"]
    inc_id = target.get("incident_id")

    # Viewer CANNOT mutate alert (403 enforced)
    assert client.post(f"/api/alerts/{aid}/acknowledge", headers=ro_hdrs, json={}).status_code == 403
    assert client.patch(f"/api/alerts/{aid}", headers=ro_hdrs, json={"status": "INVESTIGATING"}).status_code == 403
    assert client.post(f"/api/alerts/{aid}/link-incident", headers=ro_hdrs, json={"incident_id": inc_id or "INC-NONE"}).status_code == 403

    # Detail returns resolved evidence_events and change_history
    r_det = client.get(f"/api/alerts/{aid}", headers=ro_hdrs)
    assert r_det.status_code == 200
    det = r_det.json()
    assert det["ok"] is True and "evidence_events" in det and "change_history" in det

    # Snapshot linked Incident BEFORE alert mutation
    inc_before = None
    if inc_id:
        inc_before = client.get(f"/api/incidents/{inc_id}", headers=ro_hdrs).json()["incident"]

    orig_status = target.get("status", "OPEN")
    orig_assignee = target.get("assigned_to") or ""
    orig_ack = bool(target.get("acknowledged", False))

    # Operator updates Alert status + assignee + ack -> MUST NOT change Incident!
    r_upd = client.patch(
        f"/api/alerts/{aid}",
        headers=op_hdrs,
        json={"status": "INVESTIGATING", "assigned_to": "pytest-analyst", "acknowledged": True, "reason": "Pytest isolation verify"},
    )
    assert r_upd.status_code == 200
    assert r_upd.json()["alert"]["status"] == "INVESTIGATING"
    assert r_upd.json()["alert"]["assigned_to"] == "pytest-analyst"

    if inc_before:
        inc_after = client.get(f"/api/incidents/{inc_id}", headers=ro_hdrs).json()["incident"]
        assert inc_after["status"] == inc_before["status"]
        assert inc_after["severity"] == inc_before["severity"]
        assert inc_after["response_status"] == inc_before["response_status"]
        assert inc_after["updated_at"] == inc_before["updated_at"]

    # Audit history recorded
    r_hist = client.get(f"/api/alerts/{aid}/actions", headers=ro_hdrs)
    assert r_hist.status_code == 200 and r_hist.json()["count"] >= 2

    # Restore original alert state cleanly
    client.patch(
        f"/api/alerts/{aid}",
        headers=op_hdrs,
        json={"status": orig_status, "assigned_to": orig_assignee, "acknowledged": orig_ack, "reason": "Pytest cleanup restore"},
    )

def test_incident_detail_notes_and_state_machine():
    ro_hdrs = {"X-SOC-API-Key": settings.SOC_READONLY_KEY}
    op_hdrs = {"X-SOC-API-Key": settings.SOC_API_KEY}

    incs = client.get("/api/incidents?limit=20", headers=ro_hdrs).json()["incidents"]
    assert len(incs) > 0
    # Prefer a NEW incident to verify state machine rejects NEW -> CLOSED
    target = next((i for i in incs if i.get("status") == "NEW"), incs[0])
    iid = target["incident_id"]

    # Viewer can read full forensic detail
    r_det = client.get(f"/api/incidents/{iid}/detail", headers=ro_hdrs)
    assert r_det.status_code == 200
    det = r_det.json()
    assert det["ok"] is True
    for k in ("incident", "allowed_transitions", "related_alerts", "attacker", "affected_assets", "attack_timeline", "response_history", "investigation_notes", "actions"):
        assert k in det

    # Viewer CANNOT add investigation notes or update resolution (403)
    assert client.post(f"/api/incidents/{iid}/notes", headers=ro_hdrs, json={"content": "ro attempt"}).status_code == 403
    assert client.patch(f"/api/incidents/{iid}", headers=ro_hdrs, json={"resolution": "ro attempt"}).status_code == 403

    # State machine enforcement preserved (NEW -> CLOSED must return 400)
    if target.get("status") == "NEW":
        assert client.patch(f"/api/incidents/{iid}", headers=op_hdrs, json={"status": "CLOSED"}).status_code == 400

def test_detection_engineering_rbac_dry_run_and_rollback():
    from app.services.elasticsearch_service import es_service
    from app.services.response_service import list_blocked_ips

    # 1. Unauthenticated rejected
    assert client.get("/api/detections/rules").status_code == 401
    assert client.get("/api/auth/whoami").status_code == 401

    ro_hdrs = {"X-SOC-API-Key": settings.SOC_READONLY_KEY}
    op_hdrs = {"X-SOC-API-Key": settings.SOC_API_KEY}

    # 2. Viewer RBAC: read allowed (200), mutate / dry-run / rollback strictly rejected (403)
    w_ro = client.get("/api/auth/whoami", headers=ro_hdrs)
    assert w_ro.status_code == 200 and w_ro.json()["role"] == "readonly"
    w_op = client.get("/api/auth/whoami", headers=op_hdrs)
    assert w_op.status_code == 200 and w_op.json()["role"] == "admin"

    r_rules = client.get("/api/detections/rules", headers=ro_hdrs)
    assert r_rules.status_code == 200
    body = r_rules.json()
    assert body["ok"] is True and body["user_role"] == "readonly"
    assert len(body["config"]["rules"]) == 6
    assert "DET-001" in body["telemetry"]
    assert all(r.get("logic_explanation") and r.get("false_positive_notes") for r in body["config"]["rules"])

    assert client.get("/api/detections/rules/history", headers=ro_hdrs).status_code == 200
    assert client.get("/api/detections/rules/audit", headers=ro_hdrs).status_code == 200
    assert client.put("/api/detections/rules/DET-002", headers=ro_hdrs, json={"threshold": 4}).status_code == 403
    assert client.post("/api/detections/rules/DET-002/test", headers=ro_hdrs, json={"lookback_minutes": 60}).status_code == 403
    assert client.post("/api/detections/rules/rollback/1", headers=ro_hdrs).status_code == 403

    # 3. Dry-Run on real ES data MUST produce ZERO side effects across all indices and WAF blocklist
    def _snap_counts():
        def _cnt(idx):
            return es_service.search(idx, {"size": 0, "track_total_hits": True}).get("hits", {}).get("total", {}).get("value", 0)
        return {
            "alerts": _cnt("soc-alerts"),
            "incidents": _cnt("soc-incidents"),
            "responses": _cnt("soc-response-events"),
            "waf_blocks": list_blocked_ips().get("count", 0),
        }

    before = _snap_counts()
    r_dry = client.post(
        "/api/detections/rules/DET-002/test",
        headers=op_hdrs,
        json={"lookback_minutes": 43200, "override": {"threshold": 2, "window_minutes": 10}},
    )
    assert r_dry.status_code == 200
    dry = r_dry.json()
    assert dry["ok"] is True and dry["dry_run"] is True and dry["side_effects"] == "none"
    assert dry["events_scanned"] >= 0
    after = _snap_counts()
    assert after == before, f"Dry-Run caused side effects! before={before} after={after}"

    # 4. Operator rule edit -> version increments + snapshot archived + audit recorded -> Rollback restores exact prior value
    orig_cfg = client.get("/api/detections/rules", headers=op_hdrs).json()["config"]
    orig_ver = orig_cfg["version"]
    orig_det2 = next(r for r in orig_cfg["rules"] if r["id"] == "DET-002")
    orig_thr = orig_det2["threshold"]
    new_thr = 7 if orig_thr != 7 else 6

    r_upd = client.put(
        "/api/detections/rules/DET-002",
        headers=op_hdrs,
        json={"threshold": new_thr, "change_note": "Pytest M3.4 threshold tuning test"},
    )
    assert r_upd.status_code == 200
    upd_ver = r_upd.json()["config"]["version"]
    assert upd_ver == orig_ver + 1
    assert r_upd.json()["updated_rule"]["threshold"] == new_thr

    # Audit log recorded RULE_UPDATED
    aud = client.get("/api/detections/rules/audit?rule_id=DET-002&limit=5", headers=ro_hdrs).json()["actions"]
    assert any(a["action_type"] == "RULE_UPDATED" and a["new_version"] == upd_ver for a in aud)

    # Rollback to orig_ver restores original threshold and logs RULE_ROLLED_BACK
    r_rb = client.post(f"/api/detections/rules/rollback/{orig_ver}", headers=op_hdrs)
    assert r_rb.status_code == 200
    rb_cfg = r_rb.json()["config"]
    assert rb_cfg["version"] == upd_ver + 1
    restored_det2 = next(r for r in rb_cfg["rules"] if r["id"] == "DET-002")
    assert restored_det2["threshold"] == orig_thr
    aud_all = client.get("/api/detections/rules/audit?limit=5", headers=ro_hdrs).json()["actions"]
    assert any(a["action_type"] == "RULE_ROLLED_BACK" and a["new_version"] == rb_cfg["version"] for a in aud_all)
'''

sftp = siem.open_sftp()
with sftp.file("/opt/soc-platform/tests/test_security.py", "w") as f:
    f.write(TEST_SECURITY_PY)
sftp.close()

print("=== STEP 1: RUN PYTEST SECURITY & API SUITE ===")
stdin, stdout, stderr = siem.exec_command("cd /opt/soc-platform && PYTHONPATH=. /opt/soc-platform/venv/bin/pytest -v tests/test_security.py")
print(stdout.read().decode())
err = stderr.read().decode()
if err: print("PYTEST ERR:", err)

# Get admin API key from soc.env
_, out, _ = siem.exec_command("grep '^SOC_API_KEY=' /opt/soc-platform/secrets/soc.env | cut -d= -f2")
api_key = out.read().decode().strip()

print("=== STEP 2: KALI SIMULATED MULTI-VECTOR + REPEATED SQLi + RCE DEMO ===")
kali = paramiko.SSHClient()
kali.set_missing_host_key_policy(paramiko.AutoAddPolicy())
kali.connect(KALI_HOST, username=KALI_USER, password=KALI_PASS)

attack_cmds = [
    # 5x Repeated SQLi (triggers DET-001 & DET-002)
    'curl -s -o /dev/null "http://192.168.26.152/?id=1%20UNION%20SELECT%20NULL"',
    'curl -s -o /dev/null "http://192.168.26.152/?id=2%20UNION%20SELECT%201,2,3"',
    'curl -s -o /dev/null "http://192.168.26.152/?id=3%20OR%201=1--"',
    'curl -s -o /dev/null "http://192.168.26.152/?id=4%20UNION%20SELECT%20user,pass%20FROM%20users"',
    'curl -s -o /dev/null "http://192.168.26.152/?id=5%20AND%20SLEEP(1)"',
    # XSS + LFI (triggers DET-003 Multi-Vector & DET-004 Recon+Exploit)
    'curl -s -o /dev/null "http://192.168.26.152/?q=<script>alert(1)</script>"',
    'curl -s -o /dev/null "http://192.168.26.152/?file=../../../../etc/passwd"',
    # Harmless RCE simulation (triggers DET-005 Critical -> Auto-Block!)
    'curl -s -o /dev/null "http://192.168.26.152/?cmd=;cat%20/etc/passwd"',
]
for c in attack_cmds:
    kali.exec_command(c)
    time.sleep(0.2)

print("Sent 8 attack payloads from Kali (192.168.26.135). Waiting 6s for Filebeat -> ES...")
time.sleep(6)

print("=== STEP 3: TRIGGER DETECTION ENGINE & VERIFY AUTO-RESPONSE ===")
_, out, _ = siem.exec_command(f"curl -s -X POST -H 'X-SOC-API-Key: {api_key}' 'http://localhost:8000/api/detections/run?lookback_minutes=5'")
det_res = out.read().decode()
print("Detection Output:", det_res)

time.sleep(1)
print("=== STEP 4: VERIFY KALI IS NOW BLOCKED BY NGINX SOC BLOCKLIST ===")
_, out, _ = kali.exec_command('curl -s -o /dev/null -w "Kali clean request while auto-blocked: %{http_code}\n" -H "Host: lab.local" http://192.168.26.152/index.html')
print(out.read().decode().strip())

print("=== STEP 5: CHECK INCIDENTS, ACTIONS, RESPONSES & INVESTIGATION API ===")
_, out, _ = siem.exec_command(f"curl -s -H 'X-SOC-API-Key: {api_key}' 'http://localhost:8000/api/incidents?limit=5'")
incs = json.loads(out.read().decode())
print(f"Incidents count: {incs.get('count')}")
target_inc_id = None
for i in incs.get("incidents", []):
    print(f"  {i['incident_id']} | {i['severity']} | {i['status']} | {i['source_ip']} | rules={i['detection_rules']} | events={i['event_count']} | rsp={i['response_status']}")
    if i["source_ip"] == "192.168.26.135" and not target_inc_id:
        target_inc_id = i["incident_id"]

_, out, _ = siem.exec_command(f"curl -s -H 'X-SOC-API-Key: {api_key}' 'http://localhost:8000/api/responses/blocked-ips'")
print("WAF Blocked IPs:", out.read().decode().strip())

_, out, _ = siem.exec_command(f"curl -s -H 'X-SOC-API-Key: {api_key}' 'http://localhost:8000/api/investigations/ip/192.168.26.135'")
inv = json.loads(out.read().decode())
print(f"Investigation 192.168.26.135: total_events={inv.get('total_events')}, total_alerts={inv.get('total_alerts')}, attack_types={inv.get('attack_types')}, blocked_on_waf={inv.get('currently_blocked_on_waf')}")

if target_inc_id:
    print(f"=== STEP 6: TEST ALLOWLIST REJECTION, UNBLOCK & LIFECYCLE CLOSURE ON {target_inc_id} ===")
    # Test Allowlist rejection
    _, out, _ = siem.exec_command(f"""curl -s -w "\\nHTTP:%{{http_code}}" -X POST -H 'X-SOC-API-Key: {api_key}' -H 'Content-Type: application/json' -d '{{"incident_id":"{target_inc_id}","source_ip":"192.168.26.155","waf_target":"192.168.26.152","reason":"Test allowlist","severity":"critical","ttl_minutes":10,"idempotency_key":"test-allow-1"}}' http://localhost:8000/api/responses/block""")
    print("Allowlist rejection test:", out.read().decode().strip())

    # Unblock Kali
    _, out, _ = siem.exec_command(f"""curl -s -X POST -H 'X-SOC-API-Key: {api_key}' -H 'Content-Type: application/json' -d '{{"incident_id":"{target_inc_id}","source_ip":"192.168.26.135","waf_target":"192.168.26.152","reason":"Verified demo unblock","idempotency_key":"demo-unblock-{int(time.time())}"}}' http://localhost:8000/api/responses/unblock""")
    print("Unblock response:", out.read().decode().strip())

    time.sleep(1)
    _, out, _ = kali.exec_command('curl -s -o /dev/null -w "Kali clean request after unblock: %{http_code}\n" -H "Host: lab.local" http://192.168.26.152/index.html')
    print(out.read().decode().strip())
    _, out, _ = kali.exec_command('curl -s -o /dev/null -w "Kali SQLi request after unblock (WAF still protects): %{http_code}\n" "http://192.168.26.152/?id=1%20UNION%20SELECT%20NULL"')
    print(out.read().decode().strip())

    # Lifecycle: RESOLVED -> CLOSED
    siem.exec_command(f"""curl -s -X PATCH -H 'X-SOC-API-Key: {api_key}' -H 'Content-Type: application/json' -d '{{"status":"RESOLVED","assigned_to":"soc-lead"}}' http://localhost:8000/api/incidents/{target_inc_id}""")
    _, out, _ = siem.exec_command(f"""curl -s -X PATCH -H 'X-SOC-API-Key: {api_key}' -H 'Content-Type: application/json' -d '{{"status":"CLOSED"}}' http://localhost:8000/api/incidents/{target_inc_id}""")
    print("Closed Incident:", out.read().decode().strip())

    _, out, _ = siem.exec_command(f"curl -s -H 'X-SOC-API-Key: {api_key}' 'http://localhost:8000/api/incidents/{target_inc_id}/actions'")
    acts = json.loads(out.read().decode())
    print(f"Audit Trail ({acts.get('count')} actions):")
    for a in acts.get("actions", []):
        print(f"  {a['@timestamp']} | {a['action_type']} | {a['actor']} | {a['previous_value']} -> {a['new_value']}")

kali.close()
siem.close()
