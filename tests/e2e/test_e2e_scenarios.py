import os
import paramiko
import json
import time
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'deploy'))
from lab_env import load_env, require_env

load_env()
SIEM_HOST = os.getenv("SIEM_HOST", "192.168.26.155")
SIEM_USER = os.getenv("SIEM_SSH_USER", "ubuntu")
SIEM_PASS = require_env("SIEM_SSH_PASS")
KALI_HOST = os.getenv("KALI_HOST", "192.168.26.135")
KALI_USER = os.getenv("KALI_SSH_USER", "kali")
KALI_PASS = require_env("KALI_SSH_PASS")

siem = paramiko.SSHClient()
siem.set_missing_host_key_policy(paramiko.AutoAddPolicy())
siem.connect(SIEM_HOST, username=SIEM_USER, password=SIEM_PASS, timeout=10)

kali = paramiko.SSHClient()
kali.set_missing_host_key_policy(paramiko.AutoAddPolicy())
kali.connect(KALI_HOST, username=KALI_USER, password=KALI_PASS, timeout=10)

_, out, _ = siem.exec_command("grep '^SOC_API_KEY=' /opt/soc-platform/secrets/soc.env | cut -d= -f2")
admin_key = out.read().decode().strip()
_, out, _ = siem.exec_command("grep '^SOC_READONLY_KEY=' /opt/soc-platform/secrets/soc.env | cut -d= -f2")
ro_key = out.read().decode().strip()

# Make sure Kali is not blocked and close any stale CONTAINED test incidents before starting Scenario 1
siem.exec_command("ssh -i /opt/soc-platform/secrets/waf_agent_ed25519 -o StrictHostKeyChecking=no soc-agent@192.168.26.152 unblock 192.168.26.135 >/dev/null 2>&1 || true")
_, o, _ = siem.exec_command(f"curl -s -H 'X-SOC-API-Key: {admin_key}' 'http://localhost:8000/api/incidents?status=CONTAINED&limit=10'")
try:
    for inc in json.loads(o.read().decode()).get("incidents", []):
        if inc.get("source_ip") == "192.168.26.135":
            iid = inc["incident_id"]
            siem.exec_command(f"curl -s -X PATCH -H 'X-SOC-API-Key: {admin_key}' -H 'Content-Type: application/json' -d '{{\"status\":\"RESOLVED\",\"note\":\"Reset before E2E test\"}}' http://localhost:8000/api/incidents/{iid} >/dev/null")
            siem.exec_command(f"curl -s -X PATCH -H 'X-SOC-API-Key: {admin_key}' -H 'Content-Type: application/json' -d '{{\"status\":\"CLOSED\",\"note\":\"Reset before E2E test\"}}' http://localhost:8000/api/incidents/{iid} >/dev/null")
except Exception:
    pass
time.sleep(1)

results = []

def log_res(num, name, passed, detail):
    results.append((num, name, "PASS" if passed else "FAIL", detail))
    print(f"[SCENARIO {num:02d}] {'PASS' if passed else 'FAIL'} | {name} -> {detail}")

# SCENARIO 1: Benign Traffic to Juice Shop via WAF
_, o, _ = kali.exec_command('CODE=$(curl -s -o /tmp/s1.html -w "%{http_code}" http://juiceshop.lab.local/); TITLE=$(grep -i "<title>" /tmp/s1.html | head -n 1 | xargs); echo "$CODE|$TITLE"')
s1 = o.read().decode().strip()
log_res(1, "Benign Traffic (Kali -> WAF -> Juice Shop)", s1.startswith("200|") and "Juice Shop" in s1, s1)

# SCENARIO 2: Direct Bypass Attempt to Web Server Backend (192.168.26.154:3000)
_, o, _ = kali.exec_command('curl -s -o /dev/null -w "%{http_code}" --connect-timeout 3 http://192.168.26.154:3000/')
s2 = o.read().decode().strip()
log_res(2, "WAF Bypass Prevention (Direct .154:3000)", s2 == "000", f"HTTP={s2} (Blocked by UFW + DOCKER-USER)")

# SCENARIO 3: False Positive Tuning Check (/socket.io/ text/plain)
_, o, _ = kali.exec_command('curl -s -o /dev/null -w "%{http_code}" -X POST "http://juiceshop.lab.local/socket.io/?EIO=4&transport=polling" -H "Content-Type: text/plain" -d "40"')
s3 = o.read().decode().strip()
log_res(3, "WAF Tuning False Positive (/socket.io/)", s3 != "403", f"HTTP={s3} (Passed WAF without 920420 block)")

# SCENARIO 4: Low-severity ALERT (Numeric IP Host -> Rule 920350, score < 5 -> HTTP 200)
_, o, _ = kali.exec_command('curl -s -o /dev/null -w "%{http_code}" http://192.168.26.152/')
s4 = o.read().decode().strip()
log_res(4, "Minor Policy Violation ALERT (Numeric IP 920350)", s4 == "200", f"HTTP={s4} (Allowed with WAF ALERT)")

# SCENARIO 5: Real Juice Shop JSON Login SQLi (write JSON payload cleanly via SFTP)
sftp_k = kali.open_sftp()
with sftp_k.file("/tmp/sqli_login.json", "w") as f:
    f.write('{"email":"\' OR 1=1--","password":"123"}')
sftp_k.close()
_, o, _ = kali.exec_command('curl -s -o /dev/null -w "%{http_code}" -X POST "http://juiceshop.lab.local/rest/user/login" -H "Content-Type: application/json" -d @/tmp/sqli_login.json')
s5 = o.read().decode().strip()
log_res(5, "Juice Shop JSON Login SQLi (' OR 1=1--)", s5 == "403", f"HTTP={s5} (Blocked in JSON body by ModSecurity)")

# SCENARIO 6: Repeated SQLi (5x) + Multi-Vector (XSS + LFI + Scanner)
s6_cmds = [
    'curl -s -o /dev/null -w "%{http_code}" "http://juiceshop.lab.local/rest/products/search?q=1%20UNION%20SELECT%20NULL"',
    'curl -s -o /dev/null -w "%{http_code}" "http://juiceshop.lab.local/rest/products/search?q=2%20UNION%20SELECT%201,2,3"',
    'curl -s -o /dev/null -w "%{http_code}" "http://juiceshop.lab.local/rest/products/search?q=3%20OR%201=1--"',
    'curl -s -o /dev/null -w "%{http_code}" "http://juiceshop.lab.local/rest/products/search?q=4%20UNION%20SELECT%20email,password%20FROM%20Users"',
    'curl -s -o /dev/null -w "%{http_code}" "http://juiceshop.lab.local/rest/products/search?q=5%20AND%20SLEEP(1)"',
    'curl -s -o /dev/null -w "%{http_code}" "http://juiceshop.lab.local/rest/products/search?q=<iframe%20src=javascript:alert(1)>"',
    'curl -s -o /dev/null -w "%{http_code}" "http://juiceshop.lab.local/rest/products/search?file=../../../../etc/passwd"',
    'curl -s -o /dev/null -w "%{http_code}" -A "sqlmap/1.7" "http://juiceshop.lab.local/"',
]
s6_codes = []
for c in s6_cmds:
    _, o, _ = kali.exec_command(c)
    s6_codes.append(o.read().decode().strip())
log_res(6, "Repeated SQLi (5x) + Multi-Vector (XSS/LFI/Scanner)", all(x == "403" for x in s6_codes), f"8/8 payloads HTTP={s6_codes}")

# SCENARIO 7: Critical RCE Simulation -> Detection Engine -> Automated WAF Block + Verification
_, o, _ = kali.exec_command('curl -s -o /dev/null -w "%{http_code}" "http://juiceshop.lab.local/?cmd=;cat%20/etc/passwd"')
rce_code = o.read().decode().strip()

# Wait up to 18s for Filebeat multiline flush + ES refresh + Detection Engine auto-block
is_kali_in_blk = False
det_rules = []
for _attempt in range(6):
    time.sleep(3)
    _, o, _ = siem.exec_command(f"curl -s -X POST -H 'X-SOC-API-Key: {admin_key}' 'http://localhost:8000/api/detections/run?lookback_minutes=5'")
    det1 = json.loads(o.read().decode())
    for r in det1.get("results", []):
        if "-" in r.get("alert_id", ""):
            det_rules.append(r["alert_id"].split("-")[1])
    _, o, _ = siem.exec_command(f"curl -s -H 'X-SOC-API-Key: {admin_key}' http://localhost:8000/api/responses/blocked-ips")
    blk_state = json.loads(o.read().decode())
    is_kali_in_blk = any(b.get("ip") == "192.168.26.135" for b in blk_state.get("blocked_ips", []))
    if is_kali_in_blk:
        break

# Also read recent alerts from ES in case background 10s loop fired right before manual trigger
if not det_rules:
    _, o, _ = siem.exec_command(f"curl -s -H 'X-SOC-API-Key: {admin_key}' 'http://localhost:8000/api/detections/alerts?limit=10'")
    alrs = json.loads(o.read().decode()).get("alerts", [])
    det_rules = [a.get("rule_id") for a in alrs if a.get("source_ip") == "192.168.26.135" and a.get("rule_id")]

# Wait for Filebeat multiline tail to settle, run one synchronous detection pass, then immediately run a second pass to verify idempotent dedup
time.sleep(8)
_, o_settle, _ = siem.exec_command(f"curl -s -X POST -H 'X-SOC-API-Key: {admin_key}' 'http://localhost:8000/api/detections/run?lookback_minutes=5'")
o_settle.read()
_, o, _ = siem.exec_command(f"curl -s -X POST -H 'X-SOC-API-Key: {admin_key}' 'http://localhost:8000/api/detections/run?lookback_minutes=5'")
det2 = json.loads(o.read().decode())
dedup_ok = all(not r.get("created") for r in det2.get("results", []))

time.sleep(1)
# Check if Kali is now blocked even on clean Juice Shop homepage
_, o, _ = kali.exec_command('curl -s -o /dev/null -w "%{http_code}" http://juiceshop.lab.local/')
kali_blocked_code = o.read().decode().strip()

log_res(
    7,
    "Critical RCE -> Correlation + Auto-Block + Dedup",
    rce_code == "403" and is_kali_in_blk and kali_blocked_code == "403" and dedup_ok,
    f"RCE={rce_code}, rules={sorted(set(det_rules))}, dedup_run2_all_skipped={dedup_ok}, in_waf_blocklist={is_kali_in_blk}, clean_probe_while_blocked={kali_blocked_code}"
)

# SCENARIO 8: Permanent Block (TTL=0) + Idempotency + Unblock Recovery
_, o, _ = siem.exec_command(f"curl -s -H 'X-SOC-API-Key: {admin_key}' 'http://localhost:8000/api/incidents?limit=1'")
latest_inc = json.loads(o.read().decode())["incidents"][0]["incident_id"]
ts = int(time.time())
idem_k = f"scen8-perm-{ts}"
perm_body = json.dumps({
    "incident_id": latest_inc, "source_ip": "192.168.26.135", "waf_target": "192.168.26.152",
    "reason": "Scenario 8 permanent block test", "severity": "critical", "ttl_minutes": 0, "idempotency_key": idem_k
})
unblk_body = json.dumps({
    "incident_id": latest_inc, "source_ip": "192.168.26.135", "waf_target": "192.168.26.152",
    "reason": "Scenario 8 unblock recovery", "idempotency_key": f"scen8-unblk-{ts}"
})
sftp = siem.open_sftp()
with sftp.file("/tmp/s8_perm.json", "w") as f: f.write(perm_body)
with sftp.file("/tmp/s8_unblk.json", "w") as f: f.write(unblk_body)
sftp.close()

_, o, _ = siem.exec_command(f"curl -s -X POST -H 'X-SOC-API-Key: {admin_key}' -H 'Content-Type: application/json' -d @/tmp/s8_perm.json http://localhost:8000/api/responses/block")
r_p1 = json.loads(o.read().decode())["response"]
_, o, _ = siem.exec_command(f"curl -s -X POST -H 'X-SOC-API-Key: {admin_key}' -H 'Content-Type: application/json' -d @/tmp/s8_perm.json http://localhost:8000/api/responses/block")
r_p2 = json.loads(o.read().decode())["response"]
idem_same = (r_p1["response_id"] == r_p2["response_id"])

_, o, _ = siem.exec_command(f"curl -s -X POST -H 'X-SOC-API-Key: {admin_key}' -H 'Content-Type: application/json' -d @/tmp/s8_unblk.json http://localhost:8000/api/responses/unblock")
r_unblk = json.loads(o.read().decode())["response"]
time.sleep(1)
_, o, _ = kali.exec_command('curl -s -o /dev/null -w "%{http_code}" http://juiceshop.lab.local/')
clean_after = o.read().decode().strip()
_, o, _ = kali.exec_command('curl -s -o /dev/null -w "%{http_code}" "http://juiceshop.lab.local/rest/products/search?q=1%20UNION%20SELECT%20NULL"')
sqli_after = o.read().decode().strip()

log_res(
    8,
    "Permanent TTL=0 + Idempotency + Unblock Recovery",
    r_p1["status"] == "VERIFIED" and idem_same and r_unblk["status"] == "VERIFIED" and clean_after == "200" and sqli_after == "403",
    f"perm_status={r_p1['status']}, idempotent_same_id={idem_same}, unblock={r_unblk['status']}, clean_after={clean_after}, sqli_after={sqli_after}"
)

# SCENARIO 9: Security Hardening (401 NoAuth, 403 RBAC, Allowlist, Forced Command, Command Injection)
_, o, _ = siem.exec_command("curl -s -o /dev/null -w '%{http_code}' http://localhost:8000/api/incidents")
c_noauth = o.read().decode().strip()
_, o, _ = siem.exec_command(f"curl -s -o /dev/null -w '%{{http_code}}' -X POST -H 'X-SOC-API-Key: {ro_key}' -H 'Content-Type: application/json' -d @/tmp/s8_perm.json http://localhost:8000/api/responses/block")
c_rbac = o.read().decode().strip()
_, o, _ = siem.exec_command("ssh -i /opt/soc-platform/secrets/waf_agent_ed25519 -o StrictHostKeyChecking=no soc-agent@192.168.26.152 block 192.168.26.155 15 INC-TEST VGVzdA==")
c_allow = json.loads(o.read().decode()).get("status")
_, o, _ = siem.exec_command("ssh -i /opt/soc-platform/secrets/waf_agent_ed25519 -o StrictHostKeyChecking=no soc-agent@192.168.26.152 whoami")
c_shell = json.loads(o.read().decode()).get("error", "")
_, o, _ = siem.exec_command(f"curl -s -o /dev/null -w '%{{http_code}}' -H 'X-SOC-API-Key: {admin_key}' 'http://localhost:8000/api/investigations/ip/192.168.26.135;id'")
c_inj = o.read().decode().strip()

log_res(
    9,
    "Security Controls (Auth/RBAC/Allowlist/ForcedCmd/CmdInj)",
    c_noauth == "401" and c_rbac == "403" and c_allow == "REJECTED" and "Forbidden command" in c_shell and c_inj == "400",
    f"NoAuth={c_noauth}, RBAC_RO={c_rbac}, Allowlist={c_allow}, ForcedCmd='{c_shell}', CmdInj={c_inj}"
)

# SCENARIO 10: IP Investigation API + Live NOVA AI (gemini-3.5-flash-lite)
_, o, _ = siem.exec_command(f"curl -s -H 'X-SOC-API-Key: {admin_key}' 'http://localhost:8000/api/investigations/ip/192.168.26.135?limit=50'")
inv = json.loads(o.read().decode())

nova_payload = json.dumps({"message": "Tóm tắt ngắn gọn trong 4 gạch đầu dòng các cuộc tấn công mới nhất từ IP 192.168.26.135 vào juiceshop.lab.local và trạng thái chặn hiện tại trên WAF."})
sftp = siem.open_sftp()
with sftp.file("/tmp/s10_nova.json", "w") as f: f.write(nova_payload)
sftp.close()
nova = {}
for _try in range(2):
    _, o, _ = siem.exec_command(f"curl -s -X POST -H 'X-SOC-API-Key: {admin_key}' -H 'Content-Type: application/json' -d @/tmp/s10_nova.json http://localhost:8000/api/nova/chat")
    nova = json.loads(o.read().decode())
    if nova.get("ok"):
        break
    time.sleep(2)
nova_tools = [t["tool_name"] for t in nova.get("tool_activities", [])]
log_res(
    10,
    "Investigation API + Live NOVA AI (gemini-3.5-flash-lite)",
    inv.get("ok") and nova.get("ok") and len(nova_tools) >= 1,
    f"inv_attacks={inv.get('attack_types')}, nova_model={nova.get('model')}, nova_ms={nova.get('duration_ms')}, tools={nova_tools}"
)

print("\n=== SUMMARY ===")
passed = sum(1 for r in results if r[2] == "PASS")
print(f"TOTAL: {passed}/10 PASSED")
print("\n=== NOVA REPLY PREVIEW ===")
print((nova.get("reply") or "")[:600])

kali.close()
siem.close()
