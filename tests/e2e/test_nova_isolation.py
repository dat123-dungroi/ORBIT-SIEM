import os
import paramiko
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'deploy'))
from lab_env import load_env, require_env

load_env()
SIEM_HOST = os.getenv('SIEM_HOST', '192.168.26.155')
SIEM_USER = os.getenv('SIEM_SSH_USER', 'ubuntu')
SIEM_PASS = require_env('SIEM_SSH_PASS')

s = paramiko.SSHClient()
s.set_missing_host_key_policy(paramiko.AutoAddPolicy())
s.connect(SIEM_HOST, username=SIEM_USER, password=SIEM_PASS)

_, out, _ = s.exec_command("grep '^SOC_API_KEY=' /opt/soc-platform/secrets/soc.env | cut -d= -f2")
api_key = out.read().decode().strip()

print("=== 1. PYTEST: NOVA READ-ONLY SAFETY & SECRET SCRUBBING ===")
_, out, err = s.exec_command("cd /opt/waf-nova && PYTHONPATH=. /opt/waf-nova/venv/bin/pytest -v tests/test_nova_safety.py")
print(out.read().decode())

print("=== 2. PYTEST: SOC BACKEND REGRESSION SECURITY SUITE ===")
_, out, err = s.exec_command("cd /opt/soc-platform && PYTHONPATH=. /opt/soc-platform/venv/bin/pytest -v tests/test_security.py")
print(out.read().decode())

print("=== 3. DIRECT TEST OF NOVA READ-ONLY TOOLS (REAL DATA) ===")
tool_test = """cd /opt/waf-nova && PYTHONPATH=. /opt/waf-nova/venv/bin/python -c '
import asyncio, json
from app.tools.waf_tools import get_soc_overview, investigate_ip, search_waf_events
async def run():
    ov = await get_soc_overview()
    print("OVERVIEW:", json.dumps(ov))
    inv = await investigate_ip("192.168.26.135", limit=5)
    print("INVESTIGATE_IP:", inv.get("ip"), "events=", inv.get("total_events"), "attacks=", inv.get("attack_types"))
    evs = await search_waf_events(attack_type="sql_injection", limit=2)
    print("SEARCH_SQLI:", evs.get("count"), "first_rule=", evs["events"][0]["rule_id"] if evs["events"] else None)
asyncio.run(run())
'"""
_, out, err = s.exec_command(tool_test)
print(out.read().decode())
e = err.read().decode().strip()
if e: print("TOOL TEST ERR:", e)

print("=== 4. TEST UNIFIED CONSOLE & NOVA DEGRADED (NO API KEY) ===")
_, out, _ = s.exec_command(f"curl -s -o /dev/null -w 'GET /ui HTTP:%{{http_code}}\\n' http://localhost:8000/ui")
print(out.read().decode().strip())
_, out, _ = s.exec_command(f"curl -s -H 'X-SOC-API-Key: {api_key}' http://localhost:8000/api/nova/health")
print("NOVA HEALTH (running, no key):", out.read().decode().strip())
_, out, _ = s.exec_command(f"""curl -s -X POST -H 'X-SOC-API-Key: {api_key}' -H 'Content-Type: application/json' -d '{{"message":"Tong quan he thong SOC"}}' http://localhost:8000/api/nova/chat""")
print("NOVA CHAT (no key graceful):", out.read().decode().strip())

print("=== 5. FAULT ISOLATION TEST: STOP nova-waf.service COMPLETELY ===")
s.exec_command(f"echo '{SIEM_PASS}' | sudo -S systemctl stop nova-waf && sleep 1")
_, out, _ = s.exec_command("curl -s http://localhost:8000/api/health")
print("SOC HEALTH while NOVA stopped:", out.read().decode().strip())
_, out, _ = s.exec_command(f"curl -s -o /dev/null -w 'SOC /api/incidents HTTP:%{{http_code}} | ' -H 'X-SOC-API-Key: {api_key}' http://localhost:8000/api/incidents && curl -s -o /dev/null -w 'UI /ui HTTP:%{{http_code}}\\n' http://localhost:8000/ui")
print(out.read().decode().strip())
_, out, _ = s.exec_command(f"curl -s -H 'X-SOC-API-Key: {api_key}' http://localhost:8000/api/nova/health")
print("NOVA HEALTH while stopped (graceful):", out.read().decode().strip())
_, out, _ = s.exec_command(f"""curl -s -X POST -H 'X-SOC-API-Key: {api_key}' -H 'Content-Type: application/json' -d '{{"message":"Hello"}}' http://localhost:8000/api/nova/chat""")
print("NOVA CHAT while stopped (graceful):", out.read().decode().strip())

print("=== 6. RESTORE nova-waf.service & VERIFY RECOVERY ===")
_, out, _ = s.exec_command(f"echo '{SIEM_PASS}' | sudo -S systemctl start nova-waf && sleep 2 && curl -s -H 'X-SOC-API-Key: {api_key}' http://localhost:8000/api/nova/health")
print("NOVA RECOVERED:", out.read().decode().strip())

print("=== 7. VERIFY AUDIT LOG WRITTEN ===")
_, out, _ = s.exec_command("tail -n 3 /opt/waf-nova/logs/audit.log")
print(out.read().decode().strip())

s.close()
