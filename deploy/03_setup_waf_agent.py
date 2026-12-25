import os
import paramiko
from lab_env import load_env, require_env

load_env()
SIEM_HOST = os.getenv('SIEM_HOST', '192.168.26.155')
SIEM_USER = os.getenv('SIEM_SSH_USER', 'ubuntu')
SIEM_PASS = require_env('SIEM_SSH_PASS')
WAF_HOST = os.getenv('WAF_HOST', '192.168.26.152')
WAF_USER = os.getenv('WAF_SSH_USER', 'ubuntu')
WAF_PASS = require_env('WAF_SSH_PASS')

WAF_AGENT_PY = r'''#!/usr/bin/env python3
import sys
import os
import json
import ipaddress
import subprocess
import tempfile
import shutil
import base64
from datetime import datetime, timezone, timedelta

BLOCKLIST_CONF = "/etc/nginx/soc/blocklist.conf"
BLOCKLIST_BAK  = "/etc/nginx/soc/blocklist.conf.bak"
STATE_FILE     = "/etc/nginx/soc/blocklist_state.json"

# Hardcoded infrastructure safety allowlist (never block these!)
INFRA_ALLOWLIST = {
    "127.0.0.1",
    "::1",
    "192.168.26.1",
    "192.168.26.2",
    "192.168.26.152",  # WAF
    "192.168.26.154",  # Web Server
    "192.168.26.155",  # SIEM
    "192.168.26.254",  # Gateway/DHCP
}

def out_json(data, code=0):
    print(json.dumps(data))
    sys.exit(code)

def validate_ip(ip_str):
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return str(ip_obj)
    except ValueError:
        return None

def load_state():
    if not os.path.exists(STATE_FILE):
        return {}
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}

def save_state(state):
    fd, tmp_path = tempfile.mkstemp(dir="/etc/nginx/soc", prefix="state_", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, STATE_FILE)

def preserve_manual_lines():
    """Keep any lines in blocklist.conf that were NOT added by SOC_MANAGED."""
    manual = []
    if os.path.exists(BLOCKLIST_CONF):
        with open(BLOCKLIST_CONF, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#") and "SOC_MANAGED" not in line:
                    manual.append(line.rstrip("\n"))
    return manual

def write_blocklist_atomic(state):
    if os.path.exists(BLOCKLIST_CONF):
        shutil.copy2(BLOCKLIST_CONF, BLOCKLIST_BAK)
    manual_lines = preserve_manual_lines()
    lines = [
        "# SOC Managed Blocklist - DO NOT EDIT MANUALLY",
        f"# Last updated: {datetime.now(timezone.utc).isoformat()}",
    ]
    for ml in manual_lines:
        lines.append(ml)
    for ip, info in sorted(state.items()):
        inc = info.get("incident_id", "UNKNOWN")
        exp = info.get("expires_at", "never")
        lines.append(f"deny {ip}; # SOC_MANAGED incident={inc} expires={exp}")

    fd, tmp_path = tempfile.mkstemp(dir="/etc/nginx/soc", prefix="bl_", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, BLOCKLIST_CONF)

def rollback():
    if os.path.exists(BLOCKLIST_BAK):
        shutil.copy2(BLOCKLIST_BAK, BLOCKLIST_CONF)
        return True
    return False

def test_and_reload_nginx():
    t = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=10)
    if t.returncode != 0:
        rollback()
        return False, f"nginx -t failed: {t.stderr.strip()}"
    r = subprocess.run(["systemctl", "reload", "nginx"], capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        rollback()
        subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=10)
        subprocess.run(["systemctl", "reload", "nginx"], capture_output=True, text=True, timeout=10)
        return False, f"nginx reload failed: {r.stderr.strip()}"
    return True, "nginx -t and reload succeeded"

def verify_in_conf(ip):
    if not os.path.exists(BLOCKLIST_CONF):
        return False
    with open(BLOCKLIST_CONF, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip().startswith(f"deny {ip};"):
                return True
    return False

def handle_block(args):
    if len(args) < 4:
        out_json({"ok": False, "status": "FAILED", "error": "Usage: block <ip> <ttl_min> <incident_id> [reason_b64]"}, 1)
    ip = validate_ip(args[0])
    if not ip:
        out_json({"ok": False, "status": "FAILED", "error": "Invalid IP address"}, 1)
    if ip in INFRA_ALLOWLIST:
        out_json({"ok": False, "status": "REJECTED", "error": f"IP {ip} is in WAF infrastructure allowlist"}, 1)
    try:
        ttl_min = int(args[1])
        if ttl_min < 0 or ttl_min > 10080:
            raise ValueError()
    except ValueError:
        out_json({"ok": False, "status": "FAILED", "error": "Invalid TTL minutes"}, 1)

    incident_id = args[2]
    reason = ""
    if len(args) >= 4:
        try:
            reason = base64.b64decode(args[3]).decode("utf-8", errors="replace")
        except Exception:
            reason = args[3]

    state = load_state()
    now = datetime.now(timezone.utc)
    expires_at = "never" if ttl_min == 0 else (now + timedelta(minutes=ttl_min)).isoformat()

    already_blocked = ip in state
    state[ip] = {
        "ip": ip,
        "incident_id": incident_id,
        "reason": reason,
        "ttl_minutes": ttl_min,
        "blocked_at": state.get(ip, {}).get("blocked_at", now.isoformat()),
        "updated_at": now.isoformat(),
        "expires_at": expires_at,
    }

    old_state = load_state()
    write_blocklist_atomic(state)
    ok, msg = test_and_reload_nginx()
    if not ok:
        save_state(old_state)
        out_json({"ok": False, "status": "ROLLED_BACK", "error": msg}, 1)

    save_state(state)
    present = verify_in_conf(ip)
    if not present:
        out_json({"ok": False, "status": "FAILED", "error": "Verification failed: entry missing in blocklist.conf"}, 1)

    out_json({
        "ok": True,
        "status": "VERIFIED",
        "action": "block",
        "ip": ip,
        "already_blocked": already_blocked,
        "waf_blocklist_present": True,
        "expires_at": expires_at,
        "detail": msg
    })

def handle_unblock(args):
    if len(args) < 1:
        out_json({"ok": False, "status": "FAILED", "error": "Usage: unblock <ip>"}, 1)
    ip = validate_ip(args[0])
    if not ip:
        out_json({"ok": False, "status": "FAILED", "error": "Invalid IP address"}, 1)

    state = load_state()
    if ip not in state:
        out_json({
            "ok": True,
            "status": "VERIFIED",
            "action": "unblock",
            "ip": ip,
            "was_blocked": False,
            "waf_blocklist_present": verify_in_conf(ip),
            "detail": "IP was not in SOC managed blocklist"
        })

    old_state = dict(state)
    del state[ip]
    write_blocklist_atomic(state)
    ok, msg = test_and_reload_nginx()
    if not ok:
        save_state(old_state)
        out_json({"ok": False, "status": "ROLLED_BACK", "error": msg}, 1)

    save_state(state)
    present = verify_in_conf(ip)
    if present:
        out_json({"ok": False, "status": "FAILED", "error": "IP still present after unblock"}, 1)

    out_json({
        "ok": True,
        "status": "VERIFIED",
        "action": "unblock",
        "ip": ip,
        "was_blocked": True,
        "waf_blocklist_present": False,
        "detail": msg
    })

def handle_status(args):
    if len(args) < 1:
        out_json({"ok": False, "error": "Usage: status <ip>"}, 1)
    ip = validate_ip(args[0])
    if not ip:
        out_json({"ok": False, "error": "Invalid IP address"}, 1)
    state = load_state()
    in_state = ip in state
    in_conf = verify_in_conf(ip)
    out_json({
        "ok": True,
        "ip": ip,
        "blocked": in_state and in_conf,
        "in_state": in_state,
        "waf_blocklist_present": in_conf,
        "info": state.get(ip)
    })

def handle_list(_args):
    state = load_state()
    out_json({"ok": True, "count": len(state), "blocked_ips": list(state.values())})

def handle_cleanup(_args):
    state = load_state()
    now = datetime.now(timezone.utc)
    expired = []
    for ip, info in list(state.items()):
        if info.get("expires_at") == "never":
            continue
        try:
            exp = datetime.fromisoformat(info["expires_at"])
            if now >= exp:
                expired.append(ip)
        except Exception:
            pass
    if not expired:
        out_json({"ok": True, "expired_removed": [], "count": len(state)})
    old_state = dict(state)
    for ip in expired:
        del state[ip]
    write_blocklist_atomic(state)
    ok, msg = test_and_reload_nginx()
    if not ok:
        save_state(old_state)
        out_json({"ok": False, "status": "ROLLED_BACK", "error": msg}, 1)
    save_state(state)
    out_json({"ok": True, "expired_removed": expired, "count": len(state), "detail": msg})

def main():
    raw_cmd = os.environ.get("SSH_ORIGINAL_COMMAND")
    if raw_cmd:
        parts = raw_cmd.strip().split()
    else:
        parts = sys.argv[1:]

    if not parts:
        out_json({"ok": False, "error": "No command provided"}, 1)

    cmd = parts[0]
    args = parts[1:]
    if cmd == "block":
        handle_block(args)
    elif cmd == "unblock":
        handle_unblock(args)
    elif cmd == "status":
        handle_status(args)
    elif cmd == "list":
        handle_list(args)
    elif cmd == "cleanup-expired":
        handle_cleanup(args)
    else:
        out_json({"ok": False, "error": f"Forbidden command: {cmd}"}, 1)

if __name__ == "__main__":
    main()
'''

# 1. Generate SSH keypair on SIEM for SOC Backend -> WAF Agent
siem = paramiko.SSHClient()
siem.set_missing_host_key_policy(paramiko.AutoAddPolicy())
siem.connect(SIEM_HOST, username=SIEM_USER, password=SIEM_PASS)

stdin, stdout, stderr = siem.exec_command(f"""
echo '{SIEM_PASS}' | sudo -S mkdir -p /opt/soc-platform/secrets
sudo chown -R ubuntu:ubuntu /opt/soc-platform
if [ ! -f /opt/soc-platform/secrets/waf_agent_ed25519 ]; then
    ssh-keygen -t ed25519 -N "" -f /opt/soc-platform/secrets/waf_agent_ed25519 -C "soc-backend@siem" >/dev/null
fi
chmod 600 /opt/soc-platform/secrets/waf_agent_ed25519
cat /opt/soc-platform/secrets/waf_agent_ed25519.pub
""")
pub_key = stdout.read().decode().strip()
print("SIEM SSH PubKey:", pub_key)
siem.close()

# 2. Setup WAF Response Agent & Nginx blocklist on WAF
waf = paramiko.SSHClient()
waf.set_missing_host_key_policy(paramiko.AutoAddPolicy())
waf.connect(WAF_HOST, username=WAF_USER, password=WAF_PASS)

sftp = waf.open_sftp()
with sftp.file('/tmp/waf_agent.py', 'w') as f:
    f.write(WAF_AGENT_PY)
sftp.close()

setup_waf_cmd = f"""
echo '{WAF_PASS}' | sudo -S mkdir -p /etc/nginx/soc /opt/waf-agent
if [ ! -f /etc/nginx/sites-available/default.bak.soc ]; then
    sudo cp /etc/nginx/sites-available/default /etc/nginx/sites-available/default.bak.soc
fi
if [ ! -f /etc/nginx/soc/blocklist.conf ]; then
    echo "# SOC Managed Blocklist" | sudo tee /etc/nginx/soc/blocklist.conf >/dev/null
fi
if [ ! -f /etc/nginx/soc/blocklist_state.json ]; then
    echo "{{}}" | sudo tee /etc/nginx/soc/blocklist_state.json >/dev/null
fi
sudo cp /tmp/waf_agent.py /opt/waf-agent/agent.py
sudo chown root:root /opt/waf-agent/agent.py
sudo chmod 755 /opt/waf-agent/agent.py

# Include blocklist.conf inside server block if not already present
if ! grep -q "/etc/nginx/soc/blocklist.conf" /etc/nginx/sites-available/default; then
    sudo sed -i '/modsecurity_rules_file/a \\tinclude /etc/nginx/soc/blocklist.conf;' /etc/nginx/sites-available/default
fi

sudo nginx -t
sudo systemctl reload nginx

# Create dedicated soc-agent user with restricted sudo and forced command
if ! id soc-agent >/dev/null 2>&1; then
    sudo useradd -r -m -s /bin/bash soc-agent
fi
echo "soc-agent ALL=(root) NOPASSWD: /usr/bin/python3 /opt/waf-agent/agent.py" | sudo tee /etc/sudoers.d/soc-agent >/dev/null
sudo chmod 440 /etc/sudoers.d/soc-agent

sudo mkdir -p /home/soc-agent/.ssh
echo 'command="sudo /usr/bin/python3 /opt/waf-agent/agent.py",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty {pub_key}' | sudo tee /home/soc-agent/.ssh/authorized_keys >/dev/null
sudo chown -R soc-agent:soc-agent /home/soc-agent/.ssh
sudo chmod 700 /home/soc-agent/.ssh
sudo chmod 600 /home/soc-agent/.ssh/authorized_keys
"""

stdin, stdout, stderr = waf.exec_command(setup_waf_cmd)
print("WAF SETUP OUT:", stdout.read().decode())
print("WAF SETUP ERR:", stderr.read().decode())
waf.close()
