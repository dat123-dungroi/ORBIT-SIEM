import os
import paramiko
from lab_env import load_env, require_env

load_env()
WAF_HOST = os.getenv('WAF_HOST', '192.168.26.152')
WAF_USER = os.getenv('WAF_SSH_USER', 'ubuntu')
WAF_PASS = require_env('WAF_SSH_PASS')
SIEM_HOST = os.getenv('SIEM_HOST', '192.168.26.155')
ES_USER = os.getenv('ES_USER', 'elastic')
ES_PASS = require_env('ES_PASS')

ssh = paramiko.SSHClient()
ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
ssh.connect(WAF_HOST, username=WAF_USER, password=WAF_PASS)

filebeat_yml = f"""filebeat.inputs:
  - type: filestream
    id: waf-modsecurity-audit
    enabled: true
    paths:
      - /var/log/nginx/modsec_audit.log
    parsers:
      - multiline:
          type: pattern
          pattern: '^---[a-zA-Z0-9]+---A--'
          negate: true
          match: after
    fields:
      log_type: modsecurity_audit
      host_role: waf
    fields_under_root: true
    pipeline: "waf-modsec-parser"

  - type: filestream
    id: waf-nginx-error
    enabled: true
    paths:
      - /var/log/nginx/error.log
    fields:
      log_type: nginx_error
      host_role: waf
    fields_under_root: true
    pipeline: "waf-modsec-parser"

  - type: filestream
    id: waf-nginx-access
    enabled: true
    paths:
      - /var/log/nginx/access.log
    fields:
      log_type: nginx_access
      host_role: waf
    fields_under_root: true
    pipeline: "waf-modsec-parser"

filebeat.config.modules:
  path: ${{path.config}}/modules.d/*.yml
  reload.enabled: false

setup.template.settings:
  index.number_of_shards: 1

setup.kibana:

output.elasticsearch:
  hosts: ["https://{SIEM_HOST}:9200"]
  username: "{ES_USER}"
  password: "{ES_PASS}"
  ssl.certificate_authorities:
    - /etc/filebeat/certs/http_ca.crt

processors:
  - add_host_metadata:
      when.not.contains.tags: forwarded
  - add_cloud_metadata: ~
  - add_docker_metadata: ~
  - add_kubernetes_metadata: ~
"""

sftp = ssh.open_sftp()
with sftp.file('/tmp/filebeat.yml', 'w') as f:
    f.write(filebeat_yml)
sftp.close()

# Safely append host="$host" to Nginx access_log format (with backup & nginx -t rollback)
nginx_patch_py = r'''
import os, shutil, subprocess, sys

CONF = "/etc/nginx/nginx.conf"
BAK = "/etc/nginx/nginx.conf.bak.phase1_host"

with open(CONF, "r", encoding="utf-8") as f:
    src = f.read()

if "log_format soc_combined" in src and "access_log /var/log/nginx/access.log soc_combined;" in src:
    print("NGINX_LOG_FORMAT: already configured with soc_combined ($host)")
    sys.exit(0)

if not os.path.exists(BAK):
    shutil.copy2(CONF, BAK)
    print(f"NGINX_BACKUP: saved {BAK}")

target = "access_log /var/log/nginx/access.log;"
replacement = (
    "log_format soc_combined '$remote_addr - $remote_user [$time_local] '\n"
    "\t\t'\"$request\" $status $body_bytes_sent '\n"
    "\t\t'\"$http_referer\" \"$http_user_agent\" host=\"$host\"';\n"
    "\taccess_log /var/log/nginx/access.log soc_combined;"
)
if target not in src:
    print("NGINX_WARN: default access_log line not found; skipping modification")
    sys.exit(0)

updated = src.replace(target, replacement, 1)
with open(CONF, "w", encoding="utf-8") as f:
    f.write(updated)

chk = subprocess.run(["nginx", "-t"], capture_output=True, text=True)
if chk.returncode != 0:
    shutil.copy2(BAK, CONF)
    print("NGINX_ROLLBACK: nginx -t failed, restored backup:", chk.stderr)
    sys.exit(1)

subprocess.run(["systemctl", "reload", "nginx"], check=True)
print("NGINX_LOG_FORMAT: updated to soc_combined ($host) & reloaded OK")
'''

sftp = ssh.open_sftp()
with sftp.file('/tmp/patch_nginx_host_log.py', 'w') as f:
    f.write(nginx_patch_py)
sftp.close()

cmd = f"""
echo '{WAF_PASS}' | sudo -S python3 /tmp/patch_nginx_host_log.py
echo '{WAF_PASS}' | sudo -S cp /tmp/filebeat.yml /etc/filebeat/filebeat.yml
echo '{WAF_PASS}' | sudo -S filebeat test config -c /etc/filebeat/filebeat.yml
echo '{WAF_PASS}' | sudo -S systemctl restart filebeat
echo '{WAF_PASS}' | sudo -S systemctl status filebeat --no-pager | head -n 12
"""
stdin, stdout, stderr = ssh.exec_command(cmd)
print("CONFIG & STATUS:")
print(stdout.read().decode())
print("ERR:", stderr.read().decode())

ssh.close()
