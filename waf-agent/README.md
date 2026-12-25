# ORBIT SIEM — WAF Response Agent (SSH Forced Command)

Hardened, zero-dependency Python agent installed on any **Nginx + ModSecurity** node to execute atomic IP blocking/unblocking orchestrated by ORBIT SIEM.

## Security Guarantees
- **SSH Forced Command:** Dedicated `soc-agent` user cannot open an interactive shell or run arbitrary commands.
- **Strict 5-Command Interface:** Accepts only `block`, `unblock`, `status`, `list`, and `cleanup-expired`.
- **Input & Allowlist Defense:** Validates every IP with `ipaddress.ip_address` and refuses to block infrastructure allowlist IPs (`INFRA_ALLOWLIST`, `/etc/nginx/soc/allowlist.json`, or `WAF_INFRA_ALLOWLIST`).
- **Atomic Write + Auto-Rollback:** Backs up `blocklist.conf`, writes atomically, runs `nginx -t` before reloading, and immediately rolls back on any syntax/reload failure.
- **Preserves Manual Rules:** Only mutates lines tagged `# SOC_MANAGED`.

## Installation on Any Nginx + ModSecurity Node
1. Copy `agent.py` to `/opt/waf-agent/agent.py` (`chmod 755`, owned by `root:root`).
2. Create `/etc/nginx/soc/blocklist.conf` and add `include /etc/nginx/soc/blocklist.conf;` inside your Nginx `server {}` block.
3. Optional: add `nginx/nginx-log-format.conf` inside `http {}` in `/etc/nginx/nginx.conf` to emit `host="$host"` for `destination.domain` normalization.
4. Create restricted user `soc-agent`, install `ssh/sudoers-soc-agent` to `/etc/sudoers.d/soc-agent` (`chmod 440`), and configure `ssh/authorized_keys.example` with your SIEM Ed25519 public key.
