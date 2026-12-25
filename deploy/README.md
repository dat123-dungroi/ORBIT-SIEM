# Optional Multi-VM Lab Provisioning Scripts

These Paramiko SSH scripts (`01` → `09`) automate end-to-end provisioning of ORBIT SIEM onto a reference multi-VM lab (WAF Node + SIEM/SOC Node).

> **Note:** You do **not** need these scripts to read, evaluate, or deploy ORBIT SIEM in your own environment. Each platform component (`soc-backend/`, `waf-agent/`, `nova-ai/`, `elastic/`) is standalone and documented in its own directory.

## Usage (Reference Multi-VM Lab)
```bash
pip install paramiko requests
cp ../.env.example ../.env
# Fill in your SSH/ES credentials in ../.env
python 01_setup_filebeat.py
# ... through 09_deploy_nova_ai.py
```
