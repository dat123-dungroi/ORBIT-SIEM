# ORBIT SIEM — NOVA AI Read-Only Investigation Assistant

Fault-isolated FastAPI microservice (`127.0.0.1:8001`) providing contextual threat investigation for SOC analysts using **9 strictly read-only tools** and `SOC_READONLY_KEY`.

## Security & Isolation Guarantees
- **Process Fault Isolation:** Runs independently from `soc-backend`. If NOVA stops, loses internet connectivity, or hits API quota limits, all SIEM ingestion, detection, triage, and WAF blocking remain 100% operational.
- **Read-Only Allowlist (`app/security/permissions.py`):** Explicitly allows 9 read-only tools and blocks dangerous command/mutation patterns (`shell`, `exec`, `block_ip`, `delete`, `write`, etc.).
- **Backend RBAC Enforcement:** Only holds `SOC_READONLY_KEY` (`role: readonly`), so mutating endpoints reject requests with `HTTP 403`.
- **Secret Scrubbing & Audit Trail:** Redacts API keys and Bearer tokens before writing `logs/audit.log`.

## Quickstart & Safety Tests

```bash
cd nova-ai
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env

# Run read-only allowlist & secret-scrubbing unit tests (offline, no API key required)
PYTHONPATH=. pytest -v tests/test_nova_safety.py

# Start isolated service
uvicorn app.main:app --host 127.0.0.1 --port 8001 --workers 1
```
