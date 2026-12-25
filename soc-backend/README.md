# ORBIT SIEM — Core Backend & Native Web Console

FastAPI backend, 6-rule Detection & Correlation Engine, Event Explorer, Alert Management, Incident Detail & Workflow, Detection Engineering (versioning, rollback, zero-side-effect Dry-Run), 3-Tier System Health, WAF Response Orchestrator, and self-hosted Web Console (`/ui`).

## Standalone Quickstart (Any Elasticsearch 8.x / 9.x Cluster)

```bash
cd soc-backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Edit .env with your ES_URL, ES_PASS, SOC_API_KEY, and SOC_READONLY_KEY

uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Open `http://localhost:8000/ui` and authenticate with `SOC_API_KEY` (Operator) or `SOC_READONLY_KEY` (Viewer Read-Only).

## Running Tests

```bash
cd soc-backend
PYTHONPATH=. pytest -v tests/test_security.py
```

## Directory Structure

- `app/api/` — FastAPI routers (`overview`, `events`, `alerts`, `detections`, `incidents`, `investigations`, `responses`, `nova_proxy`).
- `app/services/` — Core SIEM logic (`event_dedup`, `rule_manager`, `detection_service`, `alert_service`, `incident_service`, `response_service`, `overview_service`, `health_service`, `event_service`).
- `app/models/` — Pydantic v2 schemas for strict validation.
- `app/policies/` — Severity ranking, allowlist protection, and auto-block policy engine.
- `app/security/` — Constant-time `hmac.compare_digest` API Key auth and Viewer/Operator RBAC.
- `app/ui/` — Single-page Enterprise SOC Console + self-hosted Chart.js (`static/chart.umd.min.js`).
- `configs/` — Live-reloaded `detection-rules/rules.json` (MITRE ATT&CK mapped) and `response-policies/policy.json`.
