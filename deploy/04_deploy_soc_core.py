import paramiko
import secrets
import os
from lab_env import load_env, require_env

load_env()
SIEM_HOST = os.getenv('SIEM_HOST', '192.168.26.155')
SIEM_USER = os.getenv('SIEM_SSH_USER', 'ubuntu')
SIEM_PASS = require_env('SIEM_SSH_PASS')
WAF_HOST = os.getenv('WAF_HOST', '192.168.26.152')
ES_USER = os.getenv('ES_USER', 'elastic')
ES_PASS = require_env('ES_PASS')

siem = paramiko.SSHClient()
siem.set_missing_host_key_policy(paramiko.AutoAddPolicy())
siem.connect(SIEM_HOST, username=SIEM_USER, password=SIEM_PASS)

# Generate strong API keys once if not already present on SIEM
stdin, stdout, _ = siem.exec_command("cat /opt/soc-platform/secrets/soc.env 2>/dev/null || true")
existing_env = stdout.read().decode().strip()

if "SOC_API_KEY=" in existing_env:
    # parse existing keys & cert path
    env_dict = {}
    for line in existing_env.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            env_dict[k.strip()] = v.strip()
    admin_key = env_dict.get("SOC_API_KEY", secrets.token_hex(24))
    readonly_key = env_dict.get("SOC_READONLY_KEY", secrets.token_hex(24))
    es_ca_cert = env_dict.get("ES_CA_CERT", "/opt/soc-platform/secrets/es_http_ca.crt")
else:
    admin_key = secrets.token_hex(24)
    readonly_key = secrets.token_hex(24)
    es_ca_cert = "/opt/soc-platform/secrets/es_http_ca.crt"

FILES = {}

FILES["/opt/soc-platform/secrets/soc.env"] = f"""ES_URL=https://{SIEM_HOST}:9200
ES_USER={ES_USER}
ES_PASS={ES_PASS}
ES_CA_CERT={es_ca_cert}
SOC_API_KEY={admin_key}
SOC_READONLY_KEY={readonly_key}
WAF_HOST={WAF_HOST}
WAF_USER=soc-agent
WAF_SSH_KEY=/opt/soc-platform/secrets/waf_agent_ed25519
WAF_NODE_NAME=ubuntuwaf
"""

FILES["/opt/soc-platform/configs/response-policies/policy.json"] = """{
  "allowlist": [
    "127.0.0.1",
    "::1",
    "192.168.26.1",
    "192.168.26.2",
    "192.168.26.152",
    "192.168.26.154",
    "192.168.26.155",
    "192.168.26.254"
  ],
  "managed_waf_targets": [
    "192.168.26.152",
    "192.168.26.154",
    "ubuntuwaf",
    "lab.local"
  ],
  "auto_block_enabled": true,
  "auto_block_min_severity": "critical",
  "confidence_threshold": 80,
  "default_ttl_minutes": 15,
  "max_blocked_ips": 50
}
"""

FILES["/opt/soc-platform/configs/detection-rules/rules.json"] = """{
  "version": 1,
  "updated_at": "2026-12-25T00:00:00+00:00",
  "updated_by": "system",
  "scan_interval_seconds": 10,
  "rules": [
    {
      "id": "DET-001",
      "name": "Single SQLi Detection",
      "description": "Triggers when a source IP generates at least one ModSecurity SQL Injection event.",
      "severity": "medium",
      "confidence": 75,
      "window_minutes": 10,
      "threshold": 1,
      "enabled": true,
      "mitre_attack": {"tactic": "Initial Access", "technique_id": "T1190", "technique_name": "Exploit Public-Facing Application"}
    },
    {
      "id": "DET-002",
      "name": "Repeated SQLi",
      "description": "Triggers when a source IP sends repeated SQL Injection attempts exceeding threshold within window.",
      "severity": "high",
      "confidence": 85,
      "window_minutes": 1,
      "threshold": 5,
      "enabled": true,
      "mitre_attack": {"tactic": "Initial Access", "technique_id": "T1190", "technique_name": "Exploit Public-Facing Application"}
    },
    {
      "id": "DET-003",
      "name": "Multi-Vector Attack",
      "description": "Triggers when a source IP launches multiple distinct web attack classes within the correlation window.",
      "severity": "high",
      "confidence": 85,
      "window_minutes": 5,
      "distinct_threshold": 3,
      "enabled": true,
      "mitre_attack": {"tactic": "Initial Access", "technique_id": "T1190", "technique_name": "Exploit Public-Facing Application"}
    },
    {
      "id": "DET-004",
      "name": "Reconnaissance Followed by Exploitation",
      "description": "Correlates scanner or protocol reconnaissance followed by web exploitation from the same IP.",
      "severity": "high",
      "confidence": 80,
      "window_minutes": 10,
      "threshold": 1,
      "enabled": true,
      "mitre_attack": {"tactic": "Reconnaissance", "technique_id": "T1595.002", "technique_name": "Active Scanning: Vulnerability Scanning"}
    },
    {
      "id": "DET-005",
      "name": "Critical Exploitation Attempt",
      "description": "Triggers on confirmed RCE/PHP/Java injection or high-volume exploitation burst within 2 minutes.",
      "severity": "critical",
      "confidence": 92,
      "window_minutes": 2,
      "high_volume_threshold": 10,
      "enabled": true,
      "mitre_attack": {"tactic": "Execution", "technique_id": "T1059", "technique_name": "Command and Scripting Interpreter"}
    },
    {
      "id": "DET-006",
      "name": "Suspicious Requests Reaching Backend",
      "description": "Triggers when a WAF ALERT-matched request receives HTTP 200/500 from the protected backend.",
      "severity": "high",
      "confidence": 75,
      "window_minutes": 10,
      "threshold": 1,
      "enabled": true,
      "mitre_attack": {"tactic": "Defense Evasion", "technique_id": "T1562", "technique_name": "Impair Defenses"}
    }
  ]
}
"""

FILES["/opt/soc-platform/requirements.txt"] = """fastapi
uvicorn
requests
pydantic
pytest
httpx
"""

FILES["/opt/soc-platform/app/__init__.py"] = ""
FILES["/opt/soc-platform/app/api/__init__.py"] = ""
FILES["/opt/soc-platform/app/services/__init__.py"] = ""
FILES["/opt/soc-platform/app/policies/__init__.py"] = ""
FILES["/opt/soc-platform/app/models/__init__.py"] = ""
FILES["/opt/soc-platform/app/security/__init__.py"] = ""

FILES["/opt/soc-platform/app/config.py"] = '''import os
import json

BASE_DIR = "/opt/soc-platform"
ENV_FILE = os.path.join(BASE_DIR, "secrets", "soc.env")
POLICY_FILE = os.path.join(BASE_DIR, "configs", "response-policies", "policy.json")
RULES_FILE = os.path.join(BASE_DIR, "configs", "detection-rules", "rules.json")

def load_env():
    if os.path.exists(ENV_FILE):
        with open(ENV_FILE, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#") and "=" in s:
                    k, v = s.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip())

load_env()

class Settings:
    ES_URL: str = os.environ.get("ES_URL", "https://192.168.26.155:9200")
    ES_USER: str = os.environ.get("ES_USER", "elastic")
    ES_PASS: str = os.environ.get("ES_PASS", "")
    ES_CA_CERT: str = os.environ.get("ES_CA_CERT", "/opt/soc-platform/secrets/es_http_ca.crt")
    SOC_API_KEY: str = os.environ.get("SOC_API_KEY", "")
    SOC_READONLY_KEY: str = os.environ.get("SOC_READONLY_KEY", "")
    WAF_HOST: str = os.environ.get("WAF_HOST", "192.168.26.152")
    WAF_USER: str = os.environ.get("WAF_USER", "soc-agent")
    WAF_SSH_KEY: str = os.environ.get("WAF_SSH_KEY", "/opt/soc-platform/secrets/waf_agent_ed25519")
    WAF_NODE_NAME: str = os.environ.get("WAF_NODE_NAME", "ubuntuwaf")

    @staticmethod
    def get_policy() -> dict:
        with open(POLICY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)

    @staticmethod
    def get_rules_config() -> dict:
        with open(RULES_FILE, "r", encoding="utf-8") as f:
            return json.load(f)

settings = Settings()
'''

FILES["/opt/soc-platform/app/security/authentication.py"] = '''import hmac
from fastapi import Header, HTTPException, Security
from fastapi.security import APIKeyHeader
from app.config import settings

api_key_header = APIKeyHeader(name="X-SOC-API-Key", auto_error=False)

class AuthUser:
    def __init__(self, username: str, role: str):
        self.username = username
        self.role = role

def authenticate(
    x_soc_api_key: str = Security(api_key_header),
    authorization: str = Header(default=None),
) -> AuthUser:
    token = x_soc_api_key
    if not token and authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()

    if not token:
        raise HTTPException(status_code=401, detail="Missing authentication token")

    if settings.SOC_API_KEY and hmac.compare_digest(token, settings.SOC_API_KEY):
        return AuthUser(username="soc-operator", role="admin")
    if settings.SOC_READONLY_KEY and hmac.compare_digest(token, settings.SOC_READONLY_KEY):
        return AuthUser(username="soc-viewer", role="readonly")

    raise HTTPException(status_code=401, detail="Invalid API key")
'''

FILES["/opt/soc-platform/app/security/authorization.py"] = '''from fastapi import Depends, HTTPException
from app.security.authentication import AuthUser, authenticate

def require_operator(user: AuthUser = Depends(authenticate)) -> AuthUser:
    if user.role not in ("admin", "operator"):
        raise HTTPException(status_code=403, detail="Insufficient permissions for this operation")
    return user

def require_viewer(user: AuthUser = Depends(authenticate)) -> AuthUser:
    return user
'''

FILES["/opt/soc-platform/app/models/incident.py"] = '''from pydantic import BaseModel, Field
from typing import List, Optional

VALID_SEVERITIES = ["low", "medium", "high", "critical"]
VALID_STATUSES = ["NEW", "INVESTIGATING", "CONTAINED", "RESOLVED", "CLOSED", "FALSE_POSITIVE"]

class IncidentCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    severity: str = Field(..., pattern="^(low|medium|high|critical)$")
    source_ip: str
    target: str = "192.168.26.154"
    attack_types: List[str] = []
    detection_rules: List[str] = []
    alert_ids: List[str] = []
    evidence_event_ids: List[str] = []
    waf_rule_ids: List[str] = []
    urls: List[str] = []
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    event_count: int = 1
    notes: Optional[str] = None

class IncidentUpdate(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    assigned_to: Optional[str] = None
    notes: Optional[str] = None
    resolution: Optional[str] = Field(default=None, max_length=2000)
    closing_reason: Optional[str] = Field(default=None, max_length=120)

class IncidentNoteCreate(BaseModel):
    content: str = Field(..., min_length=2, max_length=1500)
'''

FILES["/opt/soc-platform/app/models/response.py"] = '''from pydantic import BaseModel, Field
from typing import Optional

class BlockRequest(BaseModel):
    incident_id: str = Field(..., min_length=3, max_length=64)
    source_ip: str = Field(..., min_length=3, max_length=64)
    waf_target: str = Field(default="192.168.26.152")
    reason: str = Field(..., min_length=3, max_length=300)
    severity: str = Field(..., pattern="^(low|medium|high|critical)$")
    ttl_minutes: int = Field(default=15, ge=0, le=10080)
    idempotency_key: str = Field(..., min_length=4, max_length=128)

class UnblockRequest(BaseModel):
    incident_id: Optional[str] = None
    source_ip: str = Field(..., min_length=3, max_length=64)
    waf_target: str = Field(default="192.168.26.152")
    reason: str = Field(default="Manual unblock by SOC operator", max_length=300)
    idempotency_key: str = Field(..., min_length=4, max_length=128)
'''

FILES["/opt/soc-platform/app/policies/severity.py"] = '''SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

def max_severity(s1: str, s2: str) -> str:
    r1 = SEVERITY_RANK.get((s1 or "low").lower(), 1)
    r2 = SEVERITY_RANK.get((s2 or "low").lower(), 1)
    return s1.lower() if r1 >= r2 else s2.lower()
'''

FILES["/opt/soc-platform/app/policies/allowlist.py"] = '''import ipaddress
from typing import Tuple, Optional
from app.config import settings

def validate_ip(ip_str: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(ip_str.strip()))
    except ValueError:
        return None

def is_allowlisted(ip_str: str) -> Tuple[bool, str]:
    valid = validate_ip(ip_str)
    if not valid:
        return False, "Invalid IP"
    policy = settings.get_policy()
    allowlist = set(policy.get("allowlist", []))
    if valid in allowlist:
        return True, f"IP {valid} is protected by SOC allowlist"
    return False, ""
'''

FILES["/opt/soc-platform/app/policies/response_policy.py"] = '''from typing import Tuple
from app.config import settings
from app.policies.allowlist import validate_ip, is_allowlisted

def evaluate_auto_block(incident: dict, confidence: int, waf_target: str, current_blocked_count: int) -> Tuple[bool, str]:
    policy = settings.get_policy()
    if not policy.get("auto_block_enabled", False):
        return False, "Auto-block disabled by policy"

    sev = (incident.get("severity") or "").lower()
    if sev != policy.get("auto_block_min_severity", "critical"):
        return False, f"Severity {sev} below auto-block threshold"

    if confidence < policy.get("confidence_threshold", 80):
        return False, f"Confidence {confidence} below threshold"

    ip = validate_ip(incident.get("source_ip", ""))
    if not ip:
        return False, "Invalid source IP"

    blocked_allow, reason = is_allowlisted(ip)
    if blocked_allow:
        return False, reason

    if waf_target not in policy.get("managed_waf_targets", []):
        return False, f"Target {waf_target} is not a managed WAF"

    if incident.get("status") == "CONTAINED" and incident.get("response_status") == "VERIFIED":
        return False, "Incident is already contained and verified"

    if current_blocked_count >= policy.get("max_blocked_ips", 50):
        return False, "Max blocked IPs limit reached"

    return True, "Policy satisfied for automated block"
'''

FILES["/opt/soc-platform/app/models/detection.py"] = '''from pydantic import BaseModel, Field, field_validator
from typing import List, Optional, Dict

VALID_RULE_SEVERITIES = ("low", "medium", "high", "critical")


class MitreMapping(BaseModel):
    tactic: str = Field(..., min_length=2, max_length=80)
    technique_id: str = Field(..., min_length=2, max_length=32)
    technique_name: str = Field(..., min_length=2, max_length=120)


class DetectionRuleModel(BaseModel):
    id: str = Field(..., pattern="^DET-[0-9]{3}$")
    name: str = Field(..., min_length=3, max_length=120)
    description: str = Field(default="", max_length=400)
    logic_explanation: Optional[str] = Field(default="", max_length=1200)
    false_positive_notes: Optional[str] = Field(default="", max_length=1200)
    severity: str = Field(..., pattern="^(low|medium|high|critical)$")
    confidence: int = Field(..., ge=1, le=100)
    enabled: bool = True
    window_minutes: int = Field(default=10, ge=1, le=1440)
    threshold: Optional[int] = Field(default=None, ge=1, le=10000)
    distinct_threshold: Optional[int] = Field(default=None, ge=2, le=50)
    high_volume_threshold: Optional[int] = Field(default=None, ge=1, le=10000)
    mitre_attack: Optional[MitreMapping] = None


class RulesConfigModel(BaseModel):
    version: int = Field(default=1, ge=1)
    updated_at: Optional[str] = None
    updated_by: str = Field(default="system", max_length=64)
    scan_interval_seconds: int = Field(default=10, ge=5, le=300)
    rules: List[DetectionRuleModel] = Field(..., min_length=1)

    @field_validator("rules")
    @classmethod
    def check_unique_ids(cls, v: List[DetectionRuleModel]) -> List[DetectionRuleModel]:
        ids = [r.id for r in v]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate rule IDs are not permitted")
        return v


class RuleUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=3, max_length=120)
    description: Optional[str] = Field(default=None, max_length=400)
    logic_explanation: Optional[str] = Field(default=None, max_length=1200)
    false_positive_notes: Optional[str] = Field(default=None, max_length=1200)
    severity: Optional[str] = Field(default=None, pattern="^(low|medium|high|critical)$")
    confidence: Optional[int] = Field(default=None, ge=1, le=100)
    enabled: Optional[bool] = None
    window_minutes: Optional[int] = Field(default=None, ge=1, le=1440)
    threshold: Optional[int] = Field(default=None, ge=1, le=10000)
    distinct_threshold: Optional[int] = Field(default=None, ge=2, le=50)
    high_volume_threshold: Optional[int] = Field(default=None, ge=1, le=10000)
    mitre_attack: Optional[MitreMapping] = None
    change_note: Optional[str] = Field(default=None, max_length=240)


class RuleDryRunRequest(BaseModel):
    lookback_minutes: int = Field(default=60, ge=1, le=43200)
    override: Optional[RuleUpdateRequest] = None
'''

FILES["/opt/soc-platform/app/models/alert.py"] = '''from typing import Optional
from pydantic import BaseModel, Field

VALID_ALERT_STATUSES = ("OPEN", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE")
VALID_ALERT_SEVERITIES = ("low", "medium", "high", "critical")


class AlertUpdateRequest(BaseModel):
    status: Optional[str] = Field(default=None, pattern="^(OPEN|ACKNOWLEDGED|INVESTIGATING|RESOLVED|FALSE_POSITIVE)$")
    severity: Optional[str] = Field(default=None, pattern="^(low|medium|high|critical)$")
    assigned_to: Optional[str] = Field(default=None, max_length=64)
    acknowledged: Optional[bool] = None
    notes: Optional[str] = Field(default=None, max_length=1000)
    reason: Optional[str] = Field(default=None, max_length=300)


class AlertAcknowledgeRequest(BaseModel):
    note: Optional[str] = Field(default=None, max_length=300)


class AlertLinkIncidentRequest(BaseModel):
    incident_id: str = Field(..., min_length=3, max_length=64)
    note: Optional[str] = Field(default=None, max_length=300)
'''

# Preserve existing rules.json if already configured on SIEM (prevents resetting rule versions)
_, _rules_chk, _ = siem.exec_command("test -f /opt/soc-platform/configs/detection-rules/rules.json && echo EXISTS || echo MISSING")
if _rules_chk.read().decode().strip() == "EXISTS":
    FILES.pop("/opt/soc-platform/configs/detection-rules/rules.json", None)

# Ensure directories exist on SIEM
_, _mk_out, _ = siem.exec_command("mkdir -p /opt/soc-platform/app/api /opt/soc-platform/app/services /opt/soc-platform/app/policies /opt/soc-platform/app/models /opt/soc-platform/app/security /opt/soc-platform/configs/detection-rules/history /opt/soc-platform/configs/response-policies /opt/soc-platform/tests /opt/soc-platform/logs /opt/soc-platform/secrets /opt/soc-platform/backups")
_mk_out.channel.recv_exit_status()

sftp = siem.open_sftp()
for path, content in FILES.items():
    with sftp.file(path, "w") as f:
        f.write(content)
sftp.close()

_, _ch_out, _ = siem.exec_command("chmod 600 /opt/soc-platform/secrets/soc.env")
_ch_out.channel.recv_exit_status()
print("PART 1 FILES WRITTEN OK")
siem.close()
