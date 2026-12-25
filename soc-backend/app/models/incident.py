from pydantic import BaseModel, Field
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
