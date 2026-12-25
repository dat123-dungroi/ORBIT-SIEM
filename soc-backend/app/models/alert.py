from typing import Optional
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
