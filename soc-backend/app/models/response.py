from pydantic import BaseModel, Field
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
