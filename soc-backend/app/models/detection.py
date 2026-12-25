from pydantic import BaseModel, Field, field_validator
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
