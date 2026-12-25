from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    conversation_id: Optional[str] = None
    username: str = "soc-operator"


class ToolActivity(BaseModel):
    tool_name: str
    status: str
    summary: str
    duration_ms: int


class ToolResult(BaseModel):
    tool_name: str
    ok: bool
    data: Optional[Any] = None
    error: Optional[str] = None
    duration_ms: int


class ChatResponse(BaseModel):
    ok: bool
    conversation_id: str
    reply: str
    model: str
    status: str = "success"
    degraded: bool = False
    error_code: Optional[str] = None
    tool_activities: List[ToolActivity] = []
    duration_ms: int = 0
