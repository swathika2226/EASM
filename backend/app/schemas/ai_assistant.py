from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class AiChatRequest(BaseModel):
    """Input message for the evidence-based SentinelScope AI Security Assistant."""

    business_id: str = Field(..., min_length=1)
    message: str = Field(..., min_length=2, max_length=2000)
    conversation_id: str | None = None
    allow_fallback: bool = False


class AiMessageEntry(BaseModel):
    """Single user or assistant turn in a persisted AI conversation."""

    role: Literal["user", "assistant"]
    content: str
    timestamp: datetime
    cited_finding_ids: list[str] = Field(default_factory=list)
    cited_asset_names: list[str] = Field(default_factory=list)


class AiChatResponse(BaseModel):
    """Response returned after generating a grounded AI answer."""

    conversation_id: str
    business_id: str
    provider: str
    model: str
    reply: str
    cited_finding_ids: list[str] = Field(default_factory=list)
    cited_asset_names: list[str] = Field(default_factory=list)
    evidence_summary: dict[str, int]
    fallback_used: bool = False
    fallback_reason: str | None = None
    created_at: datetime


class AiConversationSummary(BaseModel):
    """Conversation metadata for list view."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    title: str
    provider: str
    model: str
    fallback_used: bool = False
    fallback_reason: str | None = None
    message_count: int
    created_at: datetime
    updated_at: datetime


class AiConversationDetail(AiConversationSummary):
    """Full persisted conversation including turns."""

    messages: list[AiMessageEntry] = Field(default_factory=list)
