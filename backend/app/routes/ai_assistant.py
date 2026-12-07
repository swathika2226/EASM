from typing import Any

from fastapi import APIRouter, Depends, Query, Response, status
from pymongo.database import Database

from app.authorization.permissions import get_current_user
from app.database.connection import get_database
from app.schemas.ai_assistant import (
    AiChatRequest,
    AiChatResponse,
    AiConversationDetail,
    AiConversationSummary,
)
from app.services import ai_assistant_service

router = APIRouter(prefix="/ai-assistant", tags=["AI Security Assistant"])


@router.post("/chat", response_model=AiChatResponse)
def chat_endpoint(
    payload: AiChatRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Query the evidence-grounded AI security assistant for an accessible business."""
    return ai_assistant_service.chat_with_assistant(db, payload, current_user)


@router.get("/conversations", response_model=list[AiConversationSummary])
def list_conversations_endpoint(
    business_id: str | None = Query(default=None),
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List saved AI conversations owned by the current user."""
    return ai_assistant_service.list_conversations(
        db, current_user, business_id=business_id
    )


@router.get(
    "/conversations/{conversation_id}",
    response_model=AiConversationDetail,
)
def get_conversation_endpoint(
    conversation_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Retrieve a persisted AI conversation transcript."""
    return ai_assistant_service.get_conversation_detail(
        db, conversation_id, current_user
    )


@router.delete(
    "/conversations/{conversation_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_conversation_endpoint(
    conversation_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> Response:
    """Delete a saved AI conversation owned by the current user."""
    ai_assistant_service.delete_conversation(db, conversation_id, current_user)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
