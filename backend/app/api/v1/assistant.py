from typing import Annotated, Any

from fastapi import APIRouter, Depends

from app.api.deps import DB, require
from app.core.config import get_settings
from app.schemas import ChatIn
from app.services import audit
from app.services import tools as registry
from app.services.llm import agent
from app.services.rbac import Principal

router = APIRouter(prefix="/assistant", tags=["assistant"])


@router.get("/status")
def status(p: Annotated[Principal, Depends(require("assistant:use"))]) -> dict[str, Any]:
    s = get_settings()
    configured = s.llm_provider != "none" and bool(s.llm_base_url and s.llm_model)
    return {
        "configured": configured,
        "provider": s.llm_provider,
        "model": s.llm_model,
        "agent_enabled": s.assistant_agent_enabled,
        "tools": [t.name for t in registry.available(p)] if s.assistant_agent_enabled else [],
    }


@router.post("/chat")
def chat(body: ChatIn, db: DB, p: Annotated[Principal, Depends(require("assistant:use"))]) -> dict[str, Any]:
    history = [m.model_dump() for m in body.messages]
    result = agent.run(p, db, history)
    # Content is not audited (personal data); the tools used are.
    audit.record(db, "assistant.chat", "success", actor=p.user, ip=p.ip, details={"tools": [s["tool"] for s in result.steps]})
    return {"reply": result.reply, "steps": result.steps}
