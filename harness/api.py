"""HTTP front for the harness: the same Harness.call() behind a network boundary.

This is the shape the gateway takes in ARCHITECTURE.md: agents in any language
or SDK send tool calls here and never hold a tool reference.

Demo limitations (see DECISIONS.md): agent_id is taken from the request body
with no authentication, and session/lockout state lives in process memory.
"""
from __future__ import annotations

from uuid import uuid4

from fastapi import FastAPI, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from .audit import AuditLog
from .core import Harness, Session
from .page import PAGE
from .scenarios import run_all

app = FastAPI(title="Secure Agent Execution Harness", version="0.1.0")

_harness = Harness.from_policy(audit=AuditLog(keep=500))
_sessions: dict[tuple[str, str], Session] = {}
_MAX_SESSIONS = 1000


class ToolCall(BaseModel):
    agent_id: str = Field(max_length=64)
    tool: str = Field(max_length=64)
    args: dict = Field(default_factory=dict)
    session_id: str | None = Field(default=None, max_length=64)


@app.post("/v1/tool-calls")
def tool_call(body: ToolCall) -> dict:
    """Always 200 with the decision in the body: a denial is a normal, expected answer."""
    session_id = body.session_id or uuid4().hex
    key = (body.agent_id, session_id)  # a session id cannot be reused under another identity
    session = _sessions.get(key)
    if session is None:
        if len(_sessions) >= _MAX_SESSIONS:
            _sessions.pop(next(iter(_sessions)))  # drop the oldest
        session = _sessions[key] = _harness.session(body.agent_id)
    result = _harness.call(session, body.tool, body.args)
    return {"session_id": session_id, **result.to_dict()}


@app.get("/v1/policy")
def policy() -> dict:
    p = _harness.policy
    return {
        "classification": list(p.levels),
        "agents": {a.id: {"tenant": a.tenant, "role": a.role, "clearance": a.clearance} for a in p.agents.values()},
        "roles": {
            name: {
                "tools": sorted(role.tools),
                "constraints": {t: {k: sorted(v) for k, v in c.items()} for t, c in role.constraints.items()},
            }
            for name, role in p.roles.items()
        },
        "tools": _harness.tool_names,
    }


@app.get("/v1/audit")
def audit(limit: int = Query(default=20, ge=1, le=200)) -> list[dict]:
    return list(_harness.audit.events)[-limit:]


@app.post("/v1/scenarios")
def scenarios() -> list[dict]:
    return run_all()


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index() -> str:
    return PAGE
