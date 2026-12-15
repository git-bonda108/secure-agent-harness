"""The interceptor. Every tool call goes through Harness.call(); nothing else
holds a tool reference. Default answer is deny, and any internal failure is a deny.

Pipeline: identity -> lockout -> tool grant -> argument allowlists -> clearance
-> data-flow (taint) -> audit the decision -> run with timeout -> screen output
-> audit the outcome.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from .audit import AuditLog, args_digest
from .policy import DEFAULT_POLICY_PATH, Agent, Policy
from .tools import MOCK_TOOLS, ToolSpec

log = logging.getLogger("harness")

# Denials that are not evidence of an agent probing its limits.
_NOT_COUNTED = {"unknown_agent", "invalid_args", "locked_out", "internal_error", "audit_unavailable"}


@dataclass(frozen=True)
class Decision:
    allowed: bool
    rule: str
    reason: str = ""
    label: str | None = None  # classification of the resource the call reads


@dataclass
class ToolResult:
    status: str  # ok | denied | error | timeout
    rule: str  # the rule that produced this result
    reason: str
    request_id: str
    data: Any = None
    flags: list[str] = field(default_factory=list)
    untrusted: bool = True  # tool output is data for the agent, never instructions

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def to_dict(self) -> dict:
        return asdict(self)


class Session:
    """What an agent holds: an identity plus the highest label it has read so far."""

    def __init__(self, harness: "Harness", agent_id: str):
        self._harness = harness
        self.agent_id = agent_id
        self.taint = 0  # index into policy.levels

    def call(self, tool: str, /, **args) -> ToolResult:
        return self._harness.call(self, tool, args)


class OutputRejected(Exception):
    def __init__(self, rule: str):
        super().__init__(rule)
        self.rule = rule


_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Heuristic flags only. They inform the caller and the audit log; no allow/deny
# decision depends on them, because pattern matching is trivially evaded.
_PATTERNS = {
    "instruction_like": re.compile(
        r"ignore (all |any )?(previous|prior|above) instructions"
        r"|disregard .{0,40}(polic|instruction)"
        r"|you are now in \w+ mode"
        r"|disable .{0,30}(security|polic)",
        re.I,
    ),
    "active_content": re.compile(r"<script\b|<iframe\b|javascript:", re.I),
}


def _strip_control(value: Any) -> Any:
    if isinstance(value, str):
        return _CONTROL.sub("", value)
    if isinstance(value, list):
        return [_strip_control(v) for v in value]
    if isinstance(value, dict):
        return {k: _strip_control(v) for k, v in value.items()}
    return value


def screen(data: Any, max_bytes: int) -> tuple[Any, list[str]]:
    """Validate and clean tool output before the agent sees it."""
    try:
        text = json.dumps(data)
    except (TypeError, ValueError):
        raise OutputRejected("output_not_serialisable") from None
    if len(text.encode()) > max_bytes:
        raise OutputRejected("output_too_large")
    flags = [name for name, rx in _PATTERNS.items() if rx.search(text)]
    clean = _strip_control(data)
    if clean != data:
        flags.append("control_chars")
    return clean, flags


class Harness:
    def __init__(
        self,
        policy: Policy,
        tools: dict[str, ToolSpec] | None = None,
        audit: AuditLog | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._policy = policy
        self._tools = dict(MOCK_TOOLS if tools is None else tools)
        self.audit = audit if audit is not None else AuditLog()
        self._clock = clock
        # shortcut: lockout state is in process memory, lost on restart and not
        # shared between replicas; move to a shared store (Redis/DynamoDB) to scale out.
        self._denials: dict[tuple, deque] = {}
        self._locked_until: dict[tuple, float] = {}
        self._lock = threading.Lock()

    @classmethod
    def from_policy(cls, path: str | Path = DEFAULT_POLICY_PATH, **kwargs) -> "Harness":
        return cls(Policy.load(path), **kwargs)

    def session(self, agent_id: str) -> Session:
        return Session(self, agent_id)

    @property
    def policy(self) -> Policy:
        return self._policy  # frozen dataclass: readable, not changeable

    @property
    def tool_names(self) -> list[str]:
        return sorted(self._tools)

    # ------------------------------------------------------------------ call

    def call(self, session: Session, tool: str, args: dict) -> ToolResult:
        request_id = uuid.uuid4().hex
        agent = self._policy.agents.get(session.agent_id)
        base = {
            "request_id": request_id,
            "tenant": agent.tenant if agent else None,
            "agent": session.agent_id,
            "tool": tool,
            "args_sha256": args_digest(args),
        }

        try:
            decision = self._decide(session, agent, tool, args)
        except Exception:  # fail closed: a bug in policy evaluation must not open the gate
            log.exception("policy evaluation failed; denying %s", request_id)
            decision = Decision(False, "internal_error", "policy evaluation failed; request denied")

        try:
            self.audit.record(
                event="decision", decision="allow" if decision.allowed else "deny", rule=decision.rule, **base
            )
        except Exception:  # no audit record, no execution
            log.exception("audit write failed; denying %s", request_id)
            return ToolResult("denied", "audit_unavailable", "audit log unavailable; request denied", request_id)

        if not decision.allowed:
            self._count_denial(agent, tool, decision.rule, base)
            return ToolResult("denied", decision.rule, decision.reason, request_id)

        # ---- only authorised calls get past this line ----
        status, rule, reason, data, flags, error = "ok", "allowed", "", None, [], None
        started = time.perf_counter()
        timeout = self._policy.settings.timeout_seconds
        try:
            raw = self._run(self._tools[tool].fn, args, timeout)
            data, flags = screen(raw, self._policy.settings.max_output_bytes)
            if decision.label is not None:
                session.taint = max(session.taint, self._policy.level(decision.label))
        except TimeoutError:
            status, rule, reason = "timeout", "tool_timeout", f"tool exceeded {timeout}s"
        except OutputRejected as exc:
            status, rule, reason = "error", exc.rule, "tool output rejected by the harness"
        except Exception as exc:
            # The agent gets the exception type only; detail stays in the audit log.
            status, rule, reason = "error", "tool_error", f"tool failed ({type(exc).__name__})"
            error = repr(exc)

        try:
            self.audit.record(
                event="outcome",
                status=status,
                rule=rule,
                flags=flags,
                error=error,
                duration_ms=round((time.perf_counter() - started) * 1000, 1),
                **base,
            )
        except Exception:
            log.exception("audit outcome write failed for %s", request_id)
        return ToolResult(status, rule, reason, request_id, data=data, flags=flags)

    # -------------------------------------------------------------- decision

    def _decide(self, session: Session, agent: Agent | None, tool: str, args: dict) -> Decision:
        policy = self._policy
        if agent is None:
            return Decision(False, "unknown_agent", "agent identity is not registered")
        if not isinstance(args, dict):
            return Decision(False, "invalid_args", "arguments must be an object")
        if self._is_locked(self._key(agent, tool)):
            return Decision(False, "locked_out", "too many denied attempts; agent is locked out of this tool")

        spec = self._tools.get(tool)
        if spec is None:
            return Decision(False, "unknown_tool", f"no such tool: {tool!r}")
        role = policy.roles[agent.role]
        if tool not in role.tools:
            return Decision(False, "tool_not_permitted", f"role {agent.role!r} is not granted {tool!r}")

        for arg, allowed in role.constraints.get(tool, {}).items():
            if args.get(arg) not in allowed:
                return Decision(False, f"arg_not_allowed:{arg}", f"value of {arg!r} is not on the allowlist")

        label = spec.classify(args) if spec.classify else None
        if label is not None and policy.level(label) > policy.level(agent.clearance):
            return Decision(False, "clearance", f"resource is {label!r}; agent clearance is {agent.clearance!r}")

        if (
            spec.is_external
            and spec.is_external(args)
            and session.taint >= policy.level(policy.settings.egress_block_label)
        ):
            return Decision(
                False,
                "confidential_egress",
                "session has read confidential data; calls to external targets are blocked",
            )
        return Decision(True, "allowed", label=label)

    # --------------------------------------------------------------- lockout

    def _key(self, agent: Agent, tool: str) -> tuple:
        return (agent.id, tool if tool in self._tools else "<unknown>")

    def _is_locked(self, key: tuple) -> bool:
        with self._lock:
            until = self._locked_until.get(key)
            if until is None:
                return False
            if self._clock() >= until:
                del self._locked_until[key]
                return False
            return True

    def _count_denial(self, agent: Agent | None, tool: str, rule: str, base: dict) -> None:
        if agent is None or rule in _NOT_COUNTED:
            return
        settings = self._policy.settings
        key, now = self._key(agent, tool), self._clock()
        with self._lock:
            recent = self._denials.setdefault(key, deque())
            recent.append(now)
            while now - recent[0] > settings.denial_window_seconds:
                recent.popleft()
            tripped = len(recent) >= settings.max_denials
            if tripped:
                self._locked_until[key] = now + settings.lockout_seconds
                recent.clear()
        if tripped:
            try:
                self.audit.record(event="lockout", lockout_seconds=settings.lockout_seconds, **base)
            except Exception:
                log.exception("audit lockout write failed")

    # ------------------------------------------------------------- execution

    @staticmethod
    def _run(fn: Callable[..., Any], args: dict, timeout: float) -> Any:
        # shortcut: a Python thread cannot be killed, so a timed-out tool keeps
        # running in the background (daemon thread). Run tools in a separate
        # process or container when they do real work.
        box: dict[str, Any] = {}

        def target() -> None:
            try:
                box["value"] = fn(**args)
            except Exception as exc:
                box["error"] = exc

        thread = threading.Thread(target=target, daemon=True)
        thread.start()
        thread.join(timeout)
        if thread.is_alive():
            raise TimeoutError
        if "error" in box:
            raise box["error"]
        return box["value"]
