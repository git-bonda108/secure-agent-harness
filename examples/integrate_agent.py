"""How another team puts its agent behind the harness.

Run from the repository root:  python examples/integrate_agent.py

Three steps: register your tools, write a policy file, give the agent a session.
The agent code never imports the tool functions.
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harness import AuditLog, Harness, ToolSpec  # noqa: E402

# 1. Your tools. Declare the label of what a call reads and whether it leaves the organisation.
TICKETS = {"T-1": {"label": "internal", "title": "Printer on fire"}}


def get_ticket(ticket_id: str) -> dict:
    return {"ticket_id": ticket_id, "title": TICKETS[ticket_id]["title"]}


def post_to_chat(channel: str, text: str) -> dict:
    return {"posted": True, "channel": channel}


TOOLS = {
    "get_ticket": ToolSpec(get_ticket, classify=lambda a: TICKETS.get(a.get("ticket_id"), {}).get("label", "confidential")),
    "post_to_chat": ToolSpec(post_to_chat, is_external=lambda a: False),
}

# 2. Your policy: who may call what, with which argument values.
POLICY = """
classification = ["public", "internal", "confidential"]

[settings]
timeout_seconds = 2.0
max_denials = 3
denial_window_seconds = 60
lockout_seconds = 300
max_output_bytes = 20000
egress_block_label = "confidential"

[roles.helpdesk]
tools = ["get_ticket", "post_to_chat"]
[roles.helpdesk.constraints.post_to_chat]
channel = ["#helpdesk"]

[agents.helpdesk-bot]
tenant = "acme"
role = "helpdesk"
clearance = "internal"
"""

with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as fh:
    fh.write(POLICY)

# 3. The agent gets a session and nothing else. Audit events go to stderr as JSON lines.
harness = Harness.from_policy(fh.name, tools=TOOLS, audit=AuditLog(stream=sys.stderr))
agent = harness.session("helpdesk-bot")


def run_agent(session) -> None:
    """Stand-in for an LLM loop: it only ever sees `session.call`."""
    for tool, args in [
        ("get_ticket", {"ticket_id": "T-1"}),
        ("post_to_chat", {"channel": "#helpdesk", "text": "Looking at T-1"}),
        ("post_to_chat", {"channel": "#all-company", "text": "hello"}),  # not on the allowlist
    ]:
        result = session.call(tool, **args)
        print(f"{tool:14} -> {result.status:7} rule={result.rule} data={result.data}")


run_agent(agent)
