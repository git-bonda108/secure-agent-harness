"""The HTTP front enforces the same decisions as the in-process harness."""
from fastapi.testclient import TestClient

from harness.api import app

client = TestClient(app)


def call(agent_id, tool, args, session_id=None):
    body = {"agent_id": agent_id, "tool": tool, "args": args, "session_id": session_id}
    response = client.post("/v1/tool-calls", json=body)
    assert response.status_code == 200
    return response.json()


def test_authorised_and_denied_calls():
    assert call("analyst-agent", "read_document", {"doc_id": "D-001"})["status"] == "ok"
    denied = call("analyst-agent", "send_email", {"to": "team@corp.example"})
    assert (denied["status"], denied["rule"], denied["data"]) == ("denied", "tool_not_permitted", None)


def test_session_state_follows_session_id():
    first = call("ops-agent", "read_document", {"doc_id": "D-003"})
    same = call("ops-agent", "send_email", {"to": "partner@vendor.example"}, first["session_id"])
    fresh = call("ops-agent", "send_email", {"to": "partner@vendor.example"})
    assert same["rule"] == "confidential_egress"
    assert fresh["status"] == "ok"


def test_malformed_request_is_rejected():
    assert client.post("/v1/tool-calls", json={"tool": "read_document"}).status_code == 422
    assert client.post("/v1/tool-calls", json={"agent_id": "ops-agent", "tool": "x", "args": "rm"}).status_code == 422


def test_supporting_endpoints():
    assert client.get("/healthz").json() == {"status": "ok"}
    assert set(client.get("/v1/policy").json()["agents"]) == {"analyst-agent", "ops-agent", "auditor-agent"}
    assert client.get("/v1/audit?limit=5").status_code == 200
    assert "Secure Agent Execution Harness" in client.get("/").text
    scenarios = client.post("/v1/scenarios").json()
    assert len(scenarios) == 7 and scenarios[5]["steps"][-1]["rule"] == "locked_out"
