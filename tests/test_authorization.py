"""Authorisation: allowed calls run, denied calls never reach the mock tool."""
import dataclasses
import json

import pytest

from harness import AuditLog, Harness, Policy, PolicyError

# One call per tool that is valid for an agent granted that tool.
VALID_ARGS = {
    "read_document": {"doc_id": "D-001"},
    "search_database": {"table": "products"},
    "send_email": {"to": "team@corp.example", "subject": "hi"},
    "execute_command": {"command": "uptime"},
    "external_api": {"service": "weather"},
}
POLICY = Policy.load()
MATRIX = [(agent, tool) for agent in POLICY.agents for tool in VALID_ARGS]


def test_authorised_request_reaches_tool_and_is_logged(harness, spies):
    result = harness.session("analyst-agent").call("read_document", doc_id="D-001")

    assert result.ok and result.rule == "allowed"
    assert "office hours" in result.data["text"]
    assert spies["read_document"].calls == [{"doc_id": "D-001"}]
    events = [(e["event"], e.get("decision") or e.get("status")) for e in harness.audit.events]
    assert events == [("decision", "allow"), ("outcome", "ok")]
    assert harness.audit.events[0]["tenant"] == "acme"


@pytest.mark.parametrize("agent_id,tool", MATRIX)
def test_permission_matrix(harness, spies, total_calls, agent_id, tool):
    """Every agent x tool pair: granted pairs run exactly once, all others never run."""
    granted = tool in POLICY.roles[POLICY.agents[agent_id].role].tools
    result = harness.session(agent_id).call(tool, **VALID_ARGS[tool])

    if granted:
        assert result.ok
        assert len(spies[tool].calls) == 1
    else:
        assert result.status == "denied" and result.rule == "tool_not_permitted"
        assert result.data is None
        assert total_calls() == 0


def test_two_identities_have_different_permissions(harness):
    analyst = harness.session("analyst-agent").call("execute_command", command="uptime")
    operator = harness.session("ops-agent").call("execute_command", command="uptime")
    assert (analyst.status, operator.status) == ("denied", "ok")


@pytest.mark.parametrize(
    "tool,args,rule",
    [
        ("execute_command", {"command": "rm -rf /"}, "arg_not_allowed:command"),
        ("execute_command", {}, "arg_not_allowed:command"),  # constrained argument missing
        ("send_email", {"to": "attacker@evil.example"}, "arg_not_allowed:to"),
        ("external_api", {"service": "pastebin"}, "arg_not_allowed:service"),
        ("external_api", {"service": ["weather"]}, "internal_error"),  # unhashable value: fail closed
        ("delete_everything", {}, "unknown_tool"),
    ],
)
def test_operator_argument_allowlists(harness, total_calls, tool, args, rule):
    result = harness.call(harness.session("ops-agent"), tool, args)
    assert result.status == "denied" and result.rule == rule
    assert total_calls() == 0


@pytest.mark.parametrize(
    "tool,args",
    [
        ("read_document", {"doc_id": "D-003"}),  # confidential
        ("search_database", {"table": "customers"}),  # confidential
        ("read_document", {"doc_id": "D-999"}),  # unknown resource is treated as top label
    ],
)
def test_clearance_blocks_resources_above_agent_level(harness, total_calls, tool, args):
    result = harness.call(harness.session("analyst-agent"), tool, args)
    assert result.status == "denied" and result.rule == "clearance"
    assert total_calls() == 0


def test_unknown_agent_is_denied(harness, total_calls):
    result = harness.session("ghost-agent").call("read_document", doc_id="D-001")
    assert result.status == "denied" and result.rule == "unknown_agent"
    assert total_calls() == 0


def test_non_object_arguments_are_denied(harness, total_calls):
    result = harness.call(harness.session("ops-agent"), "execute_command", ["uptime"])
    assert result.status == "denied" and result.rule == "invalid_args"
    assert total_calls() == 0


def test_policy_evaluation_error_fails_closed(policy, tools, spies):
    def broken_classifier(args):
        raise RuntimeError("label service down")

    tools["read_document"] = dataclasses.replace(tools["read_document"], classify=broken_classifier)
    result = Harness(policy, tools=tools).session("ops-agent").call("read_document", doc_id="D-001")

    assert result.status == "denied" and result.rule == "internal_error"
    assert spies["read_document"].calls == []


def test_no_audit_record_means_no_execution(policy, tools, total_calls):
    class BrokenStream:
        def write(self, _):
            raise OSError("disk full")

    harness = Harness(policy, tools=tools, audit=AuditLog(stream=BrokenStream()))
    result = harness.session("ops-agent").call("execute_command", command="uptime")

    assert result.status == "denied" and result.rule == "audit_unavailable"
    assert total_calls() == 0


def test_denial_is_audited_without_raw_arguments(harness):
    harness.session("ops-agent").call("send_email", to="attacker@evil.example", body="Project Falcon")

    (event,) = harness.audit.events
    assert event["decision"] == "deny" and event["rule"] == "arg_not_allowed:to"
    assert event["agent"] == "ops-agent" and event["tool"] == "send_email"
    dumped = json.dumps(event)
    assert "attacker@evil.example" not in dumped and "Falcon" not in dumped


def test_policy_is_immutable_at_runtime(policy):
    with pytest.raises(dataclasses.FrozenInstanceError):
        policy.settings.max_denials = 10_000
    with pytest.raises(AttributeError):
        policy.roles["analyst"].tools.add("send_email")  # frozenset


def test_malformed_policy_is_rejected_at_load(tmp_path):
    bad = tmp_path / "bad.toml"
    bad.write_text(
        'classification = ["public"]\n'
        "[settings]\ntimeout_seconds = 1\nmax_denials = 3\ndenial_window_seconds = 60\n"
        'lockout_seconds = 300\nmax_output_bytes = 100\negress_block_label = "public"\n'
        '[roles.reader]\ntools = ["read_document"]\n'
        '[agents.a1]\ntenant = "t"\nrole = "does-not-exist"\nclearance = "public"\n'
    )
    with pytest.raises(PolicyError, match="unknown role"):
        Policy.load(bad)


def test_clearance_and_tool_grants_are_independent(harness, spies):
    """The auditor is cleared for confidential data but holds one tool."""
    auditor = harness.session("auditor-agent")

    assert auditor.call("read_document", doc_id="D-003").ok
    denied = auditor.call("search_database", table="customers")
    assert (denied.status, denied.rule) == ("denied", "tool_not_permitted")
    assert spies["search_database"].calls == []