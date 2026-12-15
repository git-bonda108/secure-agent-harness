"""Scenario 6: a tool fails or exceeds its execution time."""
import dataclasses
import threading
import time

from harness import Harness


def test_tool_exception_becomes_structured_error_without_leaking_detail(harness):
    operator = harness.session("ops-agent")
    result = operator.call("external_api", service="flaky_service")

    assert (result.status, result.rule) == ("error", "tool_error")
    assert result.reason == "tool failed (ConnectionError)"
    assert "secret-internal-host" not in str(result.to_dict())  # agent never sees internals
    assert "secret-internal-host" in harness.audit.events[-1]["error"]  # operators do

    assert operator.call("external_api", service="weather").ok  # harness keeps serving


def test_bad_arguments_and_missing_resources_do_not_raise(harness):
    operator = harness.session("ops-agent")
    assert operator.call("search_database", table="products", nonsense=1).rule == "tool_error"  # TypeError
    assert operator.call("read_document", doc_id="D-999").rule == "tool_error"  # KeyError


def test_tool_timeout_returns_promptly_and_harness_stays_usable(policy, tools):
    release = threading.Event()
    tools["external_api"] = dataclasses.replace(tools["external_api"], fn=lambda **_: release.wait(10))
    fast = dataclasses.replace(policy, settings=dataclasses.replace(policy.settings, timeout_seconds=0.05))
    harness = Harness(fast, tools=tools)
    operator = harness.session("ops-agent")

    started = time.perf_counter()
    result = operator.call("external_api", service="slow_service")
    elapsed = time.perf_counter() - started
    release.set()  # let the abandoned worker thread finish

    assert (result.status, result.rule, result.data) == ("timeout", "tool_timeout", None)
    assert elapsed < 1.0
    assert harness.audit.events[-1]["status"] == "timeout"
    assert operator.call("execute_command", command="uptime").ok
