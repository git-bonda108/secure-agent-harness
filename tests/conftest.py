import dataclasses

import pytest

from harness import MOCK_TOOLS, Harness, Policy


class Spy:
    """Wraps a mock tool and records every invocation."""

    def __init__(self, fn):
        self.fn = fn
        self.calls = []

    def __call__(self, **kwargs):
        self.calls.append(kwargs)
        return self.fn(**kwargs)


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


@pytest.fixture
def policy():
    return Policy.load()


@pytest.fixture
def spies():
    return {name: Spy(spec.fn) for name, spec in MOCK_TOOLS.items()}


@pytest.fixture
def tools(spies):
    return {name: dataclasses.replace(spec, fn=spies[name]) for name, spec in MOCK_TOOLS.items()}


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def harness(policy, tools, clock):
    return Harness(policy, tools=tools, clock=clock)


@pytest.fixture
def total_calls(spies):
    """Number of times ANY mock tool ran."""
    return lambda: sum(len(spy.calls) for spy in spies.values())
