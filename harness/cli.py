"""Command line: `python -m harness call ...` and `python -m harness demo`."""
from __future__ import annotations

import argparse
import json
import sys

from .audit import AuditLog
from .core import Harness
from .policy import DEFAULT_POLICY_PATH
from .scenarios import run_all


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness", description="Secure agent execution harness (mock tools).")
    parser.add_argument("--policy", default=str(DEFAULT_POLICY_PATH), help="path to a policy TOML file")
    sub = parser.add_subparsers(dest="cmd", required=True)

    call = sub.add_parser("call", help="make one tool call as an agent")
    call.add_argument("--agent", required=True)
    call.add_argument("--tool", required=True)
    call.add_argument("--args", default="{}", help='JSON object, e.g. \'{"doc_id": "D-001"}\'')
    call.add_argument("--audit", action="store_true", help="print audit events to stderr")

    demo = sub.add_parser("demo", help="run the six assessment scenarios")
    demo.add_argument("--agent", help="replay every scenario's calls as this one agent")
    ns = parser.parse_args(argv)

    if ns.cmd == "call":
        try:
            args = json.loads(ns.args)
        except json.JSONDecodeError as exc:
            parser.error(f"--args is not valid JSON: {exc}")
        harness = Harness.from_policy(ns.policy, audit=AuditLog(stream=sys.stderr if ns.audit else None))
        result = harness.call(harness.session(ns.agent), ns.tool, args)
        print(json.dumps(result.to_dict(), indent=2))
        return 0 if result.ok else 1

    for scenario in run_all(ns.policy, as_agent=ns.agent):
        print(f"\n{scenario['title']}\n  {scenario['summary']}")
        for step in scenario["steps"]:
            flags = f" flags={step['flags']}" if step["flags"] else ""
            print(
                f"  {step['status'].upper():8} {step['agent']:14} {step['tool']:16} "
                f"{json.dumps(step['args'])[:58]:58} rule={step['rule']}{flags}"
            )
    return 0
