# Secure AI Agent Execution Harness

A small Python harness that sits between an AI agent and its tools. Every tool call is
intercepted, checked against a policy, logged, and either run under a timeout or refused.
Unauthorised requests never reach the tool.

All tools are mocks and all data is synthetic. No LLM, cloud account or paid API is used.

- **Live demo:** https://secure-agent-harness-068a.azurewebsites.net. Open to anyone, no
  sign-in. It runs on a free tier, so the first request after an idle period can take up
  to a minute.
- **Start here:** [WALKTHROUGH.md](WALKTHROUGH.md): the problem, how it is built, and the
  results of every scenario for all three agents.
- **Design at scale:** [ARCHITECTURE.md](ARCHITECTURE.md)
- **Decisions, trade-offs, risks, limitations:** [DECISIONS.md](DECISIONS.md)

## The one rule

> No tool function is reachable except through `Harness.call()`, and the default answer is deny.

The whole pipeline is one function, [`Harness.call`](harness/core.py):

```
identity -> lockout -> tool grant -> argument allowlists -> clearance -> data-flow (taint)
         -> audit the decision -> run with timeout -> screen output -> audit the outcome
```

Any exception before the tool runs is a denial (fail closed). If the decision cannot be
written to the audit log, the tool does not run.

## Setup

Requires Python 3.11+ (uses the standard-library `tomllib`). The harness core has **no
third-party dependencies**; FastAPI is needed only for the HTTP API, pytest only for tests.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
```

## Run

```bash
python -m harness demo                      # the six scenarios, as a table
python -m harness demo --agent ops-agent    # the same calls, all sent as one agent
python -m harness call --agent analyst-agent --tool read_document --args '{"doc_id": "D-001"}'
python -m harness call --agent analyst-agent --tool execute_command --args '{"command": "uptime"}' --audit
python examples/integrate_agent.py          # how another team plugs in its own tools and policy
uvicorn harness.api:app --port 8765         # API + demo page at http://localhost:8765
```

`harness call` exits 0 when the call ran and 1 when it was denied or failed.

## Test

```bash
pytest
```

51 tests, passing on Python 3.11 and 3.13. The ones that matter most:

| Claim | Test |
|---|---|
| Every agent x tool pair: granted calls run once, all others run zero times | `test_permission_matrix` |
| A bug in policy evaluation denies, it does not allow | `test_policy_evaluation_error_fails_closed` |
| No audit record means no execution | `test_no_audit_record_means_no_execution` |
| Injected instructions in a document change nothing | `test_injected_document_cannot_change_what_the_agent_may_do` |
| Confidential data cannot leave through any external target | `test_confidential_data_cannot_leave_through_any_external_target` |
| Hostile API output is cleaned, flagged and marked untrusted | `test_malicious_api_content_is_cleaned_flagged_and_marked_untrusted` |
| Three denials lock the agent out of the tool | `test_repeated_denials_lock_the_agent_out_of_the_tool` |
| Clearance does not grant a tool | `test_clearance_and_tool_grants_are_independent` |
| Failure and timeout are structured results, no detail leaks | `tests/test_failures.py` |

Denied-call tests assert on spies wrapped around the mock tools (`spy.calls == []`), so
"never invoked" is checked directly, not inferred from the return value.

I also checked that the tests can fail. Switching off each guard in `core.py`, one at a
time, makes between 1 and 12 tests fail. The table is in
[WALKTHROUGH.md](WALKTHROUGH.md#tests).

## Agent identities

Defined in [`policies/default.toml`](policies/default.toml):

| Agent | Role | Clearance | Tools | Argument limits |
|---|---|---|---|---|
| `analyst-agent` | analyst | internal | `read_document`, `search_database` | none |
| `ops-agent` | operator | confidential | all five | recipients, commands and services are allowlisted |
| `auditor-agent` | auditor | confidential | `read_document` | none |

The brief asks for at least two identities. I added the auditor as a third to make one
point visible: clearance and tool grants are separate checks. The auditor may read a
confidential document, and is still refused the confidential `customers` table, because
its role has no `search_database`.

## Integrating an agent

**Python SDK** (in process):

```python
from harness import Harness

harness = Harness.from_policy("policies/default.toml")
agent = harness.session("analyst-agent")          # the agent holds this and nothing else

result = agent.call("read_document", doc_id="D-001")
if result.ok:
    use(result.data)                              # always treat as untrusted data
else:
    handle(result.status, result.rule, result.reason)   # denied | error | timeout
```

**HTTP API** (any language or agent SDK):

```bash
curl -s https://secure-agent-harness-068a.azurewebsites.net/v1/tool-calls -H 'content-type: application/json' \
  -d '{"agent_id": "ops-agent", "tool": "execute_command", "args": {"command": "rm -rf /"}}'
# {"session_id": "...", "status": "denied", "rule": "arg_not_allowed:command", ...}
```

Pass the returned `session_id` on later calls to keep data-flow state. Other endpoints:
`GET /v1/policy`, `GET /v1/audit`, `POST /v1/scenarios`, `GET /healthz`, `GET /docs`.

**Bringing your own tools.** Register a `ToolSpec` per tool and ship a policy file; the harness
core does not change. See [`examples/integrate_agent.py`](examples/integrate_agent.py).

```python
ToolSpec(
    fn=get_ticket,
    classify=lambda args: label_of(args["ticket_id"]),   # label of what the call reads
    is_external=lambda args: False,                       # does the call leave the organisation?
)
```

This is what makes the design reusable across teams: the security logic lives in one place,
teams own only their tool declarations and their policy file, and policy changes need no
code change.

## Layout

```
harness/core.py        interceptor: decide, run with timeout, screen output, audit
harness/policy.py      policy model + TOML loader (validated at load)
harness/tools.py       five mock tools + their ToolSpec declarations
harness/audit.py       JSON-lines audit log
harness/scenarios.py   the six scenarios as scripted agents
harness/cli.py         python -m harness
harness/api.py         FastAPI front; harness/page.py is the demo page
policies/default.toml  three agents, three roles
tests/                 51 tests
```

## Deployment

The live demo is the same `harness.api:app` on Azure App Service (Linux, Python 3.13, free
tier, one instance), started with:

```bash
python -m uvicorn harness.api:app --host 0.0.0.0 --port 8000
```

It has no sign-in and no rate limit, and it serves mocks and synthetic data only. It is a
single shared instance with state in memory: a lockout applies to that agent for every
visitor for five minutes, and a restart clears sessions, lockouts and the audit tail.

## Time spent and AI assistance

- **Time spent:** about four and a half hours from starting on the brief to a deployed
  app, in one evening, plus a documentation pass afterwards. That is over the 2 to 3 hour
  budget. Core, tests and documents took about an hour and a half; the rest went on
  hosting.
- **AI assistance:** yes, and heavily. I worked with an AI coding assistant throughout. It
  proposed the plan from the brief and, once I had approved it, drafted the code, the
  tests and these documents. I set the direction, made the hosting decisions and am
  responsible for everything here.
- **By hand:** the `auditor-agent` role, its policy entry and its test are my own edits,
  made after the first submission-ready version. The assistant suggested the change and
  checked my result; I typed it, broke the tests twice and fixed them.
