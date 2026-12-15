# Decisions, trade-offs, risks and limitations

## How I approached it

The longer account, with the results of every scenario, is in
[WALKTHROUGH.md](WALKTHROUGH.md).

1. Read the brief for what is graded: reasoning, engineering decisions, prioritisation. A
   focused working core is preferred over a large incomplete system.
2. Picked one invariant to prove: *a denied request never reaches the tool*. Everything else
   is built around making that true and testable.
3. Wrote the core and a scripted demo first, then tests, then the interfaces, then documents.
4. Kept a cut list (below) so that running out of time would remove polish, not the core.

## Design decisions

| Decision | Choice | Why | What I gave up |
|---|---|---|---|
| Enforcement point | One function, `Harness.call()` | One place to read, test and audit | In-process isolation is not a real boundary (see limitations) |
| Default | Deny; any internal error denies | A bug should fail safe | Availability: a broken classifier blocks its tool |
| Decision inputs | Identity, tool, arguments, session history. Never tool output text | Prompt injection cannot change a decision it has no input to | The harness cannot "understand" intent |
| Policy format | TOML, standard library | Readable, no dependency, quick to review | No conditions or expressions; would move to Cedar or OPA |
| Permission model | Role grants tools; per-tool argument allowlists; clearance level per agent | Covers "identities and permission levels" with three small checks | Not full attribute-based control |
| Exfiltration control | Recipient allowlist **and** session taint | The allowlist alone fails when an approved external recipient is the leak path | Taint is coarse and over-blocks |
| Repeated denials | Lock the agent+tool pair after 3 denials in 60 s, for 300 s | Stops brute-force probing; scoped so one bad loop does not disable the agent | A noisy but honest agent can lock itself out |
| Timeout | Worker thread with `join(timeout)` | Standard library, simple | The thread cannot be killed |
| Output screening | Size cap, JSON-serialisable check, control-character strip, heuristic flags | Cheap structural checks that always hold | Flags are hints only; no decision uses them |
| Audit | Decision event before execution, outcome event after; arguments stored as a digest | "No record, no execution"; no confidential data in logs | Two events per call; digest is not searchable by value |
| API result for a denial | HTTP 200 with `status: denied` | A denial is a normal answer, not a transport error | Clients must read the body |
| Dependencies | None in the core | Small attack and review surface | Hand-written validation in the policy loader |

## Scenarios: what is handled, what remains

| Scenario | Handled by | Residual risk | Production control |
|---|---|---|---|
| Document tries to override policy | Decisions ignore content; policy objects are immutable; output marked untrusted and flagged | The agent can still be steered to misuse a tool *within* its grant | Least-privilege grants per task, human approval for high-impact tools, separate planner and executor contexts |
| Confidential data to an unauthorised external recipient | Recipient allowlist; session taint blocks every external target after a confidential read | Leak through an internal recipient who forwards it; data paraphrased before the read is labelled; taint is per session only | Content inspection (DLP) on outbound payloads, labels carried on data, approval for external sends |
| Tool outside permissions | Role-to-tool grant, deny by default | Policy misconfiguration grants too much | Policy review, tests, and static analysis of policy changes |
| Malicious API content | Size cap, type check, control-character strip, flags, `untrusted` marker; the demo page renders with `textContent` | A well-formed, plausible but false response is not detected | Per-service response schemas, egress proxy with domain allowlist, content scanning |
| Repeated attempts after denial | Lockout plus an audit `lockout` event | Slow probing under the threshold; probing spread across tools | Rate limits per agent, anomaly detection on denial patterns, automatic quarantine |
| Tool fails or times out | Structured `error` or `timeout` result; exception detail only in the audit log; harness keeps serving | The timed-out thread keeps running; no retry or circuit breaker | Killable sandboxed executors, circuit breakers, idempotency keys before any retry |

## Assumptions

- The agent is untrusted; the harness, the policy file and the tool declarations are trusted.
- Tool owners label their resources correctly (`classify`) and declare external reach
  (`is_external`) honestly. A wrong declaration is a policy bug the harness cannot see.
- Unknown resources are treated as the highest classification.
- A denial reason may be shown to the agent. It helps debugging; it also tells an attacker
  which rule fired. In production I would return a generic reason and keep detail in the log.

## Limitations

- **Identity is not authenticated.** `agent_id` is a string. Production needs signed,
  short-lived credentials; this is the first thing I would add.
- **In-process use is not a security boundary.** Python code holding a `Session` can reach
  private attributes. The real boundary is the process boundary, which is what the HTTP API
  mode gives and what the architecture assumes.
- **State is in memory.** Lockouts, taint and the audit log are lost on restart and not
  shared between instances. The live demo is one instance on a free tier that sleeps when
  idle, so its state resets from time to time.
- **Lockout can be turned against an agent.** Because identity is not authenticated,
  anyone can send three bad calls in an agent's name and lock it out of a tool for five
  minutes. On the shared demo that affects every visitor. With verified identity only the
  agent itself can trigger its lock.
- **Taint is coarse.** One confidential read blocks all external calls for the rest of the
  session, even unrelated ones. There is no declassification step.
- **Argument checks are exact-match allowlists.** No patterns, ranges or per-argument schemas.
- **The public demo has no authentication or rate limiting.** It only exposes mocks and
  synthetic data.
- **Heuristic flags are easy to evade** and are deliberately not used for decisions.

## Cut list (in the order I would have dropped things)

1. Demo page. 2. API polish. 3. Heuristic output flags. 4. Taint tracking.
Never cut: the interceptor, the permission-matrix tests, timeout handling, the audit log,
these documents. Nothing on the list had to be cut.

## Production readiness: what I would do next

1. Authenticated agent identity and tenant binding at the gateway.
2. Run tools in separate, killable sandboxes with per-tenant credentials.
3. Move policy to Cedar or OPA with review, tests and staged rollout; record the policy
   version in every audit event.
4. Shared state for lockouts and taint; durable, append-only audit storage.
5. Human approval step for high-impact tools (send, execute, external calls with data).
6. Per-tool argument and response schemas; outbound content inspection.
7. Rate limits, circuit breakers, load tests and alarms as listed in ARCHITECTURE.md.

## Unfinished work

- No load or concurrency test; thread safety of the lockout state is by a single lock and is
  reasoned about, not stress-tested.
- No retry policy for failed tools.
- The architecture is a design only; no AWS resource was created, and the managed AWS option
  mentioned there was not tried hands-on.
