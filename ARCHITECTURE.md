# Architecture at scale

Target: 10,000 concurrently active agents, many enterprise tenants, several agent SDKs, MCP
integrations, centrally managed policy, real-time observability, on AWS. This is a design;
nothing here is deployed. The prototype in this repository is the enforcement logic of one
gateway instance.

## Diagram

```mermaid
flowchart LR
    subgraph AG["Agent runtimes (any SDK, per tenant)"]
        A1["Agent + thin SDK adapter"]
        A2["Agent with MCP client"]
    end

    subgraph DP["Data plane: per region, 3 AZs, stateless"]
        LB["Load balancer<br/>mTLS / OAuth token check"]
        GW["Enforcement gateways<br/>decide in process from<br/>cached policy bundle"]
        ST[("Shared state: Redis<br/>lockouts, session taint,<br/>rate limits")]
        EX["Tool executors<br/>sandboxed, per-tenant IAM role"]
        MP["MCP proxy<br/>to upstream MCP servers"]
    end

    subgraph CP["Agent Control Plane"]
        REG["Agent + tool registry"]
        POL["Policy authoring<br/>review, tests, staged rollout"]
        BUN[("S3: signed, versioned<br/>policy bundles per tenant")]
        IDP["Identity issuer<br/>short-lived agent credentials"]
        KILL["Kill switch / quarantine"]
    end

    subgraph OB["Observability"]
        STR["Kinesis stream"]
        LAKE[("S3 audit lake<br/>Object Lock")]
        DASH["Metrics, traces, alarms<br/>CloudWatch / OpenSearch"]
    end

    A1 -->|"tool call"| LB
    A2 -->|"MCP over Streamable HTTP"| LB
    LB --> GW
    GW <--> ST
    GW -->|"allowed only"| EX
    GW -->|"allowed only"| MP
    IDP -.->|"credentials"| AG
    REG --> POL --> BUN
    BUN -.->|"pull + change notice"| GW
    KILL -.->|"revoke now"| ST
    GW -->|"decision + outcome events"| STR
    STR --> LAKE
    STR --> DASH
```

## Agent Control Plane

The control plane decides *what should be true*; it is never on the request path.

- **Registry.** Every agent (tenant, owner, role, clearance) and every tool (schema, data
  labels, whether it reaches outside the organisation). In the prototype this is the
  `[agents]` table and the `ToolSpec` declarations.
- **Policy authoring.** Policies are code: reviewed, tested against recorded decisions, then
  rolled out to a small share of gateways first.
- **Identity.** Agents get short-lived, signed credentials that carry tenant and agent id.
  The gateway trusts the token, not anything in the request body.
- **Kill switch.** Quarantine one agent or one tenant within seconds by writing to shared
  state, without waiting for a policy rollout.

## Policy distribution and enforcement

- The control plane compiles policy into **signed, versioned bundles per tenant** in S3.
- Gateways pull bundles, verify the signature, keep them in memory and **decide in process**.
  No network hop per decision, so latency stays low and a control-plane outage does not stop
  traffic.
- A change notice (SNS or similar) triggers an immediate pull; a periodic poll is the backstop.
- Gateways keep the last good bundle. Past a maximum age they **fail closed** for high-risk
  tools and alert. A bundle that fails validation is rejected and the old one stays.
- Every audit event records the bundle version, so any decision can be replayed.
- Policy language: the prototype's TOML does not scale to this. Use Cedar or OPA/Rego. Cedar
  policies can be analysed formally (for example, "is the new version more permissive?").

## Tenant isolation

- Tenant id comes only from the verified credential. A tenant mismatch is denied before
  policy runs.
- Separate policy bundle, audit prefix and encryption key (KMS) per tenant.
- Tool executors assume a per-tenant IAM role, so a gateway bug cannot read another tenant's
  data at the storage layer.
- Per-tenant rate limits and concurrency caps, so one tenant cannot starve others.
- Pooled gateways by default; a dedicated cell (own gateways and state) for tenants that
  require it. Cells also limit the blast radius of a bad deploy.

## SDK and MCP integration

- **One wire contract**: `POST /v1/tool-calls {tool, args, session}` plus a credential. That
  is the API already in this repository.
- **SDK adapters** are thin: each agent SDK has a tool-call hook; the adapter forwards the
  call to the gateway and returns the result. No security logic lives in an adapter, so
  adding an SDK is small and cannot weaken enforcement.
- **MCP**: the gateway presents itself to agents as an MCP server and proxies to upstream
  MCP servers. It filters the tool list each agent can see and applies the same policy to
  every `tools/call`. Under the MCP authorization specification a protected MCP server is an
  OAuth 2.1 resource server, which fits the identity model above. Upstream tool descriptions
  and results are untrusted input and go through the same output screening.

## Monitoring

- Each call emits a decision event and an outcome event (the prototype's audit schema) to a
  stream. From there: an immutable audit lake in S3 for compliance, and a search and metrics
  store for operations.
- OpenTelemetry trace context is passed from agent to gateway to tool, so one request id
  follows the whole path.
- Alarms: denial rate per agent and per tenant, lockouts, `confidential_egress` denials,
  output-screening flags, tool error and timeout rates, policy bundle age, decision latency.
- Security events (lockouts, egress blocks) also go to the security team's SIEM.

## Service failures

| Failure | Behaviour |
|---|---|
| Control plane down | Gateways keep deciding from the cached bundle. No policy changes until it returns. |
| Policy bundle stale beyond limit | Fail closed for high-risk tools, alert. |
| Shared state (Redis) down | Fall back to per-instance counters; deny calls that need taint state for external targets. |
| Audit stream down | Buffer locally for a bounded time; when the buffer is full, deny (no record, no execution). |
| Tool or MCP server slow or failing | Timeout, structured error to the agent, circuit breaker per tool. |
| Gateway instance lost | Stateless, so the load balancer routes around it and autoscaling replaces it. |
| AZ lost | Three AZs with capacity for one to be absent. |

## Scaling

Assumption: an active agent makes 1 to 2 tool calls per second at peak, so 10,000 agents
give roughly 10,000 to 20,000 decisions per second.

- A decision is an in-memory lookup, so the gateway is limited by proxying I/O, not policy.
  Assuming 1,000 to 2,000 requests per second per instance, that is about 10 to 20 instances
  plus headroom, on ECS/Fargate or EKS, autoscaled on request rate and latency. These numbers
  need a load test; they are sizing assumptions, not measurements.
- Gateways are stateless; the only shared state is small counters with a time-to-live.
- Tool execution is the slow part. It runs in a separate executor pool with a queue for
  long-running tools, so slow tools cannot exhaust gateway capacity.
- Audit writes are asynchronous to the stream and batched.

## Build or buy

AWS now offers a managed version of this shape: Amazon Bedrock AgentCore Gateway fronts tools
over MCP, and Policy in AgentCore evaluates Cedar policies on each tool call with default
deny. For a team already on AWS I would evaluate that first and build only what it does not
cover (for example data-flow rules and cross-SDK adapters). Not evaluated hands-on for this
exercise.

## From prototype to this design

| Prototype | Production |
|---|---|
| `Harness.call()` in process | Gateway service; agents have no route to tools except through it |
| `agent_id` string | Verified short-lived credential |
| TOML file | Signed Cedar/OPA bundles from the control plane |
| In-memory lockout and taint | Shared store with time-to-live |
| Thread timeout | Sandboxed executor process that can be killed |
| JSON lines in memory | Stream to immutable storage |
