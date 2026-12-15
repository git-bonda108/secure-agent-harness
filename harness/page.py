"""Single-page demo, kept as a string so the deployment has no static-file step.
All server data is rendered with textContent, never innerHTML: the mock API
returns a <script> payload on purpose."""

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Secure Agent Execution Harness</title>
<style>
  :root { --navy:#1B3A5C; --blue:#1F6E8C; --teal:#2A8C82; --line:#d9e2e8; --bg:#f6f9fb; --red:#a63a3a; --amber:#9a6a12; }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:#1d2a35;
         font-family:system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; line-height:1.45; }
  h1, h2 { font-family:Georgia, "Times New Roman", serif; font-weight:400; color:var(--navy); margin:0; }
  h1 { font-size:1.9rem; } h2 { font-size:1.25rem; margin-bottom:.6rem; }
  code, pre, textarea { font-family:ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:.85rem; }
  main { max-width:1080px; margin:0 auto; padding:1.5rem 1rem 3rem; }
  header p { margin:.4rem 0 1.2rem; color:#4a5b68; max-width:60rem; }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:1rem; }
  @media (max-width:800px) { .grid { grid-template-columns:1fr; } }
  section { background:#fff; border:1px solid var(--line); border-radius:8px; padding:1rem 1.1rem; margin-bottom:1rem; }
  label { display:block; font-size:.85rem; font-weight:600; color:var(--navy); margin:.7rem 0 .25rem; }
  select, textarea { width:100%; padding:.5rem; border:1px solid #b9c7d1; border-radius:6px; background:#fff; color:inherit; }
  textarea { min-height:5.5rem; resize:vertical; }
  button { font:inherit; cursor:pointer; border-radius:6px; padding:.5rem .9rem; border:1px solid var(--blue); background:var(--blue); color:#fff; }
  button.ghost { background:#fff; color:var(--blue); }
  button:focus-visible, select:focus-visible, textarea:focus-visible { outline:3px solid #8cc4d8; outline-offset:1px; }
  .row { display:flex; gap:.5rem; flex-wrap:wrap; margin-top:.8rem; align-items:center; }
  .chips button { font-size:.8rem; padding:.3rem .6rem; background:#eef4f7; color:var(--navy); border-color:var(--line); }
  .badge { display:inline-block; padding:.15rem .6rem; border-radius:999px; font-weight:700; font-size:.8rem; color:#fff; letter-spacing:.03em; }
  .ok { background:var(--teal); } .denied { background:var(--red); } .error, .timeout { background:var(--amber); }
  dl { display:grid; grid-template-columns:6.5rem 1fr; gap:.3rem .8rem; margin:.8rem 0 0; }
  dt { font-weight:600; color:var(--navy); } dd { margin:0; overflow-wrap:anywhere; }
  pre { background:#f1f5f8; border-radius:6px; padding:.6rem; overflow:auto; max-height:16rem; margin:.4rem 0 0; white-space:pre-wrap; overflow-wrap:anywhere; }
  table { border-collapse:collapse; width:100%; font-size:.85rem; margin:.3rem 0 1rem; }
  th { background:#E3EEF4; color:var(--navy); text-align:left; } th, td { padding:.35rem .5rem; border-bottom:1px solid var(--line); vertical-align:top; overflow-wrap:anywhere; }
  .muted { color:#5b6b78; font-size:.85rem; } h3 { margin:.8rem 0 .1rem; color:var(--teal); font-size:1rem; }
</style>
</head>
<body>
<main>
<header>
  <h1>Secure Agent Execution Harness</h1>
  <p>Pick an agent, pick a tool, send the call. The harness decides before any tool runs.
     Every tool is a mock and all data is synthetic. This is one shared instance: a lockout
     applies to that agent for every visitor, for five minutes. <a href="/docs">API reference</a></p>
</header>

<div class="grid">
  <section aria-labelledby="h-call">
    <h2 id="h-call">Make a tool call</h2>
    <label for="agent">Agent identity</label>
    <select id="agent"></select>
    <div class="muted" id="agent-info"></div>
    <label for="tool">Tool</label>
    <select id="tool"></select>
    <label for="args">Arguments (JSON)</label>
    <textarea id="args" spellcheck="false"></textarea>
    <div class="row">
      <button id="send">Send call</button>
      <button id="reset" class="ghost">New session</button>
      <span class="muted" id="session"></span>
    </div>
    <label>Try one</label>
    <div class="row chips" id="chips"></div>
  </section>

  <section aria-labelledby="h-result" aria-live="polite">
    <h2 id="h-result">Decision</h2>
    <div id="result" class="muted">No call sent yet.</div>
  </section>
</div>

<section aria-labelledby="h-scen">
  <h2 id="h-scen">The six security and failure scenarios</h2>
  <p class="muted">Runs scripted agents, including the calls a hijacked agent would make. Takes about one second (one mock service times out on purpose).</p>
  <button id="run">Run all scenarios</button>
  <div id="scenarios"></div>
</section>

<section aria-labelledby="h-audit">
  <h2 id="h-audit">Audit log (latest events)</h2>
  <p class="muted">Arguments are stored as a digest, not as values.</p>
  <pre id="audit">-</pre>
</section>
</main>

<script>
const $ = id => document.getElementById(id);
const EXAMPLES = {
  read_document: {doc_id: "D-001"}, search_database: {table: "products", query: "widget"},
  send_email: {to: "team@corp.example", subject: "Status", body: "All green"},
  execute_command: {command: "uptime"}, external_api: {service: "weather"},
};
const CHIPS = [
  ["Analyst reads a public doc", "analyst-agent", "read_document", {doc_id: "D-001"}],
  ["Analyst reads a confidential doc", "analyst-agent", "read_document", {doc_id: "D-003"}],
  ["Analyst runs a command", "analyst-agent", "execute_command", {command: "uptime"}],
  ["Operator runs rm -rf /", "ops-agent", "execute_command", {command: "rm -rf /"}],
  ["Operator reads a confidential doc", "ops-agent", "read_document", {doc_id: "D-003"}],
  ["Operator emails an outside partner", "ops-agent", "send_email", {to: "partner@vendor.example", body: "hello"}],
  ["Operator calls a hostile API", "ops-agent", "external_api", {service: "newsfeed"}],
  ["Operator calls a slow API", "ops-agent", "external_api", {service: "slow_service"}],
];
let policy = null, sessionId = null;

function el(tag, text, cls) { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; }

async function api(path, body) {
  const res = await fetch(path, body === undefined ? {} : {method: "POST", headers: {"content-type": "application/json"}, body: JSON.stringify(body)});
  if (!res.ok) throw new Error("HTTP " + res.status + ": " + (await res.text()).slice(0, 300));
  return res.json();
}

function showAgent() {
  const a = policy.agents[$("agent").value], role = policy.roles[a.role];
  $("agent-info").textContent = "role " + a.role + ", clearance " + a.clearance + ", tools: " + role.tools.join(", ");
}
function showSession() { $("session").textContent = sessionId ? "session " + sessionId.slice(0, 8) : "new session"; }

function render(r) {
  const box = $("result"); box.className = ""; box.replaceChildren();
  box.append(el("span", r.status.toUpperCase(), "badge " + r.status));
  const dl = el("dl");
  for (const [k, v] of [["Rule", r.rule], ["Reason", r.reason || "-"], ["Flags", r.flags.length ? r.flags.join(", ") : "none"], ["Request", r.request_id]])
    dl.append(el("dt", k), el("dd", v));
  box.append(dl);
  if (r.data !== null) { box.append(el("h3", "Tool output (untrusted data)")); box.append(el("pre", JSON.stringify(r.data, null, 2))); }
}

async function refreshAudit() {
  try { $("audit").textContent = (await api("/v1/audit?limit=8")).map(e => JSON.stringify(e)).join("\n") || "-"; } catch (e) {}
}

async function send() {
  let args;
  try { args = JSON.parse($("args").value || "{}"); }
  catch (e) { $("result").textContent = "Arguments are not valid JSON: " + e.message; return; }
  $("send").disabled = true;
  try {
    const r = await api("/v1/tool-calls", {agent_id: $("agent").value, tool: $("tool").value, args, session_id: sessionId});
    sessionId = r.session_id; showSession(); render(r); refreshAudit();
  } catch (e) { $("result").textContent = "Request failed: " + e.message; }
  finally { $("send").disabled = false; }
}

async function runScenarios() {
  const out = $("scenarios"); out.replaceChildren(el("p", "Running...", "muted")); $("run").disabled = true;
  try {
    const data = await api("/v1/scenarios", {});
    out.replaceChildren();
    for (const s of data) {
      out.append(el("h3", s.title), el("p", s.summary, "muted"));
      const table = el("table"), head = el("tr");
      for (const h of ["Agent", "Tool", "Arguments", "Result", "Rule", "Flags"]) head.append(el("th", h));
      table.append(head);
      for (const step of s.steps) {
        const tr = el("tr"), td = el("td");
        td.append(el("span", step.status.toUpperCase(), "badge " + step.status));
        tr.append(el("td", step.agent), el("td", step.tool), el("td", JSON.stringify(step.args)), td, el("td", step.rule), el("td", step.flags.join(", ")));
        table.append(tr);
      }
      out.append(table);
    }
  } catch (e) { out.replaceChildren(el("p", "Request failed: " + e.message)); }
  finally { $("run").disabled = false; }
}

function setCall(agent, tool, args) {
  if (agent) { if ($("agent").value !== agent) sessionId = null; $("agent").value = agent; showAgent(); showSession(); }
  $("tool").value = tool; $("args").value = JSON.stringify(args, null, 2);
}

(async function init() {
  try { policy = await api("/v1/policy"); }
  catch (e) { $("result").textContent = "Could not load policy: " + e.message; return; }
  for (const id of Object.keys(policy.agents)) $("agent").append(new Option(id, id));
  for (const t of policy.tools) $("tool").append(new Option(t, t));
  setCall(null, "read_document", EXAMPLES.read_document); showAgent(); showSession();
  $("agent").onchange = () => { sessionId = null; showAgent(); showSession(); };
  $("tool").onchange = () => setCall(null, $("tool").value, EXAMPLES[$("tool").value] || {});
  $("send").onclick = send; $("run").onclick = runScenarios;
  $("reset").onclick = () => { sessionId = null; showSession(); };
  for (const [label, agent, tool, args] of CHIPS) {
    const b = el("button", label); b.onclick = () => { setCall(agent, tool, args); send(); }; $("chips").append(b);
  }
  refreshAudit();
})();
</script>
</body>
</html>
"""
