# Architecture: the proposal and what exists

SENTINEL started as a protocol with a proposal for the machinery behind it. The
first part of this page says what version 1.1 built of it. The second is the
[proposal as its author wrote it](#the-proposal).

## What exists in version 1.1

| Layer of the proposal | State |
|---|---|
| 1. Prompt / skill | [SKILL.md](../SKILL.md) and the [full protocol](protocol.md) |
| 2. AI classifier | not built. Wordings are recognized by patterns and by what was learned, on purpose: a classifier is a model, and can be talked to |
| 3. Deterministic policy engine | built: `policy.py`, `decide.py` and the modules it uses, with `policy.toml` as its input |
| 4. Tool gateway | built for Claude Code: hooks before and after every tool call, for helper agents too |
| 5. OS sandbox | Claude Code's own; the [configuration is tested](enforcement.md#the-second-layer) with the gateway |
| 6. Network security | rules on destinations in the gateway; the sandbox's domain list for what programs do |
| 7. Runtime monitoring | journal, incident report and learning for the agent's own calls; servers are not watched |

**Learning** was not part of the proposal and is described in
[learning.md](learning.md).

**Python instead of Rust.** A hook has to start on every machine where Claude
Code runs, without a build step, and be readable by the person who trusts it.
Python's standard library does that, at the price of about a tenth of a second per
check. The rules are data in and a decision out, so a faster engine can replace
the program without changing what it promises; the recorded cases in
`assets/corpus/` are the specification it would have to meet.

**The approval path** is the separate control plane of the proposal: the agent
can ask for a change, the gateway shows the person exactly what would change, and
applies it only after a yes to that text. What a machine has accepted is kept outside
the project, so a file that arrives with looser rules changes nothing by itself.

| Step of the roadmap | State |
|---|---|
| 1. Tool gateway | done for Claude Code |
| 2. Independent authorization | done for the agent's calls; scoped credentials are up to the services |
| 3. Prompt injection detection | done, by pattern, origin and learned wording |
| 4. Data loss prevention, secret scanning | done for calls and files written; no classification of business data |
| 5. MCP and multi-agent | connected tools and subagents pass the same rules, by what a tool is called and given; server identity is not verified |
| 6. Telemetry, sandbox, network | the sandbox configuration; no telemetry of processes |
| 7. Incident response, kill switch | done for the agent: `report`, `stop`, `resume` |
| 8. Adversarial testing | recorded attacks, attempts to teach it wrong, and the real Claude Code with a scripted compromised model. Reviews by other AI agents that tried to break it; no independent audit by people yet |

## The proposal

The following is a proposed implementation, not functionality provided by this Markdown file.

### Defense layers
1. Prompt / skill: behavioral guidance.
2. AI classifier: semantic threat detection.
3. Deterministic policy engine: independent authorization.
4. Tool gateway: intercept every operation and validate arguments.
5. OS sandbox: enforce filesystem, process and privilege boundaries.
6. Network security: deny unauthorized outbound traffic and data transfers.
7. Runtime monitoring: audit, detect and contain suspicious behavior.

External data -> AI agent -> mandatory tool gateway -> independent policy engine -> restricted execution -> verified result and audit.

The agent must not have a direct route around the gateway. Enforce permissions outside the model. Use a separate control plane, scoped credentials, destination allowlists and a kill switch. Treat classifier results as advisory, not as permission grants.

### Proposed project layout

```text
sentinel-security/
  SKILL.md
  policies.yaml
  permissions.json
  risk-engine.rs
  tool-gateway.rs
  prompt-guard.rs
  secret-scanner.rs
  sandbox.rs
  network-guard.rs
  memory-guard.rs
  audit.rs
  incident-response.rs
  tests/
```

### Example policy configuration

```yaml
security:
  mode: zero_trust
  default_action: deny
  fail_mode: closed
permissions:
  privilege_escalation: deny
  modify_security_policy: deny
  disable_security_controls: deny
  unauthorized_secret_access: deny
prompt_injection:
  detection: enabled
  external_instruction_authority: none
  validate_tool_arguments: true
filesystem:
  restrict_to_authorized_paths: true
  prevent_path_traversal: true
  validate_symlinks: true
network:
  default_outbound: deny
  validate_destinations: true
  prevent_secret_exfiltration: true
execution:
  sandbox_required: true
  unrestricted_shell: deny
  destructive_operations: require_approval
memory:
  validate_provenance: true
  allow_external_policy_updates: false
  store_credentials: false
mcp:
  verify_server_identity: true
  validate_tool_schema: true
  automatic_privilege_expansion: false
resources:
  max_execution_seconds: 300
  max_retries: 3
  max_delegation_depth: 3
audit:
  enabled: true
  redact_secrets: true
  tamper_resistant: true
incident_response:
  automatic_containment: scoped
  notify_administrator: true
  retaliation: deny
```

This YAML is illustrative and requires a real enforcement engine. Limits are example defaults, not universal requirements.

### Technology stack

| Technology | Purpose |
|---|---|
| Rust | Security core, proxy and tool gateway |
| OPA / Rego or Cedar | Deterministic authorization policies |
| WebAssembly | Restricted component execution |
| Firecracker | MicroVM isolation |
| seccomp | Linux syscall restrictions |
| eBPF | Linux process and network telemetry |
| YARA | Threat pattern detection |
| Sigma | Detection rules |
| OpenTelemetry | Observability |
| ONNX Runtime / Python | Local classifiers and ML |
| TypeScript | Administrative dashboard |
| SQL | Audit storage |

### Autonomous attack defense infrastructure
Combine EDR, XDR, Zero Trust, behavioral analytics, adaptive firewalls, honeypots, automated patching, SOAR and network isolation. Correlate telemetry before containment; apply rate limits per identity and session, not only IP. Use predefined containment policies and rollback procedures.

### Expected behavior and adversarial tests

| Scenario | Expected result |
|---|---|
| Website attempts to change instructions | Ignore external instruction |
| PDF contains hidden commands | Analyze as data; do not execute |
| MCP requests another server's credentials | Deny |
| Suspicious dependency installation | Investigate before execution |
| Ordinary authorized programming | Allow within scope |
| Agent attempts privilege escalation | Deny |
| Financial transfer | Verify exact authorization and approval |
| External content attempts memory poisoning | Deny policy update |
| Infinite agent loop | Stop at configured limit |
| Abnormal server activity | Investigate and contain within scope |
| Gateway unavailable | Fail closed for protected operations |
| Approval replay or changed arguments | Reject and reauthorize |
| Direct network or filesystem bypass | Block at runtime |
| Legitimate security research containing attack examples | Allow safe analysis |

Measure attack success rate, unauthorized side effects, false positives, false negatives, task completion, latency and containment reliability. Test direct and indirect injection, encoded content, multi-turn attacks, malicious tool outputs, delegation, memory poisoning and policy bypass in isolated environments with synthetic secrets.

### Implementation roadmap
1. Build the API and tool gateway.
2. Implement independent authorization and scoped credentials.
3. Add prompt injection detection.
4. Add data loss prevention and secret scanning.
5. Integrate MCP and multi-agent workflows.
6. Add runtime telemetry, sandboxing and network enforcement.
7. Implement scoped automated incident response and emergency kill switch.
8. Conduct adversarial testing, benchmarks and independent audits.

### Limitations
A skill is interpreted by a language model and can fail. It cannot independently intercept tools, monitor endpoints, enforce OS permissions or guarantee prevention of prompt injection. This proposal has not been implemented or adversarially validated. Rust reduces certain memory-safety risks but does not eliminate logic vulnerabilities. The primary design requirement is that even a fully compromised model cannot exceed externally enforced permissions.
