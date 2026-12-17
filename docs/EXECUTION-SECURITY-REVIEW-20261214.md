# Execution-security review — 2026-12-14

## Release status

**Review complete: EX-01, EX-02, and EX-03 are independently closed, all remediations are in place, and the integrated suites are green. This resolves the code-review hold only; production cutover remains planned, not authorized, and not executed.** An independent read-only review of the integrated provider, workflow, and lifecycle changes confirmed three defects that were not covered by the earlier green suites. The final counts and assurance limits are recorded in [VALIDATION-20261214.md](VALIDATION-20261214.md).

The review was static. It did not execute scanners, providers, migrations, MCP, or production services.

## EX-01 — High: upstream redirects can escape an approved provider destination

**Status:** CLOSED by independent re-review. All six upstream Axios calls now set `maxRedirects: 0`; source inspection found no other upstream HTTP call in the route. The reviewer confirmed that redirects fail closed and that the regression cannot pass through an early request-construction failure or a secondary error. The complete backend suite passed **67 tests**, including 12 real-Axios loopback cases covering HTTP 307/308, all three provider branches, and both chat/test routes. Each case confirmed a real approved-origin request, zero redirect-destination requests, no prompt/key disclosure, and no successful usage write. No concrete high/medium regression was found.

### Confirmed path

The backend verifies registered-provider pins before its upstream Axios calls, but those calls did not disable redirect following. A pinned provider could return HTTP 307 or 308 with a cross-origin `Location`. The redirecting client could then resend the approved prompt body to a destination that was never approved. The Anthropic branch could also forward its `x-api-key` header because cross-origin redirect filtering does not remove that header.

This bypasses destination pinning without requiring a provider-document mutation and can disclose assessment prompts or credentials.

### Required control and proof

- Disable automatic redirects on every upstream provider call in the Ollama, Anthropic, and OpenAI-compatible chat branches and the provider test route.
- Add real-Axios loopback regressions for redirect responses. The redirect destination must receive zero requests; unique prompt/key markers must not be disclosed; successful usage must not be recorded.
- Preserve existing valid-response, malformed-response, tenant-isolation, and provider-pin behavior.

## EX-02 — Medium: cancelled or timed-out tools can remain permanently `started`

**Status:** CLOSED by independent re-review. Cancellation now reconciles the persisted invocation and is re-raised; verified draft results are restored, unknown outcomes become `interrupted`, and terminal agent retries reconcile remaining `started` invocations without repeating handlers. The reviewer confirmed the compare-and-set recovery boundary and distinct timeout/cancellation semantics, with no concrete high/medium regression. The independently rerun 73-test lifecycle/API/dispatch set passed, including tool-deadline and explicit-cancellation recovery with cleanup-write failure.

### Confirmed path

Tool execution caught ordinary exceptions but not `asyncio.CancelledError`. When the tool deadline or outer agent cancellation cancelled the execution task, the invocation could remain `started`. The agent run then became terminal and cleared its pending call. A retry using the same agent idempotency key returned the terminal response immediately, bypassing stale-tool reconciliation. Any uncertain side effect therefore remained unreconciled.

### Required control and proof

- Reconcile cancelled/timed-out invocations to an honest terminal or interrupted state without repeating uncertain side effects.
- Cover both tool deadline expiry and explicit agent-task cancellation with a model-produced valid tool call and a handler that blocks until cancelled.
- Retry with the same agent idempotency key and require no invocation to remain `started`, at most one handler execution, and exact idempotent replay.

## EX-03 — Medium: terminal tool retries cannot repair a missing audit event

**Status:** CLOSED by independent re-review. Tool audits now use deterministic insert-only IDs and persisted original actor identities. Keyed terminal retries repair missing events and markers without repeating side effects. The reviewer confirmed repair on direct tool and terminal agent replay, original attribution, and no duplicate event in the ambiguous marker-failure path, with no concrete high/medium regression. The independently rerun 73-test lifecycle/API/dispatch set passed, including fail-before-audit-insert and fail-after-insert/before-marker cases with exactly one handler execution, at most one plan, and one audit event.

### Confirmed path

A tool's terminal response was persisted before its audit event. If audit insertion failed, the invocation recorded an audit warning, but subsequent keyed retries returned the terminal response without repairing the event. Tool audit events also lacked deterministic insert-only identities, so a naive retry could duplicate an event when insertion succeeded but the audit marker update failed.

### Required control and proof

- Use deterministic, insert-only audit identities bound to the original invocation and preserve the original actor attribution.
- On a keyed terminal retry, repair a missing audit event and mark it logged without repeating the handler or tool side effect.
- Cover failure before audit insertion and ambiguity after insertion but before the marker update. Require exactly one draft plan, one handler execution, and one audit event.

## Revalidation gate

Before restoring the integrated validation record to a passing state:

- [x] Focused provider redirect and lifecycle regressions pass.
- [x] Complete engine suite passes using only the disposable MongoDB test endpoint (332 tests in 16.376 seconds).
- [x] Complete backend suite passes (67 tests).
- [x] Frontend tests and production build pass (38 tests across 5 suites; optimized build compiled).
- [x] Startup-script, Python syntax, and both Compose checks pass (22 script checks).
- [x] Independent reviewer closes EX-01, EX-02, and EX-03; no concrete high/medium regression was found in the scoped remediations.
- [x] Update this document and the integrated validation record with final counts and remaining assurance limits.

Passing these checks remains supporting evidence, not production cutover authorization. Production work still requires the separate approvals and environment-specific controls in [PRODUCTION-CUTOVER-CHECKLIST.md](PRODUCTION-CUTOVER-CHECKLIST.md).
