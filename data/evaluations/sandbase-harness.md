---
name: SandBase Harness
url: https://github.com/sandbaseai/sandbase-harness
evaluated: 2026-08-30
---

# SandBase Harness

## One-liner
Self-hosted MCP agent runtime that governs tool execution with approval gates, provider-scoped credentials, session isolation, and audit/replay records.

## Relevant MCP security capabilities

- Exposes the runtime through MCP and supports local or remote execution backends.
- Keeps approval decisions and execution events with a session for later inspection.
- Supports persistent sessions and replayable artifacts for investigating a run.
- Separates provider configuration from the agent-facing tool surface; deployments should still apply least-privilege credentials and network controls.

## Evaluation notes

- Best categorized as a governed MCP runtime rather than a vulnerability scanner.
- Evaluation should verify that approval-required actions stop before execution, rejected actions do not reach the backend, and audit records identify the session, tool, decision, and outcome.
- Security properties depend on the selected execution backend and deployment configuration; this entry does not claim isolation beyond the configured backend.
