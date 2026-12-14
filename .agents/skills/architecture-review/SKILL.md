---
name: architecture-review
description: Perform a read-only architecture and maintainability review of this RAG Security Workbench before proposing changes. Use when mapping components, request/data flows, trust boundaries, dependencies, or production-readiness gaps.
---

# Architecture review

## Objective
Produce an evidence-backed map of the existing system and identify architectural risks without changing the codebase.

## Procedure
1. Read `AGENTS.md`, `README.md`, project metadata, entry points, configuration, adapters, tests, and relevant documentation.
2. Map the actual repository structure. Do not infer modules or integrations from names alone.
3. Trace the implemented flows:
   - CLI entry and command dispatch.
   - Identity/principal handling.
   - Retrieval and authorization decisions.
   - Context construction and answer adapter.
   - Review, quarantine, restore, and audit behaviour.
   - Scoped HTTP assessment and signed-scope validation, if present.
   - Report generation and evidence persistence.
4. Identify trust boundaries, sensitive data, secrets, external network boundaries, and fail-open/fail-closed decisions.
5. Compare documentation claims with code and tests. Mark unsupported claims explicitly.
6. Assess coupling, error handling, configuration validation, dependency boundaries, and testability.
7. Produce findings with severity, affected file/symbol, concrete evidence, impact, and a minimal remediation proposal.

## Required output
- System purpose and explicit non-goals.
- Component inventory and request/data-flow narrative.
- Trust-boundary summary.
- Evidence-backed strengths.
- Findings ranked Critical / High / Medium / Low / Informational.
- Production-readiness gaps separated into code, deployment, identity, operations, and governance.
- Minimal next steps, ordered by risk reduction.

## Constraints
- Read-only unless the user explicitly asks for implementation.
- Do not call a live target or use credentials.
- Do not describe a test as passed unless it was run and its output observed.
- Do not equate a local demo harness with a production service.
- Do not invent architecture diagrams or integrations that are not supported by repository evidence.
