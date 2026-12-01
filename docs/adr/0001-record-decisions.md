# ADR 0001: Record Architecture Decisions

- **Status**: Accepted
- **Date**: 2026-12-01

## Context

`cagility` makes strict security, cryptographic-classification, and schema-compatibility choices (such as pinning a Go toolchain version that exposes `tls.ConnectionState.CurveID`, selecting CycloneDX schema mappings, and maintaining fixed reporting wording).

## Decision

We record architectural decisions in numbered Markdown files under `docs/adr/NNNN-title.md`. Each ADR records the context, decision, and consequences so future contributors and reviewers understand why a choice was made.

## Consequences

- Every non-trivial design or dependency decision gets an ADR.
- Decisions remain auditable alongside the source code and specification (`docs/SPEC.md`).
