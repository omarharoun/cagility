# Changelog

All notable changes to `cagility` will be documented in this file.

## [Unreleased]

### Added
- Repository scaffolding, Makefile, CI workflow, Apache-2.0 license, `SECURITY.md`, ADRs, and specification (`docs/SPEC.md`).
- Minimal `cagility version` CLI entrypoint.
- Core data models (`Target`, `Observation`, `Finding`) with camelCase JSON serialization and golden tests (`internal/model`).
- Embedded TLS key-exchange group registry (`internal/groups`) with duplicate validation and unknown-codepoint handling.
