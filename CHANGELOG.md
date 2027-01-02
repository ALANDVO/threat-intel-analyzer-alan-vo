# Changelog

## 1.13.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.12.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.13.0 — work-in-progress checkpoint

### Added
- Automated security alert webhooks with HMAC signature verification for critical findings
- Exponential backoff retry policy with audit tracking for webhook dispatch
- Critical findings webhook trigger endpoint integrated with scan pipeline

### Changed
- [none this round]

### Fixed
- [none this round]

## 1.11.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

### Added
- Added test for webhook HMAC signature computation with complex payloads containing dict values
- All 47 tests pass (46 existing + 1 new webhook test)

### Changed
- [none this round]

Partial code published for continued development. Known issues: STATUS.md.



## 1.10.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.9.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.9.0 — webhook service tests

- Added `backend/tests/test_webhook_service.py` with 8 tests for HMAC signature computation and verification
- Tests cover: signature determinism, different payloads produce different signatures, different secrets produce different signatures
- Verification tests: valid signature, invalid signature, missing signature, wrong prefix format
- All 46 tests pass (38 existing + 8 new webhook tests)

# Changelog

## 1.8.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.7.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.6.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.4.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.3.0 — 2026-11-07

### Added
- STIX 2.1 threat intelligence bundle import/export service (`backend/app/services/stix_service.py`).
- REST API endpoints for STIX bundle import and export (`backend/app/api/stix.py`).
- Import: Ingests STIX 2.1 bundles with Vulnerability and Indicator objects, maps to internal VulnerabilityEntity and IOC records.
- Export: Exports vulnerabilities, scan findings, and security briefings as valid STIX 2.1 bundles with Identity, MarkingDefinition, and Relationship objects.
- Comprehensive test suite for import, export, and roundtrip scenarios (`backend/tests/test_stix_service.py`).

### Changed
- Updated product development plan (`feature-plan.json`, `PLAN.md`) marking STIX feature complete.
- Updated checkpoint status (`STATUS.md`).

Partial code published for continued development. Known issues: STATUS.md.

## 1.2.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.1.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-10-14

### Added
- Enhanced `IOCParser` with support for compressed and uncompressed IPv6 indicator detection and parsing (`ipaddress.IPv6Address`).
- Reversible IPv6 colon defanging with bracketed notation (`[:]`) and refanging support.
- Comprehensive automated test suite for IPv6 IOC extraction and defanging roundtrip.
- Standardized product development plan (`feature-plan.json` and `PLAN.md`) and checkpoint status (`STATUS.md`).

### Changed
- Standardized LLM provider adapter defaults to provider-neutral values across backend settings, Compose, and unit tests.
- Multi-container deployment architecture via `compose.yaml` with Keycloak 26 IAM broker and persistent storage volumes.
- Production `backend/Dockerfile` and `frontend/Dockerfile` featuring nonroot users, multi-stage builds, and container healthchecks.
- Automated CI pipeline in `.github/workflows/ci.yml` running pytest backend tests, TypeScript typechecking, Vitest frontend tests, and container image builds.
- Machine Learning benchmark and threat classifier evaluation integration with reproducible baseline accuracy and macro F1 metrics.
- Comprehensive security architecture and SAML/OIDC federated identity setup guide.

### Fixed
- Enforced strict session expiration verification and CSRF token binding across write endpoints.


## [1.0.0] - 2026-10-07

### Added
- FastAPI backend with SQLite persistence, transactional mutations, pagination, and audit logging.
- React 18 + TypeScript + Vite responsive dashboard with dark mode UI and real-time API client.
- Deterministic CVSS v3.1 vector calculator adhering to FIRST CVSS v3.1 specification.
- Semantic version range parser and multi-factor asset exposure risk correlation engine.
- Automated executive security briefing engine with mitigation playbooks and Markdown export.
- Multi-provider LLM advisory adapter supporting OpenAI-compatible, Anthropic, Gemini, and Ollama endpoints.
- Secure Keycloak OIDC authorization-code flow with PKCE, SameSite HttpOnly cookies, and role-based access control.

## [0.1.0] - 2026-10-06

### Added
- Prototype command-line threat intelligence ingestion and sample CVE inspection script.

---

Alan Vo · [alanvo.net](https://alanvo.net) · [X: @alanvoasi](https://x.com/alanvoasi)
