# Changelog

## 1.5.0 - 2026-08-19

- Extracted the mod into a clean, organization-neutral project with no inherited customer history or private policy-service code.
- Added a 32-byte minimum and 255-byte maximum for enabled shared secrets.
- Rejected endpoint URLs containing embedded credentials and explicitly disabled redirects.
- Restricted cURL to HTTPS where the runtime exposes protocol controls.
- Capped policy-service response bodies at 16 KiB.
- Normalized response codes and transport errors before operational logging.
- Added no-store, referrer, MIME-sniffing, CSP, framing, and form-action response headers to the Admin page.
- Made redacted Admin audit-write failures visible instead of reporting an unqualified successful save.
- Replaced organization-prefixed temporary SQL variable names with generic names.
- Added dependency-free tests, a generic PHP receiver example, a source/patch preflight, public-boundary verification, and deterministic release packaging.
- Added standalone AGPLv2 licensing, trademark notice, security policy, contribution rules, and public operations documentation.

## 1.4.0 - 2026-08-18

- Redesigned the native Admin companion as a responsive status and readiness workspace.
- Added embedded setup, commissioning, troubleshooting, and rollback guidance.
- Added the full generic operations runbook without changing the request contract or schema.
