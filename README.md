# VICIdial External Login Webhook

An optional, signed authorization hook at VICIdial's final agent-login gate.

The mod lets an independent HTTPS policy service approve a login, deny it, or return a short notice after VICIdial completes its native credential, 2FA, and shift checks but before it writes the agent session and live-agent records.

Version: **1.5.0**

License: **AGPLv2**
Target: VICIdial `v2.14-712c`, build `250326-2032`

This repository is a clean, organization-neutral release. It contains no customer policy, deployment hostname, office address, account, token, password, shared secret, private application integration, or inherited private-project Git history.

> This is an independent community customization. It is not an official VICIdial Group release, and VICIdial is a trademark of its respective owner.

## Why use it?

Native VICIdial remains responsible for authentication and session creation. The webhook adds a deliberately narrow policy decision point that can support independently implemented requirements such as:

- location or network policy;
- workforce or licensing eligibility;
- maintenance-window controls;
- external identity or scheduling checks; or
- an idempotent downstream action before login.

The mod never sends an agent password. It can begin in non-blocking **Advisory** mode, supports explicit **Enforce** behavior, and has a separate fail-open/fail-closed availability choice.

## Security model

- Requests use HTTPS with certificate and hostname verification.
- `X-VICIdial-Timestamp` and `X-VICIdial-Signature` authenticate the exact `timestamp + "." + raw_body` bytes with HMAC-SHA256.
- The shared secret must contain 32-255 printable bytes and is never rendered by the Admin page.
- The endpoint URL must use HTTPS and cannot contain embedded credentials.
- Redirects are disabled and response bodies are capped at 16 KiB.
- Response codes are normalized before logging; agent messages have control characters removed, are length-bounded, and are HTML-escaped.
- The configuration row starts disabled, Advisory, and fail-open.
- A valid explicit denial is distinct from an unavailable or malformed policy service.
- Admin changes require an active level-9 user with **Modify Servers**, a CSRF token, and a redacted `vicidial_admin_log` entry.

The policy service must independently reject stale requests, compare HMACs in constant time, validate every field, prevent replay, avoid logging secrets, and make downstream actions idempotent. Read [SECURITY.md](SECURITY.md) before production use.

## Repository layout

| Path | Purpose |
| --- | --- |
| `src/agc_external_login_webhook.php` | Builds and signs requests, validates decisions, and implements Advisory/Enforce plus fail-open behavior. |
| `src/admin_external_login_webhook.php` | Privileged VICIdial configuration and operations-help page. |
| `patches/vicidial.php.patch` | Adds the helper include, final pre-session gate, and safe post-login notice. |
| `patches/admin.php.patch` | Adds a gated **Customizations / Mods** link to stock VICIdial Admin. |
| `patches/SOURCE-SHA256.txt` | Pins the agent-screen source used to generate the patch. |
| `sql/vicidial_external_login_webhook_schema.sql` | Creates the additive one-row configuration table. |
| `sql/upgrade_v1_3_advisory_mode.sql` | Idempotently adds Advisory/Enforce state to v1.2.x installations. |
| `docs/OPERATIONS.md` | Full commissioning, operation, troubleshooting, and rollback runbook. |
| `examples/php-policy-service/` | Small organization-neutral protocol example; not a production policy. |
| `scripts/preflight.php` | Hash and dry-run checks against a candidate VICIdial tree. |
| `scripts/verify.php` | Public-boundary, identity, secret, structure, and release checks. |
| `scripts/build-release.py` | Deterministic ZIP builder with an internal SHA-256 manifest. |
| `tests/run.php` | Dependency-free behavioral and security regression tests. |

## Installation

### 1. Verify the exact target

Back up the current VICIdial files, then run:

```bash
php scripts/preflight.php /path/to/vicidial
```

The preflight requires the exact `www/agc/vicidial.php` SHA-256 in `patches/SOURCE-SHA256.txt` and dry-runs both patches. Stop if the hash or patch context differs. Port and review the integration for that exact source instead of forcing a hunk onto an unknown agent screen.

### 2. Install the new files

Copy with the same owner and mode as adjacent VICIdial PHP files:

```text
src/agc_external_login_webhook.php
  -> www/agc/agc_external_login_webhook.php

src/admin_external_login_webhook.php
  -> www/vicidial/admin_external_login_webhook.php
```

Apply the reviewed patches from the VICIdial source root:

```bash
git apply patches/vicidial.php.patch
git apply patches/admin.php.patch
```

If the production tree is not a Git worktree, use your normal patch utility after the preflight proves the context.

### 3. Install the additive schema

For a new installation, apply:

```text
sql/vicidial_external_login_webhook_schema.sql
```

For a v1.2.x installation, apply:

```text
sql/upgrade_v1_3_advisory_mode.sql
```

The table contains one record and does not modify `system_settings`. Its seeded state is disabled, Advisory, and fail-open.

### 4. Add disabled local fallback values

Put these values in the local, non-versioned VICIdial configuration loaded by the agent screen:

```php
$external_login_webhook_enabled=0;
$external_login_webhook_url='';
$external_login_webhook_secret='';
$external_login_webhook_connect_timeout=2;
$external_login_webhook_timeout=3;
$external_login_webhook_fail_open=1;
$external_login_webhook_enforcement_mode='ADVISORY';
```

When the table exists, its Admin-managed record overrides these fallbacks. No URL or secret belongs in Git.

### 5. Verify before activation

Run PHP syntax checks, the normal web-server configuration test, and this project's tests:

```bash
php -l src/agc_external_login_webhook.php
php -l src/admin_external_login_webhook.php
php tests/run.php
php scripts/verify.php
```

Load **VICIdial Admin -> Customizations / Mods -> External Login Webhook** as an authorized operator. Leave the hook disabled while configuring the endpoint.

## Configuration

1. Enter an HTTPS URL without embedded credentials.
2. Generate a random 32-255 byte shared secret, for example with `openssl rand -hex 32`.
3. Store that value in the receiver's secret manager and enter it once in VICIdial Admin.
4. Keep the short two/three-second timeouts unless measured behavior requires otherwise.
5. Select **Advisory** and **Allow login if the webhook is unavailable or invalid**.
6. Save while the hook remains disabled.

The Admin page shows only whether a secret exists. A blank secret field preserves the saved value.

## Request contract

The helper sends `POST` JSON with:

| Field | Meaning |
| --- | --- |
| `version` | Contract version; currently `1`. |
| `event` | Always `agent_login_authorization`. |
| `user` | Canonical VICIdial agent username. |
| `client_ip` | Address observed by the VICIdial agent screen. |
| `campaign` | Requested campaign. |
| `phone_login` | Requested phone/station login. |
| `server_ip` | Selected dialer server. |
| `policy_mode` | Current `ADVISORY` or `ENFORCE` selection. |
| `timestamp` | Unix timestamp also present in the signature header. |
| `request_id` | Unique correlation identifier. |

The request does not contain native credentials or agent passwords.

A successful receiver returns HTTP `2xx` and exactly typed JSON:

```json
{"allow": true, "code": "allowed", "message": ""}
```

An explicit denial can return:

```json
{"allow": false, "code": "policy_requirement_not_met", "message": "Contact a supervisor before logging in."}
```

`allow` must be a JSON boolean. `code` and `message` must be strings. Keep `code` stable and machine-readable; keep `message` short, non-sensitive, and suitable for the agent.

## Behavior matrix

| Receiver result | Advisory | Enforce |
| --- | --- | --- |
| HTTP 2xx, `allow:true` | Login continues; optional notice shown. | Login continues; optional notice shown. |
| HTTP 2xx, `allow:false` | Login continues; denial becomes a logged notice. | Login stops before session/live-agent writes. |
| Timeout, connection failure, non-2xx, oversized or malformed response | Follows fail-open selection. | Follows fail-open selection. |
| Configuration-table read failure | Logged local fallback is used. | Logged local fallback is used. |

Advisory and fail-open are different controls: Advisory changes a valid explicit denial, while fail-open controls the absence of a valid decision.

## Commissioning

Use a supervised test account and an operator who can immediately disable the hook.

1. Prove correct, stale, and incorrect HMAC fixtures against the receiver.
2. Confirm retries cannot duplicate a downstream action.
3. Enable Advisory/fail-open.
4. Observe an expected allow.
5. Observe an explicit policy notice that does not block.
6. Observe an endpoint-unavailable result that follows fail-open.
7. Confirm `client_ip` represents the intended trusted network path.
8. Move to Enforce only after mappings, availability, safe messages, allow/deny canaries, monitoring, and rollback are proven.

See [docs/OPERATIONS.md](docs/OPERATIONS.md) for the complete runbook.

## Upgrade from v1.4.0

Version 1.5.0 keeps the request schema and integration points but hardens their handling:

- copy the new `src/agc_external_login_webhook.php` and `src/admin_external_login_webhook.php`;
- verify a 32-255 byte shared secret is already configured;
- run syntax, Admin-page, Advisory, fail-open, and Enforce canaries; and
- keep the hook disabled if the receiver intentionally returns more than 16 KiB.

The renamed temporary variables in `sql/upgrade_v1_3_advisory_mode.sql` are organization-neutral; an already-applied migration does not need to run again.

## Rollback

1. Disable the hook in Admin and verify a fresh native login.
2. Restore the exact backed-up agent screen and Admin page.
3. Remove the helper only after the restored agent screen no longer includes it.
4. Restore/remove the Admin companion and menu hunk as one reviewed unit.
5. Re-run PHP, web-server, HTTP, and login checks.

The additive table may remain disabled for configuration history. Dropping it is not required to restore the native login path.

## Development

```bash
php tests/run.php
php scripts/verify.php
python scripts/build-release.py
python scripts/build-release.py --check
```

Contributions must use reserved example values and must not contain customer names, domains, addresses, credentials, screenshots, database exports, logs, or deployment artifacts. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License and trademark

This customization and its source patches are distributed under AGPLv2 to match the VICIdial components they modify. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).

VICIdial is a registered trademark of the VICIdial Group. Use of the name here identifies compatibility only and does not imply endorsement.
