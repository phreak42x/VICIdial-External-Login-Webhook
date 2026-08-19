# External Login Webhook operations guide

This runbook covers setup and operation of the generic VICIdial-side webhook. It deliberately does not define a customer policy, hostname, office address, account mapping, or shared secret.

## 1. Understand the boundary

VICIdial performs its normal credential, 2FA, and shift checks first. Immediately before it writes the agent session and live-agent records, the mod can call one HTTPS endpoint with signed login context.

The policy service may use that context for location, timeclock, workforce, licensing, maintenance-window, or other authorization rules. It must not ask VICIdial to send agent passwords. The public helper never includes passwords in the request.

The two systems have separate responsibilities:

| VICIdial owns | Policy service owns |
| --- | --- |
| Native credentials, 2FA, shift checks, session creation | Business-policy data and the allow/deny decision |
| The client IP observed by the agent web request | Timestamp/HMAC verification and replay rejection |
| Advisory versus Enforce behavior | Safe, bounded decision codes and messages |
| Fail-open handling when no valid decision is available | Availability, audits, and idempotent downstream actions |

## 2. Prepare the policy endpoint

The endpoint must:

- accept HTTPS `POST` requests with `Content-Type: application/json`;
- preserve the raw request bytes for signature verification;
- read `X-VICIdial-Timestamp` and reject timestamps outside a short freshness window;
- compute `HMAC-SHA256(secret, timestamp + "." + raw_body)` and compare it in constant time with the hex value after `sha256=` in `X-VICIdial-Signature`;
- validate every payload field and use the canonical `user` sent by VICIdial;
- treat `client_ip` as VICIdial-observed data, not replace it with the policy server's `REMOTE_ADDR`;
- make retried downstream actions idempotent by `request_id` or a stronger business key;
- return a complete decision quickly enough for an interactive login;
- log decision metadata without logging the HMAC secret or credentials.

Request fields:

| Field | Meaning |
| --- | --- |
| `version` | Contract version; currently `1`. |
| `event` | `agent_login_authorization`. |
| `user` | Canonical VICIdial agent username. |
| `client_ip` | Address observed by the VICIdial agent screen. |
| `campaign` | Requested campaign. |
| `phone_login` | Requested phone/station login. |
| `server_ip` | Selected dialer server. |
| `policy_mode` | Current `ADVISORY` or `ENFORCE` selection. |
| `timestamp` | Unix timestamp also carried in the signature header. |
| `request_id` | Unique request correlation identifier. |

Required response shape:

```json
{
  "allow": true,
  "code": "allowed",
  "message": ""
}
```

`allow` must be a JSON boolean, not `0`, `1`, or a string. `code` and `message` must be strings. Keep the agent-facing message non-sensitive and concise.

## 3. Install the version-pinned mod

Follow [`README.md`](../README.md) for the authoritative release files and order. The important safety gates are:

1. Hash the deployed `www/agc/vicidial.php` and compare it with `patches/SOURCE-SHA256.txt`.
2. Back up every target file with owner, mode, hash, and timestamp evidence.
3. Run `php scripts/preflight.php /path/to/vicidial` so the exact hash and both patch contexts are checked before writing.
4. Copy the helper and Admin companion with the same owner/mode as neighboring files.
5. Apply the additive schema, leaving its seeded row disabled, Advisory, and fail-open.
6. Run PHP syntax and web-server configuration checks.
7. Load the Admin companion as an authorized operator while the hook is disabled.

If the source hash or patch context differs, stop and port/review the patch for that exact version. Do not force the published hunk onto an unknown agent screen.

## 4. Configure without activating

Open **VICIdial Admin -> Customizations / Mods -> External Login Webhook**.

1. Leave **Enable agent-login authorization webhook** cleared.
2. Enter the policy-service HTTPS URL.
3. Create a random shared secret of 32-255 printable bytes. `openssl rand -hex 32` is one suitable local generator.
4. Put the same secret into the receiving service through its protected secret store.
5. Keep connect and total timeouts short. The defaults are two and three seconds; the total must be at least the connect timeout.
6. Select **Advisory**.
7. Select **Allow login if the webhook is unavailable or invalid**.
8. Save and confirm the readiness strip reports an HTTPS endpoint and configured secret.

The Admin page never renders the stored secret. A blank secret field means “keep the current value,” not “erase it.”

## 5. Commission in Advisory

Use a supervised test account and a window where an operator can immediately disable the hook.

### Pre-enable endpoint fixture

Before enabling, use a local test fixture or policy-service test tool to prove:

- a current timestamp and correct signature are accepted;
- a stale timestamp is rejected;
- an incorrect signature is rejected;
- allow and deny responses use real JSON booleans and all required fields;
- retries do not repeat a downstream write;
- no request or response log contains a credential or shared secret.

### Live canaries

Enable the hook in Advisory/fail-open and perform these distinct checks:

1. **Expected allow:** the login completes, the endpoint records one request, and any expected downstream action occurs once.
2. **Explicit policy response:** the login still completes, the agent sees only the bounded notice, and PHP logs the advisory override.
3. **Immediate retry:** the endpoint handles the new request without duplicating a downstream write.
4. **Endpoint unavailable:** the login completes and PHP logs a fail-open event.
5. **Observed client IP:** `client_ip` matches the real agent/network path, not a dialer proxy or the policy server.

Do not infer a correct source IP merely because the endpoint received a syntactically valid address.

## 6. Decide whether to enforce

Move to Enforce only when all of these are true:

- all active agents map to valid policy profiles;
- any required organization/unit assignment exists and is unambiguous;
- remote, exception, or bypass policy has been explicitly assigned;
- the real client-IP path is proven from each expected network class;
- safe allow and deny canaries have passed;
- endpoint latency is comfortably below the configured timeout;
- monitoring and an operator-owned rollback are active;
- overlapping native login/timeclock controls are understood and intentionally configured.

After selecting Enforce, repeat one expected allow and one intentional deny. Confirm the deny occurs before `vicidial_user_log` and live-agent writes.

## 7. Behavior reference

| Endpoint result | Advisory | Enforce |
| --- | --- | --- |
| HTTP 2xx, `allow:true` | Login continues; optional safe notice shown. | Login continues; optional safe notice shown. |
| HTTP 2xx, `allow:false` | Login continues; denial is logged and shown as a notice. | Login is denied before session/live-agent writes. |
| Timeout/connect error | Follows fail-open selection. | Follows fail-open selection. |
| Non-2xx HTTP | Follows fail-open selection. | Follows fail-open selection. |
| Missing/invalid JSON fields | Follows fail-open selection. | Follows fail-open selection. |
| Configuration table unavailable | Local fallback is used and the lookup failure is logged. | Local fallback is used and the lookup failure is logged. |

Fail-open and Advisory are intentionally different controls. Advisory changes a valid explicit denial. Fail-open controls what happens when no valid decision is available.

## 8. Daily operation

- Review `vicidial_admin_log` for redacted configuration changes.
- Monitor the PHP/Apache error log for `VICIdial external login webhook fail-open` and `VICIdial external login webhook advisory override`.
- Treat `response exceeded 16384 bytes` as an invalid receiver response. The 16 KiB cap is deliberate protection for the interactive login process.
- Alert on elevated endpoint latency, non-2xx responses, invalid decisions, signature failures, and decision-code spikes.
- Reconfirm mappings and bypass/exception data during employee lifecycle changes.
- Keep the endpoint certificate, DNS, firewall egress, CA trust, and clocks healthy.
- Test rollback after VICIdial upgrades or agent-screen source changes.
- Re-pin and regenerate patches for a new VICIdial source artifact; do not assume old hunks remain safe.

## 9. Rotate the shared secret

Preferred sequence when the policy service supports current/next keys:

1. Add the new secret as an accepted next key on the receiver.
2. Enter the new secret on the VICIdial Admin page and save.
3. Run an allowed-login canary.
4. Remove the old receiver key.

If the receiver supports only one key, disable the hook, update both sides in a controlled window, verify a signed fixture, then re-enable in Advisory for the canary. Never paste either secret into source control, chat, tickets, screenshots, or audit notes.

## 10. Troubleshooting

### Admin page returns 401 or 403

- Confirm valid VICIdial Basic-auth credentials.
- Confirm the user is active, level 9, and has **Modify Servers** permission.

### Admin page returns 503

- Confirm `vicidial_external_login_webhook` exists in the active VICIdial database.
- Confirm row `webhook_id=1` exists.
- Apply the appropriate fresh-install or v1.2.x upgrade SQL after backup.

### Admin page returns 500

- Run `php -l src/admin_external_login_webhook.php` in the release tree and `php -l admin_external_login_webhook.php` on the deployed copy.
- Review the web-server/PHP error log.
- Confirm `dbconnect_mysqli.php` and `functions.php` exist in the same VICIdial Admin tree and are readable.

### Endpoint receives no request

- Confirm the hook is enabled and the saved URL begins with `https://`.
- Confirm PHP cURL is installed.
- Test DNS, TCP/443 egress, certificate chain validation, and CA trust from the VICIdial web server.
- Confirm the agent reached the final login gate after native checks.

### Receiver reports invalid signature

- Compare secret versions without printing their values.
- Confirm the receiver uses the raw body bytes and the exact timestamp header.
- Confirm the signed input is `timestamp + "." + raw_body`.
- Confirm the signature header is parsed after the `sha256=` prefix.
- Confirm the request body is not normalized or re-encoded before verification.

### Every agent has the same client IP

- Identify whether a reverse proxy, load balancer, or NAT is expected.
- Correct the trusted infrastructure path before enforcing location policy.
- Do not have the policy service substitute its own `REMOTE_ADDR` or trust arbitrary forwarded headers.

### Agents are unexpectedly denied

1. Switch to Advisory and save, or disable the hook for the fastest isolation.
2. Confirm whether the endpoint returned a valid explicit denial or VICIdial followed fail-closed after an unavailable/invalid result.
3. Correlate timestamp, request ID, username, decision code, PHP error log, and policy-service audit without exposing secrets.
4. Repair mappings or service behavior, then repeat supervised canaries before Enforce.

## 11. Disable and roll back

Fast operational disable:

1. Clear **Enable agent-login authorization webhook**.
2. Save.
3. Verify a fresh agent login uses the native path.

Full source rollback:

1. Complete the operational disable above.
2. Restore the exact backed-up `www/agc/vicidial.php`.
3. Remove `www/agc/agc_external_login_webhook.php` only after the restored agent screen no longer includes it.
4. Restore/remove the Admin companion and Admin-menu hunk as one reviewed unit.
5. Run PHP, web-server configuration, HTTP, and fresh-login checks.
6. Restore any separate native timeclock/login settings independently.

The additive table can remain disabled to preserve configuration metadata and audit continuity. Drop it only under a separate, backed-up database change.
