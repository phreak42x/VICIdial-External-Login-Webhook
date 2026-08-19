# Security policy

## Supported version

Security fixes are made on the latest release line. At publication, that is `1.5.x`.

The patches are source-pinned. A supported project version does not imply that it is safe to force onto a different VICIdial build. Run `php scripts/preflight.php /path/to/vicidial` and stop when the source hash or patch context differs.

## Reporting a vulnerability

Use GitHub's private **Report a vulnerability** flow for this repository. Do not open a public issue containing an exploit, customer identity, hostname, address, log, database row, credential, HMAC, token, or deployment configuration.

Include only the minimum sanitized information needed to reproduce the problem:

- affected project version and VICIdial build;
- security impact and required attacker position;
- generic reproduction steps using reserved example domains and addresses;
- whether Advisory, Enforce, fail-open, or fail-closed behavior is involved; and
- a proposed mitigation if known.

## Deployment security assumptions

- Serve VICIdial Admin and the agent screen through an appropriately protected TLS boundary.
- Restrict database and filesystem access; the shared HMAC secret is stored in the VICIdial configuration table and must be treated as sensitive at rest.
- Use a unique 32-255 byte random secret. Never put it in Git, tickets, chat, screenshots, command history, or logs.
- Permit HTTPS egress only to the intended policy-service destination where the network supports that restriction.
- Do not enable the hook until native login, real client-IP observation, endpoint validation, monitoring, and rollback have been witnessed.
- Start in Advisory/fail-open. Moving to Enforce or fail-closed is a production authorization/availability decision.
- The receiver must validate the exact raw-body HMAC, timestamp freshness, field types and bounds, and request identity before applying policy.
- Any receiver-side write must be idempotent. A network retry or repeated login must not duplicate it.
- Keep decision messages non-sensitive. They are presented to the agent and may appear in operational evidence.

## Intentional design boundaries

- The mod does not replace VICIdial credentials, 2FA, shift enforcement, or session management.
- The mod does not trust arbitrary forwarded IP headers. It sends the address observed by the patched agent screen; proxy correctness remains a deployment responsibility.
- Private/internal HTTPS policy endpoints are allowed because many valid deployments use them. A level-9 administrator with **Modify Servers** can configure the URL; restrict that authority and outbound network access accordingly.
- The example PHP receiver is a protocol demonstration with a static environment allowlist. It is not an organization policy, identity provider, replay database, or high-availability service.
