# PHP policy-service example

This small receiver demonstrates the v1 request signature, timestamp, field, and response contract without implementing any customer policy.

It allows only usernames listed in `POLICY_ALLOWED_USERS` and denies other valid signed requests. If the shared secret or allowlist is missing, it returns `503` instead of silently allowing everyone.

The example is intentionally stateless and performs no downstream write. A production receiver still needs monitored availability, protected secret storage, replay/idempotency controls appropriate to its side effects, organization-owned identity/policy data, and tests for its own allow/deny rules.

For a local fixture only:

```bash
export VICIDIAL_WEBHOOK_SECRET="$(openssl rand -hex 32)"
export POLICY_ALLOWED_USERS="agent-example"
php -S 127.0.0.1:8080 -t public
```

The VICIdial mod requires an HTTPS URL. Put a trusted local TLS reverse proxy in front of this fixture; do not configure the production hook with the plain-HTTP development server.
