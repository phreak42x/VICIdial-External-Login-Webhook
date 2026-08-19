# Contributing

Contributions are welcome when they preserve the project's narrow, public-safe boundary.

## Before opening a change

1. Base work on a clean clone of this repository, not a customer deployment tree.
2. Use only reserved example domains such as `example.test` and documentation addresses from RFC 5737/3849.
3. Do not include customer names, brands, domains, email addresses, phone numbers, office addresses, usernames, campaign/list identifiers, source hashes from private forks, screenshots, logs, database exports, credentials, or secrets.
4. Do not copy a policy-service implementation from a private business application. A generic protocol fixture must be written independently against the documented contract.
5. Keep the default state disabled, Advisory, and fail-open.

## Verification

Run before submitting:

```bash
php tests/run.php
php scripts/verify.php
python scripts/build-release.py
python scripts/build-release.py --check
git diff --check
```

Changes to either patch must also be regenerated from and dry-run against the exact source artifact named in `patches/SOURCE-SHA256.txt`. Explain the target build, insertion point, rollback, and compatibility impact in the pull request.

## Security-sensitive changes

Do not publish an unfixed vulnerability in an issue or pull request. Follow [SECURITY.md](SECURITY.md) and use the private vulnerability-reporting channel.

## License

By contributing, you agree that your contribution is distributed under AGPLv2 and that you have the right to submit it.
