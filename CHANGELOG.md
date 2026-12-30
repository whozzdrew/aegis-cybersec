# Changelog

Notable changes to Aegis. Versions follow [semantic versioning](https://semver.org). Before 1.0, a minor version may change the API or configuration, and the entry says so.

## 0.1.0 (unreleased)

First version.

- Domains are scanned only after ownership is proven by a DNS record or a file. The proof is checked again at the start of every scan.
- A separate prober makes all contact with monitored hosts. It checks an Ed25519-signed scope grant before each request and has no access to the database.
- Discovery from certificate transparency, a short list of conventional names, and names that verified hosts mention themselves.
- Twenty checks of TLS, HTTP, DNS and email configuration. Each returns pass, fail or unknown, and unknown never closes a finding.
- Priorities and posture calculated with arithmetic that is shown to the reader.
- Change history, receipts of network requests, and a hash-chained audit log.
- Roles, invitations, API tokens, notifications by webhook, Slack or email, and scheduled reports.
- Web app, HTTP API with an OpenAPI description, and a command line client.
- Docker Compose deployment, and a local lab for trying Aegis without scanning anything real.
