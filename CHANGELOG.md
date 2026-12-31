# Changelog

Notable changes to Aegis. Versions follow [semantic versioning](https://semver.org). Before 1.0, a minor version may change the API or configuration, and the entry says so.

## 0.2.0 (2026-12-31)

The first tagged release, and the first with container images you can pull.

- **Pre-built images.** `ghcr.io/whozzdrew/aegis-server` and `ghcr.io/whozzdrew/aegis-prober`, for `linux/amd64` and `linux/arm64`, so trying Aegis needs no Go or Node toolchain. `compose.ghcr.yaml` runs them.
- **A demo that needs no setup.** `docker compose -f compose.demo.yaml up` brings up Aegis with the lab already scanned and an account to sign in with. `pnpm scan-local` does the same from a terminal, without a database.
- **Exposure checks.** A `GET` for each path in a fixed compiled-in list finds reachable environment files, Git directories, backups, actuator endpoints and API descriptions. Secret values are never stored or shown: an exposed `.env` is reported by the names of its variables, and those that cost money the moment they leak are called out.
- **Port checks.** A TCP connection to each port in a fixed compiled-in list of 18, reading only what the service announces. Unauthenticated databases and caches are reported as critical.
- **Known vulnerabilities.** Versions a server discloses are matched against a curated signature set, with CISA's known-exploited catalogue marked. A match is a lead to confirm, not a confirmed vulnerability.
- **Subdomain takeover detection** by provider fingerprint, and a bounded same-origin crawl for application and header weaknesses.
- **Urgent, High and Later.** Findings are sorted by how exposed and exploitable they are, with a plain-language summary of each scan.
- **TOTP multi-factor authentication** and password reset.
- The prober reads its verifying key from `AEGIS_GRANT_PUBLIC_KEY_FILE` as well as the environment, for orchestrators that mount secrets as files.
- Security fixes: active checks could report a false pass; the content security policy could be overridden for framing; version comparison and SSRF and TLS handling were hardened.

## 0.1.0 (never released separately; included in 0.2.0)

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
