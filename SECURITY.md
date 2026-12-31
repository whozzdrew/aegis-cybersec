# Security policy

## Report a vulnerability

Please report privately through [GitHub security advisories](https://github.com/whozzdrew/aegis-cybersec/security/advisories/new), not in a public issue.

Include the version, what an attacker needs to begin with, and what they gain. A proof of concept against the [local lab](README.md#try-it-without-scanning-anything-real) is ideal. Please do not test against other people's installations or domains.

There is no guaranteed response time. If you plan to publish, tell us your date in the first message.

## Supported versions

Only the latest release receives fixes while the project is below 1.0.

## What we especially want to hear about

- Any way to make the prober contact a host outside a grant's scope, or an address that is not publicly routable
- Any way to have a domain marked as verified without controlling it
- Traffic to a monitored host that produces no receipt
- Access to another organization's data
- Content from a monitored host, such as a page title or a DNS record, that runs as code in the web app, a report or a terminal
- Changes to the audit log that `aegis audit verify` does not notice, beyond the limits below

## Known limits

These are design limits, documented in the [security model](docs/security-model.md), and not vulnerabilities:

- Whoever controls the API or the worker holds the signing key and can sign grants for any domain.
- Removing the newest audit entries leaves a shorter chain that still verifies. Only a head hash kept elsewhere reveals it.
- Ownership is judged by the DNS answers of the configured resolver.

## If Aegis is contacting your systems

Someone who could publish a DNS record or a file on your domain set it up, or someone runs a modified copy. [What Aegis sends](docs/what-aegis-sends.md#if-you-want-it-to-stop) explains how to identify the requests and stop them.
