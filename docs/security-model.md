# Security model

What Aegis defends against, how, and where that ends.

## The risks that matter

A tool that scans on request can be turned against others, and it holds a list of your weak points. Aegis is designed around four questions:

1. Can it be made to contact systems that nobody authorized?
2. Can it be made to reach into your own network?
3. Can someone read or change results they should not?
4. Can you tell afterwards what happened?

## Trust boundaries

| Component                            | Trusted with                                            | Not trusted with                                     |
| ------------------------------------ | ------------------------------------------------------- | ---------------------------------------------------- |
| Browser, CLI, API tokens             | What their role allows, in one organization             | Everything else                                      |
| API and worker                       | Deciding which domains are verified, and signing grants |                                                      |
| Prober                               | Reporting honestly what it saw and sent                 | Scope decisions of its own, database access, signing |
| PostgreSQL                           | All data except the keys                                | The audit key and the signing key                    |
| Monitored hosts, DNS answers, crt.sh | Nothing. Their content is treated as hostile            |                                                      |

## Scope grants

The API and the worker describe each piece of work in a grant and sign it with Ed25519. The prober has only the public key. Before any request it checks the signature, the validity period (30 minutes at most) and the operation, and before every single connection or lookup it checks that the hostname is in scope and that the budget is not used up.

**This protects against** bugs and tampering outside the signing code. A mistake in discovery, a crafted hostname, a name learned from a hostile certificate, a changed inventory row, or a request sent straight to the prober cannot take it out of scope. Neither can redirects, because it does not follow them.

**This does not protect against:**

- **A compromised API or worker.** Both hold the signing key. Whoever controls one can sign a grant for any domain. What remains are the prober's own limits: ports 80 and 443 plus the compiled-in allowlist of 18 TCP ports (`spec/inspect-ports.json`), non-destructive read-only requests (fixed exposure paths, read-only service banner probes, and bounded same-origin `GET` crawling without redirects or exploit payloads), public addresses only, and its rate ceiling for each root domain. That bounds the damage. It does not prevent the misuse.
- **Someone who can write to the database.** The worker decides from the database whether a domain is verified. A forged `verified` row passes that decision, although the ownership check at the start of the scan then looks for a challenge in that domain's DNS. If it is definitely missing, the grace period applies before scanning stops.
- **A stolen grant**, until it expires and within its scope and budget. Traffic between the worker and the prober is plain HTTP, so keep it on a private network, as the Compose file does.
- **A modified prober.** It could ignore every rule and also omit receipts.

The prober does not know about public suffixes. The API refuses to add shared names such as `co.uk` or `github.io`, but the prober would accept a signed grant for one.

## Proof of ownership

| Method                                                        | Proves                         | Scope                              |
| ------------------------------------------------------------- | ------------------------------ | ---------------------------------- |
| TXT record at `_aegis-challenge.<domain>`                     | Control of the domain's DNS    | The domain and everything below it |
| File at `https://<domain>/.well-known/aegis-verification.txt` | Control of that one web server | **That host only**                 |

The challenge is random and different for each organization. The record has to exist at that exact name: an answer that arrives through a CNAME, for instance from a wildcard, does not count. The file has to be served with a valid certificate and without a redirect.

**The proof is checked again at the start of every scan.**

- **Found:** scanning continues.
- **Definitely missing:** the grace period starts (`AEGIS_PROOF_GRACE_HOURS`, 72 by default). Scans continue with a warning. The first scan after it has passed ends the authorization, and the organization's notification channels are told. With a grace period of 0, the first missing proof ends it.
- **Could not be checked:** nothing changes, because an outage proves nothing. The consequence is that a domain whose DNS fails permanently stays authorized. There is little to scan in that state, but remove such a domain by hand.

Between scans, nobody notices that a domain has changed hands. If you sell or give up a domain, remove it from Aegis.

DNS answers come from the resolver you configure. Aegis does not validate DNSSEC itself. Someone who controls the resolver, or the path to it, can fake a DNS proof. Use a resolver you trust that validates DNSSEC.

Proof of control is not legal permission. A hosting or cloud provider may have its own rules about scanning.

## Reaching into internal networks

A public name can point to a private address, and answers can change between check and use. The prober resolves a name itself, removes every address that is private, loopback, link-local (including cloud metadata services) or reserved, and then connects to exactly the address it approved. The check happens again at the moment of connecting.

Webhook addresses are supplied by users, so the worker applies the same block list when it connects, for literal addresses and for DNS answers. It does not follow redirects. `AEGIS_WEBHOOK_ALLOW_CIDRS` makes exceptions for internal receivers. Any administrator of any organization can then send requests to those networks, so keep the ranges small.

The mail server in `SMTP_URL` and the address in `AEGIS_CT_URL` are set by the operator and are not restricted.

The lab uses `PROBER_ALLOW_CIDRS`, `PROBER_PORT_MAP` and `PROBER_EXTRA_CA_FILE` to loosen these rules. Never set them in production. The prober logs a warning when private addresses are allowed.

## Hostile content

Page titles, headers, certificates and DNS records are written by whoever runs the host, or by someone who has taken it over.

- The prober limits sizes, removes control characters and never executes anything.
- The API sends a Content Security Policy that allows scripts only from Aegis itself. Reports escape all values and contain no scripts.
- The CLI removes terminal control characters.

## Accounts and secrets

- Passwords are hashed with scrypt. Session, API, invitation and single-use password-reset tokens are stored only as SHA-256 hashes of random values.
- Sign-in and MFA verification are limited by client address and by account. The limit by account also means that someone can lock a person out for up to 15 minutes by guessing.
- Optional TOTP two-factor authentication encrypts secrets with AES-256-GCM bound to the user's ID, tracks the last accepted time step to reject replayed codes, and issues SHA-256-hashed single-use recovery codes.
- Changing or resetting a password revokes other browser sessions and API tokens created by that user. Password reset requires `SMTP_URL` and is throttled per account.
- Session cookies are `HttpOnly` and `SameSite=Strict`, and `Secure` when `AEGIS_PUBLIC_URL` is HTTPS. Requests that change something must also have the right `Origin`.
- API tokens cannot create tokens or manage people, and they end with their creator's membership or password change.
- Webhook addresses and signing secrets are encrypted with AES-256-GCM. The webhook's host name and mail recipients are also stored in readable form for display. The rest of the database is not encrypted by Aegis.
- **The first visitor to a new installation creates the owner account.** Complete the setup before others can reach it.
- There is no external single sign-on (OIDC or SAML).

## Audit log

Security-relevant actions are written to a log that belongs to the organization, in the same transaction as the action. Each entry contains an HMAC over its content, the organization and the previous entry. The key is derived from `AEGIS_SECRET_KEY`, which is not in the database. Triggers reject changes and deletions.

`aegis audit verify` recomputes the chain and finds edited, inserted, reordered or removed entries. Its limits:

- **Removing the newest entries is not detected.** What is left is a shorter, valid chain.
- **Whoever has both the database and `AEGIS_SECRET_KEY` can rewrite the whole chain.** That includes the operator of the server. The triggers stop accidents, not a database owner, who can drop them.

Both are detectable only with a copy of the head hash that this person cannot change. Export it regularly to a different system:

```sh
aegis audit verify --json >> /mnt/elsewhere/aegis-heads.txt
```

Later, check that the entry with that number still has that hash. This request returns entry 120:

```sh
curl -H "Authorization: Bearer $AEGIS_TOKEN" "$AEGIS_URL/api/v1/orgs/$ORG/audit?before=121&limit=1"
```

The log shows what was done through Aegis. It does not show direct changes to the database.

## Container isolation

The supplied `compose.yaml` runs every service as an unprivileged user, with a read-only root file system, no Linux capabilities and no way to gain privileges. PostgreSQL and the prober share no network. Only the API's port is published, and only on 127.0.0.1. The prober and the worker have outbound internet access; PostgreSQL has none.

The API and the prober do share a network. A compromised prober could therefore send requests to the API, where it would need credentials like anyone else.

## Reporting a problem

See [SECURITY.md](../SECURITY.md).
