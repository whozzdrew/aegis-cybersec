# Architecture

Aegis has four processes. The API and the worker are the same Node.js image with different commands, the prober is a Go binary, and PostgreSQL holds all state.

| Process        | Does                                                                                                                                         | Holds                                    |
| -------------- | -------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------- |
| **API**        | Serves the web app and `/api/v1`. Applies database migrations when it starts. Asks the prober to check ownership when someone chooses Verify | Signing key, secret key, database access |
| **Worker**     | Runs scans, sends notifications and reports. Once a minute, starts whatever is due and deletes what has expired                              | Signing key, secret key, database access |
| **Prober**     | Makes all contact with monitored hosts                                                                                                       | Public key only                          |
| **PostgreSQL** | All data, and the job queue ([pg-boss](https://github.com/timgit/pg-boss))                                                                   |                                          |

## Why the prober is separate

The part that sends packets is the part that can cause harm, so it is small, has no third-party dependencies, and does not trust its callers. It accepts four operations over HTTP: verify, resolve, probe, and return the receipts for a grant. Each needs a grant. It keeps nothing on disk, and it cannot reach the database, either by credentials or, with the supplied Compose file, by network.

Scope decisions are implemented twice, in Go for the prober and in TypeScript for everything else. Both implementations run the same cases from [`spec/scope-vectors.json`](../spec/scope-vectors.json), so they cannot drift apart unnoticed. The list of blocked addresses is shared in the same way.

## Grants

A grant is `aegis1.<claims>.<signature>`. The claims are JSON:

| Claim                    | Meaning                                                              |
| ------------------------ | -------------------------------------------------------------------- |
| `root`, `sub`, `exclude` | The domain, whether subdomains are included, and which names are not |
| `ops`                    | `verify`, or `resolve` and `probe`                                   |
| `rps`, `budget`          | Connections per second, and connections in total                     |
| `iat`, `exp`             | Valid for 15 minutes. The prober rejects more than 30                |
| `gid`, `scan`, `org`     | Identifiers for the budget and for receipts                          |

Every call to the prober gets a new grant, made from the domain's settings at that moment. Narrowing the scope therefore takes effect with the next host.

## A scan, step by step

1. **Request.** A person, a token or the schedule creates a scan. The database allows one unfinished scan for each domain.
2. **Ownership.** The worker has the prober look for the challenge again. If it is there, or if the lookup failed, the scan goes on. If it is definitely missing, a grace period starts, and after it the domain lapses and scanning stops.
3. **Discovery**, for domains verified by DNS. Candidates come from the inventory, certificate transparency and a list of conventional names. Those that resolve are kept. Three random names reveal a wildcard record, and guesses that lead to the same place as the wildcard are dropped.
4. **Observation.** Four hosts at a time, the prober collects DNS records, two TLS handshakes and up to three HTTP responses. [What Aegis sends](what-aegis-sends.md) has the details.
5. **Evaluation**, in one transaction for each host. Changed facts are written to the history, [rules](writing-a-rule.md) produce pass, fail or unknown, and findings are opened, updated or resolved.
6. **Second round.** In-scope names that hosts mentioned in certificates, CNAME, NS or MX records are resolved and examined once.
7. **Finish.** The posture for the day is recorded, and one notification is sent for each channel if there is something new.

If a host cannot be examined, the scan continues with the others and lists the host in its warnings. The scan fails only if no host could be examined. A worker that dies leaves a stale heartbeat, and the scan is marked as failed after two minutes. Pausing or cancelling takes effect within about two seconds, also in the middle of a request.

## Findings and changes

There is at most one finding for each rule and asset. It is resolved by a check that ran and passed, and by nothing else. If the condition comes back, the same finding is reopened and marked as recurring.

```mermaid
stateDiagram-v2
  [*] --> open: check fails
  open --> acknowledged: triage
  open --> accepted: triage, with note and expiry
  acknowledged --> accepted: triage
  accepted --> open: expiry
  open --> resolved: check passes
  acknowledged --> resolved: check passes
  accepted --> resolved: check passes
  resolved --> open: check fails again
```

An `unknown` result changes none of these. The finding is marked as not re-checked, with the reason.

Changes compare each fact with its last conclusive value. A lookup that failed supplies no value, so an outage does not appear as a change and then as a change back.

## Data

The schema is in [`apps/server/migrations`](../apps/server/migrations). Every table that belongs to an organization carries its ID, and the router checks membership before a handler runs. Removing a domain deletes its assets, findings, observations and receipts, but not its audit entries.
