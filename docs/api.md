# API

Everything the web app and the command line client do goes through this API. The base path is `/api/v1`. The complete machine-readable description, with every parameter and request body, is at `/api/openapi.json` on your server, and it needs no authentication.

## Authentication

Send an API token, created in the web app by an admin:

```sh
curl -H "Authorization: Bearer $AEGIS_TOKEN" https://aegis.example.com/api/v1/token
```

```json
{ "role": "viewer", "organization": { "id": "6f3f8d0e-7f0b-4c55-9a3c-0d8a3a0f1c11", "name": "Example" } }
```

A token belongs to one organization. `GET /token` tells you which, and you need its `id` for most paths. The server stores only a hash of the token, so the value is shown once. Tokens expire after 90 days unless you choose otherwise.

Tokens cannot invite or remove people, change roles, or create tokens. Those actions need a person signed in to the web app. A token stops working when the person who created it leaves the organization, or loses the role the token has.

The web app uses a session cookie. Requests that change something with a cookie must carry an `Origin` header that matches `AEGIS_PUBLIC_URL`.

### Roles

Each role includes the ones before it.

| Role      | Can                                                                        |
| --------- | -------------------------------------------------------------------------- |
| `viewer`  | Read everything except the audit log, tokens and notification channels     |
| `analyst` | Start and cancel scans, triage findings, edit assets, create reports       |
| `admin`   | Manage domains, channels, schedules, people and tokens. Read the audit log |
| `owner`   | Manage other owners. Tokens cannot have this role                          |

## Conventions

- Requests and responses are JSON with camelCase names. Times are ISO 8601 in UTC.
- Lists that can grow take `limit` (at most 200) and `offset`, and return `{ "total": n, "items": [...] }`.
- An action with nothing to return answers `204`.
- Errors have this form. `code` is stable; `message` is for people:

```json
{
  "error": {
    "code": "not_authorized",
    "message": "example.com has not been verified. Prove ownership before scanning it."
  }
}
```

| Status | Meaning                                                                    |
| ------ | -------------------------------------------------------------------------- |
| 400    | The request is invalid                                                     |
| 401    | Not signed in, or the token is wrong, expired or revoked                   |
| 403    | The role is not sufficient                                                 |
| 404    | It does not exist, or it belongs to an organization you are not in         |
| 409    | It conflicts with the current state, for example a scan is already running |
| 429    | Too many requests                                                          |
| 502    | The prober could not be reached                                            |

The limit is 600 requests a minute for each client address. Signing in, accepting invitations, ownership checks and test notifications have lower limits.

## Endpoints

`…` stands for `/orgs/{org}`. The second column is the least role that may use it.

### Account

| Endpoint                | Role             |                                              |
| ----------------------- | ---------------- | -------------------------------------------- |
| `GET /status`           | anyone           | Whether first-run setup is still needed      |
| `POST /auth/setup`      | anyone           | Create the first account and organization    |
| `POST /auth/login`      | anyone           | Sign in                                      |
| `POST /auth/logout`     | signed-in person | Sign out                                     |
| `GET /me`               | signed-in person | The signed-in person and their organizations |
| `GET /token`            | viewer           | The organization an API token belongs to     |
| `GET /invites/{token}`  | anyone           | Look up an invitation                        |
| `POST /invites/{token}` | anyone           | Accept an invitation                         |

### Organization

| Endpoint                  | Role              |                                               |
| ------------------------- | ----------------- | --------------------------------------------- |
| `POST /orgs`              | signed-in person  | Create an organization                        |
| `PATCH /orgs/{org}`       | admin             | Rename an organization or pause all scanning  |
| `GET …/members`           | viewer            | List members and pending invitations          |
| `POST …/invites`          | admin, not tokens | Invite someone. The link is shown once.       |
| `DELETE …/invites/{id}`   | admin, not tokens | Withdraw an invitation                        |
| `PATCH …/members/{user}`  | admin, not tokens | Change a member's role                        |
| `DELETE …/members/{user}` | admin, not tokens | Remove a member                               |
| `GET …/tokens`            | admin             | List API tokens                               |
| `POST …/tokens`           | admin, not tokens | Create an API token. The value is shown once. |
| `DELETE …/tokens/{id}`    | admin             | Revoke an API token                           |

### Domains

| Endpoint                      | Role   |                                                               |
| ----------------------------- | ------ | ------------------------------------------------------------- |
| `GET …/domains`               | viewer | List authorized domains                                       |
| `POST …/domains`              | admin  | Add a domain. Nothing is scanned until ownership is verified. |
| `GET …/domains/{id}`          | viewer | One domain, its scope and its verification challenge          |
| `POST …/domains/{id}/verify`  | admin  | Check the ownership challenge                                 |
| `GET …/domains/{id}/receipts` | viewer | Network requests made by ownership checks outside a scan      |
| `PATCH …/domains/{id}`        | admin  | Change scope, pace or schedule                                |
| `DELETE …/domains/{id}`       | admin  | Remove a domain with its assets, findings and history         |

### Scans

| Endpoint                    | Role    |                                     |
| --------------------------- | ------- | ----------------------------------- |
| `GET …/scans`               | viewer  | List scans                          |
| `POST …/scans`              | analyst | Start a scan of a verified domain   |
| `GET …/scans/{id}`          | viewer  | One scan with its outcome           |
| `GET …/scans/{id}/receipts` | viewer  | Every network request the scan made |
| `POST …/scans/{id}/cancel`  | analyst | Stop a scan                         |

### Assets

| Endpoint              | Role    |                                                              |
| --------------------- | ------- | ------------------------------------------------------------ |
| `GET …/assets`        | viewer  | Search the asset inventory                                   |
| `POST …/assets`       | analyst | Add a hostname by hand. It must be inside a verified domain. |
| `GET …/assets/{id}`   | viewer  | One asset with its latest observation and checks             |
| `PATCH …/assets/{id}` | analyst | Set criticality, owner, tags or notes                        |

### Findings

| Endpoint                | Role    |                                                |
| ----------------------- | ------- | ---------------------------------------------- |
| `GET …/findings`        | viewer  | List findings by priority                      |
| `GET …/findings/{id}`   | viewer  | One finding with evidence, scoring and history |
| `PATCH …/findings/{id}` | analyst | Triage a finding. Only a scan can resolve one. |
| `GET /rules`            | anyone  | Every check Aegis performs and why             |

### Changes

| Endpoint        | Role   |                                    |
| --------------- | ------ | ---------------------------------- |
| `GET …/changes` | viewer | What changed on the attack surface |

### Overview

| Endpoint         | Role   |                                      |
| ---------------- | ------ | ------------------------------------ |
| `GET …/overview` | viewer | The numbers behind the overview page |
| `GET …/search`   | viewer | Search assets, findings and domains  |

### Notifications

| Endpoint                    | Role  |                                                          |
| --------------------------- | ----- | -------------------------------------------------------- |
| `GET …/channels`            | admin | List notification channels and recent deliveries         |
| `POST …/channels`           | admin | Add a channel. A webhook's signing secret is shown once. |
| `PATCH …/channels/{id}`     | admin | Change what a channel receives                           |
| `DELETE …/channels/{id}`    | admin | Remove a channel                                         |
| `POST …/channels/{id}/test` | admin | Send a test notification                                 |

### Reports

| Endpoint                         | Role    |                                       |
| -------------------------------- | ------- | ------------------------------------- |
| `GET …/reports`                  | viewer  | List reports and schedules            |
| `POST …/reports`                 | analyst | Generate a report for the last N days |
| `GET …/reports/{id}`             | viewer  | One report as data                    |
| `GET …/reports/{id}/html`        | viewer  | One report as a standalone HTML file  |
| `POST …/report-schedules`        | admin   | Schedule a recurring report           |
| `DELETE …/report-schedules/{id}` | admin   | Remove a report schedule              |

### Audit

| Endpoint             | Role  |                                |
| -------------------- | ----- | ------------------------------ |
| `GET …/audit`        | admin | Read the audit log             |
| `GET …/audit/verify` | admin | Recompute the audit hash chain |

`GET /healthz`, outside `/api/v1`, answers 200 when the API can reach its database.

## Examples

Start a scan and read its receipts:

```sh
api=https://aegis.example.com/api/v1/orgs/$ORG
auth="Authorization: Bearer $AEGIS_TOKEN"
curl -H "$auth" "$api/domains"
curl -H "$auth" -H 'content-type: application/json' "$api/scans" -d '{"domainId":"..."}'
curl -H "$auth" "$api/scans/$SCAN/receipts?limit=200"
```

Accept a risk until a date. A note is required, and the date can be at most a year away:

```sh
curl -X PATCH -H "$auth" -H 'content-type: application/json' "$api/findings/$FINDING" \
  -d '{"status":"accepted","note":"Decommissioned in March","acceptedUntil":"2027-03-31T00:00:00Z"}'
```

A finding cannot be set to resolved. Only a scan that ran the check and saw it pass can do that.

## Webhooks

A webhook channel receives a `POST` with a JSON body after a scan that found something new, and when a domain's authorization lapses:

```json
{
  "event": "scan.findings",
  "title": "example.com: 1 finding and 1 important change",
  "lines": [
    { "text": "New: Certificate expires in 6 days on www.example.com", "severity": "high" },
    { "text": "Changed: Name servers changed on example.com" }
  ],
  "link": "https://aegis.example.com/scans/...",
  "deliveryId": "...",
  "sentAt": "2027-01-10T08:00:00.000Z"
}
```

`event` is `scan.findings`, `domain.lapsed` or `test`, and is repeated in the `X-Aegis-Event` header. Answer with any 2xx status within 10 seconds. Otherwise the delivery is retried up to four times with increasing delays. A retry has the same `deliveryId`, so use it to discard duplicates.

### Check the signature

`X-Aegis-Signature` looks like `t=1799568000,v1=5257a8...`. `v1` is the hex HMAC-SHA256 of the timestamp, a dot and the raw request body, keyed with the secret you were shown when you created the channel:

```js
import { createHmac, timingSafeEqual } from "node:crypto";

function isFromAegis(header, rawBody, secret) {
  const [, t, v1] = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(header) ?? [];
  if (!t || Math.abs(Date.now() / 1000 - Number(t)) > 300) return false;
  const expected = createHmac("sha256", secret).update(`${t}.${rawBody}`).digest();
  return timingSafeEqual(expected, Buffer.from(v1, "hex"));
}
```

Use the body exactly as received, before parsing it. Slack channels use Slack's own format and are not signed.
