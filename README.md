# Aegis

<img width="1280" height="640" alt="image" src="https://github.com/user-attachments/assets/346ce185-8826-4b11-ad97-90fd235b3950" />


**An open-source, self-hosted alternative to UpGuard, Bitsight and Shodan Monitor** — attack surface monitoring built around an isolated Go prober that acts only on a short-lived, Ed25519-signed grant naming one domain you have proven is yours.

Aegis finds the hosts under your domains and checks their DNS, certificates, web configuration, exposed files, open ports and disclosed software versions. Then it tells you what an attacker would reach first, and keeps a receipt of every request it sent.

![A scan finding a leaked .env file with live payment keys, an unauthenticated Redis, and software with a CVE that CISA lists as actively exploited](docs/aegis-demo.gif)

Everything above is the built-in lab: a made-up domain served from your own machine. One command gives you the same thing to click around in, with no account to create and nothing of yours involved:

```sh
docker compose -f compose.demo.yaml up
```

Then open http://localhost:8080 and sign in as `demo@aegis-lab.test` / `demo-password-1234`. Or, if you have the repository and no Docker, `pnpm scan-local` scans the same lab and prints what it found.

## What is different about it

**Permission is enforced where the packets leave.** One small program, the prober, makes all contact with monitored hosts. It acts only on a short-lived grant signed with Ed25519 that names one domain, its exclusions, a rate and a request budget, and it checks the target against that grant before every request. A mistake in discovery, in the job queue or in a hostname a target supplies cannot reach outside that grant. The API and worker hold the signing key, so someone who controls them can still issue grants. [What this does and does not protect against](docs/security-model.md).

**There is a receipt for each request.** You can see what was sent to which address, when, and what came back. [What Aegis sends](docs/what-aegis-sends.md) lists every kind of request, written so that a change board can approve it.

**Scores are arithmetic you can check.** A priority is a short sum, shown next to the finding. There is no model behind it. [How scoring works](docs/scoring.md).

**"Unknown" is a result.** If a check could not run because of a timeout, a resolver failure or a server error, Aegis says so. A failed check never closes a finding and never counts as a pass.

![A finding with its evidence, its priority sum and a command to confirm it](docs/images/finding.png)

Both screenshots show the local lab described below, not a real organization.

Aegis is non-destructive by design: it sends no exploit payloads, performs no authenticated fuzzing or SQLi/XSS injection, and scans a compiled-in allowlist of high-risk service ports rather than all 65,535 ports. Pair it with an intrusive vulnerability scanner for deep authenticated testing. [How it compares with other tools](docs/landscape.md).

## Quick start with Docker

You need Docker with Compose, and a domain where you can add a DNS record or a file. Nothing else: the images are published for `linux/amd64` and `linux/arm64`, so there is no Go or Node toolchain to install and nothing to compile.

```sh
git clone https://github.com/whozzdrew/aegis-cybersec && cd aegis-cybersec
cp .env.example .env && chmod 600 .env
docker compose -f compose.yaml -f compose.ghcr.yaml pull
docker compose -f compose.yaml -f compose.ghcr.yaml run --rm --no-deps -T api node dist/keygen.js >> .env
docker compose -f compose.yaml -f compose.ghcr.yaml run --rm --no-deps -T api node -p "'POSTGRES_PASSWORD=' + crypto.randomBytes(24).toString('hex')" >> .env
docker compose -f compose.yaml -f compose.ghcr.yaml up -d
```

The two `run` commands generate the signing keys and the database password, so nothing but Docker is needed. Run them once, after the images are pulled.

The images are [`aegis-server`](https://github.com/whozzdrew/aegis-cybersec/pkgs/container/aegis-server) and [`aegis-prober`](https://github.com/whozzdrew/aegis-cybersec/pkgs/container/aegis-prober) under `ghcr.io/whozzdrew`. `latest` follows the newest release; set `AEGIS_VERSION` in `.env` to pin one. To build from source instead, drop `-f compose.yaml -f compose.ghcr.yaml` from every command above and run `docker compose build` first.

Open http://localhost:8080 and create the first account. Do this before you make the server reachable by others, because the first visitor becomes the owner. Then:

1. Add your domain. Aegis shows a TXT record to publish.
2. Publish it and choose Verify. The first scan starts within a minute.

Compose publishes Aegis on 127.0.0.1 only. [Deployment](docs/deployment.md) covers TLS, backups, email and upgrades.

## Try it without scanning anything real

The repository contains a lab: a DNS server and a set of deliberately flawed web servers for the made-up domain `aegis-lab.test`, all on your own machine.

You need Node 22.12 or newer, pnpm 10, Go 1.25 or newer, `openssl`, and PostgreSQL at `127.0.0.1:5432` with a database, user and password all named `aegis`.

```sh
pnpm install && pnpm dev --lab
```

Open http://localhost:5173, create an account and add `aegis-lab.test`. Then publish the record Aegis shows you, in the lab's DNS:

```sh
curl http://127.0.0.1:18099/ownership -d '{"value":"aegis-verify=..."}'
```

`pnpm dev` creates its own `.env`. If you already have one from the Docker steps, add `DATABASE_URL=postgres://aegis:aegis@127.0.0.1:5432/aegis` to it.

## How it fits together

```mermaid
flowchart LR
  user["Browser or CLI"] --> api
  subgraph aegis["Aegis"]
    api["API and web app"]
    worker["Worker"]
    db[("PostgreSQL")]
    prober["Prober (Go)<br/>holds only the public key"]
  end
  api <--> db
  worker <--> db
  api -- "signed grant: ownership check" --> prober
  worker -- "signed grant: scan" --> prober
  prober -- "DNS queries" --> resolver["Your resolver"]
  prober -- "80/443 + 18 service ports" --> hosts["Verified hosts"]
  worker -- "root domain, optional" --> ct["crt.sh"]
  worker --> notify["Webhook, Slack, email"]
```

With the supplied Compose file, the prober cannot reach the database, and the database cannot reach the internet. [Architecture](docs/architecture.md) follows a scan from start to finish.

## Status

This is version 0.1. It works, it is tested, and it has not been audited by a third party. Before you rely on it, know its limits:

- 48 deterministic external checks across DNS, TLS, HTTP headers, 20 exposed file/debug paths, 18 TCP service ports, 54 version-based CVE/KEV signatures, and bounded same-origin passive DAST crawling. A host with no findings is not proven secure.
- Only ports 80, 443 and the 18 compiled-in service ports in `spec/inspect-ports.json` are checked; services on arbitrary high ports are not seen.
- Discovery is modest: certificate transparency, 73 conventional names, and names the hosts mention themselves. It misses hosts that appear in none of those.
- Each host is observed at one of its addresses, from one place on the internet.
- Built-in TOTP two-factor authentication, recovery codes and email password reset are included, but there is no external single sign-on (OIDC/SAML). Put it behind an identity-aware proxy if you require SSO.
- The API and the worker hold the signing key. Someone who controls either can sign grants for domains you do not own.

## Documentation

|                                              |                                                         |
| -------------------------------------------- | ------------------------------------------------------- |
| [What Aegis sends](docs/what-aegis-sends.md) | Every network request, the rates, and how to block them |
| [Security model](docs/security-model.md)     | Trust boundaries, and what they do not cover            |
| [Architecture](docs/architecture.md)         | Components and the life of a scan                       |
| [Deployment](docs/deployment.md)             | Settings, TLS, backups, upgrades                        |
| [Command line](docs/cli.md)                  | `aegis`, including use in CI                            |
| [API](docs/api.md)                           | Authentication, endpoints, webhooks                     |
| [Scoring](docs/scoring.md)                   | Priority and posture arithmetic                         |
| [Writing a rule](docs/writing-a-rule.md)     | Adding a check                                          |
| [Landscape](docs/landscape.md)               | Other tools, and when to choose them                    |

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

Aegis is licensed under [Apache-2.0](LICENSE).
