# Deployment

The [README](../README.md#quick-start-with-docker) starts Aegis on your own machine. This page covers running it for others.

## Before you open it to others

1. **Create the first account while only you can reach the server.** The first visitor becomes the owner.
2. Put a reverse proxy with TLS in front of it, as described below.
3. Set `AEGIS_PUBLIC_URL` to the address people will use.
4. Set `AEGIS_CONTACT` to an address where the operators of monitored hosts can reach you.
5. Back up `.env` separately from the database.

## Reverse proxy and TLS

Aegis speaks plain HTTP on `127.0.0.1:8080` and expects a proxy on the same machine to handle TLS. In `.env`:

```sh
AEGIS_PUBLIC_URL=https://aegis.example.com
AEGIS_TRUST_PROXY=1
```

`AEGIS_PUBLIC_URL` must match the browser's address exactly, including the scheme and any port. Otherwise signing in works but every change is refused with `bad_origin`. An `https` address also turns on secure cookies and HSTS.

`AEGIS_TRUST_PROXY` is the number of proxies between the client and Aegis, or a comma-separated list of their addresses or networks. A number takes effect only if the nearest proxy connects from a private address, as it does here; otherwise list the address. Without this setting, everyone appears to come from the proxy's address and shares one rate limit, and the audit log records that address. Do not set it when there is no proxy: clients could then invent their address. For that reason `true` is not accepted.

With Caddy:

```text
aegis.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

With nginx, inside the `server` block that has your certificate:

```nginx
location / {
  proxy_pass http://127.0.0.1:8080;
  proxy_set_header Host $host;
  proxy_set_header X-Forwarded-For $remote_addr;
  proxy_set_header X-Forwarded-Proto $scheme;
}
```

Apply changes to `.env` with `docker compose up -d`.

## Settings

Compose reads these from `.env`. Only those marked with an asterisk are required.

### API and worker

| Variable                       | Default                   | Meaning                                                                     |
| ------------------------------ | ------------------------- | --------------------------------------------------------------------------- |
| `AEGIS_GRANT_PRIVATE_KEY` *    |                           | Signs scope grants. From keygen                                             |
| `AEGIS_SECRET_KEY` *           |                           | Encrypts channel settings and keys the audit log. From keygen               |
| `DATABASE_URL` *               | set by Compose            | PostgreSQL connection string                                                |
| `AEGIS_PUBLIC_URL`             | `http://localhost:8080`   | The address people use                                                      |
| `AEGIS_PROBER_URL`             | `http://127.0.0.1:8090`   | Where the prober is. Set by Compose                                         |
| `AEGIS_TRUST_PROXY`            | `false`                   | See above                                                                   |
| `AEGIS_CT_ENABLED`             | `true`                    | Search certificate transparency. Discloses root domains to the server below |
| `AEGIS_CT_URL`                 | `https://crt.sh`          | A server with the same interface as crt.sh                                  |
| `AEGIS_ACTIVE_CHECKS`          | `true`                    | `GET` the 20 fixed exposure paths in `spec/inspect-paths.json`              |
| `AEGIS_PORT_SCAN`              | `true`                    | Probe the 18 non-80/443 TCP ports in `spec/inspect-ports.json`              |
| `AEGIS_CRAWL_ENABLED`          | `true`                    | Run the bounded same-origin `GET` crawler for passive DAST checks           |
| `AEGIS_MAX_HOSTS_PER_SCAN`     | `500`                     | 1 to 5000                                                                   |
| `AEGIS_PROOF_GRACE_HOURS`      | `72`                      | How long a missing ownership proof is tolerated. 0 to 168                   |
| `AEGIS_RECEIPT_RETENTION_DAYS` | `90`                      | When receipts are deleted                                                   |
| `AEGIS_WEBHOOK_ALLOW_CIDRS`    | none                      | Private networks that webhooks may reach, separated by commas               |
| `SMTP_URL`                     | none                      | For example `smtps://user:password@smtp.example.com:465`                    |
| `SMTP_FROM`                    | `Aegis <aegis@localhost>` | Sender of email                                                             |
| `LOG_LEVEL`                    | `info`                    | `silent`, `error`, `warn`, `info` or `debug`                                |
| `HOST`, `PORT`                 | `127.0.0.1`, `8080`       | Where the API listens. The image uses `0.0.0.0`                             |
| `AEGIS_WEB_DIR`                | built in                  | Directory with the built web app                                            |

### Prober

| Variable                     | Default                     | Meaning                                               |
| ---------------------------- | --------------------------- | ----------------------------------------------------- |
| `AEGIS_GRANT_PUBLIC_KEY` *   |                             | Verifies scope grants. From keygen                    |
| `PROBER_RESOLVER`            | first in `/etc/resolv.conf` | Recursive resolver, as `address` or `address:port`    |
| `PROBER_MAX_RPS`             | `10`                        | Ceiling for connections per second to one root domain |
| `AEGIS_CONTACT`              | project URL                 | Contact shown in the `User-Agent`                     |
| `PROBER_HOST`, `PROBER_PORT` | `127.0.0.1`, `8090`         | Where the prober listens. The image uses `0.0.0.0`    |

`PROBER_ALLOW_CIDRS`, `PROBER_PORT_MAP` and `PROBER_EXTRA_CA_FILE` exist for the lab. Compose does not pass them on. Do not set them in production.

### Compose only

| Variable              | Default | Meaning                                                                                            |
| --------------------- | ------- | -------------------------------------------------------------------------------------------------- |
| `POSTGRES_PASSWORD` * |         | Letters and digits only, because it becomes part of a URL. Used when the database is first created |
| `AEGIS_PORT`          | `8080`  | Port on 127.0.0.1                                                                                  |

Put single quotes around a value that contains `$`, or Compose will replace part of it.

## Email

Set `SMTP_URL` and `SMTP_FROM`, run `docker compose up -d`, add an email channel in the web app, and send a test. `SMTP_URL` also enables self-service password reset links on the sign-in page. Special characters in the user name or password have to be percent-encoded. Failed deliveries are retried and are listed with the channels.

## The resolver

Scans depend on DNS. Ownership checks do too, so choose a resolver you trust that validates DNSSEC, and set it in `PROBER_RESOLVER`. If the resolver is unreliable, checks return "unknown" and ownership checks are inconclusive, but nothing is reported as fixed or changed.

## Outbound access

If you filter outgoing traffic, allow:

| From   | To                                                                                                                    |
| ------ | --------------------------------------------------------------------------------------------------------------------- |
| Prober | The resolver on port 53, UDP and TCP. Monitored hosts on ports 80 and 443 (plus `spec/inspect-ports.json` if enabled) |
| Worker | crt.sh on port 443, if enabled. Your webhooks, Slack and mail server                                                  |

The prober ignores proxy settings, because it has to connect to the address it has checked. Give it a fixed public address if you can, so that others can recognize it.

## Backups

The database is the only state. Create a dump while Aegis runs:

```sh
docker compose exec -T postgres pg_dump -U aegis -Fc aegis > aegis.dump
```

**Keep a copy of `.env` in a different, safe place.** The dump contains your findings, and channel settings that `.env` can decrypt. If the keys are lost:

| Lost               | Consequence                                                                                                |
| ------------------ | ---------------------------------------------------------------------------------------------------------- |
| `AEGIS_GRANT_*`    | None. Generate a new pair                                                                                  |
| `AEGIS_SECRET_KEY` | Notification channels have to be created again, and `aegis audit verify` reports existing chains as broken |

To restore, start with an empty database:

```sh
docker compose stop api worker
docker compose exec -T postgres dropdb -U aegis --force aegis
docker compose exec -T postgres createdb -U aegis aegis
docker compose exec -T postgres pg_restore -U aegis -d aegis --exit-on-error < aegis.dump
docker compose up -d
```

Practise this once before you need it.

## Changing keys

**Grant keys.** Generate a new pair, replace both lines in `.env`, and run `docker compose up -d`. A scan in progress may fail, and the next one works. Do this if the server may have been compromised.

```sh
docker compose run --rm --no-deps -T api node dist/keygen.js
```

**Secret key.** There is no tool to re-encrypt data in version 0.1, so changing it has the consequences in the table above. Export the audit head first (`aegis audit verify --json`).

## Upgrades

Read the [changelog](../CHANGELOG.md), then:

```sh
docker compose exec -T postgres pg_dump -U aegis -Fc aegis > before-upgrade.dump
git pull
docker compose build
docker compose up -d
```

The API applies new migrations before it starts to listen, and the worker waits for it. Migrations go forward only: to go back, restore the dump and check out the previous version. A new major version of PostgreSQL needs a dump and restore as well.

## Monitoring

`GET /healthz` answers 200 when the API can reach the database. It says nothing about the worker or the prober. The worker has no health check: if it stops, queued scans are marked as failed after an hour, provided a worker is running again to do so. Watch the time of the last completed scan with `aegis domains list --json`.

## Scale

Run one prober. Rate limits are kept in its memory, so a second one would double the rate for monitored hosts. A second worker is possible. Request limits for clients are kept in memory by each API process.

Observations are kept until a domain is removed, so the database grows with every scan. Plan disk space for the number of hosts multiplied by the number of scans.

## Without Docker

You need Node 22.12 or newer, pnpm 10, Go 1.25 or newer, and PostgreSQL. Version 0.1 was developed with PostgreSQL 16 and Compose uses 17.

```sh
pnpm install --frozen-lockfile && pnpm build && pnpm keygen
(cd prober && CGO_ENABLED=0 go build -o aegis-prober .)
```

Then run three processes, each with only the variables listed for it above:

```sh
./prober/aegis-prober
node apps/server/dist/api.js
node apps/server/dist/worker.js
```

Give the prober its own system user that cannot read the private key or reach the database. That separation is the point of the design, and Compose otherwise provides it.
