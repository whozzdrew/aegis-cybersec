# Command line

`aegis` is a client for an Aegis server. It uses the HTTP API and needs an API token.

## Install

There is no published package yet. Build it from the repository with Node 22 and pnpm 10:

```sh
pnpm install
pnpm --filter @aegis/cli build
./packages/cli/dist/aegis.cjs --help
```

The result is one file without dependencies. Copy it anywhere on your `PATH` as `aegis`. It needs Node 22 to run.

## Sign in

Create a token in the web app. A token belongs to one organization and has a role: `viewer` is enough for reading and for CI gates, `analyst` can start scans and create reports, and `admin` can also manage domains and read the audit log.

```sh
aegis login
```

It asks for the server's address and the token, and does not show the token. In a script, pass the token on standard input:

```sh
aegis login --url https://aegis.example.com < token.txt
```

There is no option for the token, because arguments end up in shell history and process lists. The token is checked before it is stored in `~/.config/aegis/config.json` (or under `XDG_CONFIG_HOME`), readable only by you.

`AEGIS_URL` and `AEGIS_TOKEN` override what is stored and are the better choice in CI. A stored token is sent only to the server it was stored for: if you set `AEGIS_URL` to a different server, set `AEGIS_TOKEN` as well.

## Commands

| Command                                                                       | What it does                                           |
| ----------------------------------------------------------------------------- | ------------------------------------------------------ |
| `aegis whoami`                                                                | Server, organization and role                          |
| `aegis domains list`                                                          | Domains and whether they may be scanned                |
| `aegis domains add <domain>`                                                  | Add a domain and print its ownership challenge (admin) |
| `aegis domains show <domain>`                                                 | Scope, schedule, last ownership check                  |
| `aegis domains verify <domain> [--method dns\|http]`                          | Check the challenge now (admin). The default is `dns`  |
| `aegis scan start <domain> [--wait]`                                          | Start a scan (analyst)                                 |
| `aegis scans list`                                                            | Scans, newest first                                    |
| `aegis scans receipts <id> [--proto] [--host]`                                | The requests a scan recorded                           |
| `aegis assets list [--query] [--state] [--criticality]`                       | Hosts, most urgent first                               |
| `aegis assets add <hostname>`                                                 | Add a host inside a verified domain (analyst)          |
| `aegis findings list [--severity] [--status] [--domain] [--rule] [--fail-on]` | Findings, most urgent first                            |
| `aegis findings show <id>`                                                    | Evidence, priority sum, fix and history                |
| `aegis changes list [--significance] [--query]`                               | What changed                                           |
| `aegis report create [--days] [-o file]`                                      | Create a report (analyst), and optionally download it  |
| `aegis report download <id> [-o file] [--force]`                              | Save a report as one HTML file                         |
| `aegis audit verify`                                                          | Recompute the audit chain (admin)                      |

Lists show 50 items. `--limit <n>` changes that and `--all` shows everything. `--severity`, `--status` and `--significance` accept several values separated by commas.

## Output

Tables are for people and may change between versions. For scripts, use `--json`, which every command accepts and which prints what the API returned. Times are in UTC.

```sh
aegis scans receipts "$SCAN" --all --json > receipts.json
```

Warnings and errors go to standard error. Text that comes from the server has terminal control characters removed, because page titles and DNS records are written by whoever runs the monitored host. With `--json` they are escaped instead, so nothing is lost.

## Exit codes

| Code | Meaning                                                                                                                  |
| ---- | ------------------------------------------------------------------------------------------------------------------------ |
| 0    | Success                                                                                                                  |
| 1    | An error. Also: ownership was not confirmed, a scan started with `--wait` did not complete, or the audit chain is broken |
| 2    | `findings list --fail-on` found something                                                                                |

## Use in CI

This fails the job when an unresolved finding on the domain is high or critical:

```yaml
- name: Attack surface gate
  env:
    AEGIS_URL: https://aegis.example.com
    AEGIS_TOKEN: ${{ secrets.AEGIS_TOKEN }}
  run: |
    aegis scan start example.com --wait
    aegis findings list --domain example.com --fail-on high
```

`--fail-on` considers every finding with a matching `--status`, `--domain` and `--rule`. `--severity` and `--limit` change only what is printed, so they cannot hide a finding from the gate. Accepted findings do not fail it, unless you ask for them with `--status`.

The gate reads what Aegis knows; it does not scan. Run a scan first, as above, and let its exit code stop the job. If a check could not run during that scan, an open finding stays open and is marked as not re-checked, so an outage does not turn the gate green. A problem that has never been observed cannot trip it either.
