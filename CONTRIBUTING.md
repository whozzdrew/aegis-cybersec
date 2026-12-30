# Contributing

Bug reports, corrections to rules and documentation fixes are as welcome as code. For a larger change, open an issue first so that nobody spends a weekend on something that will not be merged.

## Set up

You need Node 22.12 or newer, pnpm 10, Go 1.25 or newer, `openssl`, and PostgreSQL. The [README](README.md#try-it-without-scanning-anything-real) describes the database that `pnpm dev` expects.

```sh
pnpm install
pnpm dev --lab
```

Please test against the lab, or against domains you own. Do not test against anyone else's systems.

## Checks

CI runs these. They also work locally:

| Command                 | What it checks                                                    |
| ----------------------- | ----------------------------------------------------------------- |
| `pnpm lint`             | Formatting and lint rules (`pnpm format` fixes most of it)        |
| `pnpm typecheck`        | TypeScript                                                        |
| `pnpm test`             | Unit tests                                                        |
| `pnpm test:prober`      | `go vet` and the Go tests with the race detector                  |
| `pnpm test:integration` | The whole system. Set `TEST_DATABASE_URL`. Needs Go and `openssl` |

## Where things are

| Path            | Contents                                                               |
| --------------- | ---------------------------------------------------------------------- |
| `apps/server`   | API, worker and database migrations                                    |
| `apps/web`      | Web app                                                                |
| `packages/core` | Scope, grants, rules, scoring, change detection, audit chain. No I/O   |
| `packages/cli`  | Command line client                                                    |
| `prober`        | The Go program that contacts monitored hosts. Standard library only    |
| `spec`          | Test vectors that the Go and TypeScript implementations must both pass |
| `lab`           | The local target environment                                           |

## Rules that are not negotiable

1. **Only the prober contacts monitored hosts**, and it does so only through the function that checks the grant.
2. **Every new kind of request needs a receipt** and an entry in [docs/what-aegis-sends.md](docs/what-aegis-sends.md), in the same pull request.
3. **Requests stay harmless.** No exploit payloads, credential guessing or requests that could change state.
4. **A check that could not run returns `unknown`**, never `pass`.
5. **The prober stays free of third-party dependencies.** It is the part people have to trust most, so it has to stay small enough to read.
6. **Scope logic changes in both languages at once**, with a new case in `spec/scope-vectors.json`.

To add a check, start with [docs/writing-a-rule.md](docs/writing-a-rule.md).

## Pull requests

Keep each one to a single topic, explain why and not only what, and add a test that fails without the change. Migrations that have been released are never edited: add a new one.

Contributions are accepted under the project's licence, [Apache-2.0](LICENSE), as described in its section 5. Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).
