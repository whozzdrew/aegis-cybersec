# Writing a rule

A rule looks at one observation of one host and says whether a condition holds. Rules are plain functions in [`packages/core/src/rules.ts`](../packages/core/src/rules.ts). They make no network requests, so a new rule adds no traffic unless it needs data that Aegis does not collect yet.

## The four answers

| Answer                            | Use it when                               | Effect on an existing finding           |
| --------------------------------- | ----------------------------------------- | --------------------------------------- |
| `fail(severity, title, evidence)` | You saw the condition                     | Opened, updated, or reopened            |
| `pass(why)`                       | You looked, and the condition is absent   | Resolved, with `why` as the reason      |
| `unknown(why)`                    | You could not tell                        | Left as it is, marked as not re-checked |
| `applies` returns false           | The question makes no sense for this host | The rule is left out for this host      |

**`unknown` is the important one.** Return it for a timeout, a failed lookup, a server error, or a refusal such as 403 or 429 that may be aimed at Aegis and not at everyone. A rule that returns `pass` when it could not look closes real findings. Closed ports are different: a refused connection is a definite answer.

## An example

A rule that reports a missing `Referrer-Policy` header:

```ts
{
  id: "http.referrer_policy",
  category: "HTTP",
  name: "No referrer policy",
  rationale:
    "Links to other sites can disclose the address of the page. Informational, because current browsers already send only the origin by default.",
  fix: "Send Referrer-Policy: strict-origin-when-cross-origin.",
  references: [mdn("Referrer-Policy", "Referrer-Policy")],
  reproduce: (h) => `${curl(h)} | grep -i referrer-policy`,
  evaluate: (c) =>
    page(c, (h) =>
      header(h, "referrer-policy")
        ? pass("A policy is set.")
        : fail("info", "No referrer policy", [statusLine(h), ["Referrer-Policy", "absent"]]),
    ),
},
```

The helpers handle the cases that are easy to forget:

| Helper            | What it settles before your code runs                                       |
| ----------------- | --------------------------------------------------------------------------- |
| `cert(c, f)`      | Closed port 443, a name that no longer exists, a handshake that failed      |
| `response(c)`     | Whether HTTPS or plain HTTP is the response that matters                    |
| `page(c, f)`      | As above, and also errors, refusals, redirects and content that is not HTML |
| `gone(c)`         | A name that no longer exists                                                |
| `inconclusive(h)` | A status code that says nothing about normal configuration                  |

## Fields

- **`id`** is stored with every finding. Do not rename it once released: findings under the old name would stay open forever.
- **`rationale`** says why it matters and why it has this severity. If you cannot defend the severity in one sentence, choose a lower one.
- **`fix`** is an action, not a goal.
- **`references`** point to standards or primary documentation.
- **`reproduce`** is a command the reader can run without Aegis. The hostname it receives has been validated and contains only letters, digits, hyphens, underscores and dots.
- **`evidence`** contains what was observed, including `absent`. A reader should reach the same conclusion from it alone. Do not put secrets in it: cookie values, for example, never reach the rules.

One rule produces at most one finding for each host. If a condition can occur several times, list the occurrences as evidence.

## Test it

Add cases to [`packages/core/src/core.test.ts`](../packages/core/src/core.test.ts). The `healthy()` helper returns an observation with nothing wrong, and `run()` lets you break one thing:

```ts
expect(
  run((r) => {
    delete r.https.headers!["referrer-policy"];
  }).fails,
).toEqual(["http.referrer_policy"]);
```

Cover four things: it fails when it should, it passes on `healthy()` (extend the helper if needed), it says `unknown` when the request failed, and it does not disturb other rules. The suite also checks the number of rules, so update that count.

```sh
pnpm test
```

To see the rule work, run `pnpm dev --lab` and change a lab host so that it triggers:

```sh
curl http://127.0.0.1:18099/site -d '{"host":"aegis-lab.test","headers":{"referrer-policy":null}}'
```

Then start a scan of `aegis-lab.test`.

## When the data is not there yet

The observation is described in [`packages/core/src/types.ts`](../packages/core/src/types.ts). There are two situations:

- **The response is already fetched, but the field is dropped.** Response headers are kept only if they are listed in `keep` in [`prober/internal/probe/web.go`](../prober/internal/probe/web.go). `Referrer-Policy` is listed. Adding a header there sends nothing new, but update "What is stored" in [what-aegis-sends.md](what-aegis-sends.md).
- **It needs a new request.** Discuss it in an issue first. The request must go through the prober's `acquire`, must produce a receipt, must fit the budget, must be harmless, and must be added to [what-aegis-sends.md](what-aegis-sends.md) in the same pull request.

To report changes in the new value between scans, add it to `facts()` and `diff()` in [`packages/core/src/changes.ts`](../packages/core/src/changes.ts), and leave the fact out when it could not be observed.
