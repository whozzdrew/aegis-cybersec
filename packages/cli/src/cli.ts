import { writeFile } from "node:fs/promises";
import { Command, CommanderError, InvalidArgumentError, Option } from "commander";
import { ApiError, Client, type Json } from "./client";
import { credentials, isCleartext, normalizeUrl, readConfig, writeConfig } from "./config";
import { CliError } from "./errors";
import { clean, pairs, table, toJson, value, when } from "./output";

/** Everything the CLI touches, so tests can run it in-process. */
export interface Io {
  env: Record<string, string | undefined>;
  out: (s: string) => void;
  err: (s: string) => void;
  interactive: boolean;
  ask: (question: string, opts?: { hidden?: boolean }) => Promise<string>;
  readStdin: () => Promise<string>;
  pollMs?: number;
}

export const EXIT_ERROR = 1;
/** `findings list --fail-on` matched. Distinct from an error so a pipeline can tell the two apart. */
export const EXIT_MATCHED = 2;

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const VERSION = "0.1.0";

const count = (v: string) => {
  const n = Number(v);
  if (!Number.isInteger(n) || n < 1) throw new InvalidArgumentError("Expected a whole number above zero.");
  return n;
};

export async function run(argv: string[], io: Io): Promise<number> {
  let code = 0;
  try {
    await build(io, (c) => (code = c)).parseAsync(argv, { from: "user" });
    return code;
  } catch (e) {
    if (e instanceof CommanderError) return e.exitCode === 0 ? 0 : EXIT_ERROR; // commander has already explained it
    const hint = e instanceof ApiError && e.status === 401 ? " Run `aegis login` with a new token." : "";
    io.err(
      `aegis: ${clean(e instanceof CliError ? e.message : e instanceof Error ? `unexpected error: ${e.message}` : e)}${hint}\n`,
    );
    return EXIT_ERROR;
  }
}

function build(io: Io, exit: (code: number) => void): Command {
  const client = async () => {
    const c = await credentials(io.env);
    if (isCleartext(c.url)) io.err(`warning: ${c.url} is not HTTPS, so the token is sent unencrypted.\n`);
    return new Client(c);
  };
  const print = (json: boolean | undefined, data: unknown, human: () => string) =>
    io.out(`${json ? toJson(data) : human()}\n`);
  const footer = (r: { total: number; items: Json[] }) =>
    r.total > r.items.length ? `\n\n${r.items.length} of ${r.total} shown. Use --limit or --all for more.` : "";

  const root = new Command("aegis")
    .description("Command line client for an Aegis server")
    .version(VERSION)
    .exitOverride()
    .configureOutput({ writeOut: io.out, writeErr: io.err })
    .addHelpText(
      "after",
      "\nEnvironment:\n  AEGIS_URL, AEGIS_TOKEN  override the stored sign-in\n\nExit codes:\n  0 success, 1 error, 2 findings matched --fail-on",
    );

  /** Adds a leaf command that understands --json. */
  const leaf = (parent: Command, spec: string, description: string) =>
    parent.command(spec).description(description).option("--json", "print JSON");
  const paged = (c: Command) =>
    c.option("--limit <n>", "how many to show", count, 50).option("--all", "show everything");
  const limitOf = (o: { limit: number; all?: boolean }) => (o.all ? Number.POSITIVE_INFINITY : o.limit);

  async function findDomain(api: Client, name: string): Promise<Json> {
    const all = await api.json<Json[]>("GET", await api.inOrg("/domains"));
    const wanted = name.trim().toLowerCase().replace(/\.$/, "");
    const d = all.find((x) => x.root === wanted || x.id === wanted);
    if (!d) throw new CliError(`${name} is not one of this organization's domains. See \`aegis domains list\`.`);
    return d;
  }

  leaf(root, "login", "Store a server URL and API token")
    .option("--url <url>", "server URL (not a secret; the token is never accepted as an argument)")
    .action(async (o) => {
      const known = o.url ?? io.env.AEGIS_URL;
      let url: string;
      let token: string;
      if (io.interactive) {
        const suggested = (await readConfig(io.env).catch(() => null))?.url ?? "http://localhost:8080";
        url = normalizeUrl(known ?? ((await io.ask(`Server URL [${clean(suggested)}]: `)) || suggested));
        token = await io.ask("API token (not shown): ", { hidden: true });
      } else {
        if (!known) throw new CliError("Pass --url or set AEGIS_URL when the token comes from standard input.");
        url = normalizeUrl(known);
        token = await io.readStdin();
      }
      if (!/^[\x21-\x7e]+$/.test(token))
        throw new CliError("No valid token was given. Create one in the web app under Settings.");
      if (isCleartext(url)) io.err(`warning: ${url} is not HTTPS, so the token is sent unencrypted.\n`);
      const who = await new Client({ url, token }).whoami(); // store only what works
      const path = await writeConfig(io.env, { url, token });
      print(
        o.json,
        { url, ...who, config: path },
        () => `Signed in to ${clean(who.organization.name)} as ${clean(who.role)}. Token stored in ${path}.`,
      );
    });

  leaf(root, "whoami", "Show the server, organization and role in use").action(async (o) => {
    const c = await credentials(io.env);
    const who = await (await client()).whoami();
    print(o.json, { url: c.url, ...who }, () =>
      pairs([
        ["Server", c.url],
        ["Organization", who.organization.name],
        ["Role", who.role],
      ]),
    );
  });

  const domains = root.command("domains").description("Domains this organization may scan");
  leaf(domains, "list", "List domains and their authorization").action(async (o) => {
    const api = await client();
    const all = await api.json<Json[]>("GET", await api.inOrg("/domains"));
    print(o.json, all, () =>
      table(
        ["DOMAIN", "STATUS", "SCOPE", "ASSETS", "LAST SCAN", "NEXT SCAN"],
        all.map((d) => [
          d.root,
          d.paused ? `${d.status}, paused` : d.status,
          d.status === "pending" ? "" : d.subdomains ? "with subdomains" : "this host only",
          d.assets,
          when(d.lastScanAt),
          d.status === "verified" && !d.paused ? when(d.nextScanAt) : "",
        ]),
        "No domains yet. Add one with `aegis domains add example.com`.",
      ),
    );
  });

  const challenge = (d: Json) =>
    [
      `Prove control of ${clean(d.root)} with one of these, then run \`aegis domains verify ${clean(d.root)}\`.`,
      "",
      "DNS (covers the domain and its subdomains):",
      `  ${clean(d.verification.dns.name)}  ${clean(d.verification.dns.type)}  ${clean(d.verification.dns.value)}`,
      "",
      "File (covers this one host only; verify with --method http):",
      `  ${clean(d.verification.http.url)}`,
      `  containing  ${clean(d.verification.http.content)}`,
    ].join("\n");

  leaf(domains, "add <domain>", "Add a domain and print its ownership challenge").action(async (name: string, o) => {
    const api = await client();
    const { id } = await api.json("POST", await api.inOrg("/domains"), { body: { domain: name } });
    const d = await api.json("GET", await api.inOrg(`/domains/${encodeURIComponent(id)}`));
    print(
      o.json,
      d,
      () => `Added ${clean(d.root)}. Nothing is scanned until ownership is verified.\n\n${challenge(d)}`,
    );
  });

  leaf(domains, "show <domain>", "Show scope, schedule and ownership status").action(async (name: string, o) => {
    const api = await client();
    const d = await api.json(
      "GET",
      await api.inOrg(`/domains/${encodeURIComponent((await findDomain(api, name)).id)}`),
    );
    print(o.json, d, () => {
      const info = pairs([
        ["Domain", d.root],
        ["Status", d.paused ? `${d.status}, paused` : d.status],
        ["Verified by", d.method === "dns" ? "DNS record" : d.method === "http" ? "file" : ""],
        [
          "Scope",
          d.status === "pending" ? "none until verified" : d.subdomains ? "domain and subdomains" : "this host only",
        ],
        ["Excluded", (d.exclude ?? []).join(", ")],
        ["Rate limit", `${d.maxRps} connections per second`],
        ["Interval", `${d.intervalHours} hours`],
        ["Last proof", when(d.lastProofAt)],
        ["Last check", d.lastCheckDetail ? `${when(d.lastCheckAt)} ${d.lastCheckDetail}` : ""],
      ]);
      return d.status === "verified" ? info : `${info}\n\n${challenge(d)}`;
    });
  });

  leaf(domains, "verify <domain>", "Check the ownership challenge now")
    .addOption(
      new Option("--method <method>", "where the challenge was published").choices(["dns", "http"]).default("dns"),
    )
    .action(async (name: string, o) => {
      const api = await client();
      const d = await findDomain(api, name);
      const r = await api.json("POST", await api.inOrg(`/domains/${encodeURIComponent(d.id)}/verify`), {
        body: { method: o.method },
      });
      print(o.json, r, () => `${clean(d.root)}: ${r.verified ? "verified" : "not verified"}. ${clean(r.detail)}`);
      if (!r.verified) exit(EXIT_ERROR);
    });

  const scan = root.command("scan").description("Run scans");
  leaf(scan, "start <domain>", "Start a scan of a verified domain")
    .option("--wait", "wait for the scan to finish; exit 1 unless it completes")
    .action(async (name: string, o) => {
      const api = await client();
      const d = await findDomain(api, name);
      const { id } = await api.json("POST", await api.inOrg("/scans"), { body: { domainId: d.id } });
      if (!o.wait) return print(o.json, { id }, () => `Scan ${clean(id)} of ${clean(d.root)} is queued.`);
      if (!o.json) io.err(`Scan ${clean(id)} of ${clean(d.root)} started.\n`);
      const s = await waitForScan(api, id);
      print(o.json, s, () =>
        [
          pairs([
            ["Scan", s.id],
            ["Status", s.status],
            ["Hosts probed", s.stats?.probed ?? 0],
            ["New assets", s.stats?.newAssets ?? 0],
            ["Changes", s.stats?.changes ?? 0],
            ["Requests recorded", s.stats?.requests ?? 0],
            ...(s.error ? ([["Error", s.error]] as [string, unknown][]) : []),
          ]),
          ...(s.stats?.warnings ?? []).map((w: string) => `warning: ${clean(w)}`),
        ].join("\n"),
      );
      if (s.status !== "completed") exit(EXIT_ERROR);
    });

  /** The scan runs on the server, so a few failed polls do not mean it failed. */
  async function waitForScan(api: Client, id: string): Promise<Json> {
    const path = await api.inOrg(`/scans/${encodeURIComponent(id)}`);
    for (let failures = 0; ; ) {
      try {
        const s = await api.json("GET", path);
        if (s.status !== "queued" && s.status !== "running") return s;
        failures = 0;
      } catch (e) {
        const temporary = !(e instanceof ApiError) || e.status >= 500 || e.status === 429;
        if (!temporary || ++failures > 5) throw e;
      }
      await new Promise((r) => setTimeout(r, (io.pollMs ?? 2000) * (1 + failures)));
    }
  }

  const scans = root.command("scans").description("Past and running scans");
  paged(leaf(scans, "list", "List scans, newest first")).action(async (o) => {
    const r = await (await client()).list("/scans", {}, limitOf(o));
    print(
      o.json,
      r,
      () =>
        table(
          ["ID", "DOMAIN", "STATUS", "STARTED", "HOSTS", "REQUESTS", "BY"],
          r.items.map((s) => [
            s.id,
            s.root,
            s.status,
            when(s.startedAt ?? s.createdAt),
            s.stats?.probed,
            s.stats?.requests,
            s.requestedBy,
          ]),
          "No scans yet.",
        ) + footer(r),
    );
  });
  paged(leaf(scans, "receipts <id>", "List the network requests a scan recorded"))
    .addOption(new Option("--proto <proto>", "only this protocol").choices(["dns", "tcp", "tls", "http", "https"]))
    .option("--host <text>", "only hosts containing this text")
    .action(async (id: string, o) => {
      const r = await (await client()).list(
        `/scans/${encodeURIComponent(id)}/receipts`,
        { proto: o.proto, q: o.host },
        limitOf(o),
      );
      print(
        o.json,
        r,
        () =>
          table(
            ["TIME (UTC)", "PROTO", "HOST", "ADDRESS", "REQUEST", "OUTCOME", "MS"],
            r.items.map((x) => [
              typeof x.at === "string" ? x.at.slice(0, 23).replace("T", " ") : "",
              x.proto,
              x.host,
              x.address ? `${x.address} port ${x.port}` : "",
              x.detail,
              x.outcome,
              x.ms,
            ]),
            "No receipts match. They are deleted after the server's retention period.",
          ) + footer(r),
      );
    });

  const assets = root.command("assets").description("Hosts found inside the verified domains");
  paged(leaf(assets, "list", "List assets, highest priority first"))
    .option("--query <text>", "match hostname, owner or tag")
    .addOption(new Option("--state <state>", "only this state").choices(["active", "gone", "excluded"]))
    .addOption(
      new Option("--criticality <level>", "only this criticality").choices(["critical", "high", "normal", "low"]),
    )
    .action(async (o) => {
      const r = await (await client()).list(
        "/assets",
        { q: o.query, state: o.state, criticality: o.criticality },
        limitOf(o),
      );
      print(
        o.json,
        r,
        () =>
          table(
            ["HOST", "STATE", "CRITICALITY", "FINDINGS", "WORST", "OWNER", "LAST SCAN"],
            r.items.map((a) => [
              a.hostname,
              a.state,
              a.criticality,
              a.findings,
              a.findings ? a.worst : "",
              a.owner,
              when(a.lastScannedAt),
            ]),
            "No assets match.",
          ) + footer(r),
      );
    });
  leaf(assets, "add <hostname>", "Add a hostname inside a verified domain").action(async (hostname: string, o) => {
    const api = await client();
    const a = await api.json("POST", await api.inOrg("/assets"), { body: { hostname } });
    print(o.json, a, () => `Added ${clean(a.hostname)}. It is included in the next scan.`);
  });

  const findings = root.command("findings").description("Problems the checks observed");
  paged(leaf(findings, "list", "List findings, highest priority first"))
    .option("--severity <list>", "comma-separated: critical,high,medium,low,info")
    .option("--status <list>", "comma-separated: open,acknowledged,accepted,resolved (default: open,acknowledged)")
    .option("--domain <domain>", "only this domain")
    .option("--rule <id>", "only this rule")
    .addOption(
      new Option(
        "--fail-on <severity>",
        "exit 2 if any finding is at least this severe, whatever --severity and --limit show",
      ).choices(SEVERITIES),
    )
    .action(async (o) => {
      const api = await client();
      const base = {
        status: o.status,
        rule: o.rule,
        domainId: o.domain ? ((await findDomain(api, o.domain)).id as string) : undefined,
      };
      const r = await api.list("/findings", { ...base, severity: o.severity }, limitOf(o));
      let gate: { failOn: string; matched: number } | undefined;
      if (o.failOn) {
        const severity = SEVERITIES.slice(0, SEVERITIES.indexOf(o.failOn) + 1).join(",");
        gate = { failOn: o.failOn, matched: (await api.list("/findings", { ...base, severity }, 1)).total };
      }
      print(
        o.json,
        { ...r, ...(gate ? { gate } : {}) },
        () =>
          table(
            ["PRIORITY", "SEVERITY", "STATUS", "HOST", "FINDING", "ID"],
            r.items.map((f) => [
              f.risk,
              f.severity,
              f.unverifiedReason ? `${f.status}, not re-checked` : f.status,
              f.hostname,
              f.title,
              f.id,
            ]),
            "No findings match.",
          ) + footer(r),
      );
      if (gate?.matched) {
        io.err(
          `${gate.matched} ${gate.matched === 1 ? "finding is" : "findings are"} ${gate.failOn} or more severe.\n`,
        );
        exit(EXIT_MATCHED);
      }
    });
  leaf(findings, "show <id>", "Show evidence, scoring, fix and history").action(async (id: string, o) => {
    const api = await client();
    const f = await api.json("GET", await api.inOrg(`/findings/${encodeURIComponent(id)}`));
    print(o.json, f, () => {
      const section = (title: string, body: string) => `\n${title}\n${body}`;
      const indent = (s: string) =>
        s
          .split("\n")
          .map((l) => `  ${l}`)
          .join("\n");
      return [
        clean(f.title),
        pairs([
          ["Host", f.hostname],
          ["Severity", f.severity],
          ["Status", f.acceptedUntil ? `${f.status} until ${when(f.acceptedUntil)}` : f.status],
          ["Opened", when(f.openedAt)],
          ["Last seen", when(f.lastSeenAt)],
          ...(f.unverifiedReason ? ([["Not re-checked", f.unverifiedReason]] as [string, unknown][]) : []),
          ...(f.resolution ? ([["Resolution", f.resolution]] as [string, unknown][]) : []),
        ]),
        section("Evidence", indent(pairs(f.evidence.map((e: Json) => [clean(e.label), e.value])))),
        section(
          "Priority",
          indent(
            pairs([
              ...f.riskSteps.map((s: Json) => [clean(s.label), s.delta > 0 ? `+${s.delta}` : s.delta]),
              ["Total", f.risk],
            ]),
          ),
        ),
        ...(f.rule
          ? [
              section("Why it matters", indent(clean(f.rule.rationale))),
              section("Fix", indent(clean(f.rule.fix))),
              section("Check it yourself", indent(clean(f.rule.reproduce))),
              section(
                "References",
                indent(f.rule.references.map((x: Json) => `${clean(x.label)}: ${clean(x.url)}`).join("\n")),
              ),
            ]
          : []),
        section(
          "History",
          indent(
            table(
              ["TIME", "EVENT", "BY", "NOTE"],
              f.events.map((e: Json) => [when(e.at), e.kind, e.actor, e.note]),
              "None.",
            ),
          ),
        ),
      ].join("\n");
    });
  });

  const changes = root.command("changes").description("Differences between scans");
  paged(leaf(changes, "list", "List changes, newest first"))
    .option("--significance <list>", "comma-separated: important,notable,routine")
    .option("--query <text>", "match title or hostname")
    .action(async (o) => {
      const r = await (await client()).list("/changes", { significance: o.significance, q: o.query }, limitOf(o));
      print(
        o.json,
        r,
        () =>
          table(
            ["TIME", "SIGNIFICANCE", "HOST", "CHANGE", "BEFORE", "AFTER"],
            r.items.map((c) => [
              when(c.at),
              c.significance,
              c.hostname,
              c.title,
              brief(value(c.before)),
              brief(value(c.after)),
            ]),
            "No changes match.",
          ) + footer(r),
      );
    });

  const report = root.command("report").description("Summaries for people who do not use Aegis");
  const save = async (api: Client, id: string, o: { output?: string; force?: boolean; json?: boolean }) => {
    const html = await (await api.send("GET", await api.inOrg(`/reports/${encodeURIComponent(id)}/html`))).text();
    if (o.output === "-") {
      if (o.json) throw new CliError("--output - and --json both write to standard output. Choose one.");
      return io.out(html);
    }
    const file = o.output ?? `aegis-report-${id.replace(/[^\w-]/g, "")}.html`;
    await writeFile(file, html, { flag: o.force ? "w" : "wx" }).catch((e: NodeJS.ErrnoException) => {
      throw new CliError(
        e.code === "EEXIST"
          ? `${file} already exists. Use --force to replace it.`
          : `Could not write ${file}: ${e.message}`,
      );
    });
    print(o.json, { id, file }, () => `Report saved to ${file}.`);
  };
  leaf(report, "create", "Generate a report")
    .option("--days <n>", "how many days to cover", count, 30)
    .option("-o, --output <file>", "also download it; - for standard output")
    .option("--force", "replace an existing file")
    .action(async (o) => {
      const api = await client();
      const { id } = await api.json("POST", await api.inOrg("/reports"), { body: { days: o.days } });
      if (o.output) return save(api, id, o);
      print(
        o.json,
        { id },
        () => `Report ${clean(id)} is ready. Download it with \`aegis report download ${clean(id)}\`.`,
      );
    });
  leaf(report, "download <id>", "Save a report as one HTML file")
    .option("-o, --output <file>", "where to save it; - for standard output")
    .option("--force", "replace an existing file")
    .action(async (id: string, o) => save(await client(), id, o));

  const audit = root.command("audit").description("The organization's audit log");
  leaf(audit, "verify", "Recompute the audit hash chain").action(async (o) => {
    const api = await client();
    const r = await api.json("GET", await api.inOrg("/audit/verify"));
    print(o.json, r, () =>
      r.ok
        ? `The chain is intact.\n${pairs([
            ["Entries", r.entries],
            ["Head", r.head],
          ])}\nKeep a copy of the head outside Aegis: only that reveals a chain rewritten from the start.`
        : `The chain is broken at entry ${clean(r.brokenAt)}. ${clean(r.entries)} entries before it are intact.`,
    );
    if (!r.ok) exit(EXIT_ERROR);
  });

  return root;
}

const brief = (s: string) => (s.length > 60 ? `${s.slice(0, 57)}...` : s);
