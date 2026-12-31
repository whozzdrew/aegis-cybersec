// Brings the demo up to something worth looking at: an account, the lab
// domain proven and scanned, and the deliberately flawed hosts switched on.
//
// Nothing here is a shortcut around the ownership gate. The lab publishes the
// challenge record Aegis asks for, and the prober checks it the same way it
// would for a real domain. The domain is make-believe and the hosts are on
// this machine, so proving it is honest rather than ceremonial.
export {};

const api = process.env.DEMO_API_URL ?? "http://api:8080/api/v1";
const control = process.env.DEMO_LAB_URL ?? "http://lab:18099";
// Cookie-authenticated writes must look like they came from the web app, so
// this has to match the server's AEGIS_PUBLIC_URL.
const origin = process.env.DEMO_ORIGIN ?? "http://localhost:8080";
const account = {
  email: process.env.DEMO_EMAIL ?? "demo@aegis-lab.test",
  password: process.env.DEMO_PASSWORD ?? "demo-password-1234",
  name: "Demo",
  organization: "Demo Co",
};

let cookie = "";

async function call(path: string, init: RequestInit = {}) {
  const r = await fetch(`${api}${path}`, {
    ...init,
    headers: {
      "content-type": "application/json",
      origin,
      ...(cookie ? { cookie } : {}),
      ...init.headers,
    },
  });
  const set = r.headers.getSetCookie?.() ?? [];
  if (set.length) cookie = set.map((c) => c.split(";")[0]).join("; ");
  const text = await r.text();
  const body = text ? JSON.parse(text) : null;
  if (!r.ok) throw new Error(`${init.method ?? "GET"} ${path} -> ${r.status} ${text}`);
  return body;
}

const lab = (path: string, body?: unknown) =>
  fetch(`${control}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body ?? {}),
  }).then((r) => {
    if (!r.ok) throw new Error(`lab ${path} -> ${r.status}`);
  });

async function waitFor(what: string, check: () => Promise<unknown>, ms = 120_000) {
  const until = Date.now() + ms;
  for (;;) {
    try {
      return await check();
    } catch (e) {
      if (Date.now() > until) throw new Error(`${what} did not become ready: ${e}`);
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
}

const step = (n: number, what: string) => console.log(`[${n}/6] ${what}`);

await waitFor("The API", () => call("/status"));
step(1, "API is up");

// A demo that is restarted should not fail on the second run.
const { needsSetup } = await call("/status");
if (needsSetup) {
  await call("/auth/setup", { method: "POST", body: JSON.stringify(account) });
  step(2, "Created the demo account");
} else {
  const credentials = { email: account.email, password: account.password };
  await call("/auth/login", { method: "POST", body: JSON.stringify(credentials) }).catch(() => {
    throw new Error(
      "This demo already holds data from a run with different settings. Start over with: docker compose -f compose.demo.yaml down -v",
    );
  });
  step(2, "Signed in to the existing demo account");
}

const me = await call("/me");
const org = me.organizations[0].id;

await lab("/vuln", { on: true });
step(3, "Switched on the deliberately flawed lab hosts");

const existing: { id: string; root: string }[] = await call(`/orgs/${org}/domains`);
const domain =
  existing.find((d) => d.root === "aegis-lab.test") ??
  (await call(`/orgs/${org}/domains`, { method: "POST", body: JSON.stringify({ domain: "aegis-lab.test" }) }));
step(4, "Added aegis-lab.test");

const detail = await call(`/orgs/${org}/domains/${domain.id}`);
if (detail.status !== "verified") {
  await lab("/ownership", { value: detail.verification.dns.value });
  await waitFor("Ownership", async () => {
    const v = await call(`/orgs/${org}/domains/${domain.id}/verify`, {
      method: "POST",
      body: JSON.stringify({ method: "dns" }),
    });
    if (!v.verified) throw new Error(v.detail ?? "not yet");
    return v;
  });
}
step(5, "Proved ownership through the lab's DNS");

const scan = await call(`/orgs/${org}/scans`, { method: "POST", body: JSON.stringify({ domainId: domain.id }) });
await waitFor(
  "The scan",
  async () => {
    const s = await call(`/orgs/${org}/scans/${scan.id}`);
    if (s.status === "running" || s.status === "queued") throw new Error(s.status);
    return s;
  },
  900_000,
); // a first scan of the whole lab, with every check switched on
step(6, "First scan finished");

const triage = await call(`/orgs/${org}/triage`);
console.log(`
Aegis demo is ready: http://localhost:8080
  email     ${account.email}
  password  ${account.password}

  ${triage.counts.urgent} urgent, ${triage.counts.high} high, ${triage.counts.later} later.

Everything scanned is make-believe and runs on this machine. Nothing on the
internet was contacted. Stop it with:
  docker compose -f compose.demo.yaml down -v
`);
