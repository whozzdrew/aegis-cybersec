import { createPublicKey, verify } from "node:crypto";
import { describe, expect, it } from "vitest";
import vectors from "../../../spec/scope-vectors.json";
import {
  AUDIT_GENESIS,
  type AuditEntry,
  auditHash,
  type Context,
  checkRootDomain,
  diff,
  evaluateAll,
  facts,
  generateGrantKeys,
  inScope,
  loadSigningKey,
  normalizeHostname,
  type ProbeResult,
  posture,
  RULE_BY_ID,
  RULES,
  scoreFinding,
  signGrant,
  verifyChain,
} from "./index";

const NOW = new Date("2027-01-10T00:00:00Z");

/** A well-configured root domain. Tests break one thing at a time. */
function healthy(): ProbeResult {
  return {
    hostname: "example.com",
    observedAt: NOW.toISOString(),
    dns: {
      status: "ok",
      addresses: ["93.184.215.14"],
      blockedAddresses: [],
      cnameChain: [],
      failedTypes: [],
      records: {
        NS: ["ns1.example.net"],
        MX: ["10 mx.example.net"],
        TXT: ["v=spf1 include:_spf.example.net -all"],
        CAA: ['0 issue "ca.test"'],
        DMARC: ["v=DMARC1; p=reject"],
      },
    },
    tls: {
      status: "ok",
      version: "TLS 1.3",
      cipher: "TLS_AES_128_GCM_SHA256",
      legacy: "rejected",
      certificate: {
        fingerprint: "aa",
        subject: "CN=example.com",
        issuer: "CN=Test CA",
        serial: "1",
        names: ["example.com"],
        notBefore: "2026-12-01T00:00:00Z",
        notAfter: "2027-04-01T00:00:00Z",
        key: "ECDSA",
        keyBits: 256,
        signature: "ECDSA-SHA256",
        selfSigned: false,
        hostnameOk: true,
        trusted: true,
      },
    },
    http: { status: "ok", scheme: "http", statusCode: 301, location: "https://example.com/", headers: {}, cookies: [] },
    https: {
      status: "ok",
      scheme: "https",
      statusCode: 200,
      title: "Example",
      cookies: [],
      headers: {
        "content-type": ["text/html"],
        "strict-transport-security": ["max-age=31536000"],
        "content-security-policy": ["default-src 'self'; frame-ancestors 'none'"],
        "x-content-type-options": ["nosniff"],
        "referrer-policy": ["strict-origin-when-cross-origin"],
        "permissions-policy": ["geolocation=()"],
        "cross-origin-opener-policy": ["same-origin"],
      },
    },
    securityTxt: { status: "present", contact: "mailto:s@example.com" },
    active: { paths: [], bodySnippet: "" },
    ports: [
      { port: 22, service: "ssh", category: "remote-admin", status: "refused" },
      { port: 23, service: "telnet", category: "cleartext", status: "refused" },
      { port: 445, service: "smb", category: "fileshare", status: "refused" },
      { port: 2375, service: "docker", category: "container", status: "refused" },
      { port: 5432, service: "postgresql", category: "database", status: "refused" },
    ],
    crawl: {
      pagesVisited: 1,
      endpoints: ["/"],
      forms: [],
      mixedContent: [],
      corsIssues: [],
      insecureCookies: [],
      secretLeaks: [],
      technologies: [],
    },
    receipts: [],
  };
}

const run = (f: (r: ProbeResult) => void = () => {}, over: Partial<Context> = {}) => {
  const result = healthy();
  f(result);
  const all = evaluateAll({ result, isRoot: true, subdomains: true, now: NOW, ...over });
  const by = (state: string) => all.filter((x) => x.verdict.state === state).map((x) => x.rule.id);
  return {
    all,
    fails: by("fail"),
    unknown: by("unknown"),
    of: (id: string) => all.find((x) => x.rule.id === id)?.verdict,
  };
};

describe("scope", () => {
  it.each(vectors)("$name", (v) => {
    expect(inScope(v.host, { root: v.root, subdomains: v.subdomains, exclude: v.exclude })).toBe(v.allowed);
  });
  it("canonicalises what people type and rejects tricks", () => {
    expect(normalizeHostname(" HTTPS://WWW.Example.com/path ")).toBe("www.example.com");
    expect(normalizeHostname("example.com.")).toBe("example.com");
    expect(normalizeHostname("bücher.example")).toBe("xn--bcher-kva.example");
    for (const bad of [
      "",
      "localhost",
      "10.0.0.1",
      "a b.com",
      "*.example.com",
      "x@y.com",
      "example.com:22",
      "0x7f.1",
      "[::1]",
    ])
      expect(normalizeHostname(bad), bad).toBeNull();
  });
  it("refuses shared suffixes", () => {
    for (const s of ["co.uk", "github.io", "com"]) expect(checkRootDomain(s).ok, s).toBe(false);
    expect(checkRootDomain("me.github.io")).toEqual({ ok: true, root: "me.github.io" });
  });
});

describe("grant", () => {
  it("produces a signature the published key verifies", () => {
    const { privateKey, publicKey } = generateGrantKeys();
    const claims = {
      gid: "g",
      scan: "s",
      org: "o",
      root: "example.com",
      sub: true,
      exclude: [],
      ops: ["probe" as const],
      rps: 2,
      budget: 10,
    };
    const [p, body, sig] = signGrant(loadSigningKey(privateKey), claims).split(".") as [string, string, string];
    const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(publicKey, "base64")]);
    const pub = createPublicKey({ key: spki, format: "der", type: "spki" });
    expect(verify(null, Buffer.from(`${p}.${body}`), pub, Buffer.from(sig, "base64url"))).toBe(true);
    expect(() => signGrant(loadSigningKey(privateKey), { ...claims, root: "com" })).toThrow();
  });
});

describe("rules", () => {
  it("reports nothing on a healthy host", () => {
    const r = run();
    expect(r.fails).toEqual([]);
    // A host that discloses no version leaves exactly one thing unknowable: a banner-based CVE match.
    expect(r.unknown).toEqual(["software.known-vuln"]);
  });
  it.each<[string, (r: ProbeResult) => void]>([
    [
      "tls.expiry",
      (r) => {
        r.tls.certificate!.notAfter = "2027-01-15T00:00:00Z";
      },
    ],
    [
      "tls.hostname",
      (r) => {
        r.tls.certificate!.hostnameOk = false;
      },
    ],
    [
      "tls.untrusted",
      (r) => {
        r.tls.certificate!.trusted = false;
      },
    ],
    [
      "tls.legacy",
      (r) => {
        r.tls.legacy = "TLS 1.1";
      },
    ],
    [
      "tls.weak_key",
      (r) => {
        Object.assign(r.tls.certificate!, { key: "RSA", keyBits: 1024 });
      },
    ],
    [
      "http.cleartext",
      (r) => {
        r.http = { status: "ok", scheme: "http", statusCode: 200 };
      },
    ],
    [
      "http.hsts",
      (r) => {
        delete r.https.headers!["strict-transport-security"];
      },
    ],
    [
      "http.csp",
      (r) => {
        r.https.headers!["content-security-policy"] = [];
        r.https.headers!["x-frame-options"] = ["DENY"];
      },
    ],
    [
      "http.framing",
      (r) => {
        r.https.headers!["content-security-policy"] = ["default-src 'self'"];
      },
    ],
    [
      "http.nosniff",
      (r) => {
        delete r.https.headers!["x-content-type-options"];
      },
    ],
    [
      "http.cookies",
      (r) => {
        r.https.cookies = [{ name: "sid", secure: false, httpOnly: true, sameSite: "" }];
      },
    ],
    [
      "http.disclosure",
      (r) => {
        r.https.headers!.server = ["nginx/1.27.0"];
      },
    ],
    [
      "http.listing",
      (r) => {
        r.https.title = "Index of /";
      },
    ],
    [
      "exposure.nonprod",
      (r) => {
        r.hostname = "staging.example.com";
      },
    ],
    [
      "dns.dangling",
      (r) => {
        r.dns.status = "nxdomain";
        r.dns.cnameChain = ["gone.host.test"];
      },
    ],
    [
      "dns.private_address",
      (r) => {
        r.dns.blockedAddresses = ["10.0.0.5"];
      },
    ],
    [
      "dns.caa",
      (r) => {
        r.dns.records.CAA = [];
      },
    ],
    [
      "email.spf",
      (r) => {
        r.dns.records.TXT = ["v=spf1 +all"];
      },
    ],
    [
      "email.dmarc",
      (r) => {
        r.dns.records.DMARC = [];
      },
    ],
    [
      "exposure.security_txt",
      (r) => {
        r.securityTxt = { status: "absent" };
      },
    ],
  ])("%s fires alone when its condition is present", (id, mutate) => {
    expect(run(mutate).fails).toEqual([id]);
  });
  it("every rule has a unique id, and the active detectors are present", () => {
    expect(new Set(RULES.map((r) => r.id)).size).toBe(RULES.length);
    for (const id of [
      "active.env",
      "active.git",
      "active.backup",
      "active.actuator",
      "active.phpinfo",
      "active.ds-store",
      "dns.takeover",
      "software.known-vuln",
    ])
      expect(RULE_BY_ID.has(id), id).toBe(true);
  });

  it("says unknown, never pass, when nothing could be observed", () => {
    const r = run((x) => {
      x.dns = {
        ...x.dns,
        status: "error",
        addresses: [],
        records: {},
        failedTypes: ["A", "AAAA", "NS", "MX", "TXT", "CAA", "DMARC"],
      };
      x.tls = { status: "skipped" };
      x.http = { status: "skipped", scheme: "http" };
      x.https = { status: "skipped", scheme: "https" };
      x.securityTxt = null;
      x.active = null;
      x.ports = null;
      x.crawl = null;
    });
    expect(r.fails).toEqual([]);
    // Only the name-based rule can pass without network evidence.
    expect(r.all.filter((x) => x.verdict.state === "pass").map((x) => x.rule.id)).toEqual(["exposure.nonprod"]);
  });
  it("does not judge page headers on an error response or a redirect", () => {
    expect(
      run((x) => {
        x.https = { status: "ok", scheme: "https", statusCode: 503 };
      }).of("http.csp")?.state,
    ).toBe("unknown");
    expect(
      run((x) => {
        x.https = { status: "ok", scheme: "https", statusCode: 302, headers: {} };
      }).of("http.csp")?.state,
    ).toBe("pass");
  });
  it("does not judge mail policy where it has no authority or is inherited", () => {
    expect(run(() => {}, { subdomains: false }).of("email.dmarc")).toBeUndefined();
    const sub = run((x) => {
      x.hostname = "app.example.com";
      x.dns.records = {};
    });
    for (const id of ["email.dmarc", "email.spf", "dns.caa"]) expect(sub.of(id), id).toBeUndefined();
  });
  it.each([403, 429, 503])("never resolves anything because the server answered %i", (statusCode) => {
    const r = run((x) => {
      x.hostname = "staging.example.com";
      x.https = { status: "ok", scheme: "https", statusCode, headers: {}, cookies: [] };
      x.http = { status: "ok", scheme: "http", statusCode, headers: {}, cookies: [] };
    });
    for (const id of [
      "http.cleartext",
      "http.hsts",
      "http.csp",
      "http.framing",
      "http.nosniff",
      "http.cookies",
      "http.disclosure",
      "http.listing",
      "exposure.nonprod",
    ])
      expect(r.of(id)?.state, id).toBe("unknown");
  });
  it("does not close DNS findings when half of the address lookup failed", () => {
    const r = run((x) => {
      x.dns.failedTypes = ["A"];
    });
    expect([r.of("dns.dangling")?.state, r.of("dns.private_address")?.state]).toEqual(["unknown", "unknown"]);
  });
  it("does not mistake a .dev domain for a development host", () => {
    expect(
      run((x) => {
        x.hostname = "shop.example.dev";
      }).of("exposure.nonprod")?.state,
    ).toBe("pass");
    expect(
      run((x) => {
        x.hostname = "dev.to";
      }).of("exposure.nonprod")?.state,
    ).toBe("pass");
  });
  it.each(["v=spf1 mx ?all", "v=spf1 mx"])("reports the open-ended policy %s", (r0) => {
    expect(
      run((x) => {
        x.dns.records.TXT = [r0];
      }).fails,
    ).toEqual(["email.spf"]);
  });
  it("treats several DMARC records as none, and a wildcard frame policy as open", () => {
    expect(
      run((x) => {
        x.dns.records.DMARC = ["v=DMARC1; p=reject", "v=DMARC1; p=none"];
      }).fails,
    ).toEqual(["email.dmarc"]);
    expect(
      run((x) => {
        x.https.headers!["content-security-policy"] = ["frame-ancestors *"];
      }).fails,
    ).toEqual(["http.framing"]);
  });
  it("raises expiry severity as the date approaches", () => {
    const sev = (d: string) => {
      const v = run((x) => {
        x.tls.certificate!.notAfter = d;
      }).of("tls.expiry");
      return v?.state === "fail" ? v.draft.severity : v?.state;
    };
    expect([sev("2027-03-01"), sev("2027-02-05"), sev("2027-01-20"), sev("2027-01-12"), sev("2027-01-01")]).toEqual([
      "pass",
      "low",
      "medium",
      "high",
      "high",
    ]);
  });
});

describe("changes", () => {
  const change = (f: (r: ProbeResult) => void) => {
    const after = healthy();
    f(after);
    return diff(facts(healthy()), facts(after)).map((c) => c.title);
  };
  it("is silent when nothing changed", () => expect(change(() => {})).toEqual([]));
  it("ignores failed lookups and timeouts", () => {
    expect(
      change((r) => {
        r.dns.status = "error";
        r.tls = { status: "timeout" };
        r.https = { status: "timeout", scheme: "https" };
        r.http = { status: "timeout", scheme: "http" };
      }),
    ).toEqual([]);
    expect(
      change((r) => {
        r.dns.failedTypes = ["MX"];
        r.dns.records.MX = [];
      }),
    ).toEqual([]);
  });
  it("reports one change for a renewal, and a stronger one for a new issuer", () => {
    expect(
      change((r) => {
        Object.assign(r.tls.certificate!, { fingerprint: "bb", notAfter: "2027-06-01T00:00:00Z" });
      }),
    ).toEqual(["Certificate renewed"]);
    expect(
      change((r) => {
        Object.assign(r.tls.certificate!, { fingerprint: "bb", issuer: "CN=Other" });
      }),
    ).toEqual(["Certificate reissued by a different authority"]);
  });
  it("separates load-balancer rotation from a move", () => {
    expect(
      change((r) => {
        r.dns.addresses = ["93.184.215.99"];
      }),
    ).toEqual(["Addresses rotated within the same network"]);
    expect(
      change((r) => {
        r.dns.addresses = ["1.1.1.1"];
      }),
    ).toEqual(["Addresses changed"]);
  });
  it("collapses a vanished host into one change", () => {
    expect(
      change((r) => {
        r.dns = { ...r.dns, status: "nxdomain", addresses: [], records: {} };
        r.tls = { status: "skipped" };
      }),
    ).toEqual(["Hostname stopped resolving"]);
  });
  it("flags a removed security header", () => {
    expect(
      change((r) => {
        delete r.https.headers!["strict-transport-security"];
      }),
    ).toEqual(["strict-transport-security header removed"]);
  });
});

describe("risk", () => {
  it("always shows steps that add up to the score", () => {
    for (const severity of ["critical", "high", "medium", "low", "info"] as const)
      for (const criticality of ["critical", "high", "normal", "low"] as const)
        for (const ageDays of [0, 45, 400])
          for (const regressed of [true, false]) {
            const r = scoreFinding({ severity, criticality, ageDays, regressed });
            expect(r.steps.reduce((n, s) => n + s.delta, 0)).toBe(r.score);
            expect(r.score).toBeGreaterThan(0);
            expect(r.score).toBeLessThanOrEqual(100);
          }
  });
  it("has no posture without evidence", () => {
    expect(posture([])).toBeNull();
    expect(posture([{ criticality: "normal", worst: 0 }])).toBe(100);
    expect(
      posture([
        { criticality: "critical", worst: 80 },
        { criticality: "normal", worst: 0 },
      ]),
    ).toBe(40);
  });
});

describe("audit chain", () => {
  const build = () => {
    let prev = AUDIT_GENESIS;
    return [1, 2, 3].map((seq) => {
      const e: AuditEntry = {
        seq,
        at: NOW.toISOString(),
        actor: "a",
        action: "x",
        target: "t",
        detail: { b: 1, a: seq },
        ip: null,
      };
      const row = { ...e, prevHash: prev, hash: auditHash("k", "org", prev, e) };
      prev = row.hash;
      return row;
    });
  };
  it("accepts an intact chain and ignores key order", () => {
    const rows = build();
    rows[1]!.detail = { a: 2, b: 1 };
    expect(verifyChain("k", "org", rows)).toMatchObject({ ok: true, entries: 3 });
  });
  it("needs the key, and does not verify under another organization", () => {
    expect(verifyChain("other", "org", build()).ok).toBe(false);
    expect(verifyChain("k", "other", build()).ok).toBe(false);
  });
  it("locates edits and deletions", () => {
    const edited = build();
    edited[1]!.actor = "mallory";
    expect(verifyChain("k", "org", edited)).toMatchObject({ ok: false, brokenAt: 2 });
    const cut = build();
    cut.splice(1, 1);
    expect(verifyChain("k", "org", cut)).toMatchObject({ ok: false, brokenAt: 2 });
  });
});

import {
  type ActiveResult,
  compareVersions,
  fingerprint,
  matchKnownVulns,
  matchTakeover,
  type ProbeResult as PR,
  summarize,
  tierOf,
} from "./index";

describe("version fingerprinting and known-vuln matching", () => {
  it("orders versions numerically", () => {
    expect(compareVersions("2.4.49", "2.4.51")).toBe(-1);
    expect(compareVersions("2.4.50", "2.4.5")).toBe(1);
    expect(compareVersions("1.0", "1.0.0")).toBe(0);
  });
  it("reads product and version from banners, ignoring versionless ones", () => {
    expect(fingerprint("Apache/2.4.49 (Unix)")).toEqual([{ product: "Apache", version: "2.4.49" }]);
    expect(fingerprint("nginx")).toEqual([]);
  });
  it("matches a vulnerable range and flags KEV, and leaves patched versions alone", () => {
    const m = matchKnownVulns(["Apache/2.4.49 (Unix)"]);
    expect(m.length).toBeGreaterThanOrEqual(2);
    expect(m).toContainEqual(expect.objectContaining({ id: "CVE-2021-41773", kev: true, severity: "critical" }));
    expect(matchKnownVulns(["Apache/2.4.62"])).toEqual([]);
    expect(matchKnownVulns(["nginx/1.25.0"])).toEqual([]);
    expect(matchKnownVulns(["SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"])).toContainEqual(
      expect.objectContaining({ id: "CVE-2024-6387", product: "OpenSSH" }),
    );
    expect(matchKnownVulns(["MySQL/10.5.8-MariaDB"])).toContainEqual(
      expect.objectContaining({ id: "CVE-2021-27928", product: "MariaDB" }),
    );
    expect(matchKnownVulns(["WordPress 5.8.1"])).toContainEqual(
      expect.objectContaining({ id: "CVE-2022-21661", product: "WordPress" }),
    );
  });
});

describe("subdomain takeover", () => {
  it("matches only when the CNAME and the unclaimed fingerprint both line up", () => {
    expect(matchTakeover(["myapp.s3.amazonaws.com"], "", "<Error><Code>NoSuchBucket</Code>")).toMatchObject({
      service: "AWS S3",
    });
    expect(matchTakeover(["myapp.s3.amazonaws.com"], "My Site", "welcome")).toBeNull(); // claimed: no fingerprint
    expect(matchTakeover(["example.com"], "", "NoSuchBucket")).toBeNull(); // fingerprint without the provider CNAME
  });
});

describe("triage", () => {
  it("puts confirmed exposures and KEV in the urgent bucket, hardening in later", () => {
    expect(tierOf("active.env", "critical")).toBe("urgent");
    expect(tierOf("dns.takeover", "high")).toBe("urgent");
    expect(tierOf("software.known-vuln", "critical")).toBe("urgent");
    expect(tierOf("software.known-vuln", "high")).toBe("high");
    expect(tierOf("http.hsts", "low")).toBe("later");
    expect(tierOf("http.csp", "low")).toBe("later");
  });
  it("summarises deterministically and leads with the urgent count", () => {
    const s = summarize([
      { ruleId: "active.env", severity: "critical", title: "Env exposed", hostname: "a.example.com" },
      { ruleId: "http.hsts", severity: "low", title: "No HSTS", hostname: "b.example.com" },
    ]);
    expect(s.counts).toEqual({ urgent: 1, high: 0, later: 1 });
    expect(s.headline).toContain("attacker would hit first");
    expect(summarize([]).headline).toContain("Nothing is open");
  });
});

describe("active detectors", () => {
  const withActive = (paths: ActiveResult["paths"], snippet = "", patch: (r: PR) => void = () => {}): PR => {
    const r = healthy();
    r.active = { paths, bodySnippet: snippet };
    patch(r);
    return r;
  };
  const fired = (r: PR) =>
    evaluateAll({ result: r, isRoot: true, subdomains: true, now: NOW })
      .filter((x) => x.verdict.state === "fail")
      .map((x) => x.rule.id);

  it("finds an exposed .env and never carries the secret values", () => {
    const r = withActive([
      {
        id: "env",
        status: 200,
        outcome: "ok",
        signals: { envLooksReal: true, envKeyNames: ["AWS_SECRET_ACCESS_KEY", "DB_PASSWORD"], envCount: 9 },
      },
    ]);
    const res = evaluateAll({ result: r, isRoot: true, subdomains: true, now: NOW }).find(
      (x) => x.rule.id === "active.env",
    );
    expect(res?.verdict.state).toBe("fail");
    const ev = res?.verdict.state === "fail" ? JSON.stringify(res.verdict.draft.evidence) : "";
    expect(ev).toContain("AWS_SECRET_ACCESS_KEY");
    expect(ev).not.toMatch(/=|secret value|AKIA/i); // names only, never values
  });
  it.each<[string, ActiveResult["paths"]]>([
    ["active.git", [{ id: "git-head", status: 200, outcome: "ok", signals: { gitRef: "ref: refs/heads/main" } }]],
    ["active.backup", [{ id: "db-sql", status: 200, outcome: "ok", signals: { archive: true, length: 4000 } }]],
    ["active.actuator", [{ id: "actuator-env", status: 200, outcome: "ok", signals: { actuator: true } }]],
    ["active.phpinfo", [{ id: "phpinfo", status: 200, outcome: "ok", signals: { phpinfo: true } }]],
    ["active.ds-store", [{ id: "ds-store", status: 200, outcome: "ok", signals: { dsStore: true } }]],
  ])("%s fires on its signal", (id, paths) => {
    expect(fired(withActive(paths))).toContain(id);
  });
  it("stays unknown, never resolving, when the scan skipped active checks", () => {
    const r = healthy();
    r.active = null;
    const v = evaluateAll({ result: r, isRoot: true, subdomains: true, now: NOW }).filter((x) =>
      x.rule.id.startsWith("active."),
    );
    expect(v.length).toBeGreaterThan(0);
    expect(v.every((x) => x.verdict.state === "unknown")).toBe(true);
  });
  it("flags a known-exploited version from the server banner", () => {
    const r = withActive([], "", (x) => {
      x.https.headers = { ...x.https.headers, server: ["Apache/2.4.49"] };
    });
    const res = evaluateAll({ result: r, isRoot: true, subdomains: true, now: NOW }).find(
      (x) => x.rule.id === "software.known-vuln",
    );
    expect(res?.verdict.state).toBe("fail");
  });
  it("confirms a takeover from a dangling CNAME and the provider fingerprint", () => {
    const r = withActive([], "<Code>NoSuchBucket</Code>", (x) => {
      x.dns.cnameChain = ["gone.s3.amazonaws.com"];
    });
    expect(fired(r)).toContain("dns.takeover");
  });
});

import { classifySecrets } from "./index";

describe("money-losing secrets", () => {
  it("flags financially dangerous key names and ignores the rest", () => {
    const m = classifySecrets([
      "AWS_SECRET_ACCESS_KEY",
      "STRIPE_SECRET_KEY",
      "OPENAI_API_KEY",
      "TWILIO_AUTH_TOKEN",
      "CONEKTA_PRIVATE_KEY",
      "APP_NAME",
      "LOG_LEVEL",
    ]);
    expect(m.map((x) => x.category)).toEqual(["payment", "payment", "cloud", "metered-api", "messaging"]);
    expect(classifySecrets(["APP_NAME", "DEBUG"])).toEqual([]);
  });
  it("the .env finding calls out the money risk in its evidence", () => {
    const r = healthy();
    r.active = {
      paths: [
        {
          id: "env",
          status: 200,
          outcome: "ok",
          signals: { envLooksReal: true, envKeyNames: ["STRIPE_SECRET_KEY", "APP_NAME"], envCount: 2 },
        },
      ],
      bodySnippet: "",
    };
    const v = evaluateAll({ result: r, isRoot: true, subdomains: true, now: NOW }).find(
      (x) => x.rule.id === "active.env",
    );
    const ev = v?.verdict.state === "fail" ? JSON.stringify(v.verdict.draft.evidence) : "";
    expect(v?.verdict.state === "fail" && v.verdict.draft.title).toContain("money-losing");
    expect(ev).toContain("Costs you money immediately");
    expect(ev).toContain("fraudulent charges");
  });
});

describe("security regression checks", () => {
  const evalRule = (r: PR, id: string) =>
    evaluateAll({ result: r, isRoot: true, subdomains: true, now: NOW }).find((x) => x.rule.id === id)?.verdict;

  it("compares non-numeric version suffixes after numeric parts", () => {
    expect(compareVersions("7.7p1", "7.7p2")).toBe(-1);
    expect(compareVersions("7.7p10", "7.7p2")).toBe(1);
    expect(compareVersions("7.7", "7.7p1")).toBe(-1);
    expect(compareVersions("7.7p1", "7.7p1")).toBe(0);
  });

  it("returns unknown (never pass) when active path probes time out, hit 429/5xx, or exhaust budget", () => {
    for (const bad of [
      { id: "env", status: 0, outcome: "timeout" as const, signals: {} },
      { id: "env", status: 0, outcome: "budget" as const, signals: {} },
      { id: "env", status: 429, outcome: "ok" as const, signals: {} },
      { id: "env", status: 503, outcome: "ok" as const, signals: {} },
    ]) {
      const r = healthy();
      r.active = {
        paths: [bad, { id: "env-prod", status: 404, outcome: "ok", signals: {} }],
        bodySnippet: "",
      };
      expect(evalRule(r, "active.env")?.state).toBe("unknown");
    }
    // 403/404 are conclusive negatives and must still pass.
    const blocked = healthy();
    blocked.active = {
      paths: [
        { id: "env", status: 403, outcome: "ok", signals: {} },
        { id: "env-prod", status: 404, outcome: "ok", signals: {} },
      ],
      bodySnippet: "",
    };
    expect(evalRule(blocked, "active.env")?.state).toBe("pass");
    // A confirmed hit on one path still fails even if another path timed out.
    const partial = healthy();
    partial.active = {
      paths: [
        { id: "env", status: 0, outcome: "timeout", signals: {} },
        { id: "env-prod", status: 200, outcome: "ok", signals: { envLooksReal: true, envKeyNames: ["DB_PASS"] } },
      ],
      bodySnippet: "",
    };
    expect(evalRule(partial, "active.env")?.state).toBe("fail");
  });

  it("detects HTTP-only subdomain takeovers and returns unknown when neither HTTP nor HTTPS answered", () => {
    const httpOnly = healthy();
    httpOnly.dns.cnameChain = ["gone.s3.amazonaws.com"];
    httpOnly.tls = { status: "refused" };
    httpOnly.https = { status: "refused", scheme: "https" };
    httpOnly.http = { status: "ok", scheme: "http", statusCode: 404, title: "NoSuchBucket" };
    expect(evalRule(httpOnly, "dns.takeover")?.state).toBe("fail");

    const timedOut = healthy();
    timedOut.dns.cnameChain = ["gone.s3.amazonaws.com"];
    timedOut.tls = { status: "timeout" };
    timedOut.https = { status: "timeout", scheme: "https" };
    timedOut.http = { status: "timeout", scheme: "http" };
    expect(evalRule(timedOut, "dns.takeover")?.state).toBe("unknown");
  });

  it("treats permissive CSP frame-ancestors as overriding X-Frame-Options: DENY", () => {
    const r = healthy();
    r.https.headers = {
      ...r.https.headers,
      "x-frame-options": ["DENY"],
      "content-security-policy": ["default-src 'self'; frame-ancestors *"],
    };
    expect(evalRule(r, "http.framing")?.state).toBe("fail");
  });

  it("flags ECDSA certificates below 256 bits as weak keys", () => {
    const r = healthy();
    r.tls.certificate = { ...r.tls.certificate!, key: "ECDSA", keyBits: 224 };
    expect(evalRule(r, "tls.weak_key")?.state).toBe("fail");
  });
});

describe("port exposure rules and change tracking", () => {
  it("flags exposed databases (critical when unauth), Docker 2375, SMB, Telnet, and RDP/SSH", () => {
    expect(
      run((r) => {
        r.ports = [
          {
            port: 6379,
            service: "redis",
            category: "database",
            status: "open",
            banner: "Redis (no auth)",
            unauth: true,
          },
        ];
      }).of("ports.database"),
    ).toMatchObject({ state: "fail", draft: { severity: "critical" } });

    expect(
      run((r) => {
        r.ports = [{ port: 2375, service: "docker", category: "container", status: "open", unauth: true }];
      }).of("ports.container"),
    ).toMatchObject({ state: "fail", draft: { severity: "critical" } });

    expect(
      run((r) => {
        r.ports = [{ port: 445, service: "smb", category: "fileshare", status: "open" }];
      }).of("ports.fileshare"),
    ).toMatchObject({ state: "fail", draft: { severity: "critical" } });

    expect(
      run((r) => {
        r.ports = [{ port: 23, service: "telnet", category: "cleartext", status: "open" }];
      }).of("ports.cleartext"),
    ).toMatchObject({ state: "fail", draft: { severity: "high" } });

    expect(
      run((r) => {
        r.ports = [{ port: 3389, service: "rdp", category: "remote-admin", status: "open" }];
      }).of("ports.remote_admin"),
    ).toMatchObject({ state: "fail", draft: { severity: "high" } });

    expect(
      run((r) => {
        r.ports = [
          { port: 22, service: "ssh", category: "remote-admin", status: "open", banner: "SSH-2.0-OpenSSH_8.9p1" },
        ];
      }).fails,
    ).toEqual(expect.arrayContaining(["ports.remote_admin", "software.known-vuln"]));
  });

  it("tracks newly opened ports as an important change", () => {
    const before = healthy();
    const after = healthy();
    after.ports = [...(after.ports ?? []), { port: 6379, service: "redis", category: "database", status: "open" }];
    const changes = diff(facts(before), facts(after));
    expect(changes).toContainEqual(expect.objectContaining({ field: "ports.open", significance: "important" }));
  });
});

describe("passive DAST and hardened HTTP rules", () => {
  it("flags reflected CORS with credentials, client-side secrets, insecure forms, mixed content, and weak CSP", () => {
    expect(
      run((r) => {
        r.crawl!.corsIssues = [
          { page: "/", allowOrigin: "https://aegis-cors-check.invalid", allowCredentials: true, reflected: true },
        ];
      }).of("dast.cors"),
    ).toMatchObject({ state: "fail", draft: { severity: "critical" } });

    expect(
      run((r) => {
        r.crawl!.secretLeaks = [{ page: "/app.js", kind: "AWS Access Key ID", prefix: "AKIAIOSF…" }];
      }).of("dast.client_secrets"),
    ).toMatchObject({ state: "fail", draft: { severity: "critical" } });

    expect(
      run((r) => {
        r.crawl!.forms = [
          {
            page: "/login",
            action: "http://example.com/auth",
            method: "POST",
            hasPassword: true,
            hasCsrfToken: false,
            cleartextAction: true,
            crossOriginAction: false,
          },
        ];
      }).of("dast.forms"),
    ).toMatchObject({ state: "fail", draft: { severity: "high" } });

    expect(
      run((r) => {
        r.crawl!.mixedContent = [{ page: "/", url: "http://cdn.example.com/x.js" }];
      }).of("dast.mixed_content"),
    ).toMatchObject({ state: "fail", draft: { severity: "medium" } });

    expect(
      run((r) => {
        r.https.headers!["content-security-policy"] = ["default-src 'self' 'unsafe-inline'; frame-ancestors 'none'"];
      }).of("http.csp_weak"),
    ).toMatchObject({ state: "fail", draft: { severity: "low" } });
  });
});

describe("an outage never resolves a finding", () => {
  // The central safety property: a check that could not observe the site must
  // say "unknown". A rule that answers "pass" during a 503 would close real
  // findings the moment a server has a bad minute.
  const outage = (code: number): Context => {
    const r = healthy();
    const broken = { ...r.https, statusCode: code, headers: {} };
    // A page that errors is a page the crawl could not read either.
    return {
      result: { ...r, https: broken, http: { ...r.http, statusCode: code }, crawl: null },
      isRoot: true,
      subdomains: true,
      now: NOW,
    };
  };

  for (const code of [500, 502, 503, 429, 403]) {
    it(`reports unknown, not pass, for every header rule when the server answers ${code}`, () => {
      for (const { rule, verdict } of evaluateAll(outage(code)))
        if (rule.category === "HTTP" && rule.id !== "http.cleartext")
          expect(verdict.state, `${rule.id} answered ${verdict.state} on ${code}`).not.toBe("pass");
    });
  }
});
