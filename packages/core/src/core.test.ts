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
      },
    },
    securityTxt: { status: "present", contact: "mailto:s@example.com" },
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
    expect(r.unknown).toEqual([]);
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
        r.https.headers!.server = ["nginx/1.18.0"];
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
  it("has a test for every rule", () => expect(RULES).toHaveLength(20));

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
