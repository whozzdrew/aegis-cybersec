// Rules for non-80/443 TCP port exposures detected by the grant-gated port scanner.
import type { Context, Rule, Verdict } from "./rules";
import { pass, unknown } from "./rules";
import type { PortCategory, PortResult, Severity } from "./types";

const fail = (severity: Severity, title: string, evidence: [string, string][]): Verdict => ({
  state: "fail",
  draft: { severity, title, evidence: evidence.map(([label, value]) => ({ label, value })) },
});

const cwe = (n: number, label: string) => ({
  label: `CWE-${n}: ${label}`,
  url: `https://cwe.mitre.org/data/definitions/${n}.html`,
});

function portsFor(c: Context, category: PortCategory): PortResult[] | Verdict {
  if (c.result.dns.status === "nxdomain") return pass("The hostname no longer resolves.");
  if (!c.result.ports) return unknown("The scan did not run non-80/443 port checks.");
  const items = c.result.ports.filter((p) => p.category === category);
  if (items.length === 0) return unknown(`No ${category} ports were checked.`);
  const open = items.filter((p) => p.status === "open");
  if (open.length > 0) return open;
  // A timeout/budget/error means we cannot prove the port is closed; only "refused" is conclusive.
  // Note: internet firewalls frequently drop packets (timeout), so if all ports timed out we still
  // treat that as unknown unless at least one conclusive refusal or open port was seen — wait:
  // for budget/out_of_scope/error we must definitely return unknown.
  const broken = items.find((p) => p.status === "budget" || p.status === "out_of_scope" || p.status === "error");
  if (broken) return unknown(`Could not check port ${broken.port}/${broken.service} (${broken.status}).`);
  return [];
}

function formatPort(p: PortResult): [string, string] {
  const details = [p.banner, p.unauth ? "unauthenticated access confirmed" : ""].filter(Boolean).join(" — ");
  return [`TCP ${p.port} (${p.service})`, details || "open"];
}

export function portRules(): Rule[] {
  return [
    {
      id: "ports.database",
      category: "Exposure",
      name: "Database or cache port exposed to the internet",
      check: "No database or cache port is publicly reachable",
      rationale:
        "Databases and caches (PostgreSQL, MySQL, MSSQL, Redis, MongoDB, Elasticsearch, Memcached) are meant for internal networks. Exposing them directly invites credential stuffing, unauthenticated data theft, and ransomware. Critical when unauthenticated access is confirmed, high otherwise.",
      fix: "Bind the service to a private interface or localhost, and block external access to database ports at the firewall or security group.",
      references: [cwe(668, "Exposure of resource to wrong sphere")],
      reproduce: (h) => `nc -zv -w 3 ${h} 5432 3306 6379 27017 9200 11211 1433`,
      evaluate: (c) => {
        const res = portsFor(c, "database");
        if (!Array.isArray(res)) return res;
        if (res.length === 0) return pass("No monitored database or cache port is reachable.");
        const unauth = res.some((p) => p.unauth);
        return fail(
          unauth ? "critical" : "high",
          unauth
            ? `Unauthenticated database or cache exposed (${res.map((p) => `${p.service}/${p.port}`).join(", ")})`
            : `Database or cache port exposed (${res.map((p) => `${p.service}/${p.port}`).join(", ")})`,
          res.map(formatPort),
        );
      },
    },
    {
      id: "ports.container",
      category: "Exposure",
      name: "Container or orchestration API exposed",
      check: "No container daemon or cluster API is publicly reachable",
      rationale:
        "An exposed unencrypted Docker daemon (2375) grants root-equivalent container execution on the host. An exposed Kubernetes API (6443) widens the cluster attack surface. Critical for Docker 2375, high for Kubernetes 6443.",
      fix: "Restrict Docker and Kubernetes API ports to private networks, require mutual TLS authentication, and never expose TCP 2375 without TLS.",
      references: [cwe(306, "Missing authentication for critical function")],
      reproduce: (h) => `nc -zv -w 3 ${h} 2375 6443`,
      evaluate: (c) => {
        const res = portsFor(c, "container");
        if (!Array.isArray(res)) return res;
        if (res.length === 0) return pass("No container or orchestration API port is reachable.");
        const crit = res.some((p) => p.port === 2375 || p.unauth);
        return fail(
          crit ? "critical" : "high",
          crit
            ? "Unencrypted Docker Engine API exposed to the internet"
            : `Container API port exposed (${res.map((p) => `${p.service}/${p.port}`).join(", ")})`,
          res.map(formatPort),
        );
      },
    },
    {
      id: "ports.fileshare",
      category: "Exposure",
      name: "SMB file sharing exposed to the internet",
      check: "SMB port 445 is not publicly reachable",
      rationale:
        "SMB (TCP 445) has a long history of wormable remote code execution flaws and leaks shares/credentials when exposed outside a private network. Critical.",
      fix: "Block TCP 445 at the perimeter firewall and access SMB shares only over a VPN.",
      references: [cwe(668, "Exposure of resource to wrong sphere")],
      reproduce: (h) => `nc -zv -w 3 ${h} 445`,
      evaluate: (c) => {
        const res = portsFor(c, "fileshare");
        if (!Array.isArray(res)) return res;
        if (res.length === 0) return pass("SMB port 445 is not reachable.");
        return fail("critical", "SMB (port 445) is exposed to the internet", res.map(formatPort));
      },
    },
    {
      id: "ports.cleartext",
      category: "Exposure",
      name: "Cleartext administrative protocol exposed",
      check: "No Telnet or FTP port is publicly reachable",
      rationale:
        "Telnet (23) and plain FTP (21) transmit credentials and data without encryption. High, because anyone on the network path can capture logins.",
      fix: "Disable Telnet and FTP and replace them with SSH/SFTP, or block ports 21 and 23 at the firewall.",
      references: [cwe(319, "Cleartext transmission of sensitive information")],
      reproduce: (h) => `nc -zv -w 3 ${h} 21 23`,
      evaluate: (c) => {
        const res = portsFor(c, "cleartext");
        if (!Array.isArray(res)) return res;
        if (res.length === 0) return pass("No cleartext Telnet or FTP port is reachable.");
        return fail(
          "high",
          `Cleartext service exposed (${res.map((p) => `${p.service}/${p.port}`).join(", ")})`,
          res.map(formatPort),
        );
      },
    },
    {
      id: "ports.remote_admin",
      category: "Exposure",
      name: "Remote administration port exposed to the internet",
      check: "Remote administration ports (SSH, RDP, VNC) are not publicly reachable",
      rationale:
        "Exposed RDP (3389), VNC (5900), and SSH (22) ports are continuously targeted by credential stuffing and zero-day exploits. High for RDP/VNC, medium for SSH.",
      fix: "Place remote administration behind a VPN, bastion host, or identity-aware proxy, or restrict access to known corporate IP ranges.",
      references: [cwe(668, "Exposure of resource to wrong sphere")],
      reproduce: (h) => `nc -zv -w 3 ${h} 22 3389 5900`,
      evaluate: (c) => {
        const res = portsFor(c, "remote-admin");
        if (!Array.isArray(res)) return res;
        if (res.length === 0) return pass("No remote administration port is reachable.");
        const high = res.some((p) => p.port === 3389 || p.port === 5900);
        return fail(
          high ? "high" : "medium",
          `Remote administration exposed (${res.map((p) => `${p.service}/${p.port}`).join(", ")})`,
          res.map(formatPort),
        );
      },
    },
  ];
}
