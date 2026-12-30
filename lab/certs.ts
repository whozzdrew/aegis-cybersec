import { execFileSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export interface CertSpec {
  names: string[];
  /** Days from now; negative means already expired. */
  expiresInDays: number;
  selfSigned?: boolean;
}
export interface Cert {
  key: string;
  cert: string;
}

const DAY = 86_400_000;
const openssl = (args: string[], cwd: string) =>
  execFileSync("openssl", args, { cwd, stdio: ["ignore", "pipe", "pipe"] });
const stamp = (days: number) =>
  `${new Date(Date.now() + days * DAY).toISOString().replace(/[-:T]/g, "").slice(0, 14)}Z`;

const EC = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"];

/** A throwaway authority. The CA survives restarts so a running prober keeps trusting it; leaves are always new. */
export class Authority {
  readonly caFile: string;

  constructor(private readonly dir: string) {
    mkdirSync(dir, { recursive: true });
    this.caFile = join(dir, "ca.pem");
    // The CA has to be older than its oldest leaf, or an expired leaf would look untrusted as well.
    if (
      existsSync(this.caFile) &&
      Date.parse(new X509Certificate(readFileSync(this.caFile)).validFrom) < Date.now() - 365 * DAY
    )
      return;
    const { key, cert } = this.sign(
      "Aegis Lab Root CA",
      ["-selfsign"],
      "basicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash",
      -730,
      3650,
    );
    writeFileSync(join(dir, "ca.key"), key, { mode: 0o600 });
    writeFileSync(this.caFile, cert);
  }

  issue(spec: CertSpec): Cert {
    const signer = spec.selfSigned ? ["-selfsign"] : ["-cert", "ca.pem", "-keyfile", "ca.key"];
    const extensions = `basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = ${spec.names.map((n) => `DNS:${n}`).join(",")}`;
    return this.sign(
      spec.names[0] as string,
      signer,
      extensions,
      Math.min(-1, spec.expiresInDays - 90),
      spec.expiresInDays,
    );
  }

  /** `openssl ca` is the only command in OpenSSL 3.0 that accepts explicit dates, which an expired certificate needs. */
  private sign(name: string, signer: string[], extensions: string, from: number, to: number): Cert {
    const work = mkdtempSync(join(this.dir, "tmp-"));
    try {
      for (const f of ["ca.pem", "ca.key"])
        if (existsSync(join(this.dir, f))) copyFileSync(join(this.dir, f), join(work, f));
      writeFileSync(join(work, "db"), "");
      writeFileSync(
        join(work, "cnf"),
        `[ca]
default_ca = lab
[lab]
new_certs_dir = .
database = db
rand_serial = yes
default_md = sha256
policy = any
x509_extensions = ext
[any]
commonName = supplied
[ext]
${extensions}
`,
      );
      openssl(["req", "-new", ...EC, "-keyout", "key", "-out", "csr", "-subj", `/CN=${name}`], work);
      openssl(
        [
          "ca",
          "-batch",
          "-notext",
          "-config",
          "cnf",
          ...signer,
          ...(signer[0] === "-selfsign" ? ["-keyfile", "key"] : []),
          "-in",
          "csr",
          "-out",
          "crt",
          "-startdate",
          stamp(from),
          "-enddate",
          stamp(to),
        ],
        work,
      );
      return { key: readFileSync(join(work, "key"), "utf8"), cert: readFileSync(join(work, "crt"), "utf8") };
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }
}
