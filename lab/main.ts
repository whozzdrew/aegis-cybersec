import { DEFAULTS, ROOT, startLab } from "./lab";

const lab = await startLab();
const c = `http://127.0.0.1:${DEFAULTS.controlPort}`;
console.log(`lab ready: ${ROOT}
  DNS 127.0.0.1:${DEFAULTS.dnsPort}  HTTP ${DEFAULTS.httpPort}  HTTPS ${DEFAULTS.httpsPort}  control ${c}  CA ${lab.caFile}
  After adding ${ROOT} in Aegis, publish the ownership record it shows you:
    curl ${c}/ownership -d '{"value":"aegis-verify=..."}'
  Webhook sink: ${c}/hook (read it at ${c}/hooks)`);
for (const s of ["SIGINT", "SIGTERM"] as const) process.once(s, () => void lab.stop().then(() => process.exit(0)));
