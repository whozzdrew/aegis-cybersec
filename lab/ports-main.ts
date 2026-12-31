// The lab's database host: open ports and nothing else. The demo runs this
// in its own container so that the port findings belong to one name rather
// than to every name sharing the web server's address.
import { FAKE_SERVICES, startFakeServices } from "./ports";

const host = process.env.LAB_HOST || "127.0.0.30";
const stop = await startFakeServices(host, (port, why) => console.warn(`port ${port} not opened (${why})`));
console.log(`lab ports ready on ${host}: ${FAKE_SERVICES.map((s) => `${s.service}/${s.port}`).join(" ")}`);
for (const s of ["SIGINT", "SIGTERM"] as const) process.once(s, () => void stop().then(() => process.exit(0)));
