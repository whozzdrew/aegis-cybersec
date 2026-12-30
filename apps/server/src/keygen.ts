import { randomBytes } from "node:crypto";
import { generateGrantKeys } from "@aegis/core";

const k = generateGrantKeys();
console.log(`# Signs scope grants. Give this to the API and worker only.
AEGIS_GRANT_PRIVATE_KEY=${k.privateKey}
# Verifies scope grants. Safe to give to the prober.
AEGIS_GRANT_PUBLIC_KEY=${k.publicKey}
# Encrypts notification settings at rest.
AEGIS_SECRET_KEY=${randomBytes(32).toString("base64")}`);
