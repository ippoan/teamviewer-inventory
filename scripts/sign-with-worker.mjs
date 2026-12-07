// Signs a file exactly the way the Worker does (imports src/sign.ts). Test use only.
//   node scripts/sign-with-worker.mjs <pkcs8-private.pem> <version> <script-file>  > sig.bin
import { readFileSync } from "node:fs";
import { importSigningKey, signAgent } from "../src/sign.ts";

const [pemPath, version, scriptPath] = process.argv.slice(2);
const key = await importSigningKey(readFileSync(pemPath, "utf8"));
const sig = await signAgent(key, Number(version), new Uint8Array(readFileSync(scriptPath)));
process.stdout.write(Buffer.from(sig));
