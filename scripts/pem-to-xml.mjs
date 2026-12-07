// Converts an RSA public key (PEM) to the .NET RSAKeyValue XML that launcher.ps1 embeds.
//   node scripts/pem-to-xml.mjs <public.pem>
import { createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";

export function pemToRsaKeyValueXml(pem) {
  const jwk = createPublicKey(pem).export({ format: "jwk" });
  if (jwk.kty !== "RSA") throw new Error("not an RSA key");
  const b64 = (s) => Buffer.from(s, "base64url").toString("base64");
  return `<RSAKeyValue><Modulus>${b64(jwk.n)}</Modulus><Exponent>${b64(jwk.e)}</Exponent></RSAKeyValue>`;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.stdout.write(pemToRsaKeyValueXml(readFileSync(process.argv[2], "utf8")) + "\n");
}
