// Creates the Worker's secrets. Run once at deploy time by an operator (not by CI):
//   scripts/setup-secrets.sh                      # first time: signing key + TOTP secret
//   scripts/setup-secrets.sh --totp-only          # re-issue only the TOTP secret
//   scripts/setup-secrets.sh --rotate-signing-key # new signing key (every PC must re-run install.ps1)
//
// The private key and TOTP secret live only in this process's memory and are piped straight into
// `wrangler secret put`. Nothing secret is written to disk. The public key goes to
// agent/signing-pub.xml / agent/signing-pub.pem (commit those). The otpauth:// URI is printed once.
import { spawnSync } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { existsSync, writeFileSync } from "node:fs";
import { pemToRsaKeyValueXml } from "./pem-to-xml.mjs";

const args = new Set(process.argv.slice(2));
const totpOnly = args.has("--totp-only");
const rotate = args.has("--rotate-signing-key");
const XML = "agent/signing-pub.xml";
const PEM = "agent/signing-pub.pem";

function putSecret(name, value) {
  const r = spawnSync("npx", ["wrangler", "secret", "put", name], {
    input: value,
    stdio: ["pipe", "inherit", "inherit"],
  });
  if (r.status !== 0) throw new Error(`wrangler secret put ${name} failed`);
}

function base32(buf) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, value = 0, out = "";
  for (const b of buf) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += A[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += A[(value << (5 - bits)) & 31];
  return out;
}

if (!totpOnly) {
  if (existsSync(XML) && !rotate) {
    console.error(`${XML} already exists. Use --totp-only, or --rotate-signing-key to replace the key`);
    console.error("(rotating means every PC must re-run install.ps1 to get the new public key).");
    process.exit(1);
  }
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 3072,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  putSecret("AGENT_SIGNING_KEY", privateKey);
  writeFileSync(PEM, publicKey);
  writeFileSync(XML, pemToRsaKeyValueXml(publicKey) + "\n");
  console.error(`signing key stored as AGENT_SIGNING_KEY; public key written to ${XML} and ${PEM} (commit them)`);
}

const totp = base32(randomBytes(20));
putSecret("ADMIN_TOTP_SECRET", totp);
console.error("ADMIN_TOTP_SECRET stored. Register this URI in an authenticator app now (it is shown only once):");
console.log(`otpauth://totp/tv-inventory:admin?secret=${totp}&issuer=tv-inventory&algorithm=SHA1&digits=6&period=30`);
