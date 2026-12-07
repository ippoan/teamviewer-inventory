/**
 * 本体スクリプトの署名。launcher.ps1 (PowerShell 5.1 の RSACryptoServiceProvider) が検証する形:
 *   RSA (3072), PKCS#1 v1.5, SHA-256
 *   署名する内容 = "tv-inventory-agent\n" + <version の 10 進> + "\n" + <本体の UTF-8 バイト>
 * version を含めるので、古い版の (script, sig) を新しい version 番号で出し直すことはできない。
 */
const ALG = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } as const;

export function signedMessage(version: number, script: Uint8Array): Uint8Array {
  const head = new TextEncoder().encode(`tv-inventory-agent\n${version}\n`);
  const out = new Uint8Array(head.length + script.length);
  out.set(head, 0);
  out.set(script, head.length);
  return out;
}

export async function importSigningKey(pkcs8Pem: string): Promise<CryptoKey> {
  const m = pkcs8Pem.match(/-----BEGIN PRIVATE KEY-----([\s\S]+?)-----END PRIVATE KEY-----/);
  if (!m) throw new Error("AGENT_SIGNING_KEY must be a PKCS#8 PEM");
  // このファイルは scripts/interop-test.sh から node でも直接読むので、他の src を import しない
  const bin = atob(m[1].replace(/\s+/g, ""));
  const der = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) der[i] = bin.charCodeAt(i);
  return crypto.subtle.importKey("pkcs8", der, ALG, false, ["sign"]);
}

export async function signAgent(key: CryptoKey, version: number, script: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.sign(ALG, key, signedMessage(version, script)));
}
