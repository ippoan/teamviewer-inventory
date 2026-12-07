export class BodyTooLarge extends Error {}

/**
 * 本文を最大 maxBytes まで読む。Content-Length が上限を超えていれば読まずに、
 * chunked 等で長さが分からなくても実際に読んだバイト数が上限を超えた時点で BodyTooLarge。
 */
export async function readBodyCapped(req: Request, maxBytes: number): Promise<Uint8Array> {
  const cl = req.headers.get("content-length");
  if (cl !== null) {
    const n = Number(cl);
    if (!Number.isFinite(n) || n > maxBytes) throw new BodyTooLarge();
  }
  if (!req.body) return new Uint8Array(0);
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new BodyTooLarge();
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

/** content-type のメディア型 (パラメータを除いた小文字) が want と一致するか。 */
export function mediaTypeIs(req: Request, want: string): boolean {
  const ct = req.headers.get("content-type");
  if (!ct) return false;
  return ct.split(";")[0].trim().toLowerCase() === want;
}
