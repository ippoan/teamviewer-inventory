export interface RateLimit {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
  DB: D1Database;
  REPORT_LIMIT: RateLimit;
  ADMIN_LIMIT: RateLimit;
  /** Cloudflare Access のチーム domain。空なら Access の内側の口は常に 403。 */
  ACCESS_TEAM_DOMAIN?: string;
  /** Cloudflare Access アプリの AUD tag。空なら Access の内側の口は常に 403。 */
  ACCESS_AUD?: string;
  /** 本体スクリプトの署名鍵 (RSA 3072, PKCS#8 PEM)。secret。 */
  AGENT_SIGNING_KEY?: string;
  /** 管理画面の TOTP の秘密 (base32)。secret。無ければ公開は常に 403。 */
  ADMIN_TOTP_SECRET?: string;
}
