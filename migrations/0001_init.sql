-- PC ごとの最新の報告。name は大文字に正規化した NetBIOS 名。
CREATE TABLE pcs (
  name          TEXT PRIMARY KEY,
  tv_version    TEXT,
  domain_joined INTEGER NOT NULL,
  agent_version INTEGER NOT NULL,
  first_seen    TEXT NOT NULL,
  last_seen     TEXT NOT NULL,
  last_ip       TEXT
);

-- 公開した本体スクリプトの版。sig は Worker が公開時に付けた署名 (base64)。
CREATE TABLE agent_releases (
  version      INTEGER PRIMARY KEY,
  script       TEXT NOT NULL,
  sig          TEXT NOT NULL,
  published_at TEXT NOT NULL,
  published_by TEXT NOT NULL
);

-- 管理画面の状態。totp_last_step = 最後に受け付けた TOTP の刻み (再利用の拒否)。
CREATE TABLE admin_state (
  key   TEXT PRIMARY KEY,
  value INTEGER NOT NULL
);
INSERT INTO admin_state (key, value) VALUES ('totp_last_step', 0);
