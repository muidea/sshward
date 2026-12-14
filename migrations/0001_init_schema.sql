-- 1. 保险箱主密钥元数据表（支持 KDF Salt 持久化与密钥轮换）
CREATE TABLE IF NOT EXISTS vault_meta (
    key_version     INTEGER PRIMARY KEY,
    kdf_algorithm   TEXT NOT NULL DEFAULT 'argon2id',
    kdf_salt        BLOB NOT NULL,
    kdf_params_json TEXT NOT NULL,
    created_at      INTEGER NOT NULL
);

-- 2. 系统用户表
CREATE TABLE IF NOT EXISTS users (
    id              TEXT PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL,
    totp_secret_enc BLOB,
    totp_enabled    INTEGER NOT NULL DEFAULT 0,
    disabled        INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

-- 3. 托管凭证表（真信封加密：DEK + 单载荷独立 Nonce，无共享 Nonce）
CREATE TABLE IF NOT EXISTS credentials (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    auth_type       TEXT NOT NULL,
    username        TEXT NOT NULL,
    key_version     INTEGER NOT NULL REFERENCES vault_meta(key_version),
    dek_enc         BLOB NOT NULL,
    payload_enc     BLOB NOT NULL,
    version         INTEGER NOT NULL DEFAULT 1,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

-- 4. 服务器资产表
CREATE TABLE IF NOT EXISTS assets (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    host                TEXT NOT NULL,
    port                INTEGER NOT NULL DEFAULT 22,
    credential_id       TEXT NOT NULL REFERENCES credentials(id) ON DELETE RESTRICT,
    proxy_chain_json    TEXT NOT NULL DEFAULT '[]',
    host_fingerprint    TEXT,
    tags_json           TEXT NOT NULL DEFAULT '[]',
    terminal_lang       TEXT,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

-- 5. 用户-资产访问授权表（RBAC 细粒度授权）
CREATE TABLE IF NOT EXISTS user_asset_grants (
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    asset_id        TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    allow_sftp      INTEGER NOT NULL DEFAULT 1,
    created_at      INTEGER NOT NULL,
    PRIMARY KEY (user_id, asset_id)
);

-- 6. 终端会话审计主表
CREATE TABLE IF NOT EXISTS session_audits (
    id                   TEXT PRIMARY KEY,
    user_id              TEXT NOT NULL REFERENCES users(id),
    asset_id             TEXT NOT NULL REFERENCES assets(id),
    client_ip            TEXT NOT NULL,
    status               TEXT NOT NULL,
    recording_path       TEXT NOT NULL,
    blocked_count        INTEGER NOT NULL DEFAULT 0,
    dropped_frames       INTEGER NOT NULL DEFAULT 0,
    recording_incomplete INTEGER NOT NULL DEFAULT 0,
    started_at           INTEGER NOT NULL,
    ended_at             INTEGER
);

-- 7. 细粒度安全与运维审计事件表
CREATE TABLE IF NOT EXISTS audit_events (
    id              TEXT PRIMARY KEY,
    session_id      TEXT REFERENCES session_audits(id) ON DELETE SET NULL,
    user_id         TEXT NOT NULL REFERENCES users(id),
    asset_id        TEXT REFERENCES assets(id) ON DELETE SET NULL,
    event_type      TEXT NOT NULL,
    detail_json     TEXT NOT NULL,
    client_ip       TEXT NOT NULL,
    created_at      INTEGER NOT NULL
);

-- 8. 运行时动态系统配置表
CREATE TABLE IF NOT EXISTS system_settings (
    key        TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

-- 高频查询索引
CREATE INDEX IF NOT EXISTS idx_assets_credential_id ON assets(credential_id);
CREATE INDEX IF NOT EXISTS idx_session_audits_user_started ON session_audits(user_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_session_audits_asset_started ON session_audits(asset_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_session_audits_status ON session_audits(status);
CREATE INDEX IF NOT EXISTS idx_audit_events_created ON audit_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_user_type ON audit_events(user_id, event_type, created_at DESC);
