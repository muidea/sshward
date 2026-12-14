use bastion_core::error::{BastionError, BastionResult};
use bastion_core::model::{AUDIT_SETTINGS_KEY, AuditSettings};
use bastion_core::traits::{ConfigServiceRef, SqliteService, SqliteServiceRef};
use chrono::Utc;
use modorch::prelude::*;
use modorch::{ComponentConfig, ServicePublisher};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

const INIT_SCHEMA_SQL: &str = include_str!("../../../migrations/0001_init_schema.sql");

#[derive(Clone, Default)]
pub struct SqliteStoreFactory;

impl InitiatorFactory for SqliteStoreFactory {
    fn descriptor(&self) -> ComponentDescriptor {
        let mut d = ComponentDescriptor::new(ComponentRef::initiator("sqlite-store"));
        d.requires.push(ComponentRef::initiator("config-store"));
        d
    }

    fn create(&self, _: &ComponentConfig) -> FrameworkResult<Box<dyn Initiator>> {
        Ok(Box::new(SqliteStoreInitiator {
            config_svc: None,
            inner: None,
        }))
    }
}

struct SqliteStoreInner {
    pool: SqlitePool,
}

#[async_trait]
impl SqliteService for SqliteStoreInner {
    fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    async fn get_setting(&self, key: &str) -> BastionResult<Option<String>> {
        sqlx::query_scalar::<_, String>("SELECT value_json FROM system_settings WHERE key = ?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| BastionError::Internal(format!("sqlite get_setting failed: {e}")))
    }

    async fn set_setting(&self, key: &str, value_json: &str) -> BastionResult<()> {
        sqlx::query(
            "INSERT INTO system_settings (key, value_json, updated_at)
             VALUES (?, ?, ?)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
        )
        .bind(key)
        .bind(value_json)
        .bind(Utc::now().timestamp())
        .execute(&self.pool)
        .await
        .map_err(|e| BastionError::Internal(format!("sqlite set_setting failed: {e}")))?;
        Ok(())
    }
}

struct SqliteStoreInitiator {
    config_svc: Option<ServiceHandle<ConfigServiceRef>>,
    inner: Option<Arc<SqliteStoreInner>>,
}

#[async_trait]
impl Lifecycle for SqliteStoreInitiator {
    async fn setup(&mut self, ctx: &SetupContext) -> FrameworkResult<()> {
        let cfg_handle = ctx
            .services
            .get::<ConfigServiceRef>(&ComponentRef::initiator("config-store"), "config")?;
        let storage_cfg = {
            let lease = cfg_handle.acquire()?;
            lease.0.config().storage.clone()
        };
        self.config_svc = Some(cfg_handle);

        if storage_cfg.sqlite_path != ":memory:" && !storage_cfg.sqlite_path.starts_with("file:") {
            let db_path = Path::new(&storage_cfg.sqlite_path);
            if let Some(parent) = db_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent).map_err(|e| {
                    FrameworkError::InvalidConfig(format!("failed to create sqlite dir: {e}"))
                })?;
            }
        }

        let base_opts = if storage_cfg.sqlite_path == ":memory:"
            || storage_cfg.sqlite_path.starts_with("file:")
        {
            SqliteConnectOptions::from_str(&format!("sqlite://{}", storage_cfg.sqlite_path))
                .map_err(|e| FrameworkError::InvalidConfig(format!("invalid sqlite path: {e}")))?
        } else {
            SqliteConnectOptions::new().filename(&storage_cfg.sqlite_path)
        };
        let opts = base_opts
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_millis(storage_cfg.busy_timeout_ms));

        let pool = SqlitePoolOptions::new()
            .max_connections(storage_cfg.max_connections)
            .connect_with(opts)
            .await
            .map_err(|e| FrameworkError::InvalidConfig(format!("failed to connect sqlite: {e}")))?;

        // 幂等执行初始化 Schema 与索引
        sqlx::raw_sql(INIT_SCHEMA_SQL)
            .execute(&pool)
            .await
            .map_err(|e| {
                FrameworkError::InvalidConfig(format!("sqlite schema migration failed: {e}"))
            })?;
        ensure_schema_upgrades(&pool).await.map_err(|e| {
            FrameworkError::InvalidConfig(format!("sqlite schema upgrade failed: {e}"))
        })?;

        // 启动恢复：将异常退出遗留的 active 会话标记为 aborted
        let now = Utc::now().timestamp();
        let recovered = sqlx::query(
            "UPDATE session_audits SET status = 'aborted', ended_at = ? WHERE status = 'active'",
        )
        .bind(now)
        .execute(&pool)
        .await
        .map_err(|e| FrameworkError::InvalidConfig(format!("sqlite recovery failed: {e}")))?;
        if recovered.rows_affected() > 0 {
            tracing::warn!(
                count = recovered.rows_affected(),
                "recovered stale active sessions as aborted"
            );
        }

        let inner = Arc::new(SqliteStoreInner { pool });
        if let Ok(Some(raw)) = inner.get_setting(AUDIT_SETTINGS_KEY).await {
            match AuditSettings::from_json(&raw) {
                Ok(saved) => {
                    if let Some(cfg_h) = &self.config_svc
                        && let Ok(lease) = cfg_h.acquire()
                    {
                        tracing::info!(
                            enabled = saved.enabled,
                            retention_days = saved.retention_days,
                            "restored persisted audit recording settings from sqlite"
                        );
                        lease.0.update_audit_settings(saved);
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "ignoring malformed audit_settings in sqlite");
                }
            }
        }

        self.inner = Some(inner);
        Ok(())
    }

    async fn teardown(&mut self, _: &ShutdownContext) -> FrameworkResult<()> {
        if let Some(inner) = self.inner.take() {
            let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
                .execute(&inner.pool)
                .await;
            inner.pool.close().await;
        }
        Ok(())
    }
}

#[async_trait]
impl Initiator for SqliteStoreInitiator {
    fn descriptor(&self) -> ComponentDescriptor {
        SqliteStoreFactory.descriptor()
    }

    fn export_services(&self, publisher: &mut ServicePublisher) -> FrameworkResult<()> {
        let inner = self
            .inner
            .as_ref()
            .ok_or_else(|| FrameworkError::ServiceUnavailable("sqlite".into()))?
            .clone();
        let svc: Arc<dyn SqliteService> = inner;
        publisher.publish("sqlite", Arc::new(SqliteServiceRef(svc)))
    }
}

async fn ensure_schema_upgrades(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let has_terminal_lang: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_table_info('assets') WHERE name = 'terminal_lang'",
    )
    .fetch_one(pool)
    .await?;
    if has_terminal_lang == 0 {
        sqlx::query("ALTER TABLE assets ADD COLUMN terminal_lang TEXT")
            .execute(pool)
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn migration_wal_fk_and_zombie_recovery() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("test.db");
        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", db_path.display()))
            .unwrap()
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await
            .unwrap();

        // 幂等执行两次迁移
        sqlx::raw_sql(INIT_SCHEMA_SQL).execute(&pool).await.unwrap();
        sqlx::raw_sql(INIT_SCHEMA_SQL).execute(&pool).await.unwrap();

        let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(fk, 1);
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");

        // 插入僵尸 active 会话并验证恢复
        sqlx::query("INSERT INTO vault_meta (key_version, kdf_salt, kdf_params_json, created_at) VALUES (1, X'00112233445566778899AABBCCDDEEFF', '{}', 1)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES ('u1', 'u1', 'h', 'admin', 1, 1)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO credentials (id, name, auth_type, username, key_version, dek_enc, payload_enc, created_at, updated_at) VALUES ('c1', 'c1', 'password', 'root', 1, X'01', X'01', 1, 1)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO assets (id, name, host, credential_id, created_at, updated_at) VALUES ('a1', 'a1', '127.0.0.1', 'c1', 1, 1)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO session_audits (id, user_id, asset_id, client_ip, status, recording_path, started_at) VALUES ('s1', 'u1', 'a1', '127.0.0.1', 'active', '/tmp/s1.cast', 10)").execute(&pool).await.unwrap();

        sqlx::query(
            "UPDATE session_audits SET status = 'aborted', ended_at = 20 WHERE status = 'active'",
        )
        .execute(&pool)
        .await
        .unwrap();
        let status: String =
            sqlx::query_scalar("SELECT status FROM session_audits WHERE id = 's1'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(status, "aborted");
    }

    #[tokio::test]
    async fn legacy_assets_table_upgrades_idempotently_with_terminal_lang() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("legacy.db");
        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", db_path.display()))
            .unwrap()
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(2)
            .connect_with(opts)
            .await
            .unwrap();

        sqlx::raw_sql(
            "CREATE TABLE assets (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                host TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 22,
                credential_id TEXT NOT NULL,
                proxy_chain_json TEXT NOT NULL DEFAULT '[]',
                host_fingerprint TEXT,
                tags_json TEXT NOT NULL DEFAULT '[]',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );",
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::raw_sql(INIT_SCHEMA_SQL).execute(&pool).await.unwrap();
        ensure_schema_upgrades(&pool).await.unwrap();
        ensure_schema_upgrades(&pool).await.unwrap();

        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('assets') WHERE name = 'terminal_lang'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn begin_immediate_waits_for_concurrent_writer_without_sqlite_busy() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("concurrent.db");
        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", db_path.display()))
            .unwrap()
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_millis(5000));
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await
            .unwrap();

        sqlx::raw_sql(INIT_SCHEMA_SQL).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO vault_meta (key_version, kdf_salt, kdf_params_json, created_at) VALUES (1, X'00112233445566778899AABBCCDDEEFF', '{}', 1)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO credentials (id, name, auth_type, username, key_version, dek_enc, payload_enc, created_at, updated_at) VALUES ('c1', 'c1', 'password', 'root', 1, X'01', X'01', 1, 1)")
            .execute(&pool)
            .await
            .unwrap();

        let (tx_ready_s, tx_ready_r) = tokio::sync::oneshot::channel();
        let pool_a = pool.clone();
        let writer_a = tokio::spawn(async move {
            let mut tx = pool_a.begin_with("BEGIN IMMEDIATE").await.unwrap();
            sqlx::query("INSERT INTO credentials (id, name, auth_type, username, key_version, dek_enc, payload_enc, created_at, updated_at) VALUES ('c-temp', 'c-temp', 'password', 'root', 1, X'01', X'01', 1, 1)")
                .execute(&mut *tx)
                .await
                .unwrap();
            let _ = tx_ready_s.send(());
            tokio::time::sleep(Duration::from_millis(80)).await;
            tx.rollback().await.unwrap();
        });

        tx_ready_r.await.unwrap();
        let mut tx_b = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM credentials WHERE name = 'c2'")
            .fetch_optional(&mut *tx_b)
            .await
            .unwrap();
        assert!(exists.is_none());
        sqlx::query("INSERT INTO credentials (id, name, auth_type, username, key_version, dek_enc, payload_enc, created_at, updated_at) VALUES ('c2', 'c2', 'password', 'root', 1, X'01', X'01', 1, 1)")
            .execute(&mut *tx_b)
            .await
            .unwrap();
        tx_b.commit().await.unwrap();
        writer_a.await.unwrap();

        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM credentials")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(total, 2);
    }
}
