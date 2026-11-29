use async_trait::async_trait;
use bastion_core::BastionResult;
use bastion_core::config::OverflowPolicy;
use bastion_core::model::{
    ActiveSessionInfo, AuditEventRecord, AuditQuery, AuditStreamFrame, SessionAuditRecord,
};
use bastion_core::traits::{
    ConfigServiceRef, SessionRegistryService, SessionRegistryServiceRef, SqliteServiceRef,
};
use dashmap::DashMap;
use modorch::prelude::*;
use modorch::{ComponentConfig, ServicePublisher};
use sqlx::Row;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Default)]
pub struct SessionRegistryFactory;

impl InitiatorFactory for SessionRegistryFactory {
    fn descriptor(&self) -> ComponentDescriptor {
        let mut d = ComponentDescriptor::new(ComponentRef::initiator("session-registry"));
        d.requires.push(ComponentRef::initiator("config-store"));
        d.requires.push(ComponentRef::initiator("sqlite-store"));
        d
    }

    fn create(&self, _: &ComponentConfig) -> FrameworkResult<Box<dyn Initiator>> {
        Ok(Box::new(SessionRegistryInitiator { inner: None }))
    }
}

struct ActiveEntry {
    info: ActiveSessionInfo,
    cancel: CancellationToken,
}

struct SessionRegistryInner {
    sqlite: ServiceHandle<SqliteServiceRef>,
    sessions: DashMap<String, ActiveEntry>,
    audit_tx: Mutex<Option<mpsc::Sender<AuditStreamFrame>>>,
    audit_rx: Mutex<Option<mpsc::Receiver<AuditStreamFrame>>>,
    overflow_policy: OverflowPolicy,
}

#[async_trait]
impl SessionRegistryService for SessionRegistryInner {
    fn register_session(&self, info: ActiveSessionInfo) -> CancellationToken {
        let cancel = CancellationToken::new();
        self.sessions.insert(
            info.id.clone(),
            ActiveEntry {
                info,
                cancel: cancel.clone(),
            },
        );
        cancel
    }

    fn unregister_session(&self, session_id: &str) {
        self.sessions.remove(session_id);
    }

    fn list_active_sessions(&self) -> Vec<ActiveSessionInfo> {
        self.sessions
            .iter()
            .map(|e| e.value().info.clone())
            .collect()
    }

    fn kick_session(&self, session_id: &str) -> bool {
        if let Some(entry) = self.sessions.get(session_id) {
            entry.cancel.cancel();
            true
        } else {
            false
        }
    }

    fn cancel_all(&self) {
        for entry in self.sessions.iter() {
            entry.value().cancel.cancel();
        }
    }

    async fn emit_audit_frame(&self, frame: AuditStreamFrame) -> bool {
        let tx = { self.audit_tx.lock().unwrap().clone() };
        let Some(tx) = tx else {
            return true;
        };
        match self.overflow_policy {
            OverflowPolicy::Drop => tx.try_send(frame).is_err(),
            OverflowPolicy::Block => tx.send(frame).await.is_err(),
        }
    }

    fn take_audit_receiver(&self) -> Option<mpsc::Receiver<AuditStreamFrame>> {
        self.audit_rx.lock().unwrap().take()
    }

    async fn create_session_audit_record(&self, rec: &SessionAuditRecord) -> BastionResult<()> {
        let lease = self.sqlite.acquire()?;
        sqlx::query(
            "INSERT INTO session_audits (id, user_id, asset_id, client_ip, status, recording_path, blocked_count, dropped_frames, recording_incomplete, started_at, ended_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&rec.id)
        .bind(&rec.user_id)
        .bind(&rec.asset_id)
        .bind(&rec.client_ip)
        .bind(&rec.status)
        .bind(&rec.recording_path)
        .bind(rec.blocked_count)
        .bind(rec.dropped_frames)
        .bind(if rec.recording_incomplete { 1 } else { 0 })
        .bind(rec.started_at)
        .bind(rec.ended_at)
        .execute(lease.0.pool())
        .await?;
        Ok(())
    }

    async fn list_session_audits(&self, q: &AuditQuery) -> BastionResult<Vec<SessionAuditRecord>> {
        let lease = self.sqlite.acquire()?;
        let limit = q.limit.unwrap_or(50).clamp(1, 200);
        let offset = q.offset.unwrap_or(0).max(0);
        let rows = sqlx::query(
            "SELECT id, user_id, asset_id, client_ip, status, recording_path, blocked_count, dropped_frames, recording_incomplete, started_at, ended_at
             FROM session_audits
             WHERE (?1 IS NULL OR user_id = ?1)
               AND (?2 IS NULL OR asset_id = ?2)
               AND (?3 IS NULL OR status = ?3)
             ORDER BY started_at DESC
             LIMIT ?4 OFFSET ?5",
        )
        .bind(&q.user_id)
        .bind(&q.asset_id)
        .bind(&q.status)
        .bind(limit)
        .bind(offset)
        .fetch_all(lease.0.pool())
        .await?;

        Ok(rows.into_iter().map(row_to_session_audit).collect())
    }

    async fn get_session_audit(
        &self,
        session_id: &str,
    ) -> BastionResult<Option<SessionAuditRecord>> {
        let lease = self.sqlite.acquire()?;
        let row = sqlx::query(
            "SELECT id, user_id, asset_id, client_ip, status, recording_path, blocked_count, dropped_frames, recording_incomplete, started_at, ended_at
             FROM session_audits WHERE id = ?",
        )
        .bind(session_id)
        .fetch_optional(lease.0.pool())
        .await?;
        Ok(row.map(row_to_session_audit))
    }

    async fn record_audit_event(&self, evt: &AuditEventRecord) -> BastionResult<()> {
        let lease = self.sqlite.acquire()?;
        sqlx::query(
            "INSERT INTO audit_events (id, session_id, user_id, asset_id, event_type, detail_json, client_ip, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&evt.id)
        .bind(&evt.session_id)
        .bind(&evt.user_id)
        .bind(&evt.asset_id)
        .bind(&evt.event_type)
        .bind(&evt.detail_json)
        .bind(&evt.client_ip)
        .bind(evt.created_at)
        .execute(lease.0.pool())
        .await?;
        Ok(())
    }

    async fn list_audit_events(
        &self,
        limit: i64,
        offset: i64,
    ) -> BastionResult<Vec<AuditEventRecord>> {
        let lease = self.sqlite.acquire()?;
        let rows = sqlx::query(
            "SELECT id, session_id, user_id, asset_id, event_type, detail_json, client_ip, created_at
             FROM audit_events
             ORDER BY created_at DESC
             LIMIT ? OFFSET ?",
        )
        .bind(limit.clamp(1, 200))
        .bind(offset.max(0))
        .fetch_all(lease.0.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| AuditEventRecord {
                id: r.get("id"),
                session_id: r.get("session_id"),
                user_id: r.get("user_id"),
                asset_id: r.get("asset_id"),
                event_type: r.get("event_type"),
                detail_json: r.get("detail_json"),
                client_ip: r.get("client_ip"),
                created_at: r.get("created_at"),
            })
            .collect())
    }
}

fn row_to_session_audit(r: sqlx::sqlite::SqliteRow) -> SessionAuditRecord {
    SessionAuditRecord {
        id: r.get("id"),
        user_id: r.get("user_id"),
        asset_id: r.get("asset_id"),
        client_ip: r.get("client_ip"),
        status: r.get("status"),
        recording_path: r.get("recording_path"),
        blocked_count: r.get("blocked_count"),
        dropped_frames: r.get("dropped_frames"),
        recording_incomplete: r.get::<i64, _>("recording_incomplete") != 0,
        started_at: r.get("started_at"),
        ended_at: r.get("ended_at"),
    }
}

struct SessionRegistryInitiator {
    inner: Option<Arc<SessionRegistryInner>>,
}

#[async_trait]
impl Lifecycle for SessionRegistryInitiator {
    async fn setup(&mut self, ctx: &SetupContext) -> FrameworkResult<()> {
        let cfg_handle = ctx
            .services
            .get::<ConfigServiceRef>(&ComponentRef::initiator("config-store"), "config")?;
        let audit_cfg = {
            let lease = cfg_handle.acquire()?;
            lease.0.config().audit.clone()
        };
        let sqlite = ctx
            .services
            .get::<SqliteServiceRef>(&ComponentRef::initiator("sqlite-store"), "sqlite")?;

        let (tx, rx) = mpsc::channel(audit_cfg.channel_capacity);
        self.inner = Some(Arc::new(SessionRegistryInner {
            sqlite,
            sessions: DashMap::new(),
            audit_tx: Mutex::new(Some(tx)),
            audit_rx: Mutex::new(Some(rx)),
            overflow_policy: audit_cfg.overflow_policy,
        }));
        Ok(())
    }

    async fn begin_shutdown(&mut self, _: &ShutdownContext) -> FrameworkResult<()> {
        if let Some(inner) = &self.inner {
            inner.cancel_all();
            // 关闭发送端，促使 audit-recorder 排空残余帧并退出
            inner.audit_tx.lock().unwrap().take();
        }
        Ok(())
    }
}

#[async_trait]
impl Initiator for SessionRegistryInitiator {
    fn descriptor(&self) -> ComponentDescriptor {
        SessionRegistryFactory.descriptor()
    }

    fn export_services(&self, publisher: &mut ServicePublisher) -> FrameworkResult<()> {
        let inner = self
            .inner
            .as_ref()
            .ok_or_else(|| FrameworkError::ServiceUnavailable("sessions".into()))?
            .clone();
        let svc: Arc<dyn SessionRegistryService> = inner;
        publisher.publish("sessions", Arc::new(SessionRegistryServiceRef(svc)))
    }
}
