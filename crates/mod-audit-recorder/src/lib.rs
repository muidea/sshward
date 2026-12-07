use async_trait::async_trait;
use bastion_core::model::{AuditStreamFrame, purge_expired_cast_files};
use bastion_core::topics::{SecurityAlertEvent, TOPIC_SECURITY_ALERT};
use bastion_core::traits::{ConfigServiceRef, SessionRegistryServiceRef, SqliteServiceRef};
use chrono::Utc;
use modorch::prelude::*;
use modorch::{ComponentConfig, HandlerRegistration, IntervalSpec, SubscriptionSpec, TickPolicy};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncWriteExt, BufWriter};
use uuid::Uuid;

#[derive(Clone, Default)]
pub struct AuditRecorderFactory;

impl ModuleFactory for AuditRecorderFactory {
    fn descriptor(&self) -> ComponentDescriptor {
        let mut d = ComponentDescriptor::new(ComponentRef::module("audit-recorder"));
        d.requires.push(ComponentRef::initiator("config-store"));
        d.requires.push(ComponentRef::initiator("sqlite-store"));
        d.requires.push(ComponentRef::initiator("session-registry"));
        d
    }

    fn create(&self, _: &ComponentConfig) -> FrameworkResult<Box<dyn Module>> {
        Ok(Box::new(AuditRecorderModule {
            config: None,
            sqlite: None,
            sessions: None,
        }))
    }
}

/// 流式 UTF-8 解码器：缓存帧末尾不完整的多字节 UTF-8 序列，避免跨包中文字符出现 U+FFFD
#[derive(Default)]
pub struct StreamingUtf8Decoder {
    pending: Vec<u8>,
}

impl StreamingUtf8Decoder {
    pub fn push(&mut self, chunk: &[u8]) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        let mut buf = Vec::with_capacity(self.pending.len() + chunk.len());
        buf.extend_from_slice(&self.pending);
        buf.extend_from_slice(chunk);
        self.pending.clear();

        let mut out = String::new();
        let mut rest = buf.as_slice();
        loop {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        let valid_str = std::str::from_utf8(&rest[..valid_up_to]).unwrap();
                        out.push_str(valid_str);
                    }
                    match err.error_len() {
                        None => {
                            // 帧尾遇到不完整的多字节字符，暂存等待下一帧
                            self.pending.extend_from_slice(&rest[valid_up_to..]);
                            break;
                        }
                        Some(bad_len) => {
                            out.push('\u{FFFD}');
                            rest = &rest[valid_up_to + bad_len..];
                        }
                    }
                }
            }
        }
        out
    }

    pub fn flush_remaining(&mut self) -> String {
        if self.pending.is_empty() {
            return String::new();
        }
        let s = String::from_utf8_lossy(&self.pending).into_owned();
        self.pending.clear();
        s
    }
}

struct ActiveRecording {
    writer: BufWriter<File>,
    started: Instant,
    decoder: StreamingUtf8Decoder,
    io_error: bool,
}

impl ActiveRecording {
    async fn write_line(&mut self, line: &serde_json::Value) {
        if self.io_error {
            return;
        }
        let encoded = format!("{line}\n");
        if let Err(err) = self.writer.write_all(encoded.as_bytes()).await {
            tracing::error!(error = %err, "failed to write asciicast frame");
            self.io_error = true;
        }
    }

    async fn flush_and_sync(&mut self) {
        if let Err(err) = self.writer.flush().await {
            tracing::error!(error = %err, "failed to flush asciicast writer");
            self.io_error = true;
        }
        if let Err(err) = self.writer.get_ref().sync_data().await {
            tracing::error!(error = %err, "failed to sync asciicast file");
            self.io_error = true;
        }
    }
}

struct AuditRecorderModule {
    config: Option<ServiceHandle<ConfigServiceRef>>,
    sqlite: Option<ServiceHandle<SqliteServiceRef>>,
    sessions: Option<ServiceHandle<SessionRegistryServiceRef>>,
}

struct AlertHandler {
    sqlite: ServiceHandle<SqliteServiceRef>,
}

#[async_trait]
impl SerialHandler for AlertHandler {
    async fn handle(
        &mut self,
        _: &HandlerContext,
        message: MessageEnvelope,
    ) -> FrameworkResult<HandlerReply> {
        if message.topic.as_str() == TOPIC_SECURITY_ALERT
            && let Ok(evt) = message.payload::<SecurityAlertEvent>()
            && let Ok(lease) = self.sqlite.acquire()
        {
            let _ = sqlx::query(
                "INSERT INTO audit_events (id, session_id, user_id, asset_id, event_type, detail_json, client_ip, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(&evt.session_id)
            .bind(&evt.user_id)
            .bind(&evt.asset_id)
            .bind(&evt.event_type)
            .bind(&evt.detail_json)
            .bind(&evt.client_ip)
            .bind(evt.created_at)
            .execute(lease.0.pool())
            .await;

            if evt.event_type == "command_blocked"
                && let Some(sid) = evt.session_id.as_deref()
            {
                let _ = sqlx::query(
                    "UPDATE session_audits SET blocked_count = blocked_count + 1 WHERE id = ?",
                )
                .bind(sid)
                .execute(lease.0.pool())
                .await;
            }
        }
        Ok(Arc::new(()))
    }
}

#[async_trait]
impl Lifecycle for AuditRecorderModule {
    async fn setup(&mut self, ctx: &SetupContext) -> FrameworkResult<()> {
        let config = ctx
            .services
            .get::<ConfigServiceRef>(&ComponentRef::initiator("config-store"), "config")?;
        let sqlite = ctx
            .services
            .get::<SqliteServiceRef>(&ComponentRef::initiator("sqlite-store"), "sqlite")?;
        let sessions = ctx.services.get::<SessionRegistryServiceRef>(
            &ComponentRef::initiator("session-registry"),
            "sessions",
        )?;

        let (storage_dir, audit_enabled) = {
            let lease = config.acquire()?;
            (
                lease.0.config().audit.storage_dir.clone(),
                lease.0.audit_settings().enabled,
            )
        };
        if audit_enabled {
            std::fs::create_dir_all(&storage_dir).map_err(|e| {
                FrameworkError::InvalidConfig(format!("failed to create audit storage dir: {e}"))
            })?;
        }

        self.config = Some(config);
        self.sqlite = Some(sqlite);
        self.sessions = Some(sessions);
        Ok(())
    }

    async fn start(&mut self, ctx: &RuntimeContext) -> FrameworkResult<()> {
        let Some(sessions) = self.sessions.clone() else {
            return Ok(());
        };
        let Some(sqlite) = self.sqlite.clone() else {
            return Ok(());
        };
        let Some(config) = self.config.clone() else {
            return Ok(());
        };

        let rx = {
            let lease = sessions.acquire()?;
            lease.0.take_audit_receiver()
        };

        if let Some(mut rx) = rx {
            let sqlite_for_task = sqlite.clone();
            ctx.tasks.spawn(move |cancel| async move {
                let mut writers: HashMap<String, ActiveRecording> = HashMap::new();
                let mut flush_tick = tokio::time::interval(Duration::from_secs(2));

                loop {
                    tokio::select! {
                        biased;
                        frame = rx.recv() => {
                            match frame {
                                Some(f) => {
                                    handle_frame(f, &mut writers, &sqlite_for_task).await;
                                }
                                None => break,
                            }
                        }
                        _ = flush_tick.tick() => {
                            for rec in writers.values_mut() {
                                if let Err(err) = rec.writer.flush().await {
                                    tracing::error!(error = %err, "periodic asciicast flush failed");
                                    rec.io_error = true;
                                }
                            }
                        }
                        _ = cancel.cancelled() => {
                            // 排空已入队帧后退出
                            while let Ok(f) = rx.try_recv() {
                                handle_frame(f, &mut writers, &sqlite_for_task).await;
                            }
                            break;
                        }
                    }
                }

                for (sid, mut rec) in writers {
                    let rem = rec.decoder.flush_remaining();
                    if !rem.is_empty() {
                        let line =
                            serde_json::json!([rec.started.elapsed().as_secs_f64(), "o", rem]);
                        rec.write_line(&line).await;
                    }
                    rec.flush_and_sync().await;
                    finalize_session_audit(&sqlite_for_task, &sid, "closed", 0, 0, rec.io_error)
                        .await;
                }
                Ok(())
            })?;
        }

        // 定期清理过期录像文件（每小时读取一次最新保留策略）
        ctx.tasks.interval(
            IntervalSpec {
                period: Duration::from_secs(3600),
                policy: TickPolicy::SkipIfRunning,
            },
            Arc::new(move |_| {
                let config = config.clone();
                Box::pin(async move {
                    let Ok(lease) = config.acquire() else {
                        return Ok(());
                    };
                    let settings = lease.0.audit_settings();
                    if settings.retention_days == 0 {
                        return Ok(());
                    }
                    let storage_dir = lease.0.config().audit.storage_dir.clone();
                    drop(lease);
                    let retention =
                        Duration::from_secs(settings.retention_days.saturating_mul(86400));
                    if let Ok(purged) =
                        purge_expired_cast_files(Path::new(&storage_dir), retention).await
                        && purged > 0
                    {
                        tracing::info!(
                            purged,
                            retention_days = settings.retention_days,
                            "purged expired audit recordings"
                        );
                    }
                    Ok(())
                })
            }),
        )?;

        Ok(())
    }
}

impl Module for AuditRecorderModule {
    fn descriptor(&self) -> ComponentDescriptor {
        AuditRecorderFactory.descriptor()
    }

    fn handlers(&mut self) -> FrameworkResult<Option<HandlerRegistration>> {
        let sqlite = self
            .sqlite
            .as_ref()
            .ok_or_else(|| FrameworkError::ServiceUnavailable("sqlite".into()))?
            .clone();
        Ok(Some(HandlerRegistration::Serial {
            handler: Box::new(AlertHandler { sqlite }),
            subscriptions: vec![SubscriptionSpec::new(
                101,
                self.descriptor().component(),
                TOPIC_SECURITY_ALERT,
            )],
        }))
    }
}

async fn handle_frame(
    frame: AuditStreamFrame,
    writers: &mut HashMap<String, ActiveRecording>,
    sqlite: &ServiceHandle<SqliteServiceRef>,
) {
    match frame {
        AuditStreamFrame::Start {
            session_id,
            recording_path,
            cols,
            rows,
            timestamp,
        } => {
            if let Some(parent) = Path::new(&recording_path).parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            match OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&recording_path)
                .await
            {
                Ok(file) => {
                    let mut writer = BufWriter::new(file);
                    let header = serde_json::json!({
                        "version": 2,
                        "width": cols,
                        "height": rows,
                        "timestamp": timestamp,
                    });
                    let mut io_error = false;
                    if let Err(err) = writer.write_all(format!("{header}\n").as_bytes()).await {
                        tracing::error!(error = %err, path = %recording_path, "failed to write asciicast header");
                        io_error = true;
                    }
                    if let Err(err) = writer.flush().await {
                        tracing::error!(error = %err, path = %recording_path, "failed to flush asciicast header");
                        io_error = true;
                    }
                    writers.insert(
                        session_id,
                        ActiveRecording {
                            writer,
                            started: Instant::now(),
                            decoder: StreamingUtf8Decoder::default(),
                            io_error,
                        },
                    );
                }
                Err(e) => {
                    tracing::error!(error = %e, path = %recording_path, "failed to create .cast file");
                    mark_recording_incomplete(sqlite, &session_id).await;
                }
            }
        }
        AuditStreamFrame::Output { session_id, bytes } => {
            if let Some(rec) = writers.get_mut(&session_id) {
                let text = rec.decoder.push(&bytes);
                if !text.is_empty() {
                    let line = serde_json::json!([rec.started.elapsed().as_secs_f64(), "o", text]);
                    rec.write_line(&line).await;
                }
            }
        }
        AuditStreamFrame::Resize {
            session_id,
            cols,
            rows,
        } => {
            if let Some(rec) = writers.get_mut(&session_id) {
                let line = serde_json::json!([
                    rec.started.elapsed().as_secs_f64(),
                    "r",
                    format!("{cols}x{rows}")
                ]);
                rec.write_line(&line).await;
            }
        }
        AuditStreamFrame::Finish {
            session_id,
            status,
            blocked_count,
            dropped_frames,
        } => {
            let io_error = if let Some(mut rec) = writers.remove(&session_id) {
                let rem = rec.decoder.flush_remaining();
                if !rem.is_empty() {
                    let line = serde_json::json!([rec.started.elapsed().as_secs_f64(), "o", rem]);
                    rec.write_line(&line).await;
                }
                rec.flush_and_sync().await;
                rec.io_error
            } else {
                false
            };
            finalize_session_audit(
                sqlite,
                &session_id,
                &status,
                blocked_count,
                dropped_frames,
                io_error,
            )
            .await;
        }
    }
}

async fn mark_recording_incomplete(sqlite: &ServiceHandle<SqliteServiceRef>, session_id: &str) {
    if let Ok(lease) = sqlite.acquire() {
        let _ = sqlx::query("UPDATE session_audits SET recording_incomplete = 1 WHERE id = ?")
            .bind(session_id)
            .execute(lease.0.pool())
            .await;
    }
}

async fn finalize_session_audit(
    sqlite: &ServiceHandle<SqliteServiceRef>,
    session_id: &str,
    status: &str,
    blocked_count: i64,
    dropped_frames: i64,
    io_error: bool,
) {
    let incomplete_flag = if io_error || dropped_frames > 0 {
        1i64
    } else {
        0i64
    };
    if let Ok(lease) = sqlite.acquire() {
        let _ = sqlx::query(
            "UPDATE session_audits
             SET status = ?,
                 blocked_count = MAX(blocked_count, ?),
                 dropped_frames = MAX(dropped_frames, ?),
                 recording_incomplete = CASE WHEN ? > 0 THEN 1 ELSE recording_incomplete END,
                 ended_at = COALESCE(ended_at, ?)
             WHERE id = ?",
        )
        .bind(status)
        .bind(blocked_count)
        .bind(dropped_frames)
        .bind(incomplete_flag)
        .bind(Utc::now().timestamp())
        .bind(session_id)
        .execute(lease.0.pool())
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::StreamingUtf8Decoder;
    use bastion_core::model::purge_expired_cast_files;
    use std::time::Duration;

    #[test]
    fn utf8_decoder_handles_split_multibyte_chars() {
        let text = "你好世界-SSHWard";
        let bytes = text.as_bytes();
        let mut dec = StreamingUtf8Decoder::default();
        // 在第 2 个字节处强行切分中文 3 字节字符
        let p1 = dec.push(&bytes[..2]);
        let p2 = dec.push(&bytes[2..5]);
        let p3 = dec.push(&bytes[5..]);
        let rem = dec.flush_remaining();
        let combined = format!("{p1}{p2}{p3}{rem}");
        assert_eq!(combined, text);
    }

    #[tokio::test]
    async fn purge_expired_cast_files_removes_only_expired_cast() {
        let dir = std::env::temp_dir().join(format!("sshward-purge-test-{}", uuid::Uuid::new_v4()));
        assert_eq!(
            purge_expired_cast_files(&dir, Duration::from_secs(10))
                .await
                .unwrap(),
            0
        );

        std::fs::create_dir_all(&dir).unwrap();
        let old_cast = dir.join("old.cast");
        let new_cast = dir.join("new.cast");
        let keep_txt = dir.join("notes.txt");
        std::fs::write(&old_cast, "{}\n").unwrap();
        std::fs::write(&keep_txt, "keep").unwrap();

        tokio::time::sleep(Duration::from_millis(60)).await;
        std::fs::write(&new_cast, "{}\n").unwrap();

        let purged = purge_expired_cast_files(&dir, Duration::from_millis(30))
            .await
            .unwrap();
        assert_eq!(purged, 1);
        assert!(!old_cast.exists());
        assert!(new_cast.exists());
        assert!(keep_txt.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
