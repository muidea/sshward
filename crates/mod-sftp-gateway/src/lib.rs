use async_trait::async_trait;
use bastion_core::model::{AuditEventRecord, AuthClaims, SftpEntry};
use bastion_core::traits::{
    ConfigServiceRef, SftpDownloadStream, SftpService, SftpServiceRef, SftpUploadStream,
    SqliteServiceRef, SshRouterServiceRef, VaultServiceRef,
};
use bastion_core::{BastionError, BastionResult};
use bytes::Bytes;
use chrono::Utc;
use dashmap::DashMap;
use futures::StreamExt;
use modorch::prelude::*;
use modorch::{ComponentConfig, IntervalSpec, ServicePublisher, TickPolicy};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

#[derive(Clone, Default)]
pub struct SftpGatewayFactory;

impl InitiatorFactory for SftpGatewayFactory {
    fn descriptor(&self) -> ComponentDescriptor {
        let mut d = ComponentDescriptor::new(ComponentRef::initiator("sftp-gateway"));
        d.requires.push(ComponentRef::initiator("config-store"));
        d.requires.push(ComponentRef::initiator("sqlite-store"));
        d.requires.push(ComponentRef::initiator("auth-vault"));
        d.requires.push(ComponentRef::initiator("ssh-router"));
        d
    }

    fn create(&self, _: &ComponentConfig) -> FrameworkResult<Box<dyn Initiator>> {
        Ok(Box::new(SftpGatewayInitiator { inner: None }))
    }
}

struct PooledSftp {
    session: Arc<SftpSession>,
    _guard: Box<dyn std::any::Any + Send + Sync>,
    last_used: std::sync::Mutex<Instant>,
}

struct SftpGatewayInner {
    config: ServiceHandle<ConfigServiceRef>,
    sqlite: ServiceHandle<SqliteServiceRef>,
    vault: ServiceHandle<VaultServiceRef>,
    router: ServiceHandle<SshRouterServiceRef>,
    sessions: DashMap<(String, String), Arc<AsyncMutex<Option<PooledSftp>>>>,
}

pub fn is_path_denied(canonical_path: &str, denied_paths: &[String]) -> bool {
    let norm = canonical_path.trim_end_matches('/');
    let norm = if norm.is_empty() { "/" } else { norm };
    for denied in denied_paths {
        let d = denied.trim_end_matches('/');
        let d = if d.is_empty() { "/" } else { d };
        if norm == d {
            return true;
        }
        if d != "/" && norm.starts_with(&format!("{d}/")) {
            return true;
        }
    }
    false
}

impl SftpGatewayInner {
    async fn check_sftp_permission(&self, user: &AuthClaims, asset_id: &str) -> BastionResult<()> {
        let sftp_enabled = {
            let lease = self.config.acquire()?;
            lease.0.config().sftp.enabled
        };
        if !sftp_enabled {
            return Err(BastionError::Forbidden("SFTP gateway is disabled".into()));
        }
        let allowed = {
            let lease = self.vault.acquire()?;
            lease
                .0
                .check_asset_access(&user.sub, user.role, asset_id, true)
                .await?
        };
        if !allowed {
            return Err(BastionError::Forbidden(
                "user does not have SFTP permission on this asset".into(),
            ));
        }
        Ok(())
    }

    async fn acquire_sftp_session(
        &self,
        user_id: &str,
        asset_id: &str,
    ) -> BastionResult<Arc<SftpSession>> {
        let key = (user_id.to_string(), asset_id.to_string());
        let slot = self
            .sessions
            .entry(key)
            .or_insert_with(|| Arc::new(AsyncMutex::new(None)))
            .clone();

        let mut locked = slot.lock().await;
        if let Some(existing) = locked.as_ref() {
            *existing.last_used.lock().unwrap() = Instant::now();
            return Ok(existing.session.clone());
        }

        let (channel, guard) = {
            let lease = self.router.acquire()?;
            lease.0.open_sftp_subsystem(asset_id).await?
        };
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| BastionError::Sftp(format!("sftp handshake failed: {e}")))?;
        let sftp_arc = Arc::new(sftp);
        *locked = Some(PooledSftp {
            session: sftp_arc.clone(),
            _guard: guard,
            last_used: std::sync::Mutex::new(Instant::now()),
        });
        Ok(sftp_arc)
    }

    async fn invalidate_session(&self, user_id: &str, asset_id: &str) {
        let key = (user_id.to_string(), asset_id.to_string());
        if let Some(slot) = self.sessions.get(&key).map(|v| v.clone()) {
            let mut locked = slot.lock().await;
            *locked = None;
        }
    }

    async fn resolve_and_check_denied(
        &self,
        sftp: &SftpSession,
        user_id: &str,
        asset_id: &str,
        raw_path: &str,
    ) -> BastionResult<String> {
        let denied = {
            let lease = self.config.acquire()?;
            lease.0.config().sftp.denied_paths.clone()
        };

        // 优先对路径或父目录执行远端 realpath 规范化，防止 .. 与符号链接绕过
        let canonical = match sftp.canonicalize(raw_path).await {
            Ok(p) => p,
            Err(_) => {
                // 新文件上传场景：文件尚不存在时对父目录做 canonicalize
                let p = std::path::Path::new(raw_path);
                let parent = p
                    .parent()
                    .and_then(|x| x.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(".");
                let file_name = p
                    .file_name()
                    .and_then(|x| x.to_str())
                    .ok_or_else(|| BastionError::BadRequest("invalid file path".into()))?;
                let base = sftp
                    .canonicalize(parent)
                    .await
                    .map_err(|e| BastionError::Sftp(format!("canonicalize parent failed: {e}")))?;
                format!("{}/{}", base.trim_end_matches('/'), file_name)
            }
        };

        if is_path_denied(&canonical, &denied) {
            return Err(BastionError::Forbidden(format!(
                "access to sensitive path '{canonical}' is denied"
            )));
        }
        let _ = (user_id, asset_id);
        Ok(canonical)
    }

    async fn write_sftp_audit(&self, evt: AuditEventRecord) {
        if let Ok(lease) = self.sqlite.acquire() {
            let _ = sqlx::query(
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
            .await;
        }
    }
}

#[async_trait]
impl SftpService for SftpGatewayInner {
    async fn list_dir(
        &self,
        user: &AuthClaims,
        asset_id: &str,
        path: &str,
        _client_ip: &str,
    ) -> BastionResult<Vec<SftpEntry>> {
        self.check_sftp_permission(user, asset_id).await?;
        for attempt in 0..2 {
            let sftp = self.acquire_sftp_session(&user.sub, asset_id).await?;
            let canonical = match self
                .resolve_and_check_denied(&sftp, &user.sub, asset_id, path)
                .await
            {
                Ok(c) => c,
                Err(e @ BastionError::Forbidden(_)) | Err(e @ BastionError::BadRequest(_)) => {
                    return Err(e);
                }
                Err(e) if attempt == 0 => {
                    tracing::debug!(error = %e, "retrying sftp list_dir after invalidating session");
                    self.invalidate_session(&user.sub, asset_id).await;
                    continue;
                }
                Err(e) => {
                    self.invalidate_session(&user.sub, asset_id).await;
                    return Err(e);
                }
            };
            match sftp.read_dir(&canonical).await {
                Ok(entries) => {
                    return Ok(entries
                        .into_iter()
                        .map(|e| {
                            let meta = e.metadata();
                            SftpEntry {
                                name: e.file_name(),
                                is_dir: e.file_type().is_dir(),
                                size: meta.size.unwrap_or(0),
                                modified: meta.mtime.map(u64::from),
                            }
                        })
                        .collect());
                }
                Err(e) if attempt == 0 => {
                    tracing::debug!(error = %e, "sftp read_dir failed, reconnecting");
                    self.invalidate_session(&user.sub, asset_id).await;
                }
                Err(e) => {
                    self.invalidate_session(&user.sub, asset_id).await;
                    return Err(BastionError::Sftp(format!("read_dir failed: {e}")));
                }
            }
        }
        Err(BastionError::Sftp("read_dir retry exhausted".into()))
    }

    async fn upload_stream(
        &self,
        user: &AuthClaims,
        asset_id: &str,
        path: &str,
        client_ip: &str,
        mut stream: SftpUploadStream,
    ) -> BastionResult<u64> {
        self.check_sftp_permission(user, asset_id).await?;
        let max_bytes = {
            let lease = self.config.acquire()?;
            lease.0.config().sftp.max_upload_size_mb * 1024 * 1024
        };
        let sftp = self.acquire_sftp_session(&user.sub, asset_id).await?;
        let canonical = self
            .resolve_and_check_denied(&sftp, &user.sub, asset_id, path)
            .await?;

        let mut file = match sftp
            .open_with_flags(
                &canonical,
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
            )
            .await
        {
            Ok(f) => f,
            Err(e) => {
                self.invalidate_session(&user.sub, asset_id).await;
                return Err(BastionError::Sftp(format!(
                    "open remote file for write failed: {e}"
                )));
            }
        };

        let mut total: u64 = 0;
        while let Some(chunk) = stream.next().await {
            let bytes =
                chunk.map_err(|e| BastionError::Sftp(format!("upload stream error: {e}")))?;
            total = total.saturating_add(bytes.len() as u64);
            if total > max_bytes {
                let _ = file.shutdown().await;
                let _ = sftp.remove_file(&canonical).await;
                return Err(BastionError::PayloadTooLarge(format!(
                    "upload exceeds max_upload_size ({max_bytes} bytes)"
                )));
            }
            file.write_all(&bytes)
                .await
                .map_err(|e| BastionError::Sftp(format!("sftp write failed: {e}")))?;
        }
        file.flush()
            .await
            .map_err(|e| BastionError::Sftp(format!("sftp flush failed: {e}")))?;
        file.shutdown()
            .await
            .map_err(|e| BastionError::Sftp(format!("sftp close failed: {e}")))?;

        self.write_sftp_audit(AuditEventRecord {
            id: Uuid::new_v4().to_string(),
            session_id: None,
            user_id: user.sub.clone(),
            asset_id: Some(asset_id.to_string()),
            event_type: "sftp_upload".into(),
            detail_json: serde_json::json!({ "path": canonical, "bytes": total }).to_string(),
            client_ip: client_ip.to_string(),
            created_at: Utc::now().timestamp(),
        })
        .await;

        Ok(total)
    }

    async fn download_stream(
        &self,
        user: &AuthClaims,
        asset_id: &str,
        path: &str,
        client_ip: &str,
    ) -> BastionResult<SftpDownloadStream> {
        self.check_sftp_permission(user, asset_id).await?;
        let sftp = self.acquire_sftp_session(&user.sub, asset_id).await?;
        let canonical = self
            .resolve_and_check_denied(&sftp, &user.sub, asset_id, path)
            .await?;

        let file = match sftp.open_with_flags(&canonical, OpenFlags::READ).await {
            Ok(f) => f,
            Err(e) => {
                self.invalidate_session(&user.sub, asset_id).await;
                return Err(BastionError::Sftp(format!(
                    "open remote file for read failed: {e}"
                )));
            }
        };

        self.write_sftp_audit(AuditEventRecord {
            id: Uuid::new_v4().to_string(),
            session_id: None,
            user_id: user.sub.clone(),
            asset_id: Some(asset_id.to_string()),
            event_type: "sftp_download".into(),
            detail_json: serde_json::json!({ "path": canonical }).to_string(),
            client_ip: client_ip.to_string(),
            created_at: Utc::now().timestamp(),
        })
        .await;

        let stream = futures::stream::unfold(file, |mut f| async move {
            let mut buf = vec![0u8; 64 * 1024];
            match f.read(&mut buf).await {
                Ok(0) => None,
                Ok(n) => {
                    buf.truncate(n);
                    Some((Ok(Bytes::from(buf)), f))
                }
                Err(e) => Some((Err(std::io::Error::other(e.to_string())), f)),
            }
        });
        Ok(Box::pin(stream))
    }

    async fn remove_path(
        &self,
        user: &AuthClaims,
        asset_id: &str,
        path: &str,
        client_ip: &str,
    ) -> BastionResult<()> {
        self.check_sftp_permission(user, asset_id).await?;
        let sftp = self.acquire_sftp_session(&user.sub, asset_id).await?;
        let canonical = self
            .resolve_and_check_denied(&sftp, &user.sub, asset_id, path)
            .await?;

        if let Err(file_err) = sftp.remove_file(&canonical).await
            && let Err(dir_err) = sftp.remove_dir(&canonical).await
        {
            self.invalidate_session(&user.sub, asset_id).await;
            return Err(BastionError::Sftp(format!(
                "remove failed: file={file_err}, dir={dir_err}"
            )));
        }

        self.write_sftp_audit(AuditEventRecord {
            id: Uuid::new_v4().to_string(),
            session_id: None,
            user_id: user.sub.clone(),
            asset_id: Some(asset_id.to_string()),
            event_type: "sftp_rm".into(),
            detail_json: serde_json::json!({ "path": canonical }).to_string(),
            client_ip: client_ip.to_string(),
            created_at: Utc::now().timestamp(),
        })
        .await;

        Ok(())
    }
}

struct SftpGatewayInitiator {
    inner: Option<Arc<SftpGatewayInner>>,
}

#[async_trait]
impl Lifecycle for SftpGatewayInitiator {
    async fn setup(&mut self, ctx: &SetupContext) -> FrameworkResult<()> {
        let config = ctx
            .services
            .get::<ConfigServiceRef>(&ComponentRef::initiator("config-store"), "config")?;
        let sqlite = ctx
            .services
            .get::<SqliteServiceRef>(&ComponentRef::initiator("sqlite-store"), "sqlite")?;
        let vault = ctx
            .services
            .get::<VaultServiceRef>(&ComponentRef::initiator("auth-vault"), "vault")?;
        let router = ctx
            .services
            .get::<SshRouterServiceRef>(&ComponentRef::initiator("ssh-router"), "router")?;

        self.inner = Some(Arc::new(SftpGatewayInner {
            config,
            sqlite,
            vault,
            router,
            sessions: DashMap::new(),
        }));
        Ok(())
    }

    async fn start(&mut self, ctx: &RuntimeContext) -> FrameworkResult<()> {
        let Some(inner) = self.inner.clone() else {
            return Ok(());
        };
        let idle_sec = {
            let lease = inner.config.acquire()?;
            lease.0.config().sftp.idle_timeout_sec
        };
        let idle_dur = Duration::from_secs(idle_sec.max(10));
        ctx.tasks.interval(
            IntervalSpec {
                period: Duration::from_secs(60),
                policy: TickPolicy::SkipIfRunning,
            },
            Arc::new(move |_| {
                let inner = inner.clone();
                Box::pin(async move {
                    let keys: Vec<(String, String)> =
                        inner.sessions.iter().map(|e| e.key().clone()).collect();
                    for k in keys {
                        if let Some(slot) = inner.sessions.get(&k).map(|v| v.clone())
                            && let Ok(mut guard) = slot.try_lock()
                        {
                            let expired = guard
                                .as_ref()
                                .is_some_and(|p| p.last_used.lock().unwrap().elapsed() > idle_dur);
                            if expired {
                                *guard = None;
                            }
                        }
                    }
                    Ok(())
                })
            }),
        )?;
        Ok(())
    }

    async fn teardown(&mut self, _: &ShutdownContext) -> FrameworkResult<()> {
        if let Some(inner) = &self.inner {
            inner.sessions.clear();
        }
        Ok(())
    }
}

#[async_trait]
impl Initiator for SftpGatewayInitiator {
    fn descriptor(&self) -> ComponentDescriptor {
        SftpGatewayFactory.descriptor()
    }

    fn export_services(&self, publisher: &mut ServicePublisher) -> FrameworkResult<()> {
        let inner = self
            .inner
            .as_ref()
            .ok_or_else(|| FrameworkError::ServiceUnavailable("sftp".into()))?
            .clone();
        let svc: Arc<dyn SftpService> = inner;
        publisher.publish("sftp", Arc::new(SftpServiceRef(svc)))
    }
}

#[cfg(test)]
mod tests {
    use super::is_path_denied;

    #[test]
    fn denied_path_boundary_checks() {
        let denied = vec!["/etc/shadow".into(), "/boot".into()];
        assert!(is_path_denied("/etc/shadow", &denied));
        assert!(is_path_denied("/boot", &denied));
        assert!(is_path_denied("/boot/vmlinuz", &denied));
        assert!(!is_path_denied("/bootstrap/init.sh", &denied));
        assert!(!is_path_denied("/etc/shadow.bak", &denied));
    }
}
