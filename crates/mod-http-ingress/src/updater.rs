use bastion_core::config::UpdateConfig;
use bastion_core::model::{AuditEventRecord, UpdateCheckResponse, UpdatePhase, UpdateStatus};
use bastion_core::traits::{ConfigServiceRef, SessionRegistryServiceRef};
use bastion_core::{BastionError, BastionResult};
use chrono::Utc;
use flate2::Crc;
use flate2::read::{DeflateDecoder, GzDecoder};
use modorch::TaskScheduler;
use modorch::prelude::*;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue, USER_AGENT};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use uuid::Uuid;

const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;
const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SHA256SUMS_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    TarGz,
    Zip,
}

#[derive(Debug, Clone, Copy)]
pub struct PlatformSpec {
    pub label: &'static str,
    pub archive_kind: ArchiveKind,
    pub archive_ext: &'static str,
    pub bin_name: &'static str,
}

pub fn current_platform() -> Option<PlatformSpec> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some(PlatformSpec {
            label: "linux-x86_64",
            archive_kind: ArchiveKind::TarGz,
            archive_ext: "tar.gz",
            bin_name: "sshward",
        }),
        ("linux", "aarch64") => Some(PlatformSpec {
            label: "linux-aarch64",
            archive_kind: ArchiveKind::TarGz,
            archive_ext: "tar.gz",
            bin_name: "sshward",
        }),
        ("windows", "x86_64") => Some(PlatformSpec {
            label: "windows-x86_64",
            archive_kind: ArchiveKind::Zip,
            archive_ext: "zip",
            bin_name: "sshward.exe",
        }),
        ("macos", "aarch64") => Some(PlatformSpec {
            label: "macos-aarch64",
            archive_kind: ArchiveKind::TarGz,
            archive_ext: "tar.gz",
            bin_name: "sshward",
        }),
        ("macos", "x86_64") => Some(PlatformSpec {
            label: "macos-x86_64",
            archive_kind: ArchiveKind::TarGz,
            archive_ext: "tar.gz",
            bin_name: "sshward",
        }),
        _ => None,
    }
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
    size: u64,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    name: Option<String>,
    body: Option<String>,
    published_at: Option<String>,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

struct ResolvedRelease {
    check: UpdateCheckResponse,
    platform: PlatformSpec,
    target_exe: PathBuf,
    asset_url: String,
    checksums_url: String,
    api_base_url: String,
}

pub struct Updater {
    config: ServiceHandle<ConfigServiceRef>,
    sessions: ServiceHandle<SessionRegistryServiceRef>,
    restart_trigger: Option<Arc<Notify>>,
    target_exe_override: Option<PathBuf>,
    status: Arc<Mutex<UpdateStatus>>,
}

impl Updater {
    pub fn new(
        config: ServiceHandle<ConfigServiceRef>,
        sessions: ServiceHandle<SessionRegistryServiceRef>,
        restart_trigger: Option<Arc<Notify>>,
        target_exe_override: Option<PathBuf>,
    ) -> Self {
        Self {
            config,
            sessions,
            restart_trigger,
            target_exe_override,
            status: Arc::new(Mutex::new(UpdateStatus {
                phase: UpdatePhase::Idle,
                message: "空闲".into(),
                target_version: None,
                downloaded_bytes: 0,
                total_bytes: None,
                error: None,
                updated_at: Utc::now().timestamp(),
            })),
        }
    }

    pub fn current_status(&self) -> UpdateStatus {
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn update_cfg(&self) -> BastionResult<UpdateConfig> {
        let lease = self
            .config
            .acquire()
            .map_err(|e| BastionError::Internal(e.to_string()))?;
        let cfg = lease.0.config().update.clone();
        Ok(cfg)
    }

    fn resolve_target_exe(&self) -> Result<PathBuf, String> {
        match &self.target_exe_override {
            Some(p) => Ok(p.clone()),
            None => std::env::current_exe().map_err(|e| format!("无法获取当前可执行文件路径: {e}")),
        }
    }

    fn check_capability(&self, cfg: &UpdateConfig) -> Result<(PlatformSpec, PathBuf), String> {
        if !cfg.enabled {
            return Err("已在配置中禁用在线更新 ([update].enabled = false)".into());
        }
        let platform = current_platform().ok_or_else(|| {
            format!(
                "当前平台 ({}-{}) 暂不支持在线自更新",
                std::env::consts::OS,
                std::env::consts::ARCH
            )
        })?;
        let exe_path = self.resolve_target_exe()?;
        let parent = exe_path
            .parent()
            .ok_or_else(|| "无法定位可执行文件所在目录".to_string())?;
        let probe_path = parent.join(format!(".sshward-write-probe-{}", Uuid::new_v4()));
        match std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&probe_path)
        {
            Ok(f) => {
                drop(f);
                let _ = std::fs::remove_file(&probe_path);
                Ok((platform, exe_path))
            }
            Err(e) => Err(format!(
                "部署目录 {} 无写权限 ({e})，请使用更高权限或手动替换安装",
                parent.display()
            )),
        }
    }

    fn build_http_client(cfg: &UpdateConfig) -> BastionResult<reqwest::Client> {
        let mut headers = HeaderMap::new();
        let ua = format!("sshward/{CURRENT_VERSION}");
        headers.insert(
            USER_AGENT,
            HeaderValue::from_str(&ua).unwrap_or_else(|_| HeaderValue::from_static("sshward")),
        );
        let timeout_sec = cfg.timeout_sec.clamp(10, 600);
        let mut builder = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_secs(timeout_sec));
        if is_localhost_http(cfg.api_base_url.trim()) {
            builder = builder.no_proxy();
        }
        builder
            .build()
            .map_err(|e| BastionError::Internal(format!("failed to build http client: {e}")))
    }

    fn build_api_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/vnd.github+json"),
        );
        if let Ok(token) = std::env::var("SSHWARD_GITHUB_TOKEN") {
            let trimmed = token.trim();
            if !trimmed.is_empty()
                && let Ok(val) = HeaderValue::from_str(&format!("Bearer {trimmed}"))
            {
                headers.insert(AUTHORIZATION, val);
            }
        }
        headers
    }

    async fn fetch_latest_release(
        &self,
        client: &reqwest::Client,
        cfg: &UpdateConfig,
    ) -> BastionResult<GitHubRelease> {
        let repo = cfg.github_repo.trim().trim_matches('/');
        if repo.is_empty() || !repo.contains('/') {
            return Err(BastionError::Config(
                "update.github_repo must be in 'owner/repo' format".into(),
            ));
        }
        let base = cfg.api_base_url.trim().trim_end_matches('/');
        if base.is_empty() {
            return Err(BastionError::Config(
                "update.api_base_url must be non-empty".into(),
            ));
        }
        let api_headers = Self::build_api_headers();

        if cfg.include_prerelease {
            let url = format!("{base}/repos/{repo}/releases?per_page=10");
            let resp = client
                .get(&url)
                .headers(api_headers)
                .send()
                .await
                .map_err(|e| {
                    BastionError::Internal(format!("failed to query releases from {url}: {e}"))
                })?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(BastionError::Internal(format!(
                    "release API returned HTTP {status}: {body}"
                )));
            }
            let releases: Vec<GitHubRelease> = resp.json().await.map_err(|e| {
                BastionError::Internal(format!("invalid release list json from API: {e}"))
            })?;
            releases
                .into_iter()
                .find(|r| !r.draft)
                .ok_or_else(|| BastionError::NotFound("no published releases found".into()))
        } else {
            let url = format!("{base}/repos/{repo}/releases/latest");
            let resp = client
                .get(&url)
                .headers(api_headers)
                .send()
                .await
                .map_err(|e| {
                    BastionError::Internal(format!(
                        "failed to query latest release from {url}: {e}"
                    ))
                })?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(BastionError::Internal(format!(
                    "release API returned HTTP {status}: {body}"
                )));
            }
            let release: GitHubRelease = resp.json().await.map_err(|e| {
                BastionError::Internal(format!("invalid latest release json from API: {e}"))
            })?;
            if release.draft || release.prerelease {
                return Err(BastionError::NotFound(
                    "latest release is draft or prerelease".into(),
                ));
            }
            Ok(release)
        }
    }

    async fn resolve_release(&self) -> BastionResult<ResolvedRelease> {
        let cfg = self.update_cfg()?;
        let cap = self.check_capability(&cfg);
        let platform_opt = current_platform();
        let platform_label = platform_opt
            .map(|p| p.label.to_string())
            .unwrap_or_else(|| format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH));

        if !cfg.enabled {
            let reason = cap
                .err()
                .unwrap_or_else(|| "在线更新已在配置中禁用".to_string());
            return Ok(ResolvedRelease {
                check: UpdateCheckResponse {
                    current_version: CURRENT_VERSION.to_string(),
                    latest_version: None,
                    update_available: false,
                    release_tag: None,
                    release_name: None,
                    release_notes: None,
                    published_at: None,
                    release_url: None,
                    asset_name: None,
                    asset_size: None,
                    platform: platform_label,
                    can_self_update: false,
                    cannot_update_reason: Some(reason),
                    status: self.current_status(),
                },
                platform: platform_opt.unwrap_or(PlatformSpec {
                    label: "unsupported",
                    archive_kind: ArchiveKind::TarGz,
                    archive_ext: "tar.gz",
                    bin_name: "sshward",
                }),
                target_exe: PathBuf::new(),
                asset_url: String::new(),
                checksums_url: String::new(),
                api_base_url: cfg.api_base_url,
            });
        }

        let client = Self::build_http_client(&cfg)?;
        let release = self.fetch_latest_release(&client, &cfg).await?;

        let current_ver = Version::parse(CURRENT_VERSION)
            .map_err(|e| BastionError::Internal(format!("invalid current version: {e}")))?;
        let latest_raw = release.tag_name.trim().trim_start_matches('v');
        let latest_ver = Version::parse(latest_raw).map_err(|e| {
            BastionError::Internal(format!(
                "invalid release tag semver '{}': {e}",
                release.tag_name
            ))
        })?;
        let update_available = latest_ver > current_ver;

        let expected_asset_name = platform_opt
            .map(|p| format!("sshward-{}-{}.{}", release.tag_name, p.label, p.archive_ext));
        let matched_asset = expected_asset_name
            .as_ref()
            .and_then(|name| release.assets.iter().find(|a| &a.name == name));
        let checksums_asset = release.assets.iter().find(|a| a.name == "SHA256SUMS.txt");

        let mut can_self_update = false;
        let mut cannot_update_reason = None;
        let mut target_exe = PathBuf::new();
        let mut resolved_platform = platform_opt.unwrap_or(PlatformSpec {
            label: "unsupported",
            archive_kind: ArchiveKind::TarGz,
            archive_ext: "tar.gz",
            bin_name: "sshward",
        });

        match cap {
            Err(reason) => {
                cannot_update_reason = Some(reason);
            }
            Ok((plat, exe)) => {
                resolved_platform = plat;
                target_exe = exe;
                if update_available {
                    match (matched_asset, checksums_asset) {
                        (None, _) => {
                            cannot_update_reason = Some(format!(
                                "发行版 {} 尚未包含当前平台归档 {}",
                                release.tag_name,
                                expected_asset_name.unwrap_or_default()
                            ));
                        }
                        (_, None) => {
                            cannot_update_reason = Some(format!(
                                "发行版 {} 缺少 SHA256SUMS.txt 校验文件，出于安全原因拒绝自动更新",
                                release.tag_name
                            ));
                        }
                        (Some(asset), Some(sums)) => {
                            if let Err(err) = validate_download_url(
                                &asset.browser_download_url,
                                &cfg.api_base_url,
                            )
                            .and_then(|_| {
                                validate_download_url(&sums.browser_download_url, &cfg.api_base_url)
                            }) {
                                cannot_update_reason = Some(err);
                            } else {
                                can_self_update = true;
                            }
                        }
                    }
                }
            }
        }

        let check = UpdateCheckResponse {
            current_version: CURRENT_VERSION.to_string(),
            latest_version: Some(latest_ver.to_string()),
            update_available,
            release_tag: Some(release.tag_name),
            release_name: release.name,
            release_notes: release.body,
            published_at: release.published_at,
            release_url: Some(release.html_url),
            asset_name: matched_asset.map(|a| a.name.clone()),
            asset_size: matched_asset.map(|a| a.size),
            platform: platform_label,
            can_self_update,
            cannot_update_reason,
            status: self.current_status(),
        };

        Ok(ResolvedRelease {
            check,
            platform: resolved_platform,
            target_exe,
            asset_url: matched_asset
                .map(|a| a.browser_download_url.clone())
                .unwrap_or_default(),
            checksums_url: checksums_asset
                .map(|a| a.browser_download_url.clone())
                .unwrap_or_default(),
            api_base_url: cfg.api_base_url,
        })
    }

    pub async fn check_update(&self) -> BastionResult<UpdateCheckResponse> {
        Ok(self.resolve_release().await?.check)
    }

    pub async fn start_update(
        self: &Arc<Self>,
        admin_user_id: String,
        client_ip: String,
        tasks: &TaskScheduler,
    ) -> BastionResult<UpdateStatus> {
        {
            let mut guard = self.status.lock().unwrap_or_else(|e| e.into_inner());
            if is_active_phase(guard.phase) {
                return Err(BastionError::Conflict(
                    "an update is already in progress".into(),
                ));
            }
            *guard = UpdateStatus {
                phase: UpdatePhase::Checking,
                message: "正在检查最新版本...".into(),
                target_version: None,
                downloaded_bytes: 0,
                total_bytes: None,
                error: None,
                updated_at: Utc::now().timestamp(),
            };
        }

        let resolved = match self.resolve_release().await {
            Ok(r) => r,
            Err(err) => {
                let msg = err.to_string();
                self.set_status(
                    UpdatePhase::Failed,
                    "版本检查失败",
                    None,
                    0,
                    None,
                    Some(msg),
                );
                return Err(err);
            }
        };

        if !resolved.check.update_available {
            self.set_status(
                UpdatePhase::Idle,
                "当前已是最新版本",
                resolved.check.latest_version.clone(),
                0,
                None,
                None,
            );
            return Err(BastionError::BadRequest(
                "already running the latest version".into(),
            ));
        }

        if !resolved.check.can_self_update {
            let reason = resolved
                .check
                .cannot_update_reason
                .clone()
                .unwrap_or_else(|| "当前环境不支持在线自更新".to_string());
            self.set_status(
                UpdatePhase::Failed,
                "无法执行在线自更新",
                resolved.check.latest_version.clone(),
                0,
                resolved.check.asset_size,
                Some(reason.clone()),
            );
            return Err(BastionError::BadRequest(reason));
        }

        let target_version = resolved
            .check
            .latest_version
            .clone()
            .unwrap_or_else(|| CURRENT_VERSION.to_string());
        let asset_name = resolved.check.asset_name.clone().unwrap_or_default();
        let total_bytes = resolved.check.asset_size;
        let cfg = match self.update_cfg() {
            Ok(c) => c,
            Err(err) => {
                self.set_status(
                    UpdatePhase::Failed,
                    "读取更新配置失败",
                    Some(target_version),
                    0,
                    total_bytes,
                    Some(err.to_string()),
                );
                return Err(err);
            }
        };

        let initial = self.set_status(
            UpdatePhase::Downloading,
            format!("准备下载 {asset_name}..."),
            Some(target_version.clone()),
            0,
            total_bytes,
            None,
        );

        let updater = self.clone();
        let tasks_clone = tasks.clone();
        if let Err(err) = tasks.spawn(move |cancel| async move {
            updater
                .run_update_pipeline(
                    cfg,
                    resolved,
                    target_version,
                    asset_name,
                    admin_user_id,
                    client_ip,
                    tasks_clone,
                    cancel,
                )
                .await;
            Ok(())
        }) {
            let msg = format!("failed to spawn update task: {err}");
            self.set_status(
                UpdatePhase::Failed,
                "启动更新任务失败",
                initial.target_version.clone(),
                0,
                total_bytes,
                Some(msg.clone()),
            );
            return Err(BastionError::Internal(msg));
        }

        Ok(initial)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_update_pipeline(
        &self,
        cfg: UpdateConfig,
        resolved: ResolvedRelease,
        target_version: String,
        asset_name: String,
        admin_user_id: String,
        client_ip: String,
        tasks: TaskScheduler,
        cancel: tokio_util::sync::CancellationToken,
    ) {
        let mut staged_path: Option<PathBuf> = None;
        let res = self
            .execute_update_steps(
                &cfg,
                &resolved,
                &target_version,
                &asset_name,
                &tasks,
                &cancel,
                &mut staged_path,
            )
            .await;

        if let Some(ref p) = staged_path
            && res.is_err()
        {
            let _ = std::fs::remove_file(p);
        }

        match res {
            Ok(()) => {
                self.record_audit_event(
                    "system_update",
                    &admin_user_id,
                    &client_ip,
                    serde_json::json!({
                        "from_version": CURRENT_VERSION,
                        "to_version": target_version,
                        "asset": asset_name,
                        "platform": resolved.platform.label,
                    }),
                )
                .await;

                self.set_status(
                    UpdatePhase::Restarting,
                    format!("版本 v{target_version} 安装完成，正在重启服务..."),
                    Some(target_version),
                    resolved.check.asset_size.unwrap_or(0),
                    resolved.check.asset_size,
                    None,
                );

                tokio::select! {
                    _ = cancel.cancelled() => {}
                    _ = tokio::time::sleep(Duration::from_millis(800)) => {}
                }

                if !cancel.is_cancelled()
                    && let Some(trigger) = &self.restart_trigger
                {
                    trigger.notify_one();
                }
            }
            Err(err) => {
                let err_msg = err.to_string();
                tracing::error!(error = %err_msg, "online self-update failed");
                self.record_audit_event(
                    "system_update_failed",
                    &admin_user_id,
                    &client_ip,
                    serde_json::json!({
                        "from_version": CURRENT_VERSION,
                        "to_version": target_version,
                        "asset": asset_name,
                        "error": err_msg,
                    }),
                )
                .await;
                self.set_status(
                    UpdatePhase::Failed,
                    "在线更新失败",
                    Some(target_version),
                    self.current_status().downloaded_bytes,
                    resolved.check.asset_size,
                    Some(err_msg),
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_update_steps(
        &self,
        cfg: &UpdateConfig,
        resolved: &ResolvedRelease,
        target_version: &str,
        asset_name: &str,
        tasks: &TaskScheduler,
        cancel: &tokio_util::sync::CancellationToken,
        staged_path_out: &mut Option<PathBuf>,
    ) -> BastionResult<()> {
        validate_download_url(&resolved.checksums_url, &resolved.api_base_url)
            .map_err(BastionError::BadRequest)?;
        validate_download_url(&resolved.asset_url, &resolved.api_base_url)
            .map_err(BastionError::BadRequest)?;

        let client = Self::build_http_client(cfg)?;

        // 1. 下载 SHA256SUMS.txt
        self.set_status(
            UpdatePhase::Downloading,
            "正在下载 SHA256SUMS.txt 校验清单...",
            Some(target_version.to_string()),
            0,
            resolved.check.asset_size,
            None,
        );
        let mut sums_resp = tokio::select! {
            _ = cancel.cancelled() => return Err(BastionError::Internal("update cancelled".into())),
            r = client.get(&resolved.checksums_url).send() => r.map_err(|e| BastionError::Internal(format!("download SHA256SUMS.txt failed: {e}")))?,
        };
        if !sums_resp.status().is_success() {
            return Err(BastionError::Internal(format!(
                "download SHA256SUMS.txt returned HTTP {}",
                sums_resp.status()
            )));
        }
        if sums_resp
            .content_length()
            .is_some_and(|n| n > MAX_SHA256SUMS_BYTES as u64)
        {
            return Err(BastionError::PayloadTooLarge(
                "SHA256SUMS.txt exceeds size limit".into(),
            ));
        }
        let mut sums_bytes = Vec::new();
        loop {
            let chunk_opt = tokio::select! {
                _ = cancel.cancelled() => return Err(BastionError::Internal("update cancelled".into())),
                c = sums_resp.chunk() => c.map_err(|e| BastionError::Internal(format!("read SHA256SUMS.txt failed: {e}")))?,
            };
            let Some(chunk) = chunk_opt else {
                break;
            };
            if sums_bytes.len().saturating_add(chunk.len()) > MAX_SHA256SUMS_BYTES {
                return Err(BastionError::PayloadTooLarge(
                    "SHA256SUMS.txt exceeds size limit".into(),
                ));
            }
            sums_bytes.extend_from_slice(&chunk);
        }
        let sums_text = String::from_utf8(sums_bytes)
            .map_err(|_| BastionError::Internal("SHA256SUMS.txt is not valid UTF-8".into()))?;
        let expected_sha256 = parse_sha256sums(&sums_text, asset_name).ok_or_else(|| {
            BastionError::Internal(format!("SHA256SUMS.txt does not contain {asset_name}"))
        })?;

        // 2. 流式下载发行包归档并同步计算 SHA-256
        let mut asset_resp = tokio::select! {
            _ = cancel.cancelled() => return Err(BastionError::Internal("update cancelled".into())),
            r = client.get(&resolved.asset_url).send() => r.map_err(|e| BastionError::Internal(format!("download asset failed: {e}")))?,
        };
        if !asset_resp.status().is_success() {
            return Err(BastionError::Internal(format!(
                "download asset returned HTTP {}",
                asset_resp.status()
            )));
        }
        let total_bytes = asset_resp.content_length().or(resolved.check.asset_size);
        if total_bytes.is_some_and(|n| n > MAX_ARCHIVE_BYTES as u64) {
            return Err(BastionError::PayloadTooLarge(
                "release archive exceeds 128 MiB limit".into(),
            ));
        }

        let mut archive_bytes =
            Vec::with_capacity(total_bytes.unwrap_or(0).min(MAX_ARCHIVE_BYTES as u64) as usize);
        let mut hasher = Sha256::new();
        loop {
            let chunk_opt = tokio::select! {
                _ = cancel.cancelled() => return Err(BastionError::Internal("update cancelled".into())),
                c = asset_resp.chunk() => c.map_err(|e| BastionError::Internal(format!("read archive chunk failed: {e}")))?,
            };
            let Some(chunk) = chunk_opt else {
                break;
            };
            if archive_bytes.len().saturating_add(chunk.len()) > MAX_ARCHIVE_BYTES {
                return Err(BastionError::PayloadTooLarge(
                    "downloaded archive exceeds 128 MiB limit".into(),
                ));
            }
            hasher.update(&chunk);
            archive_bytes.extend_from_slice(&chunk);
            self.set_status(
                UpdatePhase::Downloading,
                format!("正在下载 {asset_name}..."),
                Some(target_version.to_string()),
                archive_bytes.len() as u64,
                total_bytes,
                None,
            );
        }

        // 3. 校验 SHA-256
        self.set_status(
            UpdatePhase::Verifying,
            "正在校验发行包 SHA-256 完整性...",
            Some(target_version.to_string()),
            archive_bytes.len() as u64,
            total_bytes,
            None,
        );
        let actual_sha256 = hex::encode(hasher.finalize());
        if !actual_sha256.eq_ignore_ascii_case(&expected_sha256) {
            return Err(BastionError::Crypto(format!(
                "SHA-256 checksum mismatch: expected {expected_sha256}, got {actual_sha256}"
            )));
        }

        // 4. 在阻塞线程池安全解压单文件至目标目录临时文件
        let archive_len = archive_bytes.len() as u64;
        self.set_status(
            UpdatePhase::Extracting,
            format!("正在安全解压 {}...", resolved.platform.bin_name),
            Some(target_version.to_string()),
            archive_len,
            total_bytes,
            None,
        );
        let parent_dir = resolved.target_exe.parent().ok_or_else(|| {
            BastionError::Internal("target executable has no parent directory".into())
        })?;
        let staged_path = staged_binary_path(parent_dir, resolved.platform.bin_name);
        *staged_path_out = Some(staged_path.clone());

        let kind = resolved.platform.archive_kind;
        let bin_name = resolved.platform.bin_name;
        let staged_for_extract = staged_path.clone();
        tasks
            .spawn_cpu(move |_| {
                let res = match kind {
                    ArchiveKind::TarGz => {
                        extract_binary_from_tar_gz(&archive_bytes, bin_name, &staged_for_extract)
                    }
                    ArchiveKind::Zip => {
                        extract_binary_from_zip(&archive_bytes, bin_name, &staged_for_extract)
                    }
                };
                res.map_err(FrameworkError::InvalidConfig)
            })
            .map_err(|e| BastionError::Internal(e.to_string()))?
            .wait_finished()
            .await
            .map_err(|e| BastionError::Internal(e.to_string()))?;

        // 5. 替换前执行 `--version` 冒烟验证并原子替换可执行文件
        self.set_status(
            UpdatePhase::Installing,
            "正在验证新版本可执行文件并原子替换...",
            Some(target_version.to_string()),
            archive_len,
            total_bytes,
            None,
        );
        verify_staged_binary(&staged_path, target_version).await?;
        install_staged_binary(&staged_path, &resolved.target_exe)?;
        *staged_path_out = None;
        Ok(())
    }

    async fn record_audit_event(
        &self,
        event_type: &str,
        user_id: &str,
        client_ip: &str,
        detail: serde_json::Value,
    ) {
        let Ok(lease) = self.sessions.acquire() else {
            return;
        };
        let evt = AuditEventRecord {
            id: Uuid::new_v4().to_string(),
            session_id: None,
            user_id: user_id.to_string(),
            asset_id: None,
            event_type: event_type.to_string(),
            detail_json: detail.to_string(),
            client_ip: client_ip.to_string(),
            created_at: Utc::now().timestamp(),
        };
        if let Err(err) = lease.0.record_audit_event(&evt).await {
            tracing::warn!(error = %err, event_type, "failed to record update audit event");
        }
    }

    fn set_status(
        &self,
        phase: UpdatePhase,
        message: impl Into<String>,
        target_version: Option<String>,
        downloaded_bytes: u64,
        total_bytes: Option<u64>,
        error: Option<String>,
    ) -> UpdateStatus {
        let next = UpdateStatus {
            phase,
            message: message.into(),
            target_version,
            downloaded_bytes,
            total_bytes,
            error,
            updated_at: Utc::now().timestamp(),
        };
        *self.status.lock().unwrap_or_else(|e| e.into_inner()) = next.clone();
        next
    }
}

fn is_active_phase(phase: UpdatePhase) -> bool {
    matches!(
        phase,
        UpdatePhase::Checking
            | UpdatePhase::Downloading
            | UpdatePhase::Verifying
            | UpdatePhase::Extracting
            | UpdatePhase::Installing
            | UpdatePhase::Restarting
    )
}

fn is_localhost_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host_port = rest.split('/').next().unwrap_or("");
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .map(|h| h.trim_start_matches('['))
            .unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

pub fn validate_download_url(url: &str, api_base_url: &str) -> Result<(), String> {
    if url.starts_with("https://") {
        return Ok(());
    }
    if is_localhost_http(url) && is_localhost_http(api_base_url.trim()) {
        return Ok(());
    }
    Err(format!("不安全的更新下载地址（仅允许 HTTPS）: {url}"))
}

pub fn parse_sha256sums(content: &str, asset_name: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let hash = parts.next()?.trim();
        let file_part = parts.next()?.trim();
        let file_clean = file_part.trim_start_matches('*').trim_start_matches("./");
        if file_clean == asset_name
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn is_safe_target_entry(raw_path: &str, target_bin: &str) -> bool {
    let normalized = raw_path.replace('\\', "/");
    let trimmed = normalized.trim_start_matches("./");
    let path = Path::new(trimmed);
    let mut normal_parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(s) => normal_parts.push(s.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    // 发行归档内允许顶层目录 sshward-<tag>-<platform>/<bin> 或直接 <bin>
    matches!(normal_parts.len(), 1 | 2)
        && normal_parts.last().is_some_and(|name| name == target_bin)
}

fn read_tar_str(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_tar_number(bytes: &[u8]) -> Result<u64, String> {
    if bytes.first().is_some_and(|&b| b & 0x80 != 0) {
        if bytes.len() > 8 {
            let mut val: u128 = 0;
            for &b in &bytes[1..] {
                val = (val << 8) | u128::from(b);
            }
            return u64::try_from(val).map_err(|_| "tar base-256 number overflow".to_string());
        }
        let mut val = u64::from(bytes[0] & 0x7f);
        for &b in &bytes[1..] {
            val = (val << 8) | u64::from(b);
        }
        return Ok(val);
    }
    let s = read_tar_str(bytes);
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8).map_err(|e| format!("invalid tar octal '{trimmed}': {e}"))
}

fn parse_pax_headers(data: &[u8]) -> (Option<String>, Option<u64>) {
    let text = String::from_utf8_lossy(data);
    let mut pax_path = None;
    let mut pax_size = None;
    for line in text.lines() {
        let Some((_, kv)) = line.split_once(' ') else {
            continue;
        };
        if let Some(val) = kv.strip_prefix("path=") {
            pax_path = Some(val.to_string());
        } else if let Some(val) = kv.strip_prefix("size=")
            && let Ok(sz) = val.parse::<u64>()
        {
            pax_size = Some(sz);
        }
    }
    (pax_path, pax_size)
}

pub fn extract_binary_from_tar_gz(
    archive_bytes: &[u8],
    target_bin: &str,
    dst_path: &Path,
) -> Result<(), String> {
    let mut gz = GzDecoder::new(Cursor::new(archive_bytes));
    let mut header = [0u8; 512];
    let mut next_long_name: Option<String> = None;
    let mut next_pax_path: Option<String> = None;
    let mut next_pax_size: Option<u64> = None;

    loop {
        match gz.read_exact(&mut header) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("read tar header failed: {e}")),
        }
        if header.iter().all(|&b| b == 0) {
            break;
        }

        let size = next_pax_size
            .take()
            .unwrap_or(parse_tar_number(&header[124..136])?);
        let typeflag = header[156];

        let raw_name = if let Some(p) = next_pax_path.take() {
            let _ = next_long_name.take();
            p
        } else if let Some(long) = next_long_name.take() {
            long
        } else {
            let name = read_tar_str(&header[0..100]);
            let prefix = read_tar_str(&header[345..500]);
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            }
        };

        if typeflag == b'L' || typeflag == b'x' {
            if size > 1024 * 1024 {
                return Err("tar metadata entry too large".into());
            }
            let mut meta = vec![0u8; size as usize];
            gz.read_exact(&mut meta)
                .map_err(|e| format!("read tar metadata failed: {e}"))?;
            let rem = (512 - (size % 512)) % 512;
            if rem > 0 {
                std::io::copy(&mut gz.by_ref().take(rem), &mut std::io::sink())
                    .map_err(|e| format!("skip tar padding failed: {e}"))?;
            }
            if typeflag == b'L' {
                next_long_name = Some(read_tar_str(&meta));
            } else {
                let (p, sz) = parse_pax_headers(&meta);
                next_pax_path = p;
                next_pax_size = sz;
            }
            continue;
        }

        if typeflag == b'g' {
            std::io::copy(&mut gz.by_ref().take(size), &mut std::io::sink())
                .map_err(|e| format!("skip tar global pax failed: {e}"))?;
            let rem = (512 - (size % 512)) % 512;
            if rem > 0 {
                std::io::copy(&mut gz.by_ref().take(rem), &mut std::io::sink())
                    .map_err(|e| format!("skip tar padding failed: {e}"))?;
            }
            continue;
        }

        let is_regular = typeflag == 0 || typeflag == b'0';
        if is_regular && is_safe_target_entry(&raw_name, target_bin) {
            if size == 0 || size > MAX_BINARY_BYTES {
                return Err(format!("extracted binary has invalid size {size}"));
            }
            let mut out = std::fs::File::create(dst_path)
                .map_err(|e| format!("create staged binary failed: {e}"))?;
            let mut limited = gz.by_ref().take(size);
            let copied = std::io::copy(&mut limited, &mut out)
                .map_err(|e| format!("write staged binary failed: {e}"))?;
            if copied != size {
                return Err("unexpected EOF while extracting binary from tar.gz".into());
            }
            out.flush()
                .map_err(|e| format!("flush staged binary failed: {e}"))?;
            out.sync_all()
                .map_err(|e| format!("sync staged binary failed: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dst_path, std::fs::Permissions::from_mode(0o755))
                    .map_err(|e| format!("chmod staged binary failed: {e}"))?;
            }
            return Ok(());
        }

        std::io::copy(&mut gz.by_ref().take(size), &mut std::io::sink())
            .map_err(|e| format!("skip tar entry failed: {e}"))?;
        let rem = (512 - (size % 512)) % 512;
        if rem > 0 {
            std::io::copy(&mut gz.by_ref().take(rem), &mut std::io::sink())
                .map_err(|e| format!("skip tar padding failed: {e}"))?;
        }
    }

    Err(format!(
        "target binary '{target_bin}' not found in tar.gz archive"
    ))
}

fn read_le_u16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn read_le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

pub fn extract_binary_from_zip(
    archive_bytes: &[u8],
    target_bin: &str,
    dst_path: &Path,
) -> Result<(), String> {
    if archive_bytes.len() < 22 {
        return Err("zip archive too short".into());
    }
    let min_offset = archive_bytes.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    for pos in (min_offset..=archive_bytes.len() - 22).rev() {
        if &archive_bytes[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = read_le_u16(&archive_bytes[pos + 20..pos + 22]) as usize;
            if pos + 22 + comment_len == archive_bytes.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
    }
    let eocd_pos = eocd_pos.ok_or_else(|| "zip end of central directory not found".to_string())?;
    let total_entries = read_le_u16(&archive_bytes[eocd_pos + 10..eocd_pos + 12]) as usize;
    let cd_size = read_le_u32(&archive_bytes[eocd_pos + 12..eocd_pos + 16]) as usize;
    let cd_offset = read_le_u32(&archive_bytes[eocd_pos + 16..eocd_pos + 20]) as usize;

    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| "zip central directory overflow".to_string())?;
    if cd_end > eocd_pos {
        return Err("zip central directory out of bounds".into());
    }

    let mut cursor = cd_offset;
    for _ in 0..total_entries {
        if cursor + 46 > cd_end || &archive_bytes[cursor..cursor + 4] != b"PK\x01\x02" {
            return Err("invalid zip central directory header".into());
        }
        let method = read_le_u16(&archive_bytes[cursor + 10..cursor + 12]);
        let expected_crc = read_le_u32(&archive_bytes[cursor + 16..cursor + 20]);
        let comp_size = read_le_u32(&archive_bytes[cursor + 20..cursor + 24]) as usize;
        let uncomp_size = read_le_u32(&archive_bytes[cursor + 24..cursor + 28]) as u64;
        let name_len = read_le_u16(&archive_bytes[cursor + 28..cursor + 30]) as usize;
        let extra_len = read_le_u16(&archive_bytes[cursor + 30..cursor + 32]) as usize;
        let comment_len = read_le_u16(&archive_bytes[cursor + 32..cursor + 34]) as usize;
        let local_offset = read_le_u32(&archive_bytes[cursor + 42..cursor + 46]) as usize;

        let name_start = cursor + 46;
        let next_cursor = name_start
            .checked_add(name_len)
            .and_then(|n| n.checked_add(extra_len))
            .and_then(|n| n.checked_add(comment_len))
            .ok_or_else(|| "zip central directory entry offset overflow".to_string())?;
        if next_cursor > cd_end {
            return Err("zip central directory entry truncated".into());
        }
        let entry_name =
            String::from_utf8_lossy(&archive_bytes[name_start..name_start + name_len]).into_owned();
        cursor = next_cursor;

        if entry_name.ends_with('/') || !is_safe_target_entry(&entry_name, target_bin) {
            continue;
        }
        if uncomp_size == 0 || uncomp_size > MAX_BINARY_BYTES {
            return Err(format!("zip binary entry has invalid size {uncomp_size}"));
        }
        if local_offset
            .checked_add(30)
            .is_none_or(|end| end > cd_offset)
            || &archive_bytes[local_offset..local_offset + 4] != b"PK\x03\x04"
        {
            return Err("invalid zip local file header".into());
        }
        let l_name_len = read_le_u16(&archive_bytes[local_offset + 26..local_offset + 28]) as usize;
        let l_extra_len =
            read_le_u16(&archive_bytes[local_offset + 28..local_offset + 30]) as usize;
        let data_start = local_offset
            .checked_add(30)
            .and_then(|n| n.checked_add(l_name_len))
            .and_then(|n| n.checked_add(l_extra_len))
            .ok_or_else(|| "zip local header offset overflow".to_string())?;
        let data_end = data_start
            .checked_add(comp_size)
            .ok_or_else(|| "zip entry data overflow".to_string())?;
        if data_end > cd_offset {
            return Err("zip entry data out of bounds".into());
        }

        let compressed = &archive_bytes[data_start..data_end];
        let mut out = std::fs::File::create(dst_path)
            .map_err(|e| format!("create staged binary failed: {e}"))?;
        let mut crc = Crc::new();
        let mut written: u64 = 0;

        match method {
            0 => {
                out.write_all(compressed)
                    .map_err(|e| format!("write stored zip entry failed: {e}"))?;
                crc.update(compressed);
                written = compressed.len() as u64;
            }
            8 => {
                let mut dec = DeflateDecoder::new(compressed);
                let mut buf = [0u8; 64 * 1024];
                loop {
                    let n = dec
                        .read(&mut buf)
                        .map_err(|e| format!("inflate zip entry failed: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    written = written.saturating_add(n as u64);
                    if written > MAX_BINARY_BYTES {
                        return Err("inflated zip binary exceeds size limit".into());
                    }
                    crc.update(&buf[..n]);
                    out.write_all(&buf[..n])
                        .map_err(|e| format!("write inflated zip entry failed: {e}"))?;
                }
            }
            other => {
                return Err(format!("unsupported zip compression method: {other}"));
            }
        }

        if written != uncomp_size {
            return Err(format!(
                "zip uncompressed size mismatch: expected {uncomp_size}, got {written}"
            ));
        }
        if crc.sum() != expected_crc {
            return Err(format!(
                "zip CRC-32 mismatch: expected {expected_crc:#010x}, got {:#010x}",
                crc.sum()
            ));
        }

        out.flush()
            .map_err(|e| format!("flush staged binary failed: {e}"))?;
        out.sync_all()
            .map_err(|e| format!("sync staged binary failed: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dst_path, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod staged binary failed: {e}"))?;
        }
        return Ok(());
    }

    Err(format!(
        "target binary '{target_bin}' not found in zip archive"
    ))
}

fn matches_expected_version(stdout: &str, expected_version: &str) -> bool {
    let expected_norm = expected_version.trim().trim_start_matches('v');
    stdout
        .split_whitespace()
        .any(|tok| tok.trim_start_matches('v') == expected_norm)
}

async fn verify_staged_binary(staged_path: &Path, expected_version: &str) -> BastionResult<()> {
    let mut cmd = tokio::process::Command::new(staged_path);
    cmd.arg("--version");
    let output = tokio::time::timeout(Duration::from_secs(10), cmd.output())
        .await
        .map_err(|_| BastionError::Internal("staged binary --version timed out".into()))?
        .map_err(|e| BastionError::Internal(format!("failed to execute staged binary: {e}")))?;

    if !output.status.success() {
        return Err(BastionError::Internal(format!(
            "staged binary --version exited with status {}",
            output.status
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !matches_expected_version(&stdout, expected_version) {
        return Err(BastionError::Internal(format!(
            "staged binary --version output '{}' does not contain expected version '{}'",
            stdout.trim(),
            expected_version
        )));
    }
    Ok(())
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn staged_binary_path(parent_dir: &Path, bin_name: &str) -> PathBuf {
    let p = Path::new(bin_name);
    let stem = p
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(bin_name);
    let suffix = match p.extension().and_then(|e| e.to_str()) {
        Some(ext) if !ext.is_empty() => format!(".{ext}"),
        _ => String::new(),
    };
    parent_dir.join(format!(".{stem}.staging-{}{suffix}", Uuid::new_v4()))
}

fn install_staged_binary(staged_path: &Path, target_exe: &Path) -> BastionResult<()> {
    #[cfg(unix)]
    {
        if target_exe.exists() {
            let bak = append_suffix(target_exe, ".bak");
            if let Err(err) = std::fs::copy(target_exe, &bak) {
                tracing::warn!(error = %err, backup = %bak.display(), "failed to create backup binary");
            }
        }
        std::fs::rename(staged_path, target_exe).map_err(|e| {
            BastionError::Internal(format!(
                "failed to replace executable {}: {e}",
                target_exe.display()
            ))
        })?;
        Ok(())
    }

    #[cfg(windows)]
    {
        let old_exe = append_suffix(target_exe, ".old");
        if old_exe.exists() {
            let _ = std::fs::remove_file(&old_exe);
        }
        let had_existing = target_exe.exists();
        if had_existing {
            std::fs::rename(target_exe, &old_exe).map_err(|e| {
                BastionError::Internal(format!(
                    "failed to move current executable to {}: {e}",
                    old_exe.display()
                ))
            })?;
        }
        if let Err(err) = std::fs::rename(staged_path, target_exe) {
            if had_existing {
                let _ = std::fs::rename(&old_exe, target_exe);
            }
            return Err(BastionError::Internal(format!(
                "failed to install new executable {}: {err}",
                target_exe.display()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::{DeflateEncoder, GzEncoder};
    use tempfile::TempDir;

    fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        for (name, data) in entries {
            let mut hdr = [0u8; 512];
            let name_bytes = name.as_bytes();
            hdr[..name_bytes.len()].copy_from_slice(name_bytes);
            hdr[100..108].copy_from_slice(b"0000755\0");
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            let size_oct = format!("{:011o}\0", data.len());
            hdr[124..136].copy_from_slice(size_oct.as_bytes());
            hdr[136..148].copy_from_slice(b"00000000000\0");
            hdr[148..156].copy_from_slice(b"        ");
            hdr[156] = b'0';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let csum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
            let csum_str = format!("{csum:06o}\0 ");
            hdr[148..156].copy_from_slice(csum_str.as_bytes());

            tar_buf.extend_from_slice(&hdr);
            tar_buf.extend_from_slice(data);
            let rem = (512 - (data.len() % 512)) % 512;
            tar_buf.resize(tar_buf.len() + rem, 0);
        }
        tar_buf.resize(tar_buf.len() + 1024, 0);

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&tar_buf).unwrap();
        enc.finish().unwrap()
    }

    fn build_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data, deflate) in entries {
            let mut crc = Crc::new();
            crc.update(data);
            let crc_val = crc.sum();
            let comp = if *deflate {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(data).unwrap();
                enc.finish().unwrap()
            } else {
                data.to_vec()
            };
            let method: u16 = if *deflate { 8 } else { 0 };
            let local_offset = out.len() as u32;
            let name_bytes = name.as_bytes();

            // Local file header
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc_val.to_le_bytes());
            out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&comp);

            // Central directory header
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc_val.to_le_bytes());
            cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        // End of central directory
        let count = entries.len() as u16;
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn parse_sha256sums_matches_expected_formats() {
        let content = "\
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  sshward-v0.3.0-linux-x86_64.tar.gz\n\
ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789 *./sshward-v0.3.0-windows-x86_64.zip\n";
        assert_eq!(
            parse_sha256sums(content, "sshward-v0.3.0-linux-x86_64.tar.gz").as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            parse_sha256sums(content, "sshward-v0.3.0-windows-x86_64.zip").as_deref(),
            Some("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
        );
        assert_eq!(parse_sha256sums(content, "missing.tar.gz"), None);
    }

    #[test]
    fn extract_tar_gz_extracts_nested_bin_and_rejects_traversal() {
        let dir = TempDir::new().unwrap();
        let bad_archive = build_tar_gz(&[("../sshward", b"evil")]);
        let dst = dir.path().join("sshward");
        assert!(extract_binary_from_tar_gz(&bad_archive, "sshward", &dst).is_err());
        assert!(!dst.exists());

        let good_archive = build_tar_gz(&[
            ("sshward-v0.3.1-linux-x86_64/README.md", b"docs"),
            (
                "sshward-v0.3.1-linux-x86_64/sshward",
                b"#!/bin/sh\necho ok\n",
            ),
        ]);
        extract_binary_from_tar_gz(&good_archive, "sshward", &dst).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"#!/bin/sh\necho ok\n");
    }

    #[test]
    fn extract_zip_supports_stored_and_deflated_and_rejects_traversal() {
        let dir = TempDir::new().unwrap();
        let bad_zip = build_zip(&[("../sshward.exe", b"evil", true)]);
        let dst = dir.path().join("sshward.exe");
        assert!(extract_binary_from_zip(&bad_zip, "sshward.exe", &dst).is_err());

        let stored_zip = build_zip(&[
            ("sshward-v0.3.1-windows-x86_64/README.md", b"readme", false),
            (
                "sshward-v0.3.1-windows-x86_64/sshward.exe",
                b"mz-stored",
                false,
            ),
        ]);
        extract_binary_from_zip(&stored_zip, "sshward.exe", &dst).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"mz-stored");

        let deflated_zip = build_zip(&[(
            "sshward-v0.3.1-windows-x86_64/sshward.exe",
            b"mz-deflated-payload-1234567890",
            true,
        )]);
        extract_binary_from_zip(&deflated_zip, "sshward.exe", &dst).unwrap();
        assert_eq!(
            std::fs::read(&dst).unwrap(),
            b"mz-deflated-payload-1234567890"
        );
    }

    #[test]
    fn validate_download_url_enforces_https_except_mock_localhost() {
        assert!(
            validate_download_url(
                "https://github.com/muidea/sshward/releases/download/v0.3.1/a.tar.gz",
                "https://api.github.com"
            )
            .is_ok()
        );
        assert!(
            validate_download_url("http://example.com/a.tar.gz", "https://api.github.com").is_err()
        );
        assert!(
            validate_download_url("http://127.0.0.1:9000/a.tar.gz", "https://api.github.com")
                .is_err()
        );
        assert!(
            validate_download_url("http://127.0.0.1:9000/a.tar.gz", "http://127.0.0.1:9000")
                .is_ok()
        );
    }

    #[test]
    fn matches_expected_version_requires_exact_version_token() {
        assert!(matches_expected_version("sshward 0.3.0\n", "0.3.0"));
        assert!(matches_expected_version("sshward v0.3.0\n", "0.3.0"));
        assert!(!matches_expected_version("sshward 10.3.0\n", "0.3.0"));
        assert!(!matches_expected_version("sshward 0.3.0-rc1\n", "0.3.0"));
    }

    #[test]
    fn staged_binary_path_preserves_exe_extension() {
        let win = staged_binary_path(Path::new("/opt/sshward"), "sshward.exe");
        let win_name = win.file_name().unwrap().to_string_lossy();
        assert!(win_name.starts_with(".sshward.staging-"));
        assert!(win_name.ends_with(".exe"));

        let unix = staged_binary_path(Path::new("/opt/sshward"), "sshward");
        let unix_name = unix.file_name().unwrap().to_string_lossy();
        assert!(unix_name.starts_with(".sshward.staging-"));
        assert!(!unix_name.ends_with(".exe"));
    }
}
