use async_trait::async_trait;
use bastion_core::config::is_valid_terminal_lang;
use bastion_core::model::{
    AssetSummary, AuditEventRecord, CreateAssetRequest, CreateCredentialRequest,
    InlineCredentialInput, UpdateAssetRequest, UserRole,
};
use bastion_core::traits::{
    ConfigServiceRef, SqliteServiceRef, SshRouterService, SshRouterServiceRef, VaultServiceRef,
};
use bastion_core::{BastionError, BastionResult};
use chrono::Utc;
use dashmap::DashMap;
use modorch::prelude::*;
use modorch::{ComponentConfig, IntervalSpec, ServicePublisher, TickPolicy};
use russh::client::{
    AuthResult, Config as SshClientConfig, Handle, Handler, KeyboardInteractiveAuthResponse, Msg,
};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh::{Channel, MethodKind, Pty};
use sqlx::Row;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

#[derive(Clone, Default)]
pub struct SshRouterFactory;

impl InitiatorFactory for SshRouterFactory {
    fn descriptor(&self) -> ComponentDescriptor {
        let mut d = ComponentDescriptor::new(ComponentRef::initiator("ssh-router"));
        d.requires.push(ComponentRef::initiator("config-store"));
        d.requires.push(ComponentRef::initiator("sqlite-store"));
        d.requires.push(ComponentRef::initiator("auth-vault"));
        d
    }

    fn create(&self, _: &ComponentConfig) -> FrameworkResult<Box<dyn Initiator>> {
        Ok(Box::new(SshRouterInitiator { inner: None }))
    }
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct NodeKey {
    pub asset_id: String,
    pub credential_id: String,
    pub cred_version: i64,
}

pub struct GatewaySshHandler {
    asset_id: String,
    sqlite: ServiceHandle<SqliteServiceRef>,
}

impl Handler for GatewaySshHandler {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fingerprint = server_public_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();

        let lease = self
            .sqlite
            .acquire()
            .map_err(|e| anyhow::anyhow!("sqlite lease unavailable: {e}"))?;
        let pool = lease.0.pool();

        // 原子 CAS 首次绑定 TOFU 指纹
        let res = sqlx::query(
            "UPDATE assets SET host_fingerprint = ?, updated_at = ? WHERE id = ? AND host_fingerprint IS NULL",
        )
        .bind(&fingerprint)
        .bind(Utc::now().timestamp())
        .bind(&self.asset_id)
        .execute(pool)
        .await?;

        if res.rows_affected() == 1 {
            tracing::info!(asset_id = %self.asset_id, fingerprint = %fingerprint, "TOFU host key bound");
            return Ok(true);
        }

        let stored: Option<String> =
            sqlx::query_scalar("SELECT host_fingerprint FROM assets WHERE id = ?")
                .bind(&self.asset_id)
                .fetch_one(pool)
                .await?;

        match stored {
            Some(expected) if expected == fingerprint => Ok(true),
            Some(expected) => {
                tracing::error!(
                    asset_id = %self.asset_id,
                    expected = %expected,
                    actual = %fingerprint,
                    "SSH host key mismatch detected!"
                );
                Err(BastionError::HostKeyMismatch {
                    asset_id: self.asset_id.clone(),
                    expected,
                    actual: fingerprint,
                }
                .into())
            }
            None => Ok(false),
        }
    }
}

struct PooledHopConn {
    handle: Arc<Handle<GatewaySshHandler>>,
    active_channels: Arc<AtomicUsize>,
}

#[derive(Default)]
struct HopLeaseGuard {
    handles: Vec<Arc<Handle<GatewaySshHandler>>>,
    counters: Vec<Arc<AtomicUsize>>,
    _target_handle: Option<Arc<Handle<GatewaySshHandler>>>,
}

impl Drop for HopLeaseGuard {
    fn drop(&mut self) {
        for c in &self.counters {
            c.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

struct SshRouterInner {
    config: ServiceHandle<ConfigServiceRef>,
    sqlite: ServiceHandle<SqliteServiceRef>,
    vault: ServiceHandle<VaultServiceRef>,
    hop_pool: DashMap<NodeKey, Vec<Arc<PooledHopConn>>>,
    dial_locks: DashMap<NodeKey, Arc<AsyncMutex<()>>>,
}

/// 验证跳板链路：无重复节点、无环路 DAG、且不超过 max_hops
pub fn validate_proxy_chain(
    self_asset_id: Option<&str>,
    chain: &[String],
    graph: &HashMap<String, Vec<String>>,
    max_hops: usize,
) -> BastionResult<()> {
    let _ = expand_proxy_chain(self_asset_id, chain, graph, max_hops)?;
    Ok(())
}

/// 校验并按真实拨号顺序展开多级跳板链路（如 C -> [B], B -> [A] 展开为 [A, B]）
pub fn expand_proxy_chain(
    self_asset_id: Option<&str>,
    chain: &[String],
    graph: &HashMap<String, Vec<String>>,
    max_hops: usize,
) -> BastionResult<Vec<String>> {
    if chain.len() > max_hops {
        return Err(BastionError::BadRequest(format!(
            "proxy_chain exceeds max_hops ({max_hops})"
        )));
    }
    let mut direct_seen = HashSet::new();
    for hop_id in chain {
        if self_asset_id.is_some_and(|id| id == hop_id) {
            return Err(BastionError::BadRequest(
                "asset cannot reference itself in proxy_chain".into(),
            ));
        }
        if !direct_seen.insert(hop_id.as_str()) {
            return Err(BastionError::BadRequest(format!(
                "duplicate hop '{hop_id}' in proxy_chain"
            )));
        }
        if !graph.contains_key(hop_id) {
            return Err(BastionError::BadRequest(format!(
                "unknown hop asset '{hop_id}' in proxy_chain"
            )));
        }
    }

    let mut visiting = HashSet::new();
    if let Some(id) = self_asset_id {
        visiting.insert(id.to_string());
    }
    let mut expanded = Vec::new();
    let mut expanded_set = HashSet::new();
    for hop in chain {
        expand_dag_dfs(
            hop,
            graph,
            &mut visiting,
            1,
            max_hops,
            &mut expanded,
            &mut expanded_set,
        )?;
    }
    if expanded.len() > max_hops {
        return Err(BastionError::BadRequest(format!(
            "expanded proxy_chain exceeds max_hops ({max_hops})"
        )));
    }
    Ok(expanded)
}

fn expand_dag_dfs(
    node: &str,
    graph: &HashMap<String, Vec<String>>,
    visiting: &mut HashSet<String>,
    depth: usize,
    max_hops: usize,
    expanded: &mut Vec<String>,
    expanded_set: &mut HashSet<String>,
) -> BastionResult<()> {
    if depth > max_hops {
        return Err(BastionError::BadRequest(format!(
            "transitive proxy_chain depth exceeds max_hops ({max_hops})"
        )));
    }
    if !visiting.insert(node.to_string()) {
        return Err(BastionError::BadRequest(format!(
            "cycle detected in proxy_chain at '{node}'"
        )));
    }
    if let Some(next_hops) = graph.get(node) {
        for next in next_hops {
            expand_dag_dfs(
                next,
                graph,
                visiting,
                depth + 1,
                max_hops,
                expanded,
                expanded_set,
            )?;
        }
    }
    visiting.remove(node);
    if expanded_set.insert(node.to_string()) {
        expanded.push(node.to_string());
    }
    Ok(())
}

#[derive(Clone)]
struct AssetDbRow {
    id: String,
    name: String,
    host: String,
    port: u16,
    credential_id: String,
    proxy_chain: Vec<String>,
    host_fingerprint: Option<String>,
    tags: Vec<String>,
    terminal_lang: Option<String>,
    created_at: i64,
}

fn normalize_asset_terminal_lang(raw: String) -> BastionResult<String> {
    let trimmed = raw.trim().to_string();
    if !is_valid_terminal_lang(&trimmed) {
        return Err(BastionError::BadRequest(
            "terminal_lang must contain only ASCII locale characters ([A-Za-z0-9._@-])".into(),
        ));
    }
    Ok(trimmed)
}

impl SshRouterInner {
    async fn load_asset_row(&self, asset_id: &str) -> BastionResult<AssetDbRow> {
        let lease = self.sqlite.acquire()?;
        let row = sqlx::query(
            "SELECT id, name, host, port, credential_id, proxy_chain_json, host_fingerprint, tags_json, terminal_lang, created_at
             FROM assets WHERE id = ?",
        )
        .bind(asset_id)
        .fetch_optional(lease.0.pool())
        .await?
        .ok_or_else(|| BastionError::NotFound(format!("asset '{asset_id}' not found")))?;

        Ok(parse_asset_row(row))
    }

    async fn load_asset_graph(&self) -> BastionResult<HashMap<String, Vec<String>>> {
        let lease = self.sqlite.acquire()?;
        let rows = sqlx::query("SELECT id, proxy_chain_json FROM assets")
            .fetch_all(lease.0.pool())
            .await?;
        let mut graph = HashMap::with_capacity(rows.len());
        for r in rows {
            let id: String = r.get("id");
            let json_str: String = r.get("proxy_chain_json");
            let chain: Vec<String> = serde_json::from_str(&json_str).unwrap_or_default();
            graph.insert(id, chain);
        }
        Ok(graph)
    }

    async fn authenticate_handle(
        &self,
        handle: &mut Handle<GatewaySshHandler>,
        credential_id: &str,
    ) -> BastionResult<()> {
        let cred = {
            let lease = self.vault.acquire()?;
            lease.0.decrypt_credential(credential_id).await?
        };
        let auth_res = match cred.auth_type.as_str() {
            "password" => {
                let first = handle
                    .authenticate_password(&cred.username, &cred.payload.secret)
                    .await
                    .map_err(|e| BastionError::Ssh(format!("password auth error: {e}")))?;
                match &first {
                    AuthResult::Failure {
                        remaining_methods, ..
                    } if remaining_methods.contains(&MethodKind::KeyboardInteractive) => {
                        let mut ki = handle
                            .authenticate_keyboard_interactive_start(&cred.username, None)
                            .await
                            .map_err(|e| {
                                BastionError::Ssh(format!("keyboard-interactive start failed: {e}"))
                            })?;
                        let mut final_ki = None;
                        for _ in 0..4 {
                            match ki {
                                KeyboardInteractiveAuthResponse::Success => {
                                    final_ki = Some(AuthResult::Success);
                                    break;
                                }
                                KeyboardInteractiveAuthResponse::Failure {
                                    remaining_methods,
                                    partial_success,
                                } => {
                                    final_ki = Some(AuthResult::Failure {
                                        remaining_methods,
                                        partial_success,
                                    });
                                    break;
                                }
                                KeyboardInteractiveAuthResponse::InfoRequest {
                                    prompts, ..
                                } => {
                                    let responses =
                                        vec![cred.payload.secret.clone(); prompts.len()];
                                    ki = handle
                                        .authenticate_keyboard_interactive_respond(responses)
                                        .await
                                        .map_err(|e| {
                                            BastionError::Ssh(format!(
                                                "keyboard-interactive respond failed: {e}"
                                            ))
                                        })?;
                                }
                            }
                        }
                        final_ki.unwrap_or(first)
                    }
                    _ => first,
                }
            }
            "private_key" => {
                let key =
                    decode_secret_key(&cred.payload.secret, cred.payload.passphrase.as_deref())
                        .map_err(|e| {
                            BastionError::Ssh(format!("decode private key failed: {e}"))
                        })?;
                let key_arc = Arc::new(key);
                let hash_alg = handle
                    .best_supported_rsa_hash()
                    .await
                    .ok()
                    .flatten()
                    .flatten();
                let key_with_alg = PrivateKeyWithHashAlg::new(key_arc, hash_alg);
                handle
                    .authenticate_publickey(&cred.username, key_with_alg)
                    .await
                    .map_err(|e| BastionError::Ssh(format!("publickey auth error: {e}")))?
            }
            other => {
                return Err(BastionError::Config(format!(
                    "unsupported auth_type: {other}"
                )));
            }
        };

        if let AuthResult::Failure {
            remaining_methods, ..
        } = auth_res
        {
            let allowed: Vec<&'static str> = remaining_methods.iter().map(Into::into).collect();
            return Err(BastionError::Unauthorized(format!(
                "SSH authentication rejected by remote host (user={}, auth_type={}, server_allows=[{}])",
                cred.username,
                cred.auth_type,
                allowed.join(", ")
            )));
        }
        Ok(())
    }

    fn ssh_client_config(&self) -> BastionResult<Arc<SshClientConfig>> {
        let lease = self.config.acquire()?;
        let router_cfg = &lease.0.config().router;
        let cfg = SshClientConfig {
            inactivity_timeout: Some(Duration::from_secs(router_cfg.bastion_pool_max_idle_sec)),
            keepalive_interval: Some(Duration::from_secs(router_cfg.keepalive_interval_sec)),
            keepalive_max: 3,
            nodelay: true,
            ..Default::default()
        };
        Ok(Arc::new(cfg))
    }

    /// 获取或创建某个跳板节点的连接（不跨 .await 持有 DashMap 锁）
    async fn acquire_hop_connection(
        &self,
        hop_asset: &AssetDbRow,
        prev_handle: Option<&Handle<GatewaySshHandler>>,
    ) -> BastionResult<Arc<PooledHopConn>> {
        let router_cfg = {
            let lease = self.config.acquire()?;
            lease.0.config().router.clone()
        };
        let cred = {
            let lease = self.vault.acquire()?;
            lease.0.decrypt_credential(&hop_asset.credential_id).await?
        };
        let node_key = NodeKey {
            asset_id: hop_asset.id.clone(),
            credential_id: cred.id.clone(),
            cred_version: cred.version,
        };

        // 1. 快速从池中查找可用连接（同步锁内完成，不跨 await）
        if let Some(existing) = self.pick_healthy_conn(&node_key, router_cfg.max_channels_per_conn)
        {
            return Ok(existing);
        }

        // 2. Singleflight：获取单 NodeKey 异步互斥锁，防止冷启动重复握手
        let dial_lock = self
            .dial_locks
            .entry(node_key.clone())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone();
        let _guard = dial_lock.lock().await;

        // 再次检查是否已被前序并发任务创建
        if let Some(existing) = self.pick_healthy_conn(&node_key, router_cfg.max_channels_per_conn)
        {
            return Ok(existing);
        }

        let ssh_cfg = self.ssh_client_config()?;
        let handler = GatewaySshHandler {
            asset_id: hop_asset.id.clone(),
            sqlite: self.sqlite.clone(),
        };
        let timeout = Duration::from_secs(router_cfg.connect_timeout_sec);
        let mut handle = match prev_handle {
            None => tokio::time::timeout(
                timeout,
                russh::client::connect(ssh_cfg, (hop_asset.host.as_str(), hop_asset.port), handler),
            )
            .await
            .map_err(|_| BastionError::Ssh("ssh connect timeout".into()))?
            .map_err(|e| BastionError::Ssh(format!("ssh connect failed: {e}")))?,
            Some(prev) => {
                let fwd = prev
                    .channel_open_direct_tcpip(
                        &hop_asset.host,
                        u32::from(hop_asset.port),
                        "127.0.0.1",
                        0,
                    )
                    .await
                    .map_err(|e| BastionError::Ssh(format!("direct-tcpip open failed: {e}")))?;
                tokio::time::timeout(
                    timeout,
                    russh::client::connect_stream(ssh_cfg, fwd.into_stream(), handler),
                )
                .await
                .map_err(|_| BastionError::Ssh("chained ssh connect timeout".into()))?
                .map_err(|e| BastionError::Ssh(format!("chained ssh connect failed: {e}")))?
            }
        };

        self.authenticate_handle(&mut handle, &hop_asset.credential_id)
            .await?;

        let pooled = Arc::new(PooledHopConn {
            handle: Arc::new(handle),
            active_channels: Arc::new(AtomicUsize::new(1)),
        });

        let mut list = self.hop_pool.entry(node_key).or_default();
        list.retain(|c| !c.handle.is_closed());
        if list.len() < router_cfg.max_conns_per_node {
            list.push(pooled.clone());
        }
        Ok(pooled)
    }

    fn pick_healthy_conn(&self, key: &NodeKey, max_channels: usize) -> Option<Arc<PooledHopConn>> {
        let mut entry = self.hop_pool.get_mut(key)?;
        entry.retain(|c| !c.handle.is_closed());
        for conn in entry.iter() {
            let current = conn.active_channels.load(Ordering::SeqCst);
            if current < max_channels {
                conn.active_channels.fetch_add(1, Ordering::SeqCst);
                return Some(conn.clone());
            }
        }
        None
    }

    /// 拨号到达最终目标主机（沿途跳板机从多连接池复用，目标资产建立独立连接）
    async fn dial_target(
        &self,
        asset_id: &str,
    ) -> BastionResult<(Arc<Handle<GatewaySshHandler>>, HopLeaseGuard)> {
        let router_cfg = {
            let lease = self.config.acquire()?;
            lease.0.config().router.clone()
        };
        let target = self.load_asset_row(asset_id).await?;
        let graph = self.load_asset_graph().await?;
        let expanded_hops = expand_proxy_chain(
            Some(&target.id),
            &target.proxy_chain,
            &graph,
            router_cfg.max_hops,
        )?;

        // 进入循环前立即建立 RAII 守卫，确保任意中间跳失败时都释放已占用的 active_channels
        let mut guard = HopLeaseGuard::default();

        for hop_id in &expanded_hops {
            let hop_row = self.load_asset_row(hop_id).await?;
            let prev_ref = guard.handles.last().map(|h| h.as_ref());
            let conn = self.acquire_hop_connection(&hop_row, prev_ref).await?;
            guard.handles.push(conn.handle.clone());
            guard.counters.push(conn.active_channels.clone());
        }

        let ssh_cfg = self.ssh_client_config()?;
        let handler = GatewaySshHandler {
            asset_id: target.id.clone(),
            sqlite: self.sqlite.clone(),
        };
        let timeout = Duration::from_secs(router_cfg.connect_timeout_sec);
        let mut target_handle = match guard.handles.last() {
            None => tokio::time::timeout(
                timeout,
                russh::client::connect(ssh_cfg, (target.host.as_str(), target.port), handler),
            )
            .await
            .map_err(|_| BastionError::Ssh("target ssh connect timeout".into()))?
            .map_err(|e| BastionError::Ssh(format!("target ssh connect failed: {e}")))?,
            Some(last_hop) => {
                let fwd = last_hop
                    .channel_open_direct_tcpip(&target.host, u32::from(target.port), "127.0.0.1", 0)
                    .await
                    .map_err(|e| BastionError::Ssh(format!("target direct-tcpip failed: {e}")))?;
                tokio::time::timeout(
                    timeout,
                    russh::client::connect_stream(ssh_cfg, fwd.into_stream(), handler),
                )
                .await
                .map_err(|_| BastionError::Ssh("target chained ssh connect timeout".into()))?
                .map_err(|e| BastionError::Ssh(format!("target chained ssh connect failed: {e}")))?
            }
        };

        self.authenticate_handle(&mut target_handle, &target.credential_id)
            .await?;

        let target_arc = Arc::new(target_handle);
        guard._target_handle = Some(target_arc.clone());
        Ok((target_arc, guard))
    }

    async fn insert_inline_credential_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        asset_name: &str,
        inline: InlineCredentialInput,
    ) -> BastionResult<String> {
        let trimmed_user = inline.username.trim();
        if trimmed_user.is_empty() {
            return Err(BastionError::BadRequest(
                "credential username must be non-empty".into(),
            ));
        }

        let resolved_name = match inline
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(custom) => custom.to_string(),
            None => {
                let base = format!("{asset_name}-{trimmed_user}");
                let exists: Option<i64> =
                    sqlx::query_scalar("SELECT 1 FROM credentials WHERE name = ?")
                        .bind(&base)
                        .fetch_optional(&mut **tx)
                        .await?;
                if exists.is_none() {
                    base
                } else {
                    let suffix = Uuid::new_v4().simple().to_string();
                    format!("{base}-{}", &suffix[..6])
                }
            }
        };

        let sealed = {
            let vault_lease = self.vault.acquire()?;
            vault_lease.0.seal_credential(CreateCredentialRequest {
                name: resolved_name,
                auth_type: inline.auth_type,
                username: inline.username,
                secret: inline.secret,
                passphrase: inline.passphrase,
            })?
        };

        sqlx::query(
            "INSERT INTO credentials (id, name, auth_type, username, key_version, dek_enc, payload_enc, version, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
        )
        .bind(&sealed.id)
        .bind(&sealed.name)
        .bind(sealed.auth_type.as_str())
        .bind(&sealed.username)
        .bind(sealed.key_version)
        .bind(&sealed.dek_enc)
        .bind(&sealed.payload_enc)
        .bind(sealed.created_at)
        .bind(sealed.created_at)
        .execute(&mut **tx)
        .await
        .map_err(|e| BastionError::from_sqlx_write("create inline credential failed", e))?;

        Ok(sealed.id)
    }
}

fn parse_asset_row(r: sqlx::sqlite::SqliteRow) -> AssetDbRow {
    let proxy_json: String = r.get("proxy_chain_json");
    let tags_json: String = r.get("tags_json");
    AssetDbRow {
        id: r.get("id"),
        name: r.get("name"),
        host: r.get("host"),
        port: r.get::<i64, _>("port") as u16,
        credential_id: r.get("credential_id"),
        proxy_chain: serde_json::from_str(&proxy_json).unwrap_or_default(),
        host_fingerprint: r.get("host_fingerprint"),
        tags: serde_json::from_str(&tags_json).unwrap_or_default(),
        terminal_lang: r.get("terminal_lang"),
        created_at: r.get("created_at"),
    }
}

#[async_trait]
impl SshRouterService for SshRouterInner {
    async fn list_assets_for_user(
        &self,
        user_id: &str,
        role: UserRole,
    ) -> BastionResult<Vec<AssetSummary>> {
        let lease = self.sqlite.acquire()?;
        let rows = if role == UserRole::Admin {
            sqlx::query(
                "SELECT id, name, host, port, credential_id, proxy_chain_json, host_fingerprint, tags_json, terminal_lang, created_at
                 FROM assets ORDER BY created_at DESC",
            )
            .fetch_all(lease.0.pool())
            .await?
        } else {
            sqlx::query(
                "SELECT a.id, a.name, a.host, a.port, a.credential_id, a.proxy_chain_json, a.host_fingerprint, a.tags_json, a.terminal_lang, a.created_at
                 FROM assets a
                 INNER JOIN user_asset_grants g ON g.asset_id = a.id
                 WHERE g.user_id = ?
                 ORDER BY a.created_at DESC",
            )
            .bind(user_id)
            .fetch_all(lease.0.pool())
            .await?
        };

        Ok(rows
            .into_iter()
            .map(parse_asset_row)
            .map(|a| AssetSummary {
                id: a.id,
                name: a.name,
                host: a.host,
                port: a.port,
                credential_id: a.credential_id,
                proxy_chain: a.proxy_chain,
                host_fingerprint: a.host_fingerprint,
                tags: a.tags,
                terminal_lang: a.terminal_lang,
                created_at: a.created_at,
            })
            .collect())
    }

    async fn create_asset(&self, req: CreateAssetRequest) -> BastionResult<AssetSummary> {
        let name = req.name.trim().to_string();
        let host = req.host.trim().to_string();
        if name.is_empty() || host.is_empty() || req.port == 0 {
            return Err(BastionError::BadRequest(
                "asset name, host, and valid port are required".into(),
            ));
        }

        let cred_id_opt = req
            .credential_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if cred_id_opt.is_some() && req.credential.is_some() {
            return Err(BastionError::BadRequest(
                "provide either credential_id or credential, not both".into(),
            ));
        }
        if cred_id_opt.is_none() && req.credential.is_none() {
            return Err(BastionError::BadRequest(
                "either credential_id or credential is required".into(),
            ));
        }

        let terminal_lang = req
            .terminal_lang
            .map(normalize_asset_terminal_lang)
            .transpose()?;

        let max_hops = {
            let lease = self.config.acquire()?;
            lease.0.config().router.max_hops
        };
        let graph = self.load_asset_graph().await?;
        validate_proxy_chain(None, &req.proxy_chain, &graph, max_hops)?;

        let id = Uuid::new_v4().to_string();
        let now = Utc::now().timestamp();
        let proxy_json = serde_json::to_string(&req.proxy_chain).unwrap_or_else(|_| "[]".into());
        let tags_json = serde_json::to_string(&req.tags).unwrap_or_else(|_| "[]".into());

        let lease = self.sqlite.acquire()?;
        let mut tx = lease.0.pool().begin_with("BEGIN IMMEDIATE").await?;
        let credential_id = match req.credential {
            Some(inline) => match self
                .insert_inline_credential_tx(&mut tx, &name, inline)
                .await
            {
                Ok(cid) => cid,
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(e);
                }
            },
            None => cred_id_opt.unwrap(),
        };

        if let Err(e) = sqlx::query(
            "INSERT INTO assets (id, name, host, port, credential_id, proxy_chain_json, tags_json, terminal_lang, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&name)
        .bind(&host)
        .bind(i64::from(req.port))
        .bind(&credential_id)
        .bind(&proxy_json)
        .bind(&tags_json)
        .bind(&terminal_lang)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await
        {
            let _ = tx.rollback().await;
            return Err(BastionError::from_sqlx_write("create asset failed", e));
        }

        tx.commit().await?;

        Ok(AssetSummary {
            id,
            name,
            host,
            port: req.port,
            credential_id,
            proxy_chain: req.proxy_chain,
            host_fingerprint: None,
            tags: req.tags,
            terminal_lang,
            created_at: now,
        })
    }

    async fn update_asset(
        &self,
        asset_id: &str,
        req: UpdateAssetRequest,
    ) -> BastionResult<AssetSummary> {
        let existing = self.load_asset_row(asset_id).await?;
        let new_name = req
            .name
            .map(|s| s.trim().to_string())
            .unwrap_or(existing.name);
        let new_host = req
            .host
            .map(|s| s.trim().to_string())
            .unwrap_or(existing.host);
        let new_port = req.port.unwrap_or(existing.port);
        if new_name.is_empty() || new_host.is_empty() || new_port == 0 {
            return Err(BastionError::BadRequest(
                "asset name, host, and valid port are required".into(),
            ));
        }

        let cred_id_opt = req
            .credential_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if cred_id_opt.is_some() && req.credential.is_some() {
            return Err(BastionError::BadRequest(
                "provide either credential_id or credential, not both".into(),
            ));
        }

        let max_hops = {
            let lease = self.config.acquire()?;
            lease.0.config().router.max_hops
        };
        let new_chain = req.proxy_chain.unwrap_or(existing.proxy_chain);
        let mut graph = self.load_asset_graph().await?;
        graph.insert(asset_id.to_string(), new_chain.clone());
        validate_proxy_chain(Some(asset_id), &new_chain, &graph, max_hops)?;

        let new_tags = req.tags.unwrap_or(existing.tags);
        let new_terminal_lang = match req.terminal_lang {
            None => existing.terminal_lang,
            Some(None) => None,
            Some(Some(raw)) => Some(normalize_asset_terminal_lang(raw)?),
        };
        let proxy_json = serde_json::to_string(&new_chain).unwrap_or_else(|_| "[]".into());
        let tags_json = serde_json::to_string(&new_tags).unwrap_or_else(|_| "[]".into());
        let now = Utc::now().timestamp();

        let lease = self.sqlite.acquire()?;
        let mut tx = lease.0.pool().begin_with("BEGIN IMMEDIATE").await?;
        let new_cred = match req.credential {
            Some(inline) => {
                match self
                    .insert_inline_credential_tx(&mut tx, &new_name, inline)
                    .await
                {
                    Ok(cid) => cid,
                    Err(e) => {
                        let _ = tx.rollback().await;
                        return Err(e);
                    }
                }
            }
            None => cred_id_opt.unwrap_or(existing.credential_id),
        };

        if let Err(e) = sqlx::query(
            "UPDATE assets
             SET name = ?, host = ?, port = ?, credential_id = ?, proxy_chain_json = ?, tags_json = ?, terminal_lang = ?, updated_at = ?
             WHERE id = ?",
        )
        .bind(&new_name)
        .bind(&new_host)
        .bind(i64::from(new_port))
        .bind(&new_cred)
        .bind(&proxy_json)
        .bind(&tags_json)
        .bind(&new_terminal_lang)
        .bind(now)
        .bind(asset_id)
        .execute(&mut *tx)
        .await
        {
            let _ = tx.rollback().await;
            return Err(BastionError::from_sqlx_write("update asset failed", e));
        }

        tx.commit().await?;

        // 资产变更后驱逐其作为跳板节点的缓存连接
        self.hop_pool.retain(|k, _| k.asset_id != asset_id);

        Ok(AssetSummary {
            id: asset_id.to_string(),
            name: new_name,
            host: new_host,
            port: new_port,
            credential_id: new_cred,
            proxy_chain: new_chain,
            host_fingerprint: existing.host_fingerprint,
            tags: new_tags,
            terminal_lang: new_terminal_lang,
            created_at: existing.created_at,
        })
    }

    async fn delete_asset(&self, asset_id: &str) -> BastionResult<()> {
        let lease = self.sqlite.acquire()?;
        let res = sqlx::query("DELETE FROM assets WHERE id = ?")
            .bind(asset_id)
            .execute(lease.0.pool())
            .await
            .map_err(|e| BastionError::from_sqlx_write("cannot delete asset", e))?;
        if res.rows_affected() == 0 {
            return Err(BastionError::NotFound("asset not found".into()));
        }
        self.hop_pool.retain(|k, _| k.asset_id != asset_id);
        Ok(())
    }

    async fn get_asset(&self, asset_id: &str) -> BastionResult<AssetSummary> {
        let a = self.load_asset_row(asset_id).await?;
        Ok(AssetSummary {
            id: a.id,
            name: a.name,
            host: a.host,
            port: a.port,
            credential_id: a.credential_id,
            proxy_chain: a.proxy_chain,
            host_fingerprint: a.host_fingerprint,
            tags: a.tags,
            terminal_lang: a.terminal_lang,
            created_at: a.created_at,
        })
    }

    async fn reset_host_key(
        &self,
        asset_id: &str,
        admin_user_id: &str,
        client_ip: &str,
    ) -> BastionResult<()> {
        let lease = self.sqlite.acquire()?;
        let now = Utc::now().timestamp();
        let res =
            sqlx::query("UPDATE assets SET host_fingerprint = NULL, updated_at = ? WHERE id = ?")
                .bind(now)
                .bind(asset_id)
                .execute(lease.0.pool())
                .await?;
        if res.rows_affected() == 0 {
            return Err(BastionError::NotFound("asset not found".into()));
        }

        let evt = AuditEventRecord {
            id: Uuid::new_v4().to_string(),
            session_id: None,
            user_id: admin_user_id.to_string(),
            asset_id: Some(asset_id.to_string()),
            event_type: "hostkey_reset".into(),
            detail_json: "{}".into(),
            client_ip: client_ip.to_string(),
            created_at: now,
        };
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

    fn evict_credential_pool(&self, credential_id: &str) {
        self.hop_pool
            .retain(|k, _| k.credential_id != credential_id);
    }

    async fn open_terminal_channel(
        &self,
        asset_id: &str,
        cols: u32,
        rows: u32,
    ) -> BastionResult<(Channel<Msg>, Box<dyn std::any::Any + Send + Sync>)> {
        let asset_terminal_lang = self.load_asset_row(asset_id).await?.terminal_lang;
        let terminal_lang = match asset_terminal_lang {
            Some(lang) => lang.trim().to_string(),
            None => {
                let lease = self.config.acquire()?;
                lease.0.config().router.terminal_lang.trim().to_string()
            }
        };
        let (target_handle, guard) = self.dial_target(asset_id).await?;
        let channel = target_handle
            .channel_open_session()
            .await
            .map_err(|e| BastionError::Ssh(format!("open session channel failed: {e}")))?;
        channel
            .request_pty(true, "xterm-256color", cols, rows, 0, 0, &[(Pty::IUTF8, 1)])
            .await
            .map_err(|e| BastionError::Ssh(format!("request_pty failed: {e}")))?;
        if !terminal_lang.is_empty()
            && let Err(e) = channel.set_env(false, "LANG", &terminal_lang).await
        {
            tracing::debug!(error = %e, lang = %terminal_lang, "failed to send LANG env request");
        }
        channel
            .request_shell(true)
            .await
            .map_err(|e| BastionError::Ssh(format!("request_shell failed: {e}")))?;
        Ok((channel, Box::new(guard)))
    }

    async fn open_sftp_subsystem(
        &self,
        asset_id: &str,
    ) -> BastionResult<(Channel<Msg>, Box<dyn std::any::Any + Send + Sync>)> {
        let (target_handle, guard) = self.dial_target(asset_id).await?;
        let channel = target_handle
            .channel_open_session()
            .await
            .map_err(|e| BastionError::Ssh(format!("open sftp channel failed: {e}")))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| BastionError::Ssh(format!("request sftp subsystem failed: {e}")))?;
        Ok((channel, Box::new(guard)))
    }
}

struct SshRouterInitiator {
    inner: Option<Arc<SshRouterInner>>,
}

#[async_trait]
impl Lifecycle for SshRouterInitiator {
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

        self.inner = Some(Arc::new(SshRouterInner {
            config,
            sqlite,
            vault,
            hop_pool: DashMap::new(),
            dial_locks: DashMap::new(),
        }));
        Ok(())
    }

    async fn start(&mut self, ctx: &RuntimeContext) -> FrameworkResult<()> {
        let Some(inner) = self.inner.clone() else {
            return Ok(());
        };
        ctx.tasks.interval(
            IntervalSpec {
                period: Duration::from_secs(60),
                policy: TickPolicy::SkipIfRunning,
            },
            Arc::new(move |_| {
                let inner = inner.clone();
                Box::pin(async move {
                    inner.hop_pool.retain(|_, list| {
                        list.retain(|c| !c.handle.is_closed());
                        !list.is_empty()
                    });
                    inner
                        .dial_locks
                        .retain(|_, lock| Arc::strong_count(lock) > 1);
                    Ok(())
                })
            }),
        )?;
        Ok(())
    }

    async fn teardown(&mut self, _: &ShutdownContext) -> FrameworkResult<()> {
        if let Some(inner) = &self.inner {
            inner.hop_pool.clear();
        }
        Ok(())
    }
}

#[async_trait]
impl Initiator for SshRouterInitiator {
    fn descriptor(&self) -> ComponentDescriptor {
        SshRouterFactory.descriptor()
    }

    fn export_services(&self, publisher: &mut ServicePublisher) -> FrameworkResult<()> {
        let inner = self
            .inner
            .as_ref()
            .ok_or_else(|| FrameworkError::ServiceUnavailable("router".into()))?
            .clone();
        let svc: Arc<dyn SshRouterService> = inner;
        publisher.publish("router", Arc::new(SshRouterServiceRef(svc)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_chain_detects_cycles_and_max_hops() {
        let mut graph = HashMap::new();
        graph.insert("a".into(), vec!["b".into()]);
        graph.insert("b".into(), vec!["c".into()]);
        graph.insert("c".into(), vec!["a".into()]);
        graph.insert("d".into(), vec![]);
        graph.insert("e".into(), vec!["d".into()]);

        // 存在环 a -> b -> c -> a
        assert!(validate_proxy_chain(None, &["a".into()], &graph, 5).is_err());
        // 自引用
        assert!(validate_proxy_chain(Some("d"), &["d".into()], &graph, 5).is_err());
        // 合法链 e -> d
        assert!(validate_proxy_chain(Some("target"), &["e".into()], &graph, 5).is_ok());
        // 超过 max_hops=1 (e -> d 深度为2)
        assert!(validate_proxy_chain(Some("target"), &["e".into()], &graph, 1).is_err());

        // 传递展开：target -> [e] 且 e -> [d] 展开为 [d, e]
        let expanded = expand_proxy_chain(Some("target"), &["e".into()], &graph, 5).unwrap();
        assert_eq!(expanded, vec!["d".to_string(), "e".to_string()]);
    }

    #[test]
    fn hop_lease_guard_releases_counters_on_early_drop() {
        let c1 = Arc::new(AtomicUsize::new(1));
        let c2 = Arc::new(AtomicUsize::new(2));
        {
            let _guard = HopLeaseGuard {
                handles: Vec::new(),
                counters: vec![c1.clone(), c2.clone()],
                _target_handle: None,
            };
        }
        assert_eq!(c1.load(Ordering::SeqCst), 0);
        assert_eq!(c2.load(Ordering::SeqCst), 1);
    }
}
