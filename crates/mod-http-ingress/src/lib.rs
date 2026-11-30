mod updater;

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, State, WebSocketUpgrade};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use bastion_core::config::CommandRule;
use bastion_core::model::{
    AUDIT_SETTINGS_KEY, AuditQuery, AuditSettings, AuditSettingsResponse, AuthClaims,
    ChangePasswordRequest, CreateAssetRequest, CreateCredentialRequest, CreateUserRequest,
    LoginRequest, MAX_AUDIT_RETENTION_DAYS, TicketRequest, UpdateAssetRequest,
    UpdateCredentialRequest, UpdateGrantsRequest, UpdateUserRequest, UserRole,
    purge_expired_cast_files,
};
use bastion_core::topics::{
    KickSessionCommand, RulesReloadedEvent, SecurityAlertEvent, TOPIC_RULES_RELOADED,
    TOPIC_SECURITY_ALERT, TOPIC_SESSION_KICK,
};
use bastion_core::traits::{
    ConfigServiceRef, SessionRegistryServiceRef, SftpServiceRef, SftpUploadStream,
    SqliteServiceRef, SshRouterServiceRef, VaultServiceRef,
};
use bastion_core::{BastionError, BastionResult};
use chrono::Utc;
use futures::{Stream, StreamExt};
use mod_terminal_proxy::bridge::run_ws_terminal_session;
use modorch::prelude::*;
use modorch::{ComponentConfig, Destination, MessageOptions, PublishPolicy, TaskScheduler};
use rust_embed::RustEmbed;
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::Notify;
use tokio_util::io::ReaderStream;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use updater::Updater;

#[derive(RustEmbed)]
#[folder = "../../frontend/dist"]
struct FrontendAssets;

#[derive(Clone, Default)]
pub struct HttpIngressFactory {
    addr_sink: Option<Arc<Mutex<Option<SocketAddr>>>>,
    restart_trigger: Option<Arc<Notify>>,
    update_target_exe: Option<PathBuf>,
}

impl HttpIngressFactory {
    pub fn with_addr_sink(addr_sink: Arc<Mutex<Option<SocketAddr>>>) -> Self {
        Self {
            addr_sink: Some(addr_sink),
            restart_trigger: None,
            update_target_exe: None,
        }
    }

    pub fn with_restart_trigger(mut self, trigger: Arc<Notify>) -> Self {
        self.restart_trigger = Some(trigger);
        self
    }

    pub fn with_update_target_exe(mut self, target: PathBuf) -> Self {
        self.update_target_exe = Some(target);
        self
    }
}

impl ModuleFactory for HttpIngressFactory {
    fn descriptor(&self) -> ComponentDescriptor {
        let mut d = ComponentDescriptor::new(ComponentRef::module("http-ingress"));
        d.requires.push(ComponentRef::initiator("config-store"));
        d.requires.push(ComponentRef::initiator("sqlite-store"));
        d.requires.push(ComponentRef::initiator("auth-vault"));
        d.requires.push(ComponentRef::initiator("session-registry"));
        d.requires.push(ComponentRef::initiator("ssh-router"));
        d.requires.push(ComponentRef::initiator("sftp-gateway"));
        d.requires.push(ComponentRef::module("terminal-proxy"));
        d
    }

    fn create(&self, _: &ComponentConfig) -> FrameworkResult<Box<dyn Module>> {
        Ok(Box::new(HttpIngressModule {
            addr_sink: self.addr_sink.clone(),
            restart_trigger: self.restart_trigger.clone(),
            update_target_exe: self.update_target_exe.clone(),
            bound_socket: None,
            config: None,
            sqlite: None,
            vault: None,
            sessions: None,
            router: None,
            sftp: None,
        }))
    }
}

#[derive(Clone)]
struct AppState {
    config: ServiceHandle<ConfigServiceRef>,
    sqlite: ServiceHandle<SqliteServiceRef>,
    vault: ServiceHandle<VaultServiceRef>,
    sessions: ServiceHandle<SessionRegistryServiceRef>,
    router: ServiceHandle<SshRouterServiceRef>,
    sftp: ServiceHandle<SftpServiceRef>,
    updater: Arc<Updater>,
    event_hub: EventHub,
    tasks: TaskScheduler,
}

struct HttpIngressModule {
    addr_sink: Option<Arc<Mutex<Option<SocketAddr>>>>,
    restart_trigger: Option<Arc<Notify>>,
    update_target_exe: Option<PathBuf>,
    bound_socket: Option<TcpSocket>,
    config: Option<ServiceHandle<ConfigServiceRef>>,
    sqlite: Option<ServiceHandle<SqliteServiceRef>>,
    vault: Option<ServiceHandle<VaultServiceRef>>,
    sessions: Option<ServiceHandle<SessionRegistryServiceRef>>,
    router: Option<ServiceHandle<SshRouterServiceRef>>,
    sftp: Option<ServiceHandle<SftpServiceRef>>,
}

#[async_trait]
impl Lifecycle for HttpIngressModule {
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
        let sessions = ctx.services.get::<SessionRegistryServiceRef>(
            &ComponentRef::initiator("session-registry"),
            "sessions",
        )?;
        let router = ctx
            .services
            .get::<SshRouterServiceRef>(&ComponentRef::initiator("ssh-router"), "router")?;
        let sftp = ctx
            .services
            .get::<SftpServiceRef>(&ComponentRef::initiator("sftp-gateway"), "sftp")?;

        let listen_addr: SocketAddr =
            {
                let lease = config.acquire()?;
                lease.0.config().server.listen_addr.parse().map_err(|e| {
                    FrameworkError::InvalidConfig(format!("invalid listen_addr: {e}"))
                })?
            };

        // LIFE-INGRESS-001: setup 仅 bind 未 listen 的 TcpSocket
        let socket = match listen_addr {
            SocketAddr::V4(_) => TcpSocket::new_v4(),
            SocketAddr::V6(_) => TcpSocket::new_v6(),
        }
        .map_err(|e| FrameworkError::InvalidConfig(format!("tcp socket failed: {e}")))?;
        let _ = socket.set_reuseaddr(true);
        socket.bind(listen_addr).map_err(|e| {
            FrameworkError::InvalidConfig(format!("bind {listen_addr} failed: {e}"))
        })?;

        self.bound_socket = Some(socket);
        self.config = Some(config);
        self.sqlite = Some(sqlite);
        self.vault = Some(vault);
        self.sessions = Some(sessions);
        self.router = Some(router);
        self.sftp = Some(sftp);
        Ok(())
    }
}

#[async_trait]
impl Module for HttpIngressModule {
    fn descriptor(&self) -> ComponentDescriptor {
        HttpIngressFactory::default().descriptor()
    }

    async fn activate_ingress(&mut self, ctx: &RuntimeContext) -> FrameworkResult<()> {
        let socket = self
            .bound_socket
            .take()
            .ok_or_else(|| FrameworkError::InvalidConfig("missing bound socket".into()))?;
        let listener: TcpListener = socket
            .listen(1024)
            .map_err(|e| FrameworkError::InvalidConfig(format!("listen failed: {e}")))?;

        let local_addr = listener
            .local_addr()
            .map_err(|e| FrameworkError::InvalidConfig(format!("local_addr failed: {e}")))?;
        if let Some(sink) = &self.addr_sink {
            *sink.lock().unwrap() = Some(local_addr);
        }
        tracing::info!(addr = %local_addr, "http-ingress listening");

        let (max_upload_bytes, allowed_origins) = {
            let cfg_h = self.config.as_ref().unwrap();
            let lease = cfg_h.acquire()?;
            let c = lease.0.config();
            (
                (c.sftp.max_upload_size_mb as usize) * 1024 * 1024,
                c.server.allowed_origins.clone(),
            )
        };

        let config = self.config.clone().unwrap();
        let sessions = self.sessions.clone().unwrap();
        let updater = Arc::new(Updater::new(
            config.clone(),
            sessions.clone(),
            self.restart_trigger.clone(),
            self.update_target_exe.clone(),
        ));

        let state = AppState {
            config,
            sqlite: self.sqlite.clone().unwrap(),
            vault: self.vault.clone().unwrap(),
            sessions,
            router: self.router.clone().unwrap(),
            sftp: self.sftp.clone().unwrap(),
            updater,
            event_hub: ctx.event_hub.clone(),
            tasks: ctx.tasks.clone(),
        };

        let app = build_router(state, max_upload_bytes, &allowed_origins);

        ctx.tasks.spawn(move |cancel| async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                cancel.cancelled().await;
            })
            .await
            .map_err(|e| FrameworkError::InvalidConfig(format!("axum serve error: {e}")))?;
            Ok(())
        })?;

        Ok(())
    }
}

struct LeaseGuardedStream<S, L> {
    inner: S,
    _lease: L,
}

impl<S, L> Stream for LeaseGuardedStream<S, L>
where
    S: Stream + Unpin,
    L: Unpin,
{
    type Item = S::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

fn build_router(state: AppState, max_upload_bytes: usize, allowed_origins: &[String]) -> Router {
    let origin_headers: Vec<HeaderValue> = allowed_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(origin_headers))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]);

    Router::new()
        .route("/healthz", get(healthz))
        .route("/api/v1/auth/login", post(login_handler))
        .route("/api/v1/auth/me", get(me_handler))
        .route("/api/v1/auth/password", post(change_password_handler))
        .route("/api/v1/sessions/ticket", post(issue_ticket_handler))
        .route(
            "/api/v1/users",
            get(list_users_handler).post(create_user_handler),
        )
        .route(
            "/api/v1/users/{user_id}",
            patch(update_user_handler).delete(delete_user_handler),
        )
        .route(
            "/api/v1/users/{user_id}/grants",
            get(list_grants_handler).put(update_grants_handler),
        )
        .route(
            "/api/v1/assets",
            get(list_assets_handler).post(create_asset_handler),
        )
        .route(
            "/api/v1/assets/{asset_id}",
            put(update_asset_handler).delete(delete_asset_handler),
        )
        .route(
            "/api/v1/assets/{asset_id}/host-key/reset",
            post(reset_host_key_handler),
        )
        .route(
            "/api/v1/credentials",
            get(list_credentials_handler).post(create_credential_handler),
        )
        .route(
            "/api/v1/credentials/{credential_id}",
            put(update_credential_handler).delete(delete_credential_handler),
        )
        .route("/api/v1/sessions/active", get(list_active_sessions_handler))
        .route(
            "/api/v1/sessions/{session_id}/kick",
            post(kick_session_handler),
        )
        .route("/api/v1/audits", get(list_audits_handler))
        .route("/api/v1/audits/events", get(list_audit_events_handler))
        .route(
            "/api/v1/audits/settings",
            get(get_audit_settings_handler).put(update_audit_settings_handler),
        )
        .route(
            "/api/v1/audits/{session_id}/cast",
            get(download_cast_handler),
        )
        .route(
            "/api/v1/security/rules",
            get(list_rules_handler).put(reload_rules_handler),
        )
        .route("/api/v1/system/update/check", get(check_update_handler))
        .route("/api/v1/system/update/status", get(update_status_handler))
        .route("/api/v1/system/update/apply", post(apply_update_handler))
        .route("/api/v1/sftp/{asset_id}/ls", get(sftp_ls_handler))
        .route(
            "/api/v1/sftp/{asset_id}/upload",
            post(sftp_upload_handler).layer(RequestBodyLimitLayer::new(max_upload_bytes)),
        )
        .route(
            "/api/v1/sftp/{asset_id}/download",
            get(sftp_download_handler),
        )
        .route("/api/v1/sftp/{asset_id}/rm", delete(sftp_rm_handler))
        .route("/ws/terminal/{asset_id}", get(ws_terminal_handler))
        .fallback(static_handler)
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

struct ApiError(BastionError);

impl From<BastionError> for ApiError {
    fn from(value: BastionError) -> Self {
        Self(value)
    }
}

impl From<FrameworkError> for ApiError {
    fn from(value: FrameworkError) -> Self {
        Self(BastionError::Internal(value.to_string()))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self.0 {
            BastionError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            BastionError::Forbidden(_) => StatusCode::FORBIDDEN,
            BastionError::NotFound(_) => StatusCode::NOT_FOUND,
            BastionError::Conflict(_) => StatusCode::CONFLICT,
            BastionError::BadRequest(_) | BastionError::Config(_) => StatusCode::BAD_REQUEST,
            BastionError::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            BastionError::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            BastionError::HostKeyMismatch { .. } => StatusCode::BAD_GATEWAY,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (
            status,
            Json(serde_json::json!({ "error": self.0.to_string() })),
        )
            .into_response()
    }
}

fn client_ip_from(headers: &HeaderMap, peer: SocketAddr, state: &AppState) -> String {
    let peer_ip = peer.ip().to_string();
    let is_trusted_proxy = state
        .config
        .acquire()
        .map(|lease| {
            lease
                .0
                .config()
                .server
                .trusted_proxies
                .iter()
                .any(|p| p == &peer_ip)
        })
        .unwrap_or(false);

    if is_trusted_proxy {
        if let Some(val) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        if let Some(val) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
            && let Some(first) = val.split(',').next()
        {
            let trimmed = first.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    peer_ip
}

async fn authenticate(headers: &HeaderMap, state: &AppState) -> BastionResult<AuthClaims> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or_else(|| BastionError::Unauthorized("missing bearer token".into()))?;
    let lease = state
        .vault
        .acquire()
        .map_err(|e| BastionError::Internal(e.to_string()))?;
    lease.0.authenticate_token(raw).await
}

fn require_admin(claims: &AuthClaims) -> BastionResult<()> {
    if claims.role != UserRole::Admin {
        return Err(BastionError::Forbidden("admin role required".into()));
    }
    Ok(())
}

async fn healthz() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn login_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let ip = client_ip_from(&headers, peer, &state);
    let lease = state.vault.acquire()?;
    let resp = lease.0.login(req, &ip, &state.tasks).await?;
    Ok(Json(resp))
}

async fn me_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    let lease = state.vault.acquire()?;
    Ok(Json(lease.0.get_user(&claims.sub).await?))
}

async fn change_password_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    let ip = client_ip_from(&headers, peer, &state);
    let lease = state.vault.acquire()?;
    lease
        .0
        .change_own_password(&claims.sub, req, &ip, &state.tasks)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn issue_ticket_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<TicketRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    let ip = client_ip_from(&headers, peer, &state);
    let lease = state.vault.acquire()?;
    let allowed = lease
        .0
        .check_asset_access(&claims.sub, claims.role, &req.asset_id, false)
        .await?;
    if !allowed {
        return Err(ApiError(BastionError::Forbidden(
            "asset access not granted".into(),
        )));
    }
    Ok(Json(lease.0.issue_ws_ticket(&claims, &req.asset_id, &ip)))
}

async fn list_users_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let lease = state.vault.acquire()?;
    Ok(Json(lease.0.list_users().await?))
}

async fn create_user_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateUserRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let lease = state.vault.acquire()?;
    Ok((
        StatusCode::CREATED,
        Json(lease.0.create_user(req, &state.tasks).await?),
    ))
}

async fn update_user_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<UpdateUserRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let lease = state.vault.acquire()?;
    Ok(Json(
        lease.0.update_user(&user_id, req, &state.tasks).await?,
    ))
}

async fn delete_user_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    if claims.sub == user_id {
        return Err(ApiError(BastionError::BadRequest(
            "cannot delete current logged-in admin".into(),
        )));
    }
    let lease = state.vault.acquire()?;
    lease.0.delete_user(&user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_grants_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let lease = state.vault.acquire()?;
    Ok(Json(lease.0.list_grants(&user_id).await?))
}

async fn update_grants_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<UpdateGrantsRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let lease = state.vault.acquire()?;
    lease.0.update_grants(&user_id, req.grants).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_assets_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    let lease = state.router.acquire()?;
    Ok(Json(
        lease
            .0
            .list_assets_for_user(&claims.sub, claims.role)
            .await?,
    ))
}

async fn create_asset_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateAssetRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let lease = state.router.acquire()?;
    Ok((StatusCode::CREATED, Json(lease.0.create_asset(req).await?)))
}

async fn update_asset_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    Json(req): Json<UpdateAssetRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let lease = state.router.acquire()?;
    Ok(Json(lease.0.update_asset(&asset_id, req).await?))
}

async fn delete_asset_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let lease = state.router.acquire()?;
    lease.0.delete_asset(&asset_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn reset_host_key_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let ip = client_ip_from(&headers, peer, &state);
    let lease = state.router.acquire()?;
    lease.0.reset_host_key(&asset_id, &claims.sub, &ip).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_credentials_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let lease = state.vault.acquire()?;
    Ok(Json(lease.0.list_credentials().await?))
}

async fn create_credential_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateCredentialRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let lease = state.vault.acquire()?;
    let created = lease.0.create_credential(req, &state.tasks).await?;
    if let Ok(r_lease) = state.router.acquire() {
        r_lease.0.evict_credential_pool(&created.id);
    }
    Ok((StatusCode::CREATED, Json(created)))
}

async fn update_credential_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(credential_id): Path<String>,
    Json(req): Json<UpdateCredentialRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let lease = state.vault.acquire()?;
    let updated = lease.0.update_credential(&credential_id, req).await?;
    if let Ok(r_lease) = state.router.acquire() {
        r_lease.0.evict_credential_pool(&credential_id);
    }
    Ok(Json(updated))
}

async fn delete_credential_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(credential_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let lease = state.vault.acquire()?;
    lease.0.delete_credential(&credential_id).await?;
    if let Ok(r_lease) = state.router.acquire() {
        r_lease.0.evict_credential_pool(&credential_id);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_active_sessions_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    let lease = state.sessions.acquire()?;
    let mut sessions = lease.0.list_active_sessions();
    if claims.role != UserRole::Admin {
        sessions.retain(|s| s.user_id == claims.sub);
    }
    Ok(Json(sessions))
}

#[derive(Deserialize)]
struct KickSessionRequest {
    reason: Option<String>,
}

async fn kick_session_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
    body: Option<Json<KickSessionRequest>>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let ip = client_ip_from(&headers, peer, &state);
    let reason = body
        .and_then(|b| b.0.reason)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Terminated by admin".to_string());

    // 经 EventHub external() 向 terminal-proxy 发送强踢命令并等待结果
    let receipt = state
        .event_hub
        .external()
        .request::<KickSessionCommand, bool>(
            TOPIC_SESSION_KICK,
            Destination::Component(ComponentRef::module("terminal-proxy")),
            KickSessionCommand {
                session_id,
                admin_user_id: claims.sub,
                reason,
                client_ip: ip,
            },
            MessageOptions::default(),
        )?
        .wait(std::time::Duration::from_secs(3))
        .await?;

    Ok(Json(serde_json::json!({ "kicked": *receipt })))
}

async fn list_audits_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    let mut query = q;
    if claims.role != UserRole::Admin {
        query.user_id = Some(claims.sub);
    }
    let lease = state.sessions.acquire()?;
    Ok(Json(lease.0.list_session_audits(&query).await?))
}

#[derive(Deserialize)]
struct PageQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn list_audit_events_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let lease = state.sessions.acquire()?;
    Ok(Json(
        lease
            .0
            .list_audit_events(q.limit.unwrap_or(50), q.offset.unwrap_or(0))
            .await?,
    ))
}

async fn get_audit_settings_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _claims = authenticate(&headers, &state).await?;
    let lease = state.config.acquire()?;
    Ok(Json(lease.0.audit_settings()))
}

async fn update_audit_settings_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AuditSettings>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    if req.retention_days > MAX_AUDIT_RETENTION_DAYS {
        return Err(ApiError(BastionError::BadRequest(format!(
            "retention_days must be between 0 (permanent) and {MAX_AUDIT_RETENTION_DAYS}"
        ))));
    }

    let ip = client_ip_from(&headers, peer, &state);
    let json_val = req.to_json()?;
    {
        let lease = state.sqlite.acquire()?;
        lease.0.set_setting(AUDIT_SETTINGS_KEY, &json_val).await?;
    }

    let storage_dir = {
        let lease = state.config.acquire()?;
        lease.0.update_audit_settings(req.clone());
        lease.0.config().audit.storage_dir.clone()
    };

    if req.enabled {
        let _ = tokio::fs::create_dir_all(&storage_dir).await;
    }

    let purged_files = if req.retention_days > 0 {
        purge_expired_cast_files(
            std::path::Path::new(&storage_dir),
            std::time::Duration::from_secs(req.retention_days.saturating_mul(86400)),
        )
        .await
        .unwrap_or(0)
    } else {
        0
    };

    let _ = state.event_hub.external().publish(
        TOPIC_SECURITY_ALERT,
        Destination::Component(ComponentRef::module("audit-recorder")),
        SecurityAlertEvent {
            session_id: None,
            user_id: claims.sub,
            asset_id: None,
            event_type: "audit_settings_updated".into(),
            detail_json: serde_json::json!({
                "enabled": req.enabled,
                "retention_days": req.retention_days,
                "purged_files": purged_files,
                "updated_by": claims.username,
            })
            .to_string(),
            client_ip: ip,
            created_at: Utc::now().timestamp(),
        },
        MessageOptions::default(),
        PublishPolicy::Reject,
    );

    Ok(Json(AuditSettingsResponse {
        enabled: req.enabled,
        retention_days: req.retention_days,
        purged_files,
    }))
}

async fn check_update_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    Ok(Json(state.updater.check_update().await?))
}

async fn update_status_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    Ok(Json(state.updater.current_status()))
}

async fn apply_update_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let ip = client_ip_from(&headers, peer, &state);
    let status = state
        .updater
        .start_update(claims.sub, ip, &state.tasks)
        .await?;
    Ok((StatusCode::ACCEPTED, Json(status)))
}

async fn download_cast_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Result<Response, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    let lease = state.sessions.acquire()?;
    let rec = lease
        .0
        .get_session_audit(&session_id)
        .await?
        .ok_or_else(|| ApiError(BastionError::NotFound("session audit not found".into())))?;

    if claims.role != UserRole::Admin && rec.user_id != claims.sub {
        return Err(ApiError(BastionError::Forbidden("forbidden".into())));
    }

    if rec.recording_path.is_empty() {
        return Err(ApiError(BastionError::NotFound(
            "recording was disabled for this session".into(),
        )));
    }

    let retention_days = {
        let cfg_lease = state.config.acquire()?;
        cfg_lease.0.audit_settings().retention_days
    };
    if retention_days > 0 {
        let cutoff = Utc::now().timestamp() - (retention_days as i64).saturating_mul(86400);
        if rec.started_at < cutoff {
            return Err(ApiError(BastionError::NotFound(
                "recording has expired".into(),
            )));
        }
    }

    let file = tokio::fs::File::open(&rec.recording_path)
        .await
        .map_err(|_| ApiError(BastionError::NotFound("cast file not found".into())))?;
    let stream = LeaseGuardedStream {
        inner: ReaderStream::new(file),
        _lease: lease,
    };
    let body = Body::from_stream(stream);

    Ok((
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-asciicast"),
        )],
        body,
    )
        .into_response())
}

async fn list_rules_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let lease = state.config.acquire()?;
    let rules: Vec<CommandRule> = lease
        .0
        .compiled_rules()
        .iter()
        .map(|r| CommandRule {
            name: r.name.clone(),
            pattern: r.pattern_raw.clone(),
            action: r.action.clone(),
        })
        .collect();
    Ok(Json(rules))
}

async fn reload_rules_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(rules): Json<Vec<CommandRule>>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    require_admin(&claims)?;
    let count = {
        let lease = state.config.acquire()?;
        lease.0.reload_rules(rules)?
    };
    let _ = state.event_hub.external().publish(
        TOPIC_RULES_RELOADED,
        Destination::Component(ComponentRef::module("terminal-proxy")),
        RulesReloadedEvent {
            rule_count: count,
            updated_by: claims.username,
            timestamp: Utc::now().timestamp(),
        },
        MessageOptions::default(),
        PublishPolicy::Reject,
    );
    Ok(Json(serde_json::json!({ "rule_count": count })))
}

#[derive(Deserialize)]
struct SftpPathQuery {
    path: String,
}

async fn sftp_ls_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    Query(q): Query<SftpPathQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    let ip = client_ip_from(&headers, peer, &state);
    let lease = state.sftp.acquire()?;
    let entries = lease.0.list_dir(&claims, &asset_id, &q.path, &ip).await?;
    Ok(Json(entries))
}

async fn sftp_upload_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    Query(q): Query<SftpPathQuery>,
    body: Body,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    let ip = client_ip_from(&headers, peer, &state);
    let stream: SftpUploadStream = Box::pin(
        body.into_data_stream()
            .map(|r| r.map_err(|e| std::io::Error::other(e.to_string()))),
    );
    let lease = state.sftp.acquire()?;
    let bytes = lease
        .0
        .upload_stream(&claims, &asset_id, &q.path, &ip, stream)
        .await?;
    Ok(Json(serde_json::json!({ "uploaded_bytes": bytes })))
}

async fn sftp_download_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    Query(q): Query<SftpPathQuery>,
) -> Result<Response, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    let ip = client_ip_from(&headers, peer, &state);
    let lease = state.sftp.acquire()?;
    let inner_stream = lease
        .0
        .download_stream(&claims, &asset_id, &q.path, &ip)
        .await?;
    let stream = LeaseGuardedStream {
        inner: inner_stream,
        _lease: lease,
    };
    Ok((StatusCode::OK, Body::from_stream(stream)).into_response())
}

async fn sftp_rm_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    Query(q): Query<SftpPathQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate(&headers, &state).await?;
    let ip = client_ip_from(&headers, peer, &state);
    let lease = state.sftp.acquire()?;
    lease
        .0
        .remove_path(&claims, &asset_id, &q.path, &ip)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct WsQuery {
    ticket: String,
}

async fn ws_terminal_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    Query(q): Query<WsQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let ip = client_ip_from(&headers, peer, &state);
    let ticket_data = {
        let lease = state.vault.acquire()?;
        lease.0.consume_ws_ticket(&q.ticket, &asset_id, &ip)?
    };

    let config = state.config.clone();
    let sessions = state.sessions.clone();
    let router = state.router.clone();
    let event_hub = state.event_hub.clone();
    let tasks = state.tasks.clone();

    Ok(ws.on_upgrade(move |socket| async move {
        if let Err(err) = tasks.spawn(move |cancel| async move {
            run_ws_terminal_session(
                socket,
                ticket_data,
                config,
                sessions,
                router,
                event_hub,
                cancel,
            )
            .await;
            Ok(())
        }) {
            tracing::warn!(error = %err, "failed to admit ws terminal task");
        }
    }))
}

async fn static_handler(uri: Uri) -> impl IntoResponse {
    let req_path = uri.path().trim_start_matches('/');
    let path = if req_path.is_empty() {
        "index.html"
    } else {
        req_path
    };

    let asset = FrontendAssets::get(path).or_else(|| FrontendAssets::get("index.html"));
    match asset {
        Some(content) => {
            let mime = if path.ends_with(".js") {
                "application/javascript; charset=utf-8"
            } else if path.ends_with(".css") {
                "text/css; charset=utf-8"
            } else if path.ends_with(".webmanifest") {
                "application/manifest+json; charset=utf-8"
            } else if path.ends_with(".json") {
                "application/json; charset=utf-8"
            } else if path.ends_with(".svg") {
                "image/svg+xml; charset=utf-8"
            } else if path.ends_with(".png") {
                "image/png"
            } else if path.ends_with(".ico") {
                "image/x-icon"
            } else if path.ends_with(".html") || !path.contains('.') {
                "text/html; charset=utf-8"
            } else {
                "application/octet-stream"
            };
            let mut resp = (
                StatusCode::OK,
                [(header::CONTENT_TYPE, HeaderValue::from_static(mime))],
                content.data.into_owned(),
            )
                .into_response();
            if path == "sw.js" || path == "manifest.webmanifest" {
                resp.headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            }
            resp
        }
        None => (StatusCode::NOT_FOUND, "Not Found").into_response(),
    }
}
