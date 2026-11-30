use crate::config::{BastionConfig, CommandRule, CompiledCommandRule};
use crate::error::BastionResult;
use crate::model::{
    ActiveSessionInfo, AssetSummary, AuditEventRecord, AuditQuery, AuditSettings, AuditStreamFrame,
    AuthClaims, ChangePasswordRequest, CreateAssetRequest, CreateCredentialRequest,
    CreateUserRequest, CreateUserResponse, CredentialSummary, DecryptedCredential, GrantEntry,
    LoginRequest, LoginResponse, SealedCredentialRecord, SessionAuditRecord, SftpEntry,
    TicketResponse, UpdateAssetRequest, UpdateCredentialRequest, UpdateUserRequest, UserPublic,
    UserRole, WsTicketData,
};
use async_trait::async_trait;
use modorch::TaskScheduler;
use russh::client::Handle;
use sqlx::SqlitePool;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[async_trait]
pub trait ConfigService: Send + Sync {
    fn config(&self) -> Arc<BastionConfig>;
    fn compiled_rules(&self) -> Arc<Vec<CompiledCommandRule>>;
    fn reload_rules(&self, rules: Vec<CommandRule>) -> BastionResult<usize>;
    fn audit_settings(&self) -> AuditSettings;
    fn update_audit_settings(&self, settings: AuditSettings);
}

#[derive(Clone)]
pub struct ConfigServiceRef(pub Arc<dyn ConfigService>);

#[async_trait]
pub trait SqliteService: Send + Sync {
    fn pool(&self) -> &SqlitePool;
    async fn get_setting(&self, key: &str) -> BastionResult<Option<String>>;
    async fn set_setting(&self, key: &str, value_json: &str) -> BastionResult<()>;
}

#[derive(Clone)]
pub struct SqliteServiceRef(pub Arc<dyn SqliteService>);

#[async_trait]
pub trait VaultService: Send + Sync {
    async fn login(
        &self,
        req: LoginRequest,
        client_ip: &str,
        tasks: &TaskScheduler,
    ) -> BastionResult<LoginResponse>;
    fn verify_jwt(&self, token: &str) -> BastionResult<AuthClaims>;
    async fn authenticate_token(&self, token: &str) -> BastionResult<AuthClaims>;

    async fn list_users(&self) -> BastionResult<Vec<UserPublic>>;
    async fn get_user(&self, user_id: &str) -> BastionResult<UserPublic>;
    async fn create_user(
        &self,
        req: CreateUserRequest,
        tasks: &TaskScheduler,
    ) -> BastionResult<CreateUserResponse>;
    async fn update_user(
        &self,
        user_id: &str,
        req: UpdateUserRequest,
        tasks: &TaskScheduler,
    ) -> BastionResult<UserPublic>;
    async fn change_own_password(
        &self,
        user_id: &str,
        req: ChangePasswordRequest,
        client_ip: &str,
        tasks: &TaskScheduler,
    ) -> BastionResult<()>;
    async fn delete_user(&self, user_id: &str) -> BastionResult<()>;
    async fn list_grants(&self, user_id: &str) -> BastionResult<Vec<GrantEntry>>;
    async fn update_grants(&self, user_id: &str, grants: Vec<GrantEntry>) -> BastionResult<()>;

    fn seal_credential(
        &self,
        req: CreateCredentialRequest,
    ) -> BastionResult<SealedCredentialRecord>;
    async fn create_credential(
        &self,
        req: CreateCredentialRequest,
        tasks: &TaskScheduler,
    ) -> BastionResult<CredentialSummary>;
    async fn update_credential(
        &self,
        credential_id: &str,
        req: UpdateCredentialRequest,
    ) -> BastionResult<CredentialSummary>;
    async fn delete_credential(&self, credential_id: &str) -> BastionResult<()>;
    async fn list_credentials(&self) -> BastionResult<Vec<CredentialSummary>>;
    async fn decrypt_credential(&self, credential_id: &str) -> BastionResult<DecryptedCredential>;

    async fn check_asset_access(
        &self,
        user_id: &str,
        role: UserRole,
        asset_id: &str,
        require_sftp: bool,
    ) -> BastionResult<bool>;
    fn issue_ws_ticket(
        &self,
        claims: &AuthClaims,
        asset_id: &str,
        client_ip: &str,
    ) -> TicketResponse;
    fn consume_ws_ticket(
        &self,
        ticket: &str,
        asset_id: &str,
        client_ip: &str,
    ) -> BastionResult<WsTicketData>;
}

#[derive(Clone)]
pub struct VaultServiceRef(pub Arc<dyn VaultService>);

#[async_trait]
pub trait SessionRegistryService: Send + Sync {
    fn register_session(&self, info: ActiveSessionInfo) -> CancellationToken;
    fn unregister_session(&self, session_id: &str);
    fn list_active_sessions(&self) -> Vec<ActiveSessionInfo>;
    fn kick_session(&self, session_id: &str) -> bool;
    fn cancel_all(&self);

    /// 旁路投递审计录像帧，返回是否丢帧
    async fn emit_audit_frame(&self, frame: AuditStreamFrame) -> bool;
    /// 由 audit-recorder 在 start 阶段取走接收端
    fn take_audit_receiver(&self) -> Option<mpsc::Receiver<AuditStreamFrame>>;

    async fn create_session_audit_record(&self, rec: &SessionAuditRecord) -> BastionResult<()>;
    async fn list_session_audits(&self, q: &AuditQuery) -> BastionResult<Vec<SessionAuditRecord>>;
    async fn get_session_audit(
        &self,
        session_id: &str,
    ) -> BastionResult<Option<SessionAuditRecord>>;
    async fn record_audit_event(&self, evt: &AuditEventRecord) -> BastionResult<()>;
    async fn list_audit_events(
        &self,
        limit: i64,
        offset: i64,
    ) -> BastionResult<Vec<AuditEventRecord>>;
}

#[derive(Clone)]
pub struct SessionRegistryServiceRef(pub Arc<dyn SessionRegistryService>);

pub trait SshClientMarker: Send + Sync {}

/// 多级跳板会话包装器，保持沿途跳板句柄存活
pub struct ChainedSshSession<H: russh::client::Handler> {
    pub target_handle: Handle<H>,
    pub _hop_handles: Vec<Arc<Handle<H>>>,
}

#[async_trait]
pub trait SshRouterService: Send + Sync {
    async fn list_assets_for_user(
        &self,
        user_id: &str,
        role: UserRole,
    ) -> BastionResult<Vec<AssetSummary>>;
    async fn create_asset(&self, req: CreateAssetRequest) -> BastionResult<AssetSummary>;
    async fn update_asset(
        &self,
        asset_id: &str,
        req: UpdateAssetRequest,
    ) -> BastionResult<AssetSummary>;
    async fn delete_asset(&self, asset_id: &str) -> BastionResult<()>;
    async fn get_asset(&self, asset_id: &str) -> BastionResult<AssetSummary>;
    async fn reset_host_key(
        &self,
        asset_id: &str,
        admin_user_id: &str,
        client_ip: &str,
    ) -> BastionResult<()>;
    fn evict_credential_pool(&self, credential_id: &str);

    async fn open_terminal_channel(
        &self,
        asset_id: &str,
        cols: u32,
        rows: u32,
    ) -> BastionResult<(
        russh::Channel<russh::client::Msg>,
        Box<dyn std::any::Any + Send + Sync>,
    )>;

    async fn open_sftp_subsystem(
        &self,
        asset_id: &str,
    ) -> BastionResult<(
        russh::Channel<russh::client::Msg>,
        Box<dyn std::any::Any + Send + Sync>,
    )>;
}

#[derive(Clone)]
pub struct SshRouterServiceRef(pub Arc<dyn SshRouterService>);

pub type SftpDownloadStream =
    Pin<Box<dyn futures::Stream<Item = std::io::Result<bytes::Bytes>> + Send>>;
pub type SftpUploadStream =
    Pin<Box<dyn futures::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send>>;

#[async_trait]
pub trait SftpService: Send + Sync {
    async fn list_dir(
        &self,
        user: &AuthClaims,
        asset_id: &str,
        path: &str,
        client_ip: &str,
    ) -> BastionResult<Vec<SftpEntry>>;
    async fn upload_stream(
        &self,
        user: &AuthClaims,
        asset_id: &str,
        path: &str,
        client_ip: &str,
        stream: SftpUploadStream,
    ) -> BastionResult<u64>;
    async fn download_stream(
        &self,
        user: &AuthClaims,
        asset_id: &str,
        path: &str,
        client_ip: &str,
    ) -> BastionResult<SftpDownloadStream>;
    async fn remove_path(
        &self,
        user: &AuthClaims,
        asset_id: &str,
        path: &str,
        client_ip: &str,
    ) -> BastionResult<()>;
}

#[derive(Clone)]
pub struct SftpServiceRef(pub Arc<dyn SftpService>);
