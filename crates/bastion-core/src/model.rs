use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserRole {
    Admin,
    Operator,
}

impl UserRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Operator => "operator",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(Self::Admin),
            "operator" => Some(Self::Operator),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthType {
    Password,
    PrivateKey,
}

impl AuthType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::PrivateKey => "private_key",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "password" => Some(Self::Password),
            "private_key" => Some(Self::PrivateKey),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPublic {
    pub id: String,
    pub username: String,
    pub role: UserRole,
    pub totp_enabled: bool,
    pub disabled: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthClaims {
    pub sub: String,
    pub username: String,
    pub role: UserRole,
    pub exp: usize,
    pub iat: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    pub totp_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginResponse {
    pub token: String,
    pub user: UserPublic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub password: String,
    pub role: UserRole,
    #[serde(default)]
    pub enable_totp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUserResponse {
    pub user: UserPublic,
    pub totp_secret_base32: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateUserRequest {
    pub role: Option<UserRole>,
    pub disabled: Option<bool>,
    #[serde(default)]
    pub reset_totp: Option<bool>,
    #[serde(default)]
    pub password: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantEntry {
    pub asset_id: String,
    #[serde(default = "default_true")]
    pub allow_sftp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateGrantsRequest {
    pub grants: Vec<GrantEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCredentialRequest {
    pub name: String,
    pub auth_type: AuthType,
    pub username: String,
    pub secret: String,
    pub passphrase: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCredentialRequest {
    pub name: Option<String>,
    #[serde(default)]
    pub auth_type: Option<AuthType>,
    pub username: Option<String>,
    pub secret: Option<String>,
    pub passphrase: Option<Option<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialSummary {
    pub id: String,
    pub name: String,
    pub auth_type: AuthType,
    pub username: String,
    pub key_version: i64,
    pub version: i64,
    pub created_at: i64,
}

/// 明文凭证载荷，释放时自动清零
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CredentialSecretPayload {
    pub secret: String,
    pub passphrase: Option<String>,
}

/// 已解密凭证实体，释放时自动清零
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DecryptedCredential {
    pub id: String,
    pub auth_type: String,
    pub username: String,
    pub version: i64,
    pub payload: CredentialSecretPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InlineCredentialInput {
    #[serde(default)]
    pub name: Option<String>,
    pub auth_type: AuthType,
    pub username: String,
    pub secret: String,
    #[serde(default)]
    pub passphrase: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SealedCredentialRecord {
    pub id: String,
    pub name: String,
    pub auth_type: AuthType,
    pub username: String,
    pub key_version: i64,
    pub dek_enc: Vec<u8>,
    pub payload_enc: Vec<u8>,
    pub created_at: i64,
}

fn deserialize_some<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateAssetRequest {
    pub name: String,
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default)]
    pub credential_id: Option<String>,
    #[serde(default)]
    pub credential: Option<InlineCredentialInput>,
    #[serde(default)]
    pub proxy_chain: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub terminal_lang: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateAssetRequest {
    pub name: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub credential_id: Option<String>,
    #[serde(default)]
    pub credential: Option<InlineCredentialInput>,
    pub proxy_chain: Option<Vec<String>>,
    pub tags: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_some")]
    pub terminal_lang: Option<Option<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetSummary {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub credential_id: String,
    pub proxy_chain: Vec<String>,
    pub host_fingerprint: Option<String>,
    pub tags: Vec<String>,
    #[serde(default)]
    pub terminal_lang: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TicketRequest {
    pub asset_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TicketResponse {
    pub ticket: String,
    pub expires_in_sec: u64,
}

#[derive(Debug, Clone)]
pub struct WsTicketData {
    pub user_id: String,
    pub username: String,
    pub role: UserRole,
    pub asset_id: String,
    pub client_ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveSessionInfo {
    pub id: String,
    pub user_id: String,
    pub username: String,
    pub asset_id: String,
    pub client_ip: String,
    pub started_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionAuditRecord {
    pub id: String,
    pub user_id: String,
    pub asset_id: String,
    pub client_ip: String,
    pub status: String,
    pub recording_path: String,
    pub blocked_count: i64,
    pub dropped_frames: i64,
    pub recording_incomplete: bool,
    pub started_at: i64,
    pub ended_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventRecord {
    pub id: String,
    pub session_id: Option<String>,
    pub user_id: String,
    pub asset_id: Option<String>,
    pub event_type: String,
    pub detail_json: String,
    pub client_ip: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditQuery {
    pub user_id: Option<String>,
    pub asset_id: Option<String>,
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SftpEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: Option<u64>,
}

/// 终端录像数据面帧（经独立有界 mpsc 传递，不进 EventHub）
#[derive(Debug, Clone)]
pub enum AuditStreamFrame {
    Start {
        session_id: String,
        recording_path: String,
        cols: u16,
        rows: u16,
        timestamp: i64,
    },
    Output {
        session_id: String,
        bytes: Vec<u8>,
    },
    Resize {
        session_id: String,
        cols: u16,
        rows: u16,
    },
    Finish {
        session_id: String,
        status: String,
        blocked_count: i64,
        dropped_frames: i64,
    },
}

fn default_ssh_port() -> u16 {
    22
}
fn default_true() -> bool {
    true
}

pub const AUDIT_SETTINGS_KEY: &str = "audit_settings";
pub const MAX_AUDIT_RETENTION_DAYS: u64 = 3650;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSettings {
    pub enabled: bool,
    pub retention_days: u64,
}

impl AuditSettings {
    pub fn from_json(raw: &str) -> crate::error::BastionResult<Self> {
        serde_json::from_str(raw).map_err(|e| {
            crate::error::BastionError::BadRequest(format!("invalid audit settings json: {e}"))
        })
    }

    pub fn to_json(&self) -> crate::error::BastionResult<String> {
        serde_json::to_string(self).map_err(|e| {
            crate::error::BastionError::Internal(format!("serialize audit settings failed: {e}"))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSettingsResponse {
    pub enabled: bool,
    pub retention_days: u64,
    pub purged_files: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    Idle,
    Checking,
    Downloading,
    Verifying,
    Extracting,
    Installing,
    Restarting,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatus {
    pub phase: UpdatePhase,
    pub message: String,
    pub target_version: Option<String>,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub error: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResponse {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub release_tag: Option<String>,
    pub release_name: Option<String>,
    pub release_notes: Option<String>,
    pub published_at: Option<String>,
    pub release_url: Option<String>,
    pub asset_name: Option<String>,
    pub asset_size: Option<u64>,
    pub platform: String,
    pub can_self_update: bool,
    pub cannot_update_reason: Option<String>,
    pub status: UpdateStatus,
}

/// Remove `.cast` files under `dir` whose modification time exceeds `retention`.
pub async fn purge_expired_cast_files(
    dir: &std::path::Path,
    retention: std::time::Duration,
) -> std::io::Result<u64> {
    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let now = std::time::SystemTime::now();
    let mut purged = 0u64;
    while let Some(entry) = entries.next_entry().await? {
        let meta = match entry.metadata().await {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_file()
            && entry.path().extension().and_then(|s| s.to_str()) == Some("cast")
            && let Ok(modified) = meta.modified()
            && let Ok(age) = now.duration_since(modified)
            && age > retention
            && tokio::fs::remove_file(entry.path()).await.is_ok()
        {
            purged += 1;
        }
    }
    Ok(purged)
}
