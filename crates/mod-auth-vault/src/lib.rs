use aes_gcm::aead::{Aead, Generate, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use async_trait::async_trait;
use bastion_core::model::{
    AuthClaims, AuthType, ChangePasswordRequest, CreateCredentialRequest, CreateUserRequest,
    CreateUserResponse, CredentialSecretPayload, CredentialSummary, DecryptedCredential,
    GrantEntry, LoginRequest, LoginResponse, SealedCredentialRecord, TicketResponse,
    UpdateCredentialRequest, UpdateUserRequest, UserPublic, UserRole, WsTicketData,
};
use bastion_core::traits::{ConfigServiceRef, SqliteServiceRef, VaultService, VaultServiceRef};
use bastion_core::{BastionError, BastionResult};
use chrono::Utc;
use dashmap::DashMap;
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation};
use modorch::prelude::*;
use modorch::{ComponentConfig, IntervalSpec, ServicePublisher, TaskScheduler, TickPolicy};
use rand::Rng;
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};
use totp_rs::{Algorithm as TotpAlg, Builder as TotpBuilder, Totp};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

const NONCE_LEN: usize = 12;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ZeroizedKey(pub [u8; 32]);

#[derive(Clone, Default)]
pub struct AuthVaultFactory {
    override_master_key: Option<String>,
    override_jwt_secret: Option<String>,
}

impl AuthVaultFactory {
    pub fn with_secrets(master_key: impl Into<String>, jwt_secret: impl Into<String>) -> Self {
        Self {
            override_master_key: Some(master_key.into()),
            override_jwt_secret: Some(jwt_secret.into()),
        }
    }
}

impl InitiatorFactory for AuthVaultFactory {
    fn descriptor(&self) -> ComponentDescriptor {
        let mut d = ComponentDescriptor::new(ComponentRef::initiator("auth-vault"));
        d.requires.push(ComponentRef::initiator("config-store"));
        d.requires.push(ComponentRef::initiator("sqlite-store"));
        d
    }

    fn create(&self, _: &ComponentConfig) -> FrameworkResult<Box<dyn Initiator>> {
        Ok(Box::new(AuthVaultInitiator {
            override_master_key: self.override_master_key.clone(),
            override_jwt_secret: self.override_jwt_secret.clone(),
            inner: None,
        }))
    }
}

struct TicketEntry {
    data: WsTicketData,
    expires_at: Instant,
}

struct AuthVaultInner {
    sqlite: ServiceHandle<SqliteServiceRef>,
    kek: ZeroizedKey,
    key_version: i64,
    jwt_secret: ZeroizedKey,
    ws_ticket_ttl_sec: u64,
    ws_tickets: DashMap<String, TicketEntry>,
    login_attempts: DashMap<String, VecDeque<Instant>>,
}

pub fn seal_bytes(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> BastionResult<Vec<u8>> {
    let key_arr = Key::<Aes256Gcm>::try_from(key.as_slice())
        .map_err(|_| BastionError::Crypto("invalid key length".into()))?;
    let cipher = Aes256Gcm::new(&key_arr);
    let nonce = Nonce::generate();
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| BastionError::Crypto(format!("encrypt failed: {e}")))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn open_bytes(key: &[u8; 32], blob: &[u8], aad: &[u8]) -> BastionResult<Vec<u8>> {
    if blob.len() <= NONCE_LEN {
        return Err(BastionError::Crypto("ciphertext blob too short".into()));
    }
    let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
    let key_arr = Key::<Aes256Gcm>::try_from(key.as_slice())
        .map_err(|_| BastionError::Crypto("invalid key length".into()))?;
    let cipher = Aes256Gcm::new(&key_arr);
    let nonce = Nonce::try_from(nonce_bytes)
        .map_err(|_| BastionError::Crypto("invalid nonce length".into()))?;
    cipher
        .decrypt(&nonce, Payload { msg: ct, aad })
        .map_err(|_| BastionError::Crypto("decryption or authentication tag failed".into()))
}

pub fn derive_kek_sync(
    master_key: &str,
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> BastionResult<ZeroizedKey> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| BastionError::Crypto(format!("invalid argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(master_key.as_bytes(), salt, &mut out)
        .map_err(|e| BastionError::Crypto(format!("argon2id KEK derivation failed: {e}")))?;
    Ok(ZeroizedKey(out))
}

fn build_totp(secret_bytes: Vec<u8>, account_name: &str) -> BastionResult<Totp> {
    TotpBuilder::new()
        .with_algorithm(TotpAlg::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret_bytes)
        .with_issuer(Some("SSHWard".to_string()))
        .with_account_name(account_name.to_string())
        .build()
        .map_err(|e| BastionError::Crypto(format!("totp build error: {e}")))
}

fn hash_secret_for_jwt(raw: &str) -> ZeroizedKey {
    let mut out = [0u8; 32];
    if raw.is_empty() {
        rand::rng().fill_bytes(&mut out);
    } else {
        let digest = Sha256::digest(raw.as_bytes());
        out.copy_from_slice(&digest);
    }
    ZeroizedKey(out)
}

impl AuthVaultInner {
    fn check_rate_limit(&self, key: &str) -> BastionResult<()> {
        const WINDOW: Duration = Duration::from_secs(60);
        const MAX_ATTEMPTS: usize = 20;
        let now = Instant::now();
        let mut entry = self.login_attempts.entry(key.to_string()).or_default();
        while let Some(&front) = entry.front() {
            if now.duration_since(front) > WINDOW {
                entry.pop_front();
            } else {
                break;
            }
        }
        if entry.len() >= MAX_ATTEMPTS {
            return Err(BastionError::RateLimited(
                "too many login attempts, try again later".into(),
            ));
        }
        entry.push_back(now);
        Ok(())
    }
}

#[async_trait]
impl VaultService for AuthVaultInner {
    async fn login(
        &self,
        req: LoginRequest,
        client_ip: &str,
        tasks: &TaskScheduler,
    ) -> BastionResult<LoginResponse> {
        self.check_rate_limit(&format!("{client_ip}:{}", req.username))?;

        let row = {
            let lease = self.sqlite.acquire()?;
            sqlx::query(
                "SELECT id, username, password_hash, role, totp_secret_enc, totp_enabled, disabled, created_at
                 FROM users WHERE username = ?",
            )
            .bind(&req.username)
            .fetch_optional(lease.0.pool())
            .await?
        };

        let row = row.ok_or_else(|| BastionError::Unauthorized("invalid credentials".into()))?;
        let disabled: i64 = row.get("disabled");
        if disabled != 0 {
            return Err(BastionError::Forbidden("user account is disabled".into()));
        }

        let user_id: String = row.get("id");
        let username: String = row.get("username");
        let password_hash: String = row.get("password_hash");
        let role_str: String = row.get("role");
        let role = UserRole::parse(&role_str)
            .ok_or_else(|| BastionError::Internal(format!("invalid stored role: {role_str}")))?;
        let totp_enabled = row.get::<i64, _>("totp_enabled") != 0;
        let totp_secret_enc: Option<Vec<u8>> = row.get("totp_secret_enc");
        let created_at: i64 = row.get("created_at");

        let candidate_pw = req.password;
        let verified = tasks
            .spawn_cpu(move |_| {
                let parsed = PasswordHash::new(&password_hash)
                    .map_err(|e| FrameworkError::InvalidConfig(format!("invalid phc hash: {e}")))?;
                Ok(Argon2::default()
                    .verify_password(candidate_pw.as_bytes(), &parsed)
                    .is_ok())
            })
            .map_err(|e| BastionError::Internal(e.to_string()))?
            .wait_finished()
            .await
            .map_err(|e| BastionError::Internal(e.to_string()))?;

        if !verified {
            return Err(BastionError::Unauthorized("invalid credentials".into()));
        }

        if totp_enabled {
            let enc = totp_secret_enc
                .ok_or_else(|| BastionError::Internal("totp enabled but secret missing".into()))?;
            let aad = format!("totp:{user_id}");
            let mut secret_bytes = open_bytes(&self.kek.0, &enc, aad.as_bytes())?;
            let totp = build_totp(secret_bytes.clone(), &username)?;
            secret_bytes.zeroize();

            let code = req
                .totp_code
                .as_deref()
                .ok_or_else(|| BastionError::Unauthorized("totp_code required".into()))?;
            if totp.check_current(code).is_none() {
                return Err(BastionError::Unauthorized("invalid totp_code".into()));
            }
        }

        let now = Utc::now().timestamp() as usize;
        let claims = AuthClaims {
            sub: user_id.clone(),
            username: username.clone(),
            role,
            iat: now,
            exp: now + 3600 * 12,
        };
        let enc_key = EncodingKey::from_secret(&self.jwt_secret.0)
            .map_err(|e| BastionError::Crypto(format!("jwt key error: {e}")))?;
        let token = jsonwebtoken::encode(&Header::default(), &claims, &enc_key)
            .map_err(|e| BastionError::Crypto(format!("jwt encode failed: {e}")))?;

        Ok(LoginResponse {
            token,
            user: UserPublic {
                id: user_id,
                username,
                role,
                totp_enabled,
                disabled: false,
                created_at,
            },
        })
    }

    fn verify_jwt(&self, token: &str) -> BastionResult<AuthClaims> {
        let dec_key = DecodingKey::from_secret(&self.jwt_secret.0)
            .map_err(|e| BastionError::Crypto(format!("jwt key error: {e}")))?;
        let data = jsonwebtoken::decode::<AuthClaims>(token, &dec_key, &Validation::default())
            .map_err(|e| BastionError::Unauthorized(format!("invalid token: {e}")))?;
        Ok(data.claims)
    }

    async fn authenticate_token(&self, token: &str) -> BastionResult<AuthClaims> {
        let mut claims = self.verify_jwt(token)?;
        let row = {
            let lease = self.sqlite.acquire()?;
            sqlx::query("SELECT role, disabled FROM users WHERE id = ?")
                .bind(&claims.sub)
                .fetch_optional(lease.0.pool())
                .await?
        };
        let row = row.ok_or_else(|| BastionError::Unauthorized("user no longer exists".into()))?;
        if row.get::<i64, _>("disabled") != 0 {
            return Err(BastionError::Forbidden("user account is disabled".into()));
        }
        let role_str: String = row.get("role");
        claims.role = UserRole::parse(&role_str)
            .ok_or_else(|| BastionError::Internal(format!("invalid stored role: {role_str}")))?;
        Ok(claims)
    }

    async fn list_users(&self) -> BastionResult<Vec<UserPublic>> {
        let lease = self.sqlite.acquire()?;
        let rows = sqlx::query(
            "SELECT id, username, role, totp_enabled, disabled, created_at FROM users ORDER BY created_at DESC",
        )
        .fetch_all(lease.0.pool())
        .await?;

        Ok(rows
            .into_iter()
            .filter_map(|r| {
                let role = UserRole::parse(r.get("role"))?;
                Some(UserPublic {
                    id: r.get("id"),
                    username: r.get("username"),
                    role,
                    totp_enabled: r.get::<i64, _>("totp_enabled") != 0,
                    disabled: r.get::<i64, _>("disabled") != 0,
                    created_at: r.get("created_at"),
                })
            })
            .collect())
    }

    async fn get_user(&self, user_id: &str) -> BastionResult<UserPublic> {
        let lease = self.sqlite.acquire()?;
        let r = sqlx::query(
            "SELECT id, username, role, totp_enabled, disabled, created_at FROM users WHERE id = ?",
        )
        .bind(user_id)
        .fetch_optional(lease.0.pool())
        .await?
        .ok_or_else(|| BastionError::NotFound("user not found".into()))?;
        let role = UserRole::parse(r.get("role"))
            .ok_or_else(|| BastionError::Internal("invalid stored role".into()))?;
        Ok(UserPublic {
            id: r.get("id"),
            username: r.get("username"),
            role,
            totp_enabled: r.get::<i64, _>("totp_enabled") != 0,
            disabled: r.get::<i64, _>("disabled") != 0,
            created_at: r.get("created_at"),
        })
    }

    async fn create_user(
        &self,
        req: CreateUserRequest,
        tasks: &TaskScheduler,
    ) -> BastionResult<CreateUserResponse> {
        if req.username.trim().is_empty() || req.password.len() < 6 {
            return Err(BastionError::BadRequest(
                "username must be non-empty and password >= 6 chars".into(),
            ));
        }
        let user_id = Uuid::new_v4().to_string();
        let raw_pw = req.password;
        let pw_hash = tasks
            .spawn_cpu(move |_| {
                Argon2::default()
                    .hash_password(raw_pw.as_bytes())
                    .map(|h| h.to_string())
                    .map_err(|e| {
                        FrameworkError::InvalidConfig(format!("hash password failed: {e}"))
                    })
            })
            .map_err(|e| BastionError::Internal(e.to_string()))?
            .wait_finished()
            .await
            .map_err(|e| BastionError::Internal(e.to_string()))?;

        let (totp_enc, totp_b32) = if req.enable_totp {
            let mut secret = [0u8; 20];
            rand::rng().fill_bytes(&mut secret);
            let aad = format!("totp:{user_id}");
            let enc = seal_bytes(&self.kek.0, &secret, aad.as_bytes())?;
            let b32 = base32::encode(base32::Alphabet::Rfc4648 { padding: false }, &secret);
            secret.zeroize();
            (Some(enc), Some(b32))
        } else {
            (None, None)
        };

        let now = Utc::now().timestamp();
        let lease = self.sqlite.acquire()?;
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, role, totp_secret_enc, totp_enabled, disabled, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)",
        )
        .bind(&user_id)
        .bind(&req.username)
        .bind(&pw_hash)
        .bind(req.role.as_str())
        .bind(&totp_enc)
        .bind(if req.enable_totp { 1 } else { 0 })
        .bind(now)
        .bind(now)
        .execute(lease.0.pool())
        .await
        .map_err(|e| BastionError::from_sqlx_write("create user failed", e))?;

        Ok(CreateUserResponse {
            user: UserPublic {
                id: user_id,
                username: req.username,
                role: req.role,
                totp_enabled: req.enable_totp,
                disabled: false,
                created_at: now,
            },
            totp_secret_base32: totp_b32,
        })
    }

    async fn update_user(
        &self,
        user_id: &str,
        req: UpdateUserRequest,
        tasks: &TaskScheduler,
    ) -> BastionResult<UserPublic> {
        let existing = self.get_user(user_id).await?;
        let new_role = req.role.unwrap_or(existing.role);
        let new_disabled = req.disabled.unwrap_or(existing.disabled);
        let reset_totp = req.reset_totp.unwrap_or(false);

        let new_pw_hash = if let Some(raw_pw) = req.password {
            if raw_pw.len() < 6 {
                return Err(BastionError::BadRequest(
                    "password must be >= 6 chars".into(),
                ));
            }
            let hash = tasks
                .spawn_cpu(move |_| {
                    Argon2::default()
                        .hash_password(raw_pw.as_bytes())
                        .map(|h| h.to_string())
                        .map_err(|e| {
                            FrameworkError::InvalidConfig(format!("hash password failed: {e}"))
                        })
                })
                .map_err(|e| BastionError::Internal(e.to_string()))?
                .wait_finished()
                .await
                .map_err(|e| BastionError::Internal(e.to_string()))?;
            Some(hash)
        } else {
            None
        };

        let now = Utc::now().timestamp();
        let lease = self.sqlite.acquire()?;
        sqlx::query(
            "UPDATE users
             SET role = ?,
                 disabled = ?,
                 password_hash = COALESCE(?, password_hash),
                 totp_enabled = CASE WHEN ? THEN 0 ELSE totp_enabled END,
                 totp_secret_enc = CASE WHEN ? THEN NULL ELSE totp_secret_enc END,
                 updated_at = ?
             WHERE id = ?",
        )
        .bind(new_role.as_str())
        .bind(if new_disabled { 1 } else { 0 })
        .bind(&new_pw_hash)
        .bind(if reset_totp { 1 } else { 0 })
        .bind(if reset_totp { 1 } else { 0 })
        .bind(now)
        .bind(user_id)
        .execute(lease.0.pool())
        .await?;

        self.get_user(user_id).await
    }

    async fn change_own_password(
        &self,
        user_id: &str,
        req: ChangePasswordRequest,
        client_ip: &str,
        tasks: &TaskScheduler,
    ) -> BastionResult<()> {
        if req.new_password.len() < 6 {
            return Err(BastionError::BadRequest(
                "new_password must be >= 6 chars".into(),
            ));
        }
        let row = {
            let lease = self.sqlite.acquire()?;
            sqlx::query("SELECT password_hash, disabled FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_optional(lease.0.pool())
                .await?
        }
        .ok_or_else(|| BastionError::NotFound("user not found".into()))?;
        if row.get::<i64, _>("disabled") != 0 {
            return Err(BastionError::Forbidden("user account is disabled".into()));
        }

        let current_hash: String = row.get("password_hash");
        let candidate_cur = req.current_password;
        let verified = tasks
            .spawn_cpu(move |_| {
                let parsed = PasswordHash::new(&current_hash)
                    .map_err(|e| FrameworkError::InvalidConfig(format!("invalid phc hash: {e}")))?;
                Ok(Argon2::default()
                    .verify_password(candidate_cur.as_bytes(), &parsed)
                    .is_ok())
            })
            .map_err(|e| BastionError::Internal(e.to_string()))?
            .wait_finished()
            .await
            .map_err(|e| BastionError::Internal(e.to_string()))?;

        if !verified {
            return Err(BastionError::Unauthorized(
                "current password is incorrect".into(),
            ));
        }

        let new_pw = req.new_password;
        let new_hash = tasks
            .spawn_cpu(move |_| {
                Argon2::default()
                    .hash_password(new_pw.as_bytes())
                    .map(|h| h.to_string())
                    .map_err(|e| {
                        FrameworkError::InvalidConfig(format!("hash password failed: {e}"))
                    })
            })
            .map_err(|e| BastionError::Internal(e.to_string()))?
            .wait_finished()
            .await
            .map_err(|e| BastionError::Internal(e.to_string()))?;

        let now = Utc::now().timestamp();
        let evt_id = Uuid::new_v4().to_string();
        let lease = self.sqlite.acquire()?;
        let mut tx = lease.0.pool().begin_with("BEGIN IMMEDIATE").await?;
        if let Err(e) =
            sqlx::query("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
                .bind(&new_hash)
                .bind(now)
                .bind(user_id)
                .execute(&mut *tx)
                .await
        {
            let _ = tx.rollback().await;
            return Err(e.into());
        }
        if let Err(e) = sqlx::query(
            "INSERT INTO audit_events (id, session_id, user_id, asset_id, event_type, detail_json, client_ip, created_at)
             VALUES (?, NULL, ?, NULL, 'password_changed', '{\"self_service\":true}', ?, ?)",
        )
        .bind(&evt_id)
        .bind(user_id)
        .bind(client_ip)
        .bind(now)
        .execute(&mut *tx)
        .await
        {
            let _ = tx.rollback().await;
            return Err(e.into());
        }
        tx.commit().await?;
        Ok(())
    }

    async fn delete_user(&self, user_id: &str) -> BastionResult<()> {
        let lease = self.sqlite.acquire()?;
        let res = sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(user_id)
            .execute(lease.0.pool())
            .await
            .map_err(|e| BastionError::from_sqlx_write("cannot delete user", e))?;
        if res.rows_affected() == 0 {
            return Err(BastionError::NotFound("user not found".into()));
        }
        Ok(())
    }

    async fn list_grants(&self, user_id: &str) -> BastionResult<Vec<GrantEntry>> {
        self.get_user(user_id).await?;
        let lease = self.sqlite.acquire()?;
        let rows = sqlx::query(
            "SELECT asset_id, allow_sftp FROM user_asset_grants WHERE user_id = ? ORDER BY created_at ASC",
        )
        .bind(user_id)
        .fetch_all(lease.0.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| GrantEntry {
                asset_id: r.get("asset_id"),
                allow_sftp: r.get::<i64, _>("allow_sftp") != 0,
            })
            .collect())
    }

    async fn update_grants(&self, user_id: &str, grants: Vec<GrantEntry>) -> BastionResult<()> {
        let lease = self.sqlite.acquire()?;
        let mut tx = lease.0.pool().begin_with("BEGIN IMMEDIATE").await?;
        if let Err(e) = sqlx::query("DELETE FROM user_asset_grants WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await
        {
            let _ = tx.rollback().await;
            return Err(e.into());
        }

        let now = Utc::now().timestamp();
        for g in grants {
            if let Err(e) = sqlx::query(
                "INSERT INTO user_asset_grants (user_id, asset_id, allow_sftp, created_at) VALUES (?, ?, ?, ?)",
            )
            .bind(user_id)
            .bind(&g.asset_id)
            .bind(if g.allow_sftp { 1 } else { 0 })
            .bind(now)
            .execute(&mut *tx)
            .await
            {
                let _ = tx.rollback().await;
                return Err(BastionError::from_sqlx_write("update grants failed", e));
            }
        }
        tx.commit().await?;
        Ok(())
    }

    fn seal_credential(
        &self,
        req: CreateCredentialRequest,
    ) -> BastionResult<SealedCredentialRecord> {
        let name = req.name.trim().to_string();
        if name.is_empty() {
            return Err(BastionError::BadRequest(
                "credential name must be non-empty".into(),
            ));
        }
        let username = req.username.trim().to_string();
        if username.is_empty() {
            return Err(BastionError::BadRequest(
                "credential username must be non-empty".into(),
            ));
        }
        let secret_empty = match req.auth_type {
            AuthType::Password => req.secret.is_empty(),
            AuthType::PrivateKey => req.secret.trim().is_empty(),
        };
        if secret_empty {
            return Err(BastionError::BadRequest(
                "credential secret must be non-empty".into(),
            ));
        }
        let passphrase = match req.auth_type {
            AuthType::Password => None,
            AuthType::PrivateKey => req.passphrase.filter(|p| !p.is_empty()),
        };

        let cred_id = Uuid::new_v4().to_string();
        let mut dek = [0u8; 32];
        rand::rng().fill_bytes(&mut dek);

        let dek_aad = format!("dek:{cred_id}:{}", self.key_version);
        let dek_enc = seal_bytes(&self.kek.0, &dek, dek_aad.as_bytes())?;

        let payload = CredentialSecretPayload {
            secret: req.secret,
            passphrase,
        };
        let mut payload_json = serde_json::to_vec(&payload)
            .map_err(|e| BastionError::Crypto(format!("serialize payload failed: {e}")))?;
        let payload_aad = format!("payload:{cred_id}");
        let payload_enc = seal_bytes(&dek, &payload_json, payload_aad.as_bytes())?;
        payload_json.zeroize();
        dek.zeroize();

        Ok(SealedCredentialRecord {
            id: cred_id,
            name,
            auth_type: req.auth_type,
            username,
            key_version: self.key_version,
            dek_enc,
            payload_enc,
            created_at: Utc::now().timestamp(),
        })
    }

    async fn create_credential(
        &self,
        req: CreateCredentialRequest,
        _tasks: &TaskScheduler,
    ) -> BastionResult<CredentialSummary> {
        let sealed = self.seal_credential(req)?;
        let lease = self.sqlite.acquire()?;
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
        .execute(lease.0.pool())
        .await
        .map_err(|e| BastionError::from_sqlx_write("create credential failed", e))?;

        Ok(CredentialSummary {
            id: sealed.id,
            name: sealed.name,
            auth_type: sealed.auth_type,
            username: sealed.username,
            key_version: sealed.key_version,
            version: 1,
            created_at: sealed.created_at,
        })
    }

    async fn update_credential(
        &self,
        credential_id: &str,
        req: UpdateCredentialRequest,
    ) -> BastionResult<CredentialSummary> {
        let existing = self.decrypt_credential(credential_id).await?;
        let row = {
            let lease = self.sqlite.acquire()?;
            sqlx::query("SELECT name, auth_type, created_at FROM credentials WHERE id = ?")
                .bind(credential_id)
                .fetch_optional(lease.0.pool())
                .await?
                .ok_or_else(|| BastionError::NotFound("credential not found".into()))?
        };
        let old_name: String = row.get("name");
        let auth_type_str: String = row.get("auth_type");
        let created_at: i64 = row.get("created_at");
        let existing_auth_type = AuthType::parse(&auth_type_str)
            .ok_or_else(|| BastionError::Internal("invalid stored auth_type".into()))?;
        let auth_type = req.auth_type.unwrap_or(existing_auth_type);
        let secret_provided = req.secret.as_deref().is_some_and(|s| !s.trim().is_empty());
        if auth_type != existing_auth_type && !secret_provided {
            return Err(BastionError::BadRequest(
                "changing auth_type requires providing a new secret".into(),
            ));
        }

        let new_name = req.name.unwrap_or(old_name);
        let new_username = req.username.unwrap_or_else(|| existing.username.clone());
        let new_secret = match req.secret {
            Some(s) if !s.is_empty() => s,
            _ => existing.payload.secret.clone(),
        };
        let new_passphrase = if auth_type == AuthType::Password {
            None
        } else {
            match req.passphrase {
                Some(p) => p,
                None => existing.payload.passphrase.clone(),
            }
        };
        let new_version = existing.version + 1;

        let mut dek = [0u8; 32];
        rand::rng().fill_bytes(&mut dek);
        let dek_aad = format!("dek:{credential_id}:{}", self.key_version);
        let dek_enc = seal_bytes(&self.kek.0, &dek, dek_aad.as_bytes())?;

        let payload = CredentialSecretPayload {
            secret: new_secret,
            passphrase: new_passphrase,
        };
        let mut payload_json = serde_json::to_vec(&payload)
            .map_err(|e| BastionError::Crypto(format!("serialize payload failed: {e}")))?;
        let payload_aad = format!("payload:{credential_id}");
        let payload_enc = seal_bytes(&dek, &payload_json, payload_aad.as_bytes())?;
        payload_json.zeroize();
        dek.zeroize();

        let now = Utc::now().timestamp();
        let lease = self.sqlite.acquire()?;
        sqlx::query(
            "UPDATE credentials
             SET name = ?, auth_type = ?, username = ?, key_version = ?, dek_enc = ?, payload_enc = ?, version = ?, updated_at = ?
             WHERE id = ?",
        )
        .bind(&new_name)
        .bind(auth_type.as_str())
        .bind(&new_username)
        .bind(self.key_version)
        .bind(&dek_enc)
        .bind(&payload_enc)
        .bind(new_version)
        .bind(now)
        .bind(credential_id)
        .execute(lease.0.pool())
        .await
        .map_err(|e| BastionError::from_sqlx_write("update credential failed", e))?;

        Ok(CredentialSummary {
            id: credential_id.to_string(),
            name: new_name,
            auth_type,
            username: new_username,
            key_version: self.key_version,
            version: new_version,
            created_at,
        })
    }

    async fn delete_credential(&self, credential_id: &str) -> BastionResult<()> {
        let lease = self.sqlite.acquire()?;
        let res = sqlx::query("DELETE FROM credentials WHERE id = ?")
            .bind(credential_id)
            .execute(lease.0.pool())
            .await
            .map_err(|e| BastionError::from_sqlx_write("cannot delete credential", e))?;
        if res.rows_affected() == 0 {
            return Err(BastionError::NotFound("credential not found".into()));
        }
        Ok(())
    }

    async fn list_credentials(&self) -> BastionResult<Vec<CredentialSummary>> {
        let lease = self.sqlite.acquire()?;
        let rows = sqlx::query(
            "SELECT id, name, auth_type, username, key_version, version, created_at FROM credentials ORDER BY created_at DESC",
        )
        .fetch_all(lease.0.pool())
        .await?;

        Ok(rows
            .into_iter()
            .filter_map(|r| {
                let auth_type = AuthType::parse(r.get("auth_type"))?;
                Some(CredentialSummary {
                    id: r.get("id"),
                    name: r.get("name"),
                    auth_type,
                    username: r.get("username"),
                    key_version: r.get("key_version"),
                    version: r.get("version"),
                    created_at: r.get("created_at"),
                })
            })
            .collect())
    }

    async fn decrypt_credential(&self, credential_id: &str) -> BastionResult<DecryptedCredential> {
        let row = {
            let lease = self.sqlite.acquire()?;
            sqlx::query(
                "SELECT id, auth_type, username, key_version, dek_enc, payload_enc, version
                 FROM credentials WHERE id = ?",
            )
            .bind(credential_id)
            .fetch_optional(lease.0.pool())
            .await?
        };
        let row = row.ok_or_else(|| BastionError::NotFound("credential not found".into()))?;
        let key_version: i64 = row.get("key_version");
        if key_version != self.key_version {
            return Err(BastionError::Crypto(format!(
                "credential key_version {key_version} does not match active {}",
                self.key_version
            )));
        }

        let dek_enc: Vec<u8> = row.get("dek_enc");
        let payload_enc: Vec<u8> = row.get("payload_enc");
        let dek_aad = format!("dek:{credential_id}:{key_version}");
        let mut dek_vec = open_bytes(&self.kek.0, &dek_enc, dek_aad.as_bytes())?;
        if dek_vec.len() != 32 {
            dek_vec.zeroize();
            return Err(BastionError::Crypto("invalid DEK length".into()));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&dek_vec);
        dek_vec.zeroize();

        let payload_aad = format!("payload:{credential_id}");
        let mut payload_bytes = open_bytes(&dek, &payload_enc, payload_aad.as_bytes())?;
        dek.zeroize();

        let payload: CredentialSecretPayload = serde_json::from_slice(&payload_bytes)
            .map_err(|e| BastionError::Crypto(format!("invalid payload json: {e}")))?;
        payload_bytes.zeroize();

        Ok(DecryptedCredential {
            id: row.get("id"),
            auth_type: row.get("auth_type"),
            username: row.get("username"),
            version: row.get("version"),
            payload,
        })
    }

    async fn check_asset_access(
        &self,
        user_id: &str,
        role: UserRole,
        asset_id: &str,
        require_sftp: bool,
    ) -> BastionResult<bool> {
        if role == UserRole::Admin {
            return Ok(true);
        }
        let lease = self.sqlite.acquire()?;
        let row = sqlx::query(
            "SELECT allow_sftp FROM user_asset_grants WHERE user_id = ? AND asset_id = ?",
        )
        .bind(user_id)
        .bind(asset_id)
        .fetch_optional(lease.0.pool())
        .await?;

        match row {
            None => Ok(false),
            Some(r) => {
                if require_sftp {
                    Ok(r.get::<i64, _>("allow_sftp") != 0)
                } else {
                    Ok(true)
                }
            }
        }
    }

    fn issue_ws_ticket(
        &self,
        claims: &AuthClaims,
        asset_id: &str,
        client_ip: &str,
    ) -> TicketResponse {
        // 清理过期 ticket
        let now = Instant::now();
        self.ws_tickets.retain(|_, v| v.expires_at > now);

        let ticket = Uuid::new_v4().to_string();
        self.ws_tickets.insert(
            ticket.clone(),
            TicketEntry {
                data: WsTicketData {
                    user_id: claims.sub.clone(),
                    username: claims.username.clone(),
                    role: claims.role,
                    asset_id: asset_id.to_string(),
                    client_ip: client_ip.to_string(),
                },
                expires_at: now + Duration::from_secs(self.ws_ticket_ttl_sec),
            },
        );
        TicketResponse {
            ticket,
            expires_in_sec: self.ws_ticket_ttl_sec,
        }
    }

    fn consume_ws_ticket(
        &self,
        ticket: &str,
        asset_id: &str,
        client_ip: &str,
    ) -> BastionResult<WsTicketData> {
        let Some((_, entry)) = self.ws_tickets.remove(ticket) else {
            return Err(BastionError::Unauthorized(
                "invalid or consumed ws ticket".into(),
            ));
        };
        if Instant::now() > entry.expires_at {
            return Err(BastionError::Unauthorized("ws ticket expired".into()));
        }
        if entry.data.asset_id != asset_id || entry.data.client_ip != client_ip {
            return Err(BastionError::Forbidden(
                "ws ticket asset or client_ip mismatch".into(),
            ));
        }
        Ok(entry.data)
    }
}

struct AuthVaultInitiator {
    override_master_key: Option<String>,
    override_jwt_secret: Option<String>,
    inner: Option<Arc<AuthVaultInner>>,
}

#[async_trait]
impl Lifecycle for AuthVaultInitiator {
    async fn setup(&mut self, ctx: &SetupContext) -> FrameworkResult<()> {
        let cfg_handle = ctx
            .services
            .get::<ConfigServiceRef>(&ComponentRef::initiator("config-store"), "config")?;
        let server_cfg = {
            let lease = cfg_handle.acquire()?;
            lease.0.config().server.clone()
        };
        let sqlite = ctx
            .services
            .get::<SqliteServiceRef>(&ComponentRef::initiator("sqlite-store"), "sqlite")?;

        let master_key = match &self.override_master_key {
            Some(k) => k.clone(),
            None => match std::env::var(&server_cfg.master_key_env) {
                Ok(v) if !v.trim().is_empty() => v,
                _ if server_cfg.allow_insecure_dev_defaults => {
                    tracing::warn!(
                        env = %server_cfg.master_key_env,
                        "allow_insecure_dev_defaults=true; using development master key fallback"
                    );
                    "sshward-dev-insecure-master-key-change-me".into()
                }
                _ => {
                    return Err(FrameworkError::InvalidConfig(format!(
                        "required master key env '{}' is missing or empty",
                        server_cfg.master_key_env
                    )));
                }
            },
        };
        let jwt_raw = match &self.override_jwt_secret {
            Some(s) => s.clone(),
            None => match std::env::var(&server_cfg.jwt_secret_env) {
                Ok(v) if !v.trim().is_empty() => v,
                _ if server_cfg.allow_insecure_dev_defaults => {
                    tracing::warn!(
                        env = %server_cfg.jwt_secret_env,
                        "allow_insecure_dev_defaults=true; using development jwt secret fallback"
                    );
                    "sshward-dev-insecure-jwt-secret-change-me".into()
                }
                _ => {
                    return Err(FrameworkError::InvalidConfig(format!(
                        "required jwt secret env '{}' is missing or empty",
                        server_cfg.jwt_secret_env
                    )));
                }
            },
        };

        let (key_version, kdf_salt) = {
            let lease = sqlite.acquire()?;
            let row = sqlx::query(
                "SELECT key_version, kdf_salt FROM vault_meta ORDER BY key_version DESC LIMIT 1",
            )
            .fetch_optional(lease.0.pool())
            .await
            .map_err(|e| FrameworkError::InvalidConfig(format!("vault_meta query failed: {e}")))?;

            if let Some(r) = row {
                (
                    r.get::<i64, _>("key_version"),
                    r.get::<Vec<u8>, _>("kdf_salt"),
                )
            } else {
                let mut salt = vec![0u8; 16];
                rand::rng().fill_bytes(&mut salt);
                let now = Utc::now().timestamp();
                sqlx::query(
                    "INSERT INTO vault_meta (key_version, kdf_algorithm, kdf_salt, kdf_params_json, created_at)
                     VALUES (1, 'argon2id', ?, '{\"m_cost\":65536,\"t_cost\":3,\"p_cost\":1}', ?)",
                )
                .bind(&salt)
                .bind(now)
                .execute(lease.0.pool())
                .await
                .map_err(|e| {
                    FrameworkError::InvalidConfig(format!("vault_meta init failed: {e}"))
                })?;
                (1i64, salt)
            }
        };

        // 在 TaskScheduler::spawn_cpu 执行 Argon2id 派生 KEK
        let kek = ctx
            .tasks
            .spawn_cpu(move |_| {
                derive_kek_sync(&master_key, &kdf_salt, 65536, 3, 1)
                    .map_err(|e| FrameworkError::InvalidConfig(e.to_string()))
            })?
            .wait_finished()
            .await?;

        // 首次空库自动初始化引导管理员账号
        let user_count: i64 = {
            let lease = sqlite.acquire()?;
            sqlx::query_scalar("SELECT COUNT(*) FROM users")
                .fetch_one(lease.0.pool())
                .await
                .map_err(|e| FrameworkError::InvalidConfig(format!("count users failed: {e}")))?
        };
        if user_count == 0 {
            let init_user =
                std::env::var("SSHWARD_INIT_ADMIN_USER").unwrap_or_else(|_| "admin".into());
            let init_pass = std::env::var("SSHWARD_INIT_ADMIN_PASSWORD")
                .unwrap_or_else(|_| "Admin@123456".into());
            let pw_hash = ctx
                .tasks
                .spawn_cpu(move |_| {
                    Argon2::default()
                        .hash_password(init_pass.as_bytes())
                        .map(|h| h.to_string())
                        .map_err(|e| FrameworkError::InvalidConfig(e.to_string()))
                })?
                .wait_finished()
                .await?;
            let now = Utc::now().timestamp();
            let lease = sqlite.acquire()?;
            sqlx::query(
                "INSERT INTO users (id, username, password_hash, role, totp_enabled, disabled, created_at, updated_at)
                 VALUES (?, ?, ?, 'admin', 0, 0, ?, ?)",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(&init_user)
            .bind(&pw_hash)
            .bind(now)
            .bind(now)
            .execute(lease.0.pool())
            .await
            .map_err(|e| FrameworkError::InvalidConfig(format!("bootstrap admin failed: {e}")))?;
            tracing::info!(username = %init_user, "bootstrapped initial admin account");
        }

        self.inner = Some(Arc::new(AuthVaultInner {
            sqlite,
            kek,
            key_version,
            jwt_secret: hash_secret_for_jwt(&jwt_raw),
            ws_ticket_ttl_sec: server_cfg.ws_ticket_ttl_sec,
            ws_tickets: DashMap::new(),
            login_attempts: DashMap::new(),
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
                    let now = Instant::now();
                    inner.ws_tickets.retain(|_, v| v.expires_at > now);
                    inner.login_attempts.retain(|_, deque| {
                        while let Some(&front) = deque.front() {
                            if now.duration_since(front) > Duration::from_secs(60) {
                                deque.pop_front();
                            } else {
                                break;
                            }
                        }
                        !deque.is_empty()
                    });
                    Ok(())
                })
            }),
        )?;
        Ok(())
    }
}

#[async_trait]
impl Initiator for AuthVaultInitiator {
    fn descriptor(&self) -> ComponentDescriptor {
        AuthVaultFactory::default().descriptor()
    }

    fn export_services(&self, publisher: &mut ServicePublisher) -> FrameworkResult<()> {
        let inner = self
            .inner
            .as_ref()
            .ok_or_else(|| FrameworkError::ServiceUnavailable("vault".into()))?
            .clone();
        let svc: Arc<dyn VaultService> = inner;
        publisher.publish("vault", Arc::new(VaultServiceRef(svc)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_encryption_roundtrip_and_aad_protection() {
        let kek = [7u8; 32];
        let mut dek = [42u8; 32];
        let cred_id = "cred-1";
        let dek_enc = seal_bytes(&kek, &dek, format!("dek:{cred_id}:1").as_bytes()).unwrap();
        let payload_enc = seal_bytes(
            &dek,
            b"secret-key-pem",
            format!("payload:{cred_id}").as_bytes(),
        )
        .unwrap();
        dek.zeroize();

        // 两个密文各自拥有 12B nonce，不可能相同
        assert_ne!(&dek_enc[..12], &payload_enc[..12]);

        // 正常解封
        let dec_dek = open_bytes(&kek, &dek_enc, format!("dek:{cred_id}:1").as_bytes()).unwrap();
        let dec_payload = open_bytes(
            dec_dek.as_slice().try_into().unwrap(),
            &payload_enc,
            format!("payload:{cred_id}").as_bytes(),
        )
        .unwrap();
        assert_eq!(dec_payload, b"secret-key-pem");

        // 跨行替换 AAD 不匹配必须失败
        assert!(open_bytes(&kek, &dek_enc, b"dek:cred-2:1").is_err());
        assert!(
            open_bytes(
                dec_dek.as_slice().try_into().unwrap(),
                &payload_enc,
                b"payload:cred-2"
            )
            .is_err()
        );
    }

    #[test]
    fn jwt_secret_derivation_preserves_full_entropy() {
        let s1 = "0123456789abcdef0123456789abcdef-tail-A";
        let s2 = "0123456789abcdef0123456789abcdef-tail-B";
        let k1 = hash_secret_for_jwt(s1);
        let k2 = hash_secret_for_jwt(s2);
        assert_ne!(k1.0, k2.0);
    }
}
