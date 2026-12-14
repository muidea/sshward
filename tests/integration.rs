use bastion_core::config::BastionConfig;
use bastion_core::model::{
    AssetSummary, AuditEventRecord, AuditSettings, AuditSettingsResponse, AuthType,
    CreateAssetRequest, CreateCredentialRequest, CreateUserRequest, CredentialSummary, GrantEntry,
    InlineCredentialInput, LoginResponse, SessionAuditRecord, TicketResponse, UpdateAssetRequest,
    UpdateCheckResponse, UpdateCredentialRequest, UpdateGrantsRequest, UpdatePhase, UpdateStatus,
    UserRole,
};
use futures::{SinkExt, StreamExt};
use modorch::ShutdownOptions;
use modorch::config::CompositionConfig;
use russh::server::{Auth, ChannelOpenHandle, Handler as SshServerHandler, Msg, Server, Session};
use russh::{Channel, ChannelId, Pty};
use sshward::{BuildOptions, build_application};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsMsg;

#[tokio::test]
async fn full_lifecycle_auth_rbac_ticket_and_checked_shutdown() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("sshward.db");
    let rec_dir = tmp.path().join("recordings");

    let app_config = CompositionConfig::parse(include_str!("../config/application.toml")).unwrap();
    let mut bastion_config =
        BastionConfig::parse_str(include_str!("../config/sshward.toml")).unwrap();
    bastion_config.server.listen_addr = "127.0.0.1:0".into();
    bastion_config.storage.sqlite_path = db_path.to_string_lossy().into_owned();
    bastion_config.audit.storage_dir = rec_dir.to_string_lossy().into_owned();

    let addr_sink = Arc::new(Mutex::new(None::<SocketAddr>));
    let app = build_application(BuildOptions {
        app_config,
        bastion_config,
        override_master_key: Some("test-master-key-32-chars-minimum!".into()),
        override_jwt_secret: Some("test-jwt-secret-32-chars-minimum!".into()),
        addr_sink: Some(addr_sink.clone()),
        restart_trigger: None,
        update_target_exe_override: None,
    })
    .unwrap();

    // COMP-002: build() 阶段不能创建数据库或监听器副作用
    assert!(!db_path.exists(), "build must not create sqlite database");
    assert!(addr_sink.lock().unwrap().is_none(), "build must not listen");

    let handle = app.start().await.unwrap();
    let addr = addr_sink
        .lock()
        .unwrap()
        .expect("ingress must be bound and listening");
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. 健康检查与 Chrome App (PWA) 静态资产检查
    let hz = client.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(hz.status(), 200);
    let hz_json: serde_json::Value = hz.json().await.unwrap();
    assert_eq!(hz_json["status"], "ok");
    assert_eq!(hz_json["version"], env!("CARGO_PKG_VERSION"));

    let manifest_resp = client
        .get(format!("{base}/manifest.webmanifest"))
        .send()
        .await
        .unwrap();
    assert_eq!(manifest_resp.status(), 200);
    assert!(
        manifest_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.starts_with("application/manifest+json"))
    );
    let manifest_json: serde_json::Value = manifest_resp.json().await.unwrap();
    assert_eq!(manifest_json["name"], "SSHWard");
    assert_eq!(manifest_json["display"], "standalone");
    assert!(
        manifest_json["icons"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|i| i["sizes"] == "192x192")
                && arr.iter().any(|i| i["sizes"] == "512x512"))
    );

    let sw_resp = client.get(format!("{base}/sw.js")).send().await.unwrap();
    assert_eq!(sw_resp.status(), 200);
    assert!(
        sw_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.starts_with("application/javascript"))
    );
    assert_eq!(
        sw_resp
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );

    for icon_path in ["/icon-192.png", "/icon-512.png"] {
        let icon_resp = client
            .get(format!("{base}{icon_path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(icon_resp.status(), 200);
        assert_eq!(
            icon_resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("image/png")
        );
        let bytes = icon_resp.bytes().await.unwrap();
        assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    }

    // 2. 默认管理员登录
    let login_resp: LoginResponse = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&serde_json::json!({
            "username": "admin",
            "password": "Admin@123456"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_token = login_resp.token;

    // 3. 录入凭证与两台资产（含一级跳板链）
    let cred: CredentialSummary = client
        .post(format!("{base}/api/v1/credentials"))
        .bearer_auth(&admin_token)
        .json(&CreateCredentialRequest {
            name: "prod-ssh-key".into(),
            auth_type: AuthType::Password,
            username: "ops".into(),
            secret: "super-secret-password".into(),
            passphrase: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let jump: AssetSummary = client
        .post(format!("{base}/api/v1/assets"))
        .bearer_auth(&admin_token)
        .json(&CreateAssetRequest {
            name: "dmz-jump".into(),
            host: "10.0.0.1".into(),
            port: 22,
            credential_id: Some(cred.id.clone()),
            credential: None,
            proxy_chain: vec![],
            tags: vec!["dmz".into()],
            terminal_lang: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let target: AssetSummary = client
        .post(format!("{base}/api/v1/assets"))
        .bearer_auth(&admin_token)
        .json(&CreateAssetRequest {
            name: "prod-db".into(),
            host: "10.0.1.50".into(),
            port: 22,
            credential_id: Some(cred.id.clone()),
            credential: None,
            proxy_chain: vec![jump.id.clone()],
            tags: vec!["db".into()],
            terminal_lang: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // 4. 创建普通运维用户，验证未授权时被拒绝，授权后放行
    let created_user: serde_json::Value = client
        .post(format!("{base}/api/v1/users"))
        .bearer_auth(&admin_token)
        .json(&CreateUserRequest {
            username: "alice".into(),
            password: "AlicePassword123".into(),
            role: UserRole::Operator,
            enable_totp: false,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_id = created_user["user"]["id"].as_str().unwrap().to_string();

    let alice_login: LoginResponse = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&serde_json::json!({
            "username": "alice",
            "password": "AlicePassword123"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let forbidden_ticket = client
        .post(format!("{base}/api/v1/sessions/ticket"))
        .bearer_auth(&alice_login.token)
        .json(&serde_json::json!({ "asset_id": target.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_ticket.status(), 403);

    // 授权 target 给 alice
    let grant_res = client
        .put(format!("{base}/api/v1/users/{alice_id}/grants"))
        .bearer_auth(&admin_token)
        .json(&UpdateGrantsRequest {
            grants: vec![GrantEntry {
                asset_id: target.id.clone(),
                allow_sftp: true,
            }],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(grant_res.status(), 204);

    let listed_grants: Vec<GrantEntry> = client
        .get(format!("{base}/api/v1/users/{alice_id}/grants"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed_grants.len(), 1);
    assert_eq!(listed_grants[0].asset_id, target.id);
    assert!(listed_grants[0].allow_sftp);

    let initial_rules: Vec<serde_json::Value> = client
        .get(format!("{base}/api/v1/security/rules"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!initial_rules.is_empty());

    let reload_res = client
        .put(format!("{base}/api/v1/security/rules"))
        .bearer_auth(&admin_token)
        .json(&serde_json::json!([
            {
                "name": "block-iptables-flush",
                "pattern": "(?:^|\\s)iptables\\s+-F",
                "action": "block"
            }
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(reload_res.status(), 200);

    let updated_rules: Vec<serde_json::Value> = client
        .get(format!("{base}/api/v1/security/rules"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(updated_rules.len(), 1);
    assert_eq!(updated_rules[0]["name"], "block-iptables-flush");

    let ticket: TicketResponse = client
        .post(format!("{base}/api/v1/sessions/ticket"))
        .bearer_auth(&alice_login.token)
        .json(&serde_json::json!({ "asset_id": target.id }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!ticket.ticket.is_empty());

    // 4b. 用户自助修改密码 & 管理员重置密码
    let bad_pw = client
        .post(format!("{base}/api/v1/auth/password"))
        .bearer_auth(&alice_login.token)
        .json(&serde_json::json!({
            "current_password": "WrongPassword",
            "new_password": "AliceNewPass123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_pw.status(), 401);

    let ok_pw = client
        .post(format!("{base}/api/v1/auth/password"))
        .bearer_auth(&alice_login.token)
        .json(&serde_json::json!({
            "current_password": "AlicePassword123",
            "new_password": "AliceNewPass123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_pw.status(), 204);

    let old_login = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&serde_json::json!({
            "username": "alice",
            "password": "AlicePassword123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(old_login.status(), 401);

    let new_login = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&serde_json::json!({
            "username": "alice",
            "password": "AliceNewPass123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(new_login.status(), 200);

    let admin_reset_pw = client
        .patch(format!("{base}/api/v1/users/{alice_id}"))
        .bearer_auth(&admin_token)
        .json(&serde_json::json!({ "password": "AdminResetPass999" }))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_reset_pw.status(), 200);

    let reset_login = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&serde_json::json!({
            "username": "alice",
            "password": "AdminResetPass999"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reset_login.status(), 200);

    // 5. 测试通过 EventHub 发送强踢指令到 terminal-proxy
    let kick_res = client
        .post(format!("{base}/api/v1/sessions/non-existent-id/kick"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(kick_res["kicked"], false);

    // 5a. 审计录像策略配置与权限/校验
    let default_audit_cfg: AuditSettings = client
        .get(format!("{base}/api/v1/audits/settings"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        default_audit_cfg,
        AuditSettings {
            enabled: true,
            retention_days: 90,
        }
    );

    let op_put_audit = client
        .put(format!("{base}/api/v1/audits/settings"))
        .bearer_auth(&alice_login.token)
        .json(&AuditSettings {
            enabled: false,
            retention_days: 7,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(op_put_audit.status(), 403);

    let bad_retention_res = client
        .put(format!("{base}/api/v1/audits/settings"))
        .bearer_auth(&admin_token)
        .json(&AuditSettings {
            enabled: true,
            retention_days: 9999,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_retention_res.status(), 400);

    let updated_audit_cfg: AuditSettingsResponse = client
        .put(format!("{base}/api/v1/audits/settings"))
        .bearer_auth(&admin_token)
        .json(&AuditSettings {
            enabled: false,
            retention_days: 7,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!updated_audit_cfg.enabled);
    assert_eq!(updated_audit_cfg.retention_days, 7);

    let op_get_audit: AuditSettings = client
        .get(format!("{base}/api/v1/audits/settings"))
        .bearer_auth(&alice_login.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        op_get_audit,
        AuditSettings {
            enabled: false,
            retention_days: 7,
        }
    );

    // 5b. 禁用用户后其既有 JWT 必须立即失效 (403)
    let disable_res = client
        .patch(format!("{base}/api/v1/users/{alice_id}"))
        .bearer_auth(&admin_token)
        .json(&serde_json::json!({ "disabled": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(disable_res.status(), 200);

    let disabled_me = client
        .get(format!("{base}/api/v1/auth/me"))
        .bearer_auth(&alice_login.token)
        .send()
        .await
        .unwrap();
    assert_eq!(disabled_me.status(), 403);

    // 6. 检查式停机与资源完全排空
    handle
        .shutdown_checked(ShutdownOptions {
            timeout: Duration::from_secs(5),
        })
        .await
        .unwrap();

    assert_eq!(handle.health().pending.operations, 0);
    assert_eq!(handle.task_metrics().tasks, 0);

    // 7. 使用同一 SQLite 文件重启实例，验证审计录像策略持久化生效
    let app_config_2 =
        CompositionConfig::parse(include_str!("../config/application.toml")).unwrap();
    let mut bastion_config_2 =
        BastionConfig::parse_str(include_str!("../config/sshward.toml")).unwrap();
    bastion_config_2.server.listen_addr = "127.0.0.1:0".into();
    bastion_config_2.storage.sqlite_path = db_path.to_string_lossy().into_owned();
    bastion_config_2.audit.storage_dir = rec_dir.to_string_lossy().into_owned();
    let addr_sink_2 = Arc::new(Mutex::new(None::<SocketAddr>));
    let app_2 = build_application(BuildOptions {
        app_config: app_config_2,
        bastion_config: bastion_config_2,
        override_master_key: Some("test-master-key-32-chars-minimum!".into()),
        override_jwt_secret: Some("test-jwt-secret-32-chars-minimum!".into()),
        addr_sink: Some(addr_sink_2.clone()),
        restart_trigger: None,
        update_target_exe_override: None,
    })
    .unwrap();
    let handle_2 = app_2.start().await.unwrap();
    let addr_2 = addr_sink_2.lock().unwrap().unwrap();
    let persisted_cfg: AuditSettings = client
        .get(format!("http://{addr_2}/api/v1/audits/settings"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        persisted_cfg,
        AuditSettings {
            enabled: false,
            retention_days: 7,
        }
    );
    handle_2
        .shutdown_checked(ShutdownOptions {
            timeout: Duration::from_secs(5),
        })
        .await
        .unwrap();
}

#[derive(Clone)]
struct MockSshServer {
    received_inputs: Arc<Mutex<Vec<u8>>>,
    resizes: Arc<Mutex<Vec<(u32, u32)>>>,
    pty_modes: Arc<Mutex<Vec<(Pty, u32)>>>,
    env_requests: Arc<Mutex<Vec<(String, String)>>>,
}

impl Server for MockSshServer {
    type Handler = Self;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Self::Handler {
        self.clone()
    }
}

impl SshServerHandler for MockSshServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "ops" && password == "mock-ssh-pass" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty_modes.lock().unwrap().extend(modes.iter().copied());
        session.channel_success(channel)?;
        Ok(())
    }

    async fn env_request(
        &mut self,
        _channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.env_requests
            .lock()
            .unwrap()
            .push((variable_name.to_string(), variable_value.to_string()));
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"welcome$ ".to_vec())?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.resizes.lock().unwrap().push((col_width, row_height));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.received_inputs.lock().unwrap().extend_from_slice(data);
        session.data(channel, data.to_vec())?;
        Ok(())
    }
}

#[tokio::test]
async fn end_to_end_ws_ssh_pty_filter_recording_tofu_and_kick() {
    // 1. 启动进程内 Mock SSHD
    let ssh_inputs = Arc::new(Mutex::new(Vec::<u8>::new()));
    let ssh_resizes = Arc::new(Mutex::new(Vec::<(u32, u32)>::new()));
    let ssh_pty_modes = Arc::new(Mutex::new(Vec::<(Pty, u32)>::new()));
    let ssh_env_requests = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_addr = ssh_listener.local_addr().unwrap();

    let mut mock_srv = MockSshServer {
        received_inputs: ssh_inputs.clone(),
        resizes: ssh_resizes.clone(),
        pty_modes: ssh_pty_modes.clone(),
        env_requests: ssh_env_requests.clone(),
    };
    let ssh_cfg = Arc::new(russh::server::Config {
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![
            russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .unwrap(),
        ],
        ..Default::default()
    });
    let (sshd_tx, sshd_rx) = tokio::sync::oneshot::channel();
    let sshd_task = tokio::spawn(async move {
        let running_sshd = mock_srv.run_on_socket(ssh_cfg, &ssh_listener);
        let _ = sshd_tx.send(running_sshd.handle());
        let _ = running_sshd.await;
    });
    let sshd_handle = sshd_rx.await.unwrap();

    // 2. 启动 sshward 应用
    let tmp = TempDir::new().unwrap();
    let app_config = CompositionConfig::parse(include_str!("../config/application.toml")).unwrap();
    let mut bastion_config =
        BastionConfig::parse_str(include_str!("../config/sshward.toml")).unwrap();
    bastion_config.server.listen_addr = "127.0.0.1:0".into();
    bastion_config.server.trusted_proxies = vec![];
    bastion_config.storage.sqlite_path = tmp.path().join("sshward.db").to_string_lossy().into();
    bastion_config.audit.storage_dir = tmp.path().join("recordings").to_string_lossy().into();

    let addr_sink = Arc::new(Mutex::new(None::<SocketAddr>));
    let handle = build_application(BuildOptions {
        app_config,
        bastion_config,
        override_master_key: Some("e2e-master-key-32-chars-minimum!".into()),
        override_jwt_secret: Some("e2e-jwt-secret-32-chars-minimum!".into()),
        addr_sink: Some(addr_sink.clone()),
        restart_trigger: None,
        update_target_exe_override: None,
    })
    .unwrap()
    .start()
    .await
    .unwrap();

    let http_addr = addr_sink.lock().unwrap().unwrap();
    let base = format!("http://{http_addr}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 3. 登录、创建凭证并验证更新递增 version、创建指向 Mock SSHD 的资产
    let login_resp: LoginResponse = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&serde_json::json!({ "username": "admin", "password": "Admin@123456" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = login_resp.token;

    let cred: CredentialSummary = client
        .post(format!("{base}/api/v1/credentials"))
        .bearer_auth(&token)
        .json(&CreateCredentialRequest {
            name: "mock-ssh-cred".into(),
            auth_type: AuthType::Password,
            username: "ops".into(),
            secret: "wrong-pass".into(),
            passphrase: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let missing_secret_switch = client
        .put(format!("{base}/api/v1/credentials/{}", cred.id))
        .bearer_auth(&token)
        .json(&UpdateCredentialRequest {
            name: None,
            auth_type: Some(AuthType::PrivateKey),
            username: None,
            secret: None,
            passphrase: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(missing_secret_switch.status(), 400);

    let switched_to_key: CredentialSummary = client
        .put(format!("{base}/api/v1/credentials/{}", cred.id))
        .bearer_auth(&token)
        .json(&UpdateCredentialRequest {
            name: None,
            auth_type: Some(AuthType::PrivateKey),
            username: None,
            secret: Some(
                "-----BEGIN OPENSSH PRIVATE KEY-----\ndummy\n-----END OPENSSH PRIVATE KEY-----"
                    .into(),
            ),
            passphrase: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(switched_to_key.auth_type, AuthType::PrivateKey);
    assert_eq!(switched_to_key.version, 2);

    let updated_cred: CredentialSummary = client
        .put(format!("{base}/api/v1/credentials/{}", cred.id))
        .bearer_auth(&token)
        .json(&UpdateCredentialRequest {
            name: None,
            auth_type: Some(AuthType::Password),
            username: None,
            secret: Some("mock-ssh-pass".into()),
            passphrase: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(updated_cred.auth_type, AuthType::Password);
    assert_eq!(updated_cred.version, 3);

    let asset: AssetSummary = client
        .post(format!("{base}/api/v1/assets"))
        .bearer_auth(&token)
        .json(&CreateAssetRequest {
            name: "mock-sshd".into(),
            host: ssh_addr.ip().to_string(),
            port: ssh_addr.port(),
            credential_id: Some(cred.id.clone()),
            credential: None,
            proxy_chain: vec![],
            tags: vec![],
            terminal_lang: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // 4. 签发一次性 WS Ticket（携带伪造 X-Real-IP，验证未配置信任代理时不被采信）并建立 WebSocket 终端连接
    let ticket: TicketResponse = client
        .post(format!("{base}/api/v1/sessions/ticket"))
        .bearer_auth(&token)
        .header("X-Real-IP", "1.2.3.4")
        .json(&serde_json::json!({ "asset_id": asset.id }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let ws_url = format!(
        "ws://{http_addr}/ws/terminal/{}?ticket={}",
        asset.id, ticket.ticket
    );
    let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    // 读取 connected 控制帧
    let mut session_id = String::new();
    let mut observed_output = Vec::new();
    for _ in 0..4 {
        if let Some(Ok(msg)) = tokio::time::timeout(Duration::from_secs(3), ws_rx.next())
            .await
            .unwrap()
        {
            match msg {
                WsMsg::Text(txt) => {
                    let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
                    if v["type"] == "connected" {
                        session_id = v["session_id"].as_str().unwrap().to_string();
                        break;
                    }
                }
                WsMsg::Binary(b) => observed_output.extend_from_slice(&b),
                _ => {}
            }
        }
    }
    assert!(!session_id.is_empty(), "must receive connected session_id");

    // 5. 发送正常命令（含 UTF-8 中文）+ Resize 控制帧 + 触发高危拦截的命令
    ws_tx
        .send(WsMsg::Binary(b"echo hello\r".to_vec().into()))
        .await
        .unwrap();
    ws_tx
        .send(WsMsg::Binary("echo 中文测试\r".as_bytes().to_vec().into()))
        .await
        .unwrap();
    ws_tx
        .send(WsMsg::Text(
            serde_json::json!({"type": "resize", "cols": 140, "rows": 42})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    ws_tx
        .send(WsMsg::Binary(b"rm -rf /\r".to_vec().into()))
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(Ok(WsMsg::Binary(b)))) =
            tokio::time::timeout(Duration::from_millis(200), ws_rx.next()).await
        {
            observed_output.extend_from_slice(&b);
            let s = String::from_utf8_lossy(&observed_output);
            if s.contains("echo hello")
                && s.contains("echo 中文测试")
                && s.contains("[SSHWARD BLOCKED]")
            {
                break;
            }
        }
    }
    let output_str = String::from_utf8_lossy(&observed_output);
    assert!(
        output_str.contains("echo hello"),
        "normal command should echo from mock sshd: {output_str}"
    );
    assert!(
        output_str.contains("echo 中文测试"),
        "UTF-8 Chinese command should echo cleanly from mock sshd: {output_str}"
    );
    assert!(
        output_str.contains("[SSHWARD BLOCKED]"),
        "dangerous command must be blocked: {output_str}"
    );

    // 按 SSH 通道顺序，MockSshServer 回显命令后必已处理完前置 pty_request / env_request（无异步竞态）
    assert!(
        ssh_pty_modes.lock().unwrap().contains(&(Pty::IUTF8, 1)),
        "pty request must include IUTF8 mode"
    );
    assert!(
        ssh_env_requests
            .lock()
            .unwrap()
            .contains(&("LANG".to_string(), "C.UTF-8".to_string())),
        "ssh terminal session must request LANG=C.UTF-8"
    );

    // 确认 Mock SSHD 收到了 echo hello 与中文命令，但未收到完整的 "rm -rf /\r" 回车执行
    let ssh_raw = String::from_utf8_lossy(&ssh_inputs.lock().unwrap()).into_owned();
    assert!(ssh_raw.contains("echo hello\r"));
    assert!(ssh_raw.contains("echo 中文测试\r"));
    assert!(!ssh_raw.contains("rm -rf /\r"));

    // 5b. 创建普通用户 bob，验证其调用 /api/v1/sessions/active 不可窥探管理员的活跃会话
    client
        .post(format!("{base}/api/v1/users"))
        .bearer_auth(&token)
        .json(&CreateUserRequest {
            username: "bob".into(),
            password: "BobPassword123".into(),
            role: UserRole::Operator,
            enable_totp: false,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let bob_login: LoginResponse = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&serde_json::json!({ "username": "bob", "password": "BobPassword123" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_sessions: Vec<serde_json::Value> = client
        .get(format!("{base}/api/v1/sessions/active"))
        .bearer_auth(&bob_login.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        bob_sessions.is_empty(),
        "operator must not see admin sessions"
    );

    // 6. 管理员通过 REST -> EventHub 强踢在线会话
    let kick_res: serde_json::Value = client
        .post(format!("{base}/api/v1/sessions/{session_id}/kick"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(kick_res["kicked"], true);

    let mut got_kicked = false;
    let kick_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < kick_deadline {
        match tokio::time::timeout(Duration::from_millis(300), ws_rx.next()).await {
            Ok(Some(Ok(WsMsg::Text(txt)))) if txt.contains("\"kicked\"") => {
                got_kicked = true;
                break;
            }
            Ok(Some(Ok(_))) => continue,
            _ => break,
        }
    }
    assert!(got_kicked, "ws client must receive kicked control message");

    // 7. 等待 audit-recorder 完成收尾并校验数据库与 .cast 文件
    let mut final_audit: Option<SessionAuditRecord> = None;
    for _ in 0..20 {
        let audits: Vec<SessionAuditRecord> = client
            .get(format!("{base}/api/v1/audits"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        if let Some(a) = audits
            .into_iter()
            .find(|a| a.id == session_id && a.status == "kicked")
        {
            final_audit = Some(a);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let audit = final_audit.expect("session audit should finalize as kicked");
    assert_eq!(audit.client_ip, "127.0.0.1");
    assert_eq!(audit.blocked_count, 1);
    assert_eq!(audit.dropped_frames, 0);
    assert!(!audit.recording_incomplete);

    let cast_text = client
        .get(format!("{base}/api/v1/audits/{session_id}/cast"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(cast_text.contains("\"version\":2"));
    assert!(cast_text.contains("\"140x42\""));
    assert!(cast_text.contains("echo hello"));
    assert!(cast_text.contains("echo 中文测试"));

    let events: Vec<AuditEventRecord> = client
        .get(format!("{base}/api/v1/audits/events"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(events.iter().any(|e| e.event_type == "command_blocked"));
    assert!(events.iter().any(|e| e.event_type == "session_kicked"));

    // 8. 校验 TOFU 指纹自动绑定并可重置
    let assets_after: Vec<AssetSummary> = client
        .get(format!("{base}/api/v1/assets"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(assets_after[0].host_fingerprint.is_some());

    let reset_status = client
        .post(format!("{base}/api/v1/assets/{}/host-key/reset", asset.id))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(reset_status, 204);

    // 8b. 关闭审计录像后，新建会话不生成 .cast 录像且回放返回 404
    let disable_audit: AuditSettingsResponse = client
        .put(format!("{base}/api/v1/audits/settings"))
        .bearer_auth(&token)
        .json(&AuditSettings {
            enabled: false,
            retention_days: 30,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!disable_audit.enabled);

    let ticket2: TicketResponse = client
        .post(format!("{base}/api/v1/sessions/ticket"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "asset_id": asset.id }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_url2 = format!(
        "ws://{http_addr}/ws/terminal/{}?ticket={}",
        asset.id, ticket2.ticket
    );
    let (mut ws_stream2, _) = tokio_tungstenite::connect_async(&ws_url2).await.unwrap();
    let mut sid2 = String::new();
    while let Some(Ok(msg)) = ws_stream2.next().await {
        if let WsMsg::Text(txt) = msg
            && txt.contains("\"connected\"")
        {
            let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
            sid2 = v["session_id"].as_str().unwrap().to_string();
            break;
        }
    }
    assert!(!sid2.is_empty());
    let _ = ws_stream2.close(None).await;

    let mut unrecorded_audit: Option<SessionAuditRecord> = None;
    for _ in 0..20 {
        let audits: Vec<SessionAuditRecord> = client
            .get(format!("{base}/api/v1/audits"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        if let Some(a) = audits
            .into_iter()
            .find(|a| a.id == sid2 && a.status == "closed")
        {
            unrecorded_audit = Some(a);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let unrec = unrecorded_audit.expect("second session should finalize as closed");
    assert!(unrec.recording_path.is_empty());
    let cast_404 = client
        .get(format!("{base}/api/v1/audits/{sid2}/cast"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(cast_404.status(), 404);

    // 9. 关闭 Mock SSHD 并验证应用检查式停机完全排空
    sshd_handle.shutdown("test complete".into());
    let _ = sshd_task.await;

    handle
        .shutdown_checked(ShutdownOptions {
            timeout: Duration::from_secs(5),
        })
        .await
        .unwrap();
    assert_eq!(handle.health().pending.operations, 0);
    assert_eq!(handle.task_metrics().tasks, 0);
}

#[tokio::test]
async fn create_and_update_asset_with_inline_credentials() {
    // 1. 启动进程内 Mock SSHD
    let ssh_inputs = Arc::new(Mutex::new(Vec::<u8>::new()));
    let ssh_resizes = Arc::new(Mutex::new(Vec::<(u32, u32)>::new()));
    let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_addr = ssh_listener.local_addr().unwrap();

    let mut mock_srv = MockSshServer {
        received_inputs: ssh_inputs,
        resizes: ssh_resizes,
        pty_modes: Arc::new(Mutex::new(Vec::new())),
        env_requests: Arc::new(Mutex::new(Vec::new())),
    };
    let ssh_cfg = Arc::new(russh::server::Config {
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![
            russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .unwrap(),
        ],
        ..Default::default()
    });
    let (sshd_tx, sshd_rx) = tokio::sync::oneshot::channel();
    let sshd_task = tokio::spawn(async move {
        let running_sshd = mock_srv.run_on_socket(ssh_cfg, &ssh_listener);
        let _ = sshd_tx.send(running_sshd.handle());
        let _ = running_sshd.await;
    });
    let sshd_handle = sshd_rx.await.unwrap();

    // 2. 启动 sshward 实例
    let tmp = TempDir::new().unwrap();
    let app_config = CompositionConfig::parse(include_str!("../config/application.toml")).unwrap();
    let mut bastion_config =
        BastionConfig::parse_str(include_str!("../config/sshward.toml")).unwrap();
    bastion_config.server.listen_addr = "127.0.0.1:0".into();
    bastion_config.server.trusted_proxies = vec![];
    bastion_config.storage.sqlite_path = tmp.path().join("sshward.db").to_string_lossy().into();
    bastion_config.audit.storage_dir = tmp.path().join("recordings").to_string_lossy().into();

    let addr_sink = Arc::new(Mutex::new(None::<SocketAddr>));
    let handle = build_application(BuildOptions {
        app_config,
        bastion_config,
        override_master_key: Some("inline-master-key-32-chars-min!".into()),
        override_jwt_secret: Some("inline-jwt-secret-32-chars-min!".into()),
        addr_sink: Some(addr_sink.clone()),
        restart_trigger: None,
        update_target_exe_override: None,
    })
    .unwrap()
    .start()
    .await
    .unwrap();

    let http_addr = addr_sink.lock().unwrap().unwrap();
    let base = format!("http://{http_addr}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let login_resp: LoginResponse = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&serde_json::json!({ "username": "admin", "password": "Admin@123456" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = login_resp.token;

    // 3. 直接填写 Password 凭证创建资产（不传 credential.name，由后端自动命名）
    let asset1: AssetSummary = client
        .post(format!("{base}/api/v1/assets"))
        .bearer_auth(&token)
        .json(&CreateAssetRequest {
            name: "inline-box".into(),
            host: ssh_addr.ip().to_string(),
            port: ssh_addr.port(),
            credential_id: None,
            credential: Some(InlineCredentialInput {
                name: None,
                auth_type: AuthType::Password,
                username: "ops".into(),
                secret: "mock-ssh-pass".into(),
                passphrase: None,
            }),
            proxy_chain: vec![],
            tags: vec!["inline".into()],
            terminal_lang: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let creds_after_1: Vec<CredentialSummary> = client
        .get(format!("{base}/api/v1/credentials"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(creds_after_1.len(), 1);
    assert_eq!(creds_after_1[0].id, asset1.credential_id);
    assert_eq!(creds_after_1[0].name, "inline-box-ops");
    assert_eq!(creds_after_1[0].auth_type, AuthType::Password);
    assert_eq!(creds_after_1[0].username, "ops");

    // 使用内联凭证创建的资产建立实际 WebSocket SSH 会话，验证密码加密/解密端到端可用
    let ticket: TicketResponse = client
        .post(format!("{base}/api/v1/sessions/ticket"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "asset_id": asset1.id }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_url = format!(
        "ws://{http_addr}/ws/terminal/{}?ticket={}",
        asset1.id, ticket.ticket
    );
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    let mut connected_ok = false;
    while let Some(Ok(msg)) = tokio::time::timeout(Duration::from_secs(3), ws_stream.next())
        .await
        .unwrap()
    {
        if let WsMsg::Text(txt) = msg
            && txt.contains("\"connected\"")
        {
            connected_ok = true;
            break;
        }
    }
    assert!(connected_ok, "inline credential asset must connect via SSH");
    let _ = ws_stream.close(None).await;

    // 4. 创建第二台资产并显式指定自定义凭证名称
    let asset2: AssetSummary = client
        .post(format!("{base}/api/v1/assets"))
        .bearer_auth(&token)
        .json(&CreateAssetRequest {
            name: "inline-custom".into(),
            host: "10.0.0.2".into(),
            port: 2222,
            credential_id: None,
            credential: Some(InlineCredentialInput {
                name: Some("custom-vault-name".into()),
                auth_type: AuthType::Password,
                username: "deploy".into(),
                secret: "deploy-pass".into(),
                passphrase: None,
            }),
            proxy_chain: vec![],
            tags: vec![],
            terminal_lang: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let creds_after_2: Vec<CredentialSummary> = client
        .get(format!("{base}/api/v1/credentials"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(creds_after_2.len(), 2);
    assert!(
        creds_after_2
            .iter()
            .any(|c| c.id == asset2.credential_id && c.name == "custom-vault-name")
    );

    // 5. 参数互斥与非空校验（均返回 400）
    let both_res = client
        .post(format!("{base}/api/v1/assets"))
        .bearer_auth(&token)
        .json(&CreateAssetRequest {
            name: "bad-both".into(),
            host: "10.0.0.3".into(),
            port: 22,
            credential_id: Some(asset1.credential_id.clone()),
            credential: Some(InlineCredentialInput {
                name: None,
                auth_type: AuthType::Password,
                username: "ops".into(),
                secret: "p".into(),
                passphrase: None,
            }),
            proxy_chain: vec![],
            tags: vec![],
            terminal_lang: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(both_res.status(), 400);

    let neither_res = client
        .post(format!("{base}/api/v1/assets"))
        .bearer_auth(&token)
        .json(&CreateAssetRequest {
            name: "bad-neither".into(),
            host: "10.0.0.4".into(),
            port: 22,
            credential_id: None,
            credential: None,
            proxy_chain: vec![],
            tags: vec![],
            terminal_lang: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(neither_res.status(), 400);

    let empty_user_res = client
        .post(format!("{base}/api/v1/assets"))
        .bearer_auth(&token)
        .json(&CreateAssetRequest {
            name: "bad-empty-user".into(),
            host: "10.0.0.5".into(),
            port: 22,
            credential_id: None,
            credential: Some(InlineCredentialInput {
                name: None,
                auth_type: AuthType::Password,
                username: "   ".into(),
                secret: "secret".into(),
                passphrase: None,
            }),
            proxy_chain: vec![],
            tags: vec![],
            terminal_lang: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(empty_user_res.status(), 400);

    let empty_secret_res = client
        .post(format!("{base}/api/v1/assets"))
        .bearer_auth(&token)
        .json(&CreateAssetRequest {
            name: "bad-empty-secret".into(),
            host: "10.0.0.6".into(),
            port: 22,
            credential_id: None,
            credential: Some(InlineCredentialInput {
                name: None,
                auth_type: AuthType::Password,
                username: "ops".into(),
                secret: "".into(),
                passphrase: None,
            }),
            proxy_chain: vec![],
            tags: vec![],
            terminal_lang: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(empty_secret_res.status(), 400);

    // 6. 原子性回滚验证：资产重名冲突 (409) 时，内联凭证不得残留孤儿记录
    let conflict_res = client
        .post(format!("{base}/api/v1/assets"))
        .bearer_auth(&token)
        .json(&CreateAssetRequest {
            name: "inline-box".into(), // 与 asset1 重名
            host: "10.0.0.7".into(),
            port: 22,
            credential_id: None,
            credential: Some(InlineCredentialInput {
                name: Some("orphan-should-rollback".into()),
                auth_type: AuthType::Password,
                username: "ops".into(),
                secret: "secret".into(),
                passphrase: None,
            }),
            proxy_chain: vec![],
            tags: vec![],
            terminal_lang: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(conflict_res.status(), 409);

    let creds_after_conflict: Vec<CredentialSummary> = client
        .get(format!("{base}/api/v1/credentials"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(creds_after_conflict.len(), 2);
    assert!(
        !creds_after_conflict
            .iter()
            .any(|c| c.name == "orphan-should-rollback")
    );

    // 7. 编辑已有资产时切换为直接填写 PrivateKey 凭证（同资产名+用户名自动生成唯一后缀）
    let updated_asset1: AssetSummary = client
        .put(format!("{base}/api/v1/assets/{}", asset1.id))
        .bearer_auth(&token)
        .json(&UpdateAssetRequest {
            name: None,
            host: None,
            port: None,
            credential_id: None,
            credential: Some(InlineCredentialInput {
                name: None,
                auth_type: AuthType::PrivateKey,
                username: "ops".into(),
                secret:
                    "-----BEGIN OPENSSH PRIVATE KEY-----\ndummy\n-----END OPENSSH PRIVATE KEY-----"
                        .into(),
                passphrase: Some("key-pass".into()),
            }),
            proxy_chain: None,
            tags: None,
            terminal_lang: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(updated_asset1.credential_id, asset1.credential_id);

    let creds_after_update: Vec<CredentialSummary> = client
        .get(format!("{base}/api/v1/credentials"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(creds_after_update.len(), 3);
    let new_key_cred = creds_after_update
        .iter()
        .find(|c| c.id == updated_asset1.credential_id)
        .expect("new inline credential must exist");
    assert_eq!(new_key_cred.auth_type, AuthType::PrivateKey);
    assert!(new_key_cred.name.starts_with("inline-box-ops-"));

    // 8. 关闭 Mock SSHD 与检查式停机
    sshd_handle.shutdown("test complete".into());
    let _ = sshd_task.await;

    handle
        .shutdown_checked(ShutdownOptions {
            timeout: Duration::from_secs(5),
        })
        .await
        .unwrap();
    assert_eq!(handle.health().pending.operations, 0);
    assert_eq!(handle.task_metrics().tasks, 0);
}

#[cfg(unix)]
#[tokio::test]
async fn online_update_check_verify_apply_and_restart_trigger() {
    use axum::Router;
    use axum::extract::State as AxumState;
    use axum::http::StatusCode;
    use axum::routing::get;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    fn build_single_tar_gz(entry_path: &str, data: &[u8]) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        let mut hdr = [0u8; 512];
        let name_bytes = entry_path.as_bytes();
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
        tar_buf.resize(tar_buf.len() + 1024, 0);

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&tar_buf).unwrap();
        enc.finish().unwrap()
    }

    let platform_label = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-x86_64",
        ("linux", "aarch64") => "linux-aarch64",
        ("macos", "aarch64") => "macos-aarch64",
        ("macos", "x86_64") => "macos-x86_64",
        _ => return,
    };
    let asset_name = format!("sshward-v99.0.0-{platform_label}.tar.gz");
    let new_script = b"#!/bin/sh\necho \"sshward 99.0.0\"\n";
    let archive_bytes = build_single_tar_gz(
        &format!("sshward-v99.0.0-{platform_label}/sshward"),
        new_script,
    );
    let valid_sha256 = hex::encode(Sha256::digest(&archive_bytes));

    #[derive(Clone)]
    struct MockReleaseState {
        base_url: String,
        asset_name: String,
        archive_bytes: Vec<u8>,
        valid_sha256: String,
        tamper_hash: Arc<AtomicBool>,
    }

    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_base = format!("http://{mock_addr}");
    let tamper_flag = Arc::new(AtomicBool::new(true));

    let mock_state = MockReleaseState {
        base_url: mock_base.clone(),
        asset_name: asset_name.clone(),
        archive_bytes: archive_bytes.clone(),
        valid_sha256: valid_sha256.clone(),
        tamper_hash: tamper_flag.clone(),
    };

    let mock_router = Router::new()
        .route(
            "/repos/test/sshward/releases/latest",
            get(|AxumState(st): AxumState<MockReleaseState>| async move {
                axum::Json(serde_json::json!({
                    "tag_name": "v99.0.0",
                    "name": "SSHWard v99.0.0",
                    "body": "Mock release notes for v99.0.0",
                    "published_at": "2026-11-30T00:00:00Z",
                    "html_url": format!("{}/releases/v99.0.0", st.base_url),
                    "draft": false,
                    "prerelease": false,
                    "assets": [
                        {
                            "name": st.asset_name,
                            "browser_download_url": format!("{}/download/{}", st.base_url, st.asset_name),
                            "size": st.archive_bytes.len() as u64,
                        },
                        {
                            "name": "SHA256SUMS.txt",
                            "browser_download_url": format!("{}/download/SHA256SUMS.txt", st.base_url),
                            "size": 128u64,
                        }
                    ]
                }))
            }),
        )
        .route(
            "/download/SHA256SUMS.txt",
            get(|AxumState(st): AxumState<MockReleaseState>| async move {
                let hash = if st.tamper_hash.load(Ordering::SeqCst) {
                    "0000000000000000000000000000000000000000000000000000000000000000".to_string()
                } else {
                    st.valid_sha256.clone()
                };
                format!("{hash}  {}\n", st.asset_name)
            }),
        )
        .route(
            "/download/{name}",
            get(
                |AxumState(st): AxumState<MockReleaseState>,
                 axum::extract::Path(name): axum::extract::Path<String>| async move {
                    if name == st.asset_name {
                        (StatusCode::OK, st.archive_bytes).into_response()
                    } else {
                        StatusCode::NOT_FOUND.into_response()
                    }
                },
            ),
        )
        .with_state(mock_state);

    use axum::response::IntoResponse;
    let mock_srv_task = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });

    // 启动 sshward，指向临时假目标可执行文件
    let tmp = TempDir::new().unwrap();
    let target_exe = tmp.path().join("sshward");
    std::fs::write(&target_exe, b"#!/bin/sh\necho \"sshward 0.3.0\"\n").unwrap();
    std::fs::set_permissions(&target_exe, std::fs::Permissions::from_mode(0o755)).unwrap();

    let app_config = CompositionConfig::parse(include_str!("../config/application.toml")).unwrap();
    let mut bastion_config =
        BastionConfig::parse_str(include_str!("../config/sshward.toml")).unwrap();
    bastion_config.server.listen_addr = "127.0.0.1:0".into();
    bastion_config.storage.sqlite_path = tmp.path().join("sshward.db").to_string_lossy().into();
    bastion_config.audit.storage_dir = tmp.path().join("recordings").to_string_lossy().into();
    bastion_config.update.enabled = true;
    bastion_config.update.github_repo = "test/sshward".into();
    bastion_config.update.api_base_url = mock_base;

    let addr_sink = Arc::new(Mutex::new(None::<SocketAddr>));
    let restart_trigger = Arc::new(Notify::new());
    let handle = build_application(BuildOptions {
        app_config,
        bastion_config,
        override_master_key: Some("update-master-key-32-chars-min!".into()),
        override_jwt_secret: Some("update-jwt-secret-32-chars-min!".into()),
        addr_sink: Some(addr_sink.clone()),
        restart_trigger: Some(restart_trigger.clone()),
        update_target_exe_override: Some(target_exe.clone()),
    })
    .unwrap()
    .start()
    .await
    .unwrap();

    let http_addr = addr_sink.lock().unwrap().unwrap();
    let base = format!("http://{http_addr}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let login_resp: LoginResponse = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&serde_json::json!({ "username": "admin", "password": "Admin@123456" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_token = login_resp.token;

    // 创建普通用户验证权限隔离 (403)
    client
        .post(format!("{base}/api/v1/users"))
        .bearer_auth(&admin_token)
        .json(&CreateUserRequest {
            username: "op-update".into(),
            password: "OperatorPass123".into(),
            role: UserRole::Operator,
            enable_totp: false,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let op_login: LoginResponse = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&serde_json::json!({ "username": "op-update", "password": "OperatorPass123" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let op_check = client
        .get(format!("{base}/api/v1/system/update/check"))
        .bearer_auth(&op_login.token)
        .send()
        .await
        .unwrap();
    assert_eq!(op_check.status(), 403);
    let op_apply = client
        .post(format!("{base}/api/v1/system/update/apply"))
        .bearer_auth(&op_login.token)
        .send()
        .await
        .unwrap();
    assert_eq!(op_apply.status(), 403);

    // 管理员检查更新
    let check_resp: UpdateCheckResponse = client
        .get(format!("{base}/api/v1/system/update/check"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(check_resp.update_available);
    assert!(check_resp.can_self_update);
    assert_eq!(check_resp.latest_version.as_deref(), Some("99.0.0"));
    assert_eq!(check_resp.asset_name.as_deref(), Some(asset_name.as_str()));

    // 1) 篡改 SHA-256 时必须拒绝替换且不得触发重启
    let apply_bad = client
        .post(format!("{base}/api/v1/system/update/apply"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(apply_bad.status(), 202);

    let mut bad_status: Option<UpdateStatus> = None;
    for _ in 0..40 {
        let st: UpdateStatus = client
            .get(format!("{base}/api/v1/system/update/status"))
            .bearer_auth(&admin_token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        if st.phase == UpdatePhase::Failed {
            bad_status = Some(st);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let bad_st = bad_status.expect("tampered sha256 update must fail");
    assert!(
        bad_st
            .error
            .as_deref()
            .is_some_and(|e| e.contains("mismatch"))
    );
    let orig_out = std::process::Command::new(&target_exe).output().unwrap();
    assert!(String::from_utf8_lossy(&orig_out.stdout).contains("0.3.0"));

    // 2) 恢复正确 SHA-256 后触发在线更新 -> 验证替换为新二进制、生成备份、记录审计事件、触发重启信号
    tamper_flag.store(false, Ordering::SeqCst);
    let apply_ok = client
        .post(format!("{base}/api/v1/system/update/apply"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(apply_ok.status(), 202);

    tokio::time::timeout(Duration::from_secs(5), restart_trigger.notified())
        .await
        .expect("restart_trigger must fire after successful update");

    let final_st: UpdateStatus = client
        .get(format!("{base}/api/v1/system/update/status"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(final_st.phase, UpdatePhase::Restarting);

    let updated_out = std::process::Command::new(&target_exe).output().unwrap();
    assert!(String::from_utf8_lossy(&updated_out.stdout).contains("sshward 99.0.0"));
    assert!(tmp.path().join("sshward.bak").exists());

    let events: Vec<AuditEventRecord> = client
        .get(format!("{base}/api/v1/audits/events"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(events.iter().any(|e| e.event_type == "system_update"));
    assert!(
        events
            .iter()
            .any(|e| e.event_type == "system_update_failed")
    );

    mock_srv_task.abort();
    handle
        .shutdown_checked(ShutdownOptions {
            timeout: Duration::from_secs(5),
        })
        .await
        .unwrap();
    assert_eq!(handle.health().pending.operations, 0);
    assert_eq!(handle.task_metrics().tasks, 0);
}

#[tokio::test]
async fn asset_terminal_lang_override_disable_and_inherit() {
    let ssh_inputs = Arc::new(Mutex::new(Vec::<u8>::new()));
    let ssh_resizes = Arc::new(Mutex::new(Vec::<(u32, u32)>::new()));
    let ssh_pty_modes = Arc::new(Mutex::new(Vec::<(Pty, u32)>::new()));
    let ssh_env_requests = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_addr = ssh_listener.local_addr().unwrap();

    let mut mock_srv = MockSshServer {
        received_inputs: ssh_inputs,
        resizes: ssh_resizes,
        pty_modes: ssh_pty_modes,
        env_requests: ssh_env_requests.clone(),
    };
    let ssh_cfg = Arc::new(russh::server::Config {
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![
            russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .unwrap(),
        ],
        ..Default::default()
    });
    let (sshd_tx, sshd_rx) = tokio::sync::oneshot::channel();
    let sshd_task = tokio::spawn(async move {
        let running_sshd = mock_srv.run_on_socket(ssh_cfg, &ssh_listener);
        let _ = sshd_tx.send(running_sshd.handle());
        let _ = running_sshd.await;
    });
    let sshd_handle = sshd_rx.await.unwrap();

    let tmp = TempDir::new().unwrap();
    let app_config = CompositionConfig::parse(include_str!("../config/application.toml")).unwrap();
    let mut bastion_config =
        BastionConfig::parse_str(include_str!("../config/sshward.toml")).unwrap();
    bastion_config.server.listen_addr = "127.0.0.1:0".into();
    bastion_config.server.trusted_proxies = vec![];
    bastion_config.storage.sqlite_path = tmp.path().join("sshward.db").to_string_lossy().into();
    bastion_config.audit.storage_dir = tmp.path().join("recordings").to_string_lossy().into();

    let addr_sink = Arc::new(Mutex::new(None::<SocketAddr>));
    let handle = build_application(BuildOptions {
        app_config,
        bastion_config,
        override_master_key: Some("lang-master-key-32-chars-min!!".into()),
        override_jwt_secret: Some("lang-jwt-secret-32-chars-min!!".into()),
        addr_sink: Some(addr_sink.clone()),
        restart_trigger: None,
        update_target_exe_override: None,
    })
    .unwrap()
    .start()
    .await
    .unwrap();
    let http_addr = addr_sink.lock().unwrap().unwrap();
    let base = format!("http://{http_addr}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let login_resp: LoginResponse = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&serde_json::json!({ "username": "admin", "password": "Admin@123456" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = login_resp.token;

    // 1. 非法 terminal_lang 校验返回 400
    let bad_lang_res = client
        .post(format!("{base}/api/v1/assets"))
        .bearer_auth(&token)
        .json(&CreateAssetRequest {
            name: "bad-lang-box".into(),
            host: ssh_addr.ip().to_string(),
            port: ssh_addr.port(),
            credential_id: None,
            credential: Some(InlineCredentialInput {
                name: None,
                auth_type: AuthType::Password,
                username: "ops".into(),
                secret: "mock-ssh-pass".into(),
                passphrase: None,
            }),
            proxy_chain: vec![],
            tags: vec![],
            terminal_lang: Some("C.UTF-8;id".into()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_lang_res.status(), 400);

    // 2. 创建指定 en_US.UTF-8 的资产，建连完成 echo 往返后验证注入 en_US.UTF-8
    let asset: AssetSummary = client
        .post(format!("{base}/api/v1/assets"))
        .bearer_auth(&token)
        .json(&CreateAssetRequest {
            name: "centos7-box".into(),
            host: ssh_addr.ip().to_string(),
            port: ssh_addr.port(),
            credential_id: None,
            credential: Some(InlineCredentialInput {
                name: None,
                auth_type: AuthType::Password,
                username: "ops".into(),
                secret: "mock-ssh-pass".into(),
                passphrase: None,
            }),
            proxy_chain: vec![],
            tags: vec![],
            terminal_lang: Some("en_US.UTF-8".into()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(asset.terminal_lang.as_deref(), Some("en_US.UTF-8"));

    async fn connect_and_echo(
        client: &reqwest::Client,
        base: &str,
        http_addr: SocketAddr,
        token: &str,
        asset_id: &str,
        probe: &str,
    ) {
        let ticket: TicketResponse = client
            .post(format!("{base}/api/v1/sessions/ticket"))
            .bearer_auth(token)
            .json(&serde_json::json!({ "asset_id": asset_id }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let ws_url = format!(
            "ws://{http_addr}/ws/terminal/{asset_id}?ticket={}",
            ticket.ticket
        );
        let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
        let (mut ws_tx, mut ws_rx) = ws_stream.split();

        let mut connected = false;
        while let Some(Ok(msg)) = tokio::time::timeout(Duration::from_secs(3), ws_rx.next())
            .await
            .unwrap()
        {
            if let WsMsg::Text(txt) = msg
                && txt.contains("\"connected\"")
            {
                connected = true;
                break;
            }
        }
        assert!(connected);
        ws_tx
            .send(WsMsg::Binary(format!("{probe}\r").into_bytes().into()))
            .await
            .unwrap();
        let mut echoed = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(Ok(WsMsg::Binary(b)))) =
                tokio::time::timeout(Duration::from_millis(200), ws_rx.next()).await
            {
                echoed.extend_from_slice(&b);
                if String::from_utf8_lossy(&echoed).contains(probe) {
                    break;
                }
            }
        }
        assert!(String::from_utf8_lossy(&echoed).contains(probe));
        let _ = ws_tx.close().await;
    }

    connect_and_echo(&client, &base, http_addr, &token, &asset.id, "ping1").await;
    assert_eq!(
        *ssh_env_requests.lock().unwrap(),
        vec![("LANG".to_string(), "en_US.UTF-8".to_string())]
    );

    // 省略 terminal_lang 字段的更新不应覆盖已有设置
    let partial_updated: AssetSummary = client
        .put(format!("{base}/api/v1/assets/{}", asset.id))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "tags": ["centos7"] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        partial_updated.terminal_lang.as_deref(),
        Some("en_US.UTF-8")
    );

    // 3. 更新为 "" 显式禁用 LANG 注入
    let disabled: AssetSummary = client
        .put(format!("{base}/api/v1/assets/{}", asset.id))
        .bearer_auth(&token)
        .json(&UpdateAssetRequest {
            name: None,
            host: None,
            port: None,
            credential_id: None,
            credential: None,
            proxy_chain: None,
            tags: None,
            terminal_lang: Some(Some("".into())),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(disabled.terminal_lang.as_deref(), Some(""));

    ssh_env_requests.lock().unwrap().clear();
    connect_and_echo(&client, &base, http_addr, &token, &asset.id, "ping2").await;
    assert!(
        ssh_env_requests.lock().unwrap().is_empty(),
        "disabled asset must not send LANG env request"
    );

    // 4. 显式传 null 恢复继承全局 router.terminal_lang (C.UTF-8)
    let inherited: AssetSummary = client
        .put(format!("{base}/api/v1/assets/{}", asset.id))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "terminal_lang": null }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(inherited.terminal_lang, None);

    ssh_env_requests.lock().unwrap().clear();
    connect_and_echo(&client, &base, http_addr, &token, &asset.id, "ping3").await;
    assert_eq!(
        *ssh_env_requests.lock().unwrap(),
        vec![("LANG".to_string(), "C.UTF-8".to_string())]
    );

    sshd_handle.shutdown("test complete".into());
    let _ = sshd_task.await;
    handle
        .shutdown_checked(ShutdownOptions {
            timeout: Duration::from_secs(5),
        })
        .await
        .unwrap();
    assert_eq!(handle.health().pending.operations, 0);
    assert_eq!(handle.task_metrics().tasks, 0);
}
