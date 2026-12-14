use crate::error::{BastionError, BastionResult};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BastionConfig {
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub router: RouterConfig,
    pub audit: AuditConfig,
    pub sftp: SftpConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub update: UpdateConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub listen_addr: String,
    pub jwt_secret_env: String,
    pub master_key_env: String,
    #[serde(default = "default_idle_timeout")]
    pub session_idle_timeout_sec: u64,
    #[serde(default = "default_ws_ticket_ttl")]
    pub ws_ticket_ttl_sec: u64,
    #[serde(default = "default_trusted_proxies")]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub allow_insecure_dev_defaults: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    pub sqlite_path: String,
    #[serde(default = "default_max_conns")]
    pub max_connections: u32,
    #[serde(default = "default_busy_timeout_ms")]
    pub busy_timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterConfig {
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_sec: u64,
    #[serde(default = "default_keepalive")]
    pub keepalive_interval_sec: u64,
    #[serde(default = "default_pool_idle")]
    pub bastion_pool_max_idle_sec: u64,
    #[serde(default = "default_max_hops")]
    pub max_hops: usize,
    #[serde(default = "default_max_conns_per_node")]
    pub max_conns_per_node: usize,
    #[serde(default = "default_max_channels_per_conn")]
    pub max_channels_per_conn: usize,
    #[serde(default = "default_terminal_lang")]
    pub terminal_lang: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub storage_dir: String,
    #[serde(default = "default_channel_cap")]
    pub channel_capacity: usize,
    #[serde(default)]
    pub overflow_policy: OverflowPolicy,
    #[serde(default = "default_retention_days")]
    pub retention_days: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OverflowPolicy {
    #[default]
    Drop,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SftpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_max_upload_mb")]
    pub max_upload_size_mb: u64,
    #[serde(default = "default_sftp_idle_sec")]
    pub idle_timeout_sec: u64,
    #[serde(default)]
    pub denied_paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityConfig {
    #[serde(default)]
    pub command_rules: Vec<CommandRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_github_repo")]
    pub github_repo: String,
    #[serde(default = "default_api_base_url")]
    pub api_base_url: String,
    #[serde(default)]
    pub include_prerelease: bool,
    #[serde(default = "default_update_timeout_sec")]
    pub timeout_sec: u64,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            github_repo: default_github_repo(),
            api_base_url: default_api_base_url(),
            include_prerelease: false,
            timeout_sec: default_update_timeout_sec(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandRule {
    pub name: String,
    pub pattern: String,
    #[serde(default = "default_block_action")]
    pub action: String,
}

#[derive(Debug, Clone)]
pub struct CompiledCommandRule {
    pub name: String,
    pub pattern_raw: String,
    pub regex: Regex,
    pub action: String,
}

impl BastionConfig {
    pub fn load_from_file(path: impl AsRef<Path>) -> BastionResult<Self> {
        let content = std::fs::read_to_string(path.as_ref())
            .map_err(|e| BastionError::Config(format!("failed to read sshward config: {e}")))?;
        Self::parse_str(&content)
    }

    pub fn parse_str(content: &str) -> BastionResult<Self> {
        let cfg: Self = toml::from_str(content)
            .map_err(|e| BastionError::Config(format!("invalid sshward.toml: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> BastionResult<()> {
        if self.router.max_hops == 0 {
            return Err(BastionError::Config("router.max_hops must be >= 1".into()));
        }
        if self.router.max_conns_per_node == 0 || self.router.max_channels_per_conn == 0 {
            return Err(BastionError::Config(
                "router pool limits must be positive".into(),
            ));
        }
        if !is_valid_terminal_lang(&self.router.terminal_lang) {
            return Err(BastionError::Config(
                "router.terminal_lang must contain only ASCII locale characters ([A-Za-z0-9._@-])"
                    .into(),
            ));
        }
        if self.audit.channel_capacity == 0 {
            return Err(BastionError::Config(
                "audit.channel_capacity must be positive".into(),
            ));
        }
        compile_rules(&self.security.command_rules)?;
        Ok(())
    }
}

pub fn is_valid_terminal_lang(value: &str) -> bool {
    value.is_empty()
        || value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
}

pub fn compile_rules(rules: &[CommandRule]) -> BastionResult<Vec<CompiledCommandRule>> {
    rules
        .iter()
        .map(|r| {
            let regex = Regex::new(&r.pattern).map_err(|e| {
                BastionError::Config(format!("invalid regex for rule '{}': {e}", r.name))
            })?;
            Ok(CompiledCommandRule {
                name: r.name.clone(),
                pattern_raw: r.pattern.clone(),
                regex,
                action: r.action.clone(),
            })
        })
        .collect()
}

fn default_idle_timeout() -> u64 {
    1800
}
fn default_ws_ticket_ttl() -> u64 {
    30
}
fn default_trusted_proxies() -> Vec<String> {
    vec!["127.0.0.1".into(), "::1".into()]
}
fn default_max_conns() -> u32 {
    16
}
fn default_busy_timeout_ms() -> u64 {
    5000
}
fn default_connect_timeout() -> u64 {
    10
}
fn default_keepalive() -> u64 {
    30
}
fn default_pool_idle() -> u64 {
    300
}
fn default_max_hops() -> usize {
    5
}
fn default_max_conns_per_node() -> usize {
    4
}
fn default_max_channels_per_conn() -> usize {
    8
}
fn default_terminal_lang() -> String {
    "C.UTF-8".to_string()
}
fn default_true() -> bool {
    true
}
fn default_channel_cap() -> usize {
    4096
}
fn default_retention_days() -> u64 {
    90
}
fn default_max_upload_mb() -> u64 {
    512
}
fn default_sftp_idle_sec() -> u64 {
    300
}
fn default_block_action() -> String {
    "block".to_string()
}
fn default_github_repo() -> String {
    "muidea/sshward".to_string()
}
fn default_api_base_url() -> String {
    "https://api.github.com".to_string()
}
fn default_update_timeout_sec() -> u64 {
    120
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_toml_with_router(router_extra: &str) -> String {
        format!(
            r#"
[server]
listen_addr = "127.0.0.1:8080"
jwt_secret_env = "SSHWARD_JWT_SECRET"
master_key_env = "SSHWARD_VAULT_MASTER_KEY"

[storage]
sqlite_path = ":memory:"

[router]
{router_extra}

[audit]
storage_dir = "./recordings"

[sftp]
"#
        )
    }

    #[test]
    fn router_terminal_lang_defaults_and_validates() {
        let default_cfg = BastionConfig::parse_str(&minimal_toml_with_router("")).unwrap();
        assert_eq!(default_cfg.router.terminal_lang, "C.UTF-8");

        let custom_cfg = BastionConfig::parse_str(&minimal_toml_with_router(
            r#"terminal_lang = "en_US.UTF-8""#,
        ))
        .unwrap();
        assert_eq!(custom_cfg.router.terminal_lang, "en_US.UTF-8");

        let disabled_cfg =
            BastionConfig::parse_str(&minimal_toml_with_router(r#"terminal_lang = """#)).unwrap();
        assert_eq!(disabled_cfg.router.terminal_lang, "");

        let modifier_cfg = BastionConfig::parse_str(&minimal_toml_with_router(
            r#"terminal_lang = "zh_CN.UTF-8@hans""#,
        ))
        .unwrap();
        assert_eq!(modifier_cfg.router.terminal_lang, "zh_CN.UTF-8@hans");

        for invalid in [
            r#"terminal_lang = "C.UTF-8\n""#,
            r#"terminal_lang = "C.UTF-8;id""#,
            r#"terminal_lang = "C.UTF-8 foo""#,
            r#"terminal_lang = "   ""#,
        ] {
            let bad_cfg = BastionConfig::parse_str(&minimal_toml_with_router(invalid));
            assert!(bad_cfg.is_err(), "expected invalid config for {invalid}");
        }
    }
}
