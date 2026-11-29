use serde::{Deserialize, Serialize};

/// 控制面 MQTT Topic 常量（严格符合 MQTT 3.1.1 / 5.0 规范，不含 +/#）
pub const TOPIC_SESSION_KICK: &str = "bastion/session/kick/v1";
pub const TOPIC_RULES_RELOADED: &str = "bastion/rules/reloaded/v1";
pub const TOPIC_SECURITY_ALERT: &str = "bastion/security/alert/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KickSessionCommand {
    pub session_id: String,
    pub admin_user_id: String,
    pub reason: String,
    pub client_ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesReloadedEvent {
    pub rule_count: usize,
    pub updated_by: String,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAlertEvent {
    pub session_id: Option<String>,
    pub user_id: String,
    pub asset_id: Option<String>,
    pub event_type: String,
    pub detail_json: String,
    pub client_ip: String,
    pub created_at: i64,
}
