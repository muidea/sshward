pub mod bridge;
pub mod filter;

use async_trait::async_trait;
use bastion_core::model::AuditEventRecord;
use bastion_core::topics::{
    KickSessionCommand, RulesReloadedEvent, TOPIC_RULES_RELOADED, TOPIC_SESSION_KICK,
};
use bastion_core::traits::{ConfigServiceRef, SessionRegistryServiceRef, SqliteServiceRef};
use chrono::Utc;
use modorch::prelude::*;
use modorch::{ComponentConfig, HandlerRegistration, SubscriptionSpec};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone, Default)]
pub struct TerminalProxyFactory;

impl ModuleFactory for TerminalProxyFactory {
    fn descriptor(&self) -> ComponentDescriptor {
        let mut d = ComponentDescriptor::new(ComponentRef::module("terminal-proxy"));
        d.requires.push(ComponentRef::initiator("config-store"));
        d.requires.push(ComponentRef::initiator("sqlite-store"));
        d.requires.push(ComponentRef::initiator("session-registry"));
        d.requires.push(ComponentRef::initiator("ssh-router"));
        d
    }

    fn create(&self, _: &ComponentConfig) -> FrameworkResult<Box<dyn Module>> {
        Ok(Box::new(TerminalProxyModule {
            sessions: None,
            sqlite: None,
        }))
    }
}

struct TerminalProxyModule {
    sessions: Option<ServiceHandle<SessionRegistryServiceRef>>,
    sqlite: Option<ServiceHandle<SqliteServiceRef>>,
}

struct TerminalControlHandler {
    sessions: ServiceHandle<SessionRegistryServiceRef>,
    sqlite: ServiceHandle<SqliteServiceRef>,
}

#[async_trait]
impl SerialHandler for TerminalControlHandler {
    async fn handle(
        &mut self,
        _: &HandlerContext,
        message: MessageEnvelope,
    ) -> FrameworkResult<HandlerReply> {
        match message.topic.as_str() {
            TOPIC_SESSION_KICK => {
                let cmd = message.payload::<KickSessionCommand>()?;
                let kicked = {
                    let lease = self.sessions.acquire()?;
                    lease.0.kick_session(&cmd.session_id)
                };
                if let Ok(lease) = self.sqlite.acquire() {
                    let evt = AuditEventRecord {
                        id: Uuid::new_v4().to_string(),
                        session_id: Some(cmd.session_id.clone()),
                        user_id: cmd.admin_user_id.clone(),
                        asset_id: None,
                        event_type: "session_kicked".into(),
                        detail_json: serde_json::json!({
                            "reason": cmd.reason,
                            "kicked": kicked
                        })
                        .to_string(),
                        client_ip: cmd.client_ip.clone(),
                        created_at: Utc::now().timestamp(),
                    };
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
                Ok(Arc::new(kicked))
            }
            TOPIC_RULES_RELOADED => {
                if let Ok(evt) = message.payload::<RulesReloadedEvent>() {
                    tracing::info!(
                        rule_count = evt.rule_count,
                        updated_by = %evt.updated_by,
                        "terminal-proxy observed command rules reload"
                    );
                }
                Ok(Arc::new(()))
            }
            _ => Ok(Arc::new(())),
        }
    }
}

#[async_trait]
impl Lifecycle for TerminalProxyModule {
    async fn setup(&mut self, ctx: &SetupContext) -> FrameworkResult<()> {
        let _cfg = ctx
            .services
            .get::<ConfigServiceRef>(&ComponentRef::initiator("config-store"), "config")?;
        let sqlite = ctx
            .services
            .get::<SqliteServiceRef>(&ComponentRef::initiator("sqlite-store"), "sqlite")?;
        let sessions = ctx.services.get::<SessionRegistryServiceRef>(
            &ComponentRef::initiator("session-registry"),
            "sessions",
        )?;
        self.sessions = Some(sessions);
        self.sqlite = Some(sqlite);
        Ok(())
    }
}

impl Module for TerminalProxyModule {
    fn descriptor(&self) -> ComponentDescriptor {
        TerminalProxyFactory.descriptor()
    }

    fn handlers(&mut self) -> FrameworkResult<Option<HandlerRegistration>> {
        let sessions = self
            .sessions
            .as_ref()
            .ok_or_else(|| FrameworkError::ServiceUnavailable("sessions".into()))?
            .clone();
        let sqlite = self
            .sqlite
            .as_ref()
            .ok_or_else(|| FrameworkError::ServiceUnavailable("sqlite".into()))?
            .clone();

        let me = self.descriptor().component();
        Ok(Some(HandlerRegistration::Serial {
            handler: Box::new(TerminalControlHandler { sessions, sqlite }),
            subscriptions: vec![
                SubscriptionSpec::new(201, me.clone(), TOPIC_SESSION_KICK),
                SubscriptionSpec::new(202, me, TOPIC_RULES_RELOADED),
            ],
        }))
    }
}
