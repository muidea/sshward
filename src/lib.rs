use bastion_core::config::BastionConfig;
use mod_audit_recorder::AuditRecorderFactory;
use mod_auth_vault::AuthVaultFactory;
use mod_config_store::ConfigStoreFactory;
use mod_http_ingress::HttpIngressFactory;
use mod_session_registry::SessionRegistryFactory;
use mod_sftp_gateway::SftpGatewayFactory;
use mod_sqlite_store::SqliteStoreFactory;
use mod_ssh_router::SshRouterFactory;
use mod_terminal_proxy::TerminalProxyFactory;
use modorch::config::CompositionConfig;
use modorch::{Application, ApplicationBuilder, ExecutionResources, FrameworkResult};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

pub struct BuildOptions {
    pub app_config: CompositionConfig,
    pub bastion_config: BastionConfig,
    pub override_master_key: Option<String>,
    pub override_jwt_secret: Option<String>,
    pub addr_sink: Option<Arc<Mutex<Option<SocketAddr>>>>,
}

pub fn build_application(opts: BuildOptions) -> FrameworkResult<Application> {
    let resources = ExecutionResources {
        max_tasks_per_owner: 2048,
        ..Default::default()
    };

    let mut builder = ApplicationBuilder::new(&opts.app_config.application.name)
        .selection(opts.app_config.selection()?)
        .queue_capacities(
            opts.app_config.messaging.default_queue_capacity,
            opts.app_config.messaging.per_shard_capacity,
        )
        .task_limits(4096, 256)
        .execution_resources(resources);

    let auth_factory = match (opts.override_master_key, opts.override_jwt_secret) {
        (Some(mk), Some(jwt)) => AuthVaultFactory::with_secrets(mk, jwt),
        _ => AuthVaultFactory::default(),
    };
    let http_factory = match opts.addr_sink {
        Some(sink) => HttpIngressFactory::with_addr_sink(sink),
        None => HttpIngressFactory::default(),
    };

    builder
        .register_initiator(ConfigStoreFactory::from_config(opts.bastion_config))?
        .register_initiator(SqliteStoreFactory)?
        .register_initiator(auth_factory)?
        .register_initiator(SessionRegistryFactory)?
        .register_initiator(SshRouterFactory)?
        .register_initiator(SftpGatewayFactory)?
        .register_module(AuditRecorderFactory)?
        .register_module(TerminalProxyFactory)?
        .register_module(http_factory)?;

    builder.build()
}
