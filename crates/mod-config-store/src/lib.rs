use arc_swap::ArcSwap;
use bastion_core::BastionResult;
use bastion_core::config::{BastionConfig, CommandRule, CompiledCommandRule, compile_rules};
use bastion_core::model::AuditSettings;
use bastion_core::traits::{ConfigService, ConfigServiceRef};
use modorch::prelude::*;
use modorch::{ComponentConfig, ServicePublisher};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone)]
pub struct ConfigStoreFactory {
    config: Arc<BastionConfig>,
}

impl ConfigStoreFactory {
    pub fn from_config(config: BastionConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }

    pub fn from_file(path: impl Into<PathBuf>) -> BastionResult<Self> {
        let config = BastionConfig::load_from_file(path.into())?;
        Ok(Self::from_config(config))
    }
}

impl InitiatorFactory for ConfigStoreFactory {
    fn descriptor(&self) -> ComponentDescriptor {
        ComponentDescriptor::new(ComponentRef::initiator("config-store"))
    }

    fn create(&self, _: &ComponentConfig) -> FrameworkResult<Box<dyn Initiator>> {
        let compiled = compile_rules(&self.config.security.command_rules)?;
        let audit_settings = AuditSettings {
            enabled: self.config.audit.enabled,
            retention_days: self.config.audit.retention_days,
        };
        Ok(Box::new(ConfigStoreInitiator {
            inner: Arc::new(ConfigStoreInner {
                config: self.config.clone(),
                rules: ArcSwap::from_pointee(compiled),
                audit_settings: ArcSwap::from_pointee(audit_settings),
            }),
        }))
    }
}

struct ConfigStoreInner {
    config: Arc<BastionConfig>,
    rules: ArcSwap<Vec<CompiledCommandRule>>,
    audit_settings: ArcSwap<AuditSettings>,
}

impl ConfigService for ConfigStoreInner {
    fn config(&self) -> Arc<BastionConfig> {
        self.config.clone()
    }

    fn compiled_rules(&self) -> Arc<Vec<CompiledCommandRule>> {
        self.rules.load_full()
    }

    fn reload_rules(&self, rules: Vec<CommandRule>) -> BastionResult<usize> {
        let compiled = compile_rules(&rules)?;
        let count = compiled.len();
        self.rules.store(Arc::new(compiled));
        Ok(count)
    }

    fn audit_settings(&self) -> AuditSettings {
        (**self.audit_settings.load()).clone()
    }

    fn update_audit_settings(&self, settings: AuditSettings) {
        self.audit_settings.store(Arc::new(settings));
    }
}

struct ConfigStoreInitiator {
    inner: Arc<ConfigStoreInner>,
}

#[async_trait]
impl Lifecycle for ConfigStoreInitiator {}

#[async_trait]
impl Initiator for ConfigStoreInitiator {
    fn descriptor(&self) -> ComponentDescriptor {
        ComponentDescriptor::new(ComponentRef::initiator("config-store"))
    }

    fn export_services(&self, publisher: &mut ServicePublisher) -> FrameworkResult<()> {
        let svc: Arc<dyn ConfigService> = self.inner.clone();
        publisher.publish("config", Arc::new(ConfigServiceRef(svc)))
    }
}
