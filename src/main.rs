mod service;

use anyhow::Result;
use bastion_core::config::BastionConfig;
use clap::{Args, Parser, Subcommand};
use modorch::ShutdownOptions;
use modorch::config::CompositionConfig;
use sshward::{BuildOptions, build_application};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Notify;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "sshward",
    version,
    about = "SSHWard — Lightweight self-hosted Web SSH/SFTP Bastion Gateway"
)]
struct Cli {
    #[arg(long, default_value = "config/application.toml")]
    app_config: PathBuf,
    #[arg(long, default_value = "config/sshward.toml")]
    config: PathBuf,
    #[arg(long, help = "Switch working directory before loading configs")]
    work_dir: Option<PathBuf>,
    #[arg(long, help = "Load KEY=VALUE environment file before startup")]
    env_file: Option<PathBuf>,
    #[arg(
        long,
        help = "Run in OS service mode (systemd Type=notify on Linux; Windows SCM on Windows)"
    )]
    service: bool,
    #[arg(long, hide = true)]
    windows_service: bool,
    #[arg(long, default_value = "SSHWard")]
    service_name: String,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Install, uninstall, inspect or render Linux systemd / Windows service
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
}

#[derive(Debug, Subcommand)]
enum ServiceAction {
    /// Install as Linux systemd unit or Windows Service
    Install(ServiceScopeArgs),
    /// Uninstall Linux systemd unit or Windows Service
    Uninstall(ServiceScopeArgs),
    /// Query Linux systemd unit or Windows Service status
    Status(ServiceScopeArgs),
    /// Print hardened systemd unit file to stdout
    RenderSystemd(ServiceScopeArgs),
}

#[derive(Debug, Args)]
struct ServiceScopeArgs {
    #[arg(
        long,
        help = "Use user-level systemd (~/.config/systemd/user) on Linux"
    )]
    user: bool,
    #[arg(
        long,
        help = "Override service name (default: sshward on Linux, SSHWard on Windows)"
    )]
    name: Option<String>,
}

fn default_service_name(custom: Option<String>) -> String {
    custom.unwrap_or_else(|| {
        if cfg!(windows) {
            "SSHWard".to_string()
        } else {
            "sshward".to_string()
        }
    })
}

fn run_gateway(
    app_config_path: PathBuf,
    config_path: PathBuf,
    target_exe: PathBuf,
    ready_tx: Option<tokio::sync::oneshot::Sender<()>>,
    external_shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<bool> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    rt.block_on(async move {
        let app_toml = std::fs::read_to_string(&app_config_path)?;
        let app_config = CompositionConfig::parse(&app_toml)?;
        let bastion_config = BastionConfig::load_from_file(&config_path)?;
        let grace_period = app_config.grace_period();
        let restart_trigger = Arc::new(Notify::new());

        let app = build_application(BuildOptions {
            app_config,
            bastion_config,
            override_master_key: None,
            override_jwt_secret: None,
            addr_sink: None,
            restart_trigger: Some(restart_trigger.clone()),
            update_target_exe_override: Some(target_exe),
        })?;

        let handle = app.start().await?;
        service::notify_systemd("READY=1");
        if let Some(tx) = ready_tx {
            let _ = tx.send(());
        }
        tracing::info!("sshward started and ready");

        let restart_requested = match external_shutdown {
            Some(rx) => {
                tokio::select! {
                    _ = rx => false,
                    _ = service::wait_for_shutdown_signal() => false,
                    _ = restart_trigger.notified() => true,
                }
            }
            None => {
                tokio::select! {
                    res = service::wait_for_shutdown_signal() => {
                        res?;
                        false
                    }
                    _ = restart_trigger.notified() => true,
                }
            }
        };

        service::notify_systemd("STOPPING=1");
        if restart_requested {
            tracing::info!("online update restart triggered, draining...");
        } else {
            tracing::info!("shutdown signal received, draining...");
        }

        let receipt = handle
            .shutdown_checked(ShutdownOptions {
                timeout: grace_period,
            })
            .await?;
        tracing::info!(?receipt, "sshward stopped");
        Ok(restart_requested)
    })
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let is_win_service = cfg!(windows) && (cli.service || cli.windows_service);
    let initial_exe = std::env::current_exe()?;
    let initial_cwd = std::env::current_dir()?;
    if let Some(work_dir) = &cli.work_dir
        && let Err(err) = std::env::set_current_dir(work_dir)
    {
        if is_win_service {
            service::append_service_error_log(None, &format!("set_current_dir failed: {err:#}"));
        }
        return Err(err.into());
    }
    if let Some(env_file) = &cli.env_file
        && let Err(err) = service::load_env_file(env_file)
    {
        if is_win_service {
            service::append_service_error_log(
                cli.work_dir.as_deref(),
                &format!("load_env_file failed: {err:#}"),
            );
        }
        return Err(err);
    }

    if let Some(Commands::Service { action }) = cli.command {
        let exe_path = std::env::current_exe()?;
        let work_dir = std::env::current_dir()?;
        let resolved_env = cli.env_file.or_else(|| {
            let candidate = work_dir.join("data/secrets.env");
            candidate.exists().then_some(candidate)
        });
        match action {
            ServiceAction::Install(args) => {
                let paths = service::ServicePaths {
                    service_name: default_service_name(args.name),
                    exe_path,
                    work_dir,
                    app_config: cli.app_config,
                    config: cli.config,
                    env_file: resolved_env,
                    user_scope: args.user,
                };
                return service::install_service(&paths);
            }
            ServiceAction::Uninstall(args) => {
                return service::uninstall_service(&default_service_name(args.name), args.user);
            }
            ServiceAction::Status(args) => {
                return service::service_status(&default_service_name(args.name), args.user);
            }
            ServiceAction::RenderSystemd(args) => {
                let paths = service::ServicePaths {
                    service_name: default_service_name(args.name),
                    exe_path,
                    work_dir,
                    app_config: cli.app_config,
                    config: cli.config,
                    env_file: resolved_env,
                    user_scope: args.user,
                };
                print!("{}", service::render_systemd_unit(&paths));
                return Ok(());
            }
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    service::cleanup_old_update_artifacts(&initial_exe);

    #[cfg(windows)]
    if cli.service || cli.windows_service {
        let app_cfg = cli.app_config.clone();
        let cfg = cli.config.clone();
        let svc_name = cli.service_name.clone();
        let exe_for_svc = initial_exe.clone();
        return service::run_windows_service(&cli.service_name, move |ready_tx, shutdown_rx| {
            let restart = run_gateway(
                app_cfg,
                cfg,
                exe_for_svc.clone(),
                Some(ready_tx),
                Some(shutdown_rx),
            )?;
            if restart
                && let Err(err) =
                    service::trigger_self_restart(true, &svc_name, &exe_for_svc, &initial_cwd)
            {
                tracing::warn!(
                    error = %err,
                    "fallback Windows service restart helper failed; relying on SCM recovery"
                );
            }
            Ok(restart)
        });
    }

    let restart = run_gateway(cli.app_config, cli.config, initial_exe.clone(), None, None)?;
    if restart {
        service::trigger_self_restart(cli.service, &cli.service_name, &initial_exe, &initial_cwd)?;
    }
    Ok(())
}
