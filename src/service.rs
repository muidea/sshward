use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct ServicePaths {
    pub service_name: String,
    pub exe_path: PathBuf,
    pub work_dir: PathBuf,
    pub app_config: PathBuf,
    pub config: PathBuf,
    pub env_file: Option<PathBuf>,
    pub user_scope: bool,
}

/// 解析 .env 文件中的单行（支持 `#` 注释、可选 `export ` 前缀以及单/双引号）
pub fn parse_env_line(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let without_export = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
    let (key, raw_val) = without_export.split_once('=')?;
    let key = key.trim();
    if key.is_empty() {
        return None;
    }
    let val = raw_val.trim();
    let unquoted = if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
        || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
    {
        &val[1..val.len() - 1]
    } else {
        val
    };
    Some((key.to_string(), unquoted.to_string()))
}

/// 在启动异步运行时之前加载环境变量文件（单线程上下文）
pub fn load_env_file(path: &Path) -> Result<()> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read env file {}", path.display()))?;
    for line in content.lines() {
        if let Some((k, v)) = parse_env_line(line) {
            // SAFETY: invoked synchronously during startup before creating any worker threads.
            unsafe {
                std::env::set_var(k, v);
            }
        }
    }
    Ok(())
}

/// 向 systemd `NOTIFY_SOCKET` 发送状态通知（如 `READY=1` / `STOPPING=1`）
#[cfg(unix)]
pub fn notify_systemd(state: &str) {
    use std::os::unix::net::UnixDatagram;

    let Ok(socket_path) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    if socket_path.is_empty() {
        return;
    }

    let Ok(sock) = UnixDatagram::unbound() else {
        return;
    };

    #[cfg(target_os = "linux")]
    if let Some(abstract_name) = socket_path.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;
        if let Ok(addr) = SocketAddr::from_abstract_name(abstract_name)
            && sock.connect_addr(&addr).is_ok()
        {
            let _ = sock.send(state.as_bytes());
        }
        return;
    }

    let _ = sock.send_to(state.as_bytes(), &socket_path);
}

#[cfg(not(unix))]
pub fn notify_systemd(_state: &str) {}

/// 等待退出信号（Linux/Unix 下同时监听 SIGINT 与 SIGTERM）
pub async fn wait_for_shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => { res?; }
            _ = sigterm.recv() => {}
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}

/// 生成 hardened systemd unit 文件内容
pub fn render_systemd_unit(paths: &ServicePaths) -> String {
    let mut exec_parts = vec![
        paths.exe_path.display().to_string(),
        "--service".to_string(),
        "--work-dir".to_string(),
        paths.work_dir.display().to_string(),
        "--app-config".to_string(),
        paths.app_config.display().to_string(),
        "--config".to_string(),
        paths.config.display().to_string(),
    ];
    if let Some(env_file) = &paths.env_file {
        exec_parts.push("--env-file".to_string());
        exec_parts.push(env_file.display().to_string());
    }
    let exec_start = exec_parts.join(" ");
    let wanted_by = if paths.user_scope {
        "default.target"
    } else {
        "multi-user.target"
    };
    let env_line = paths
        .env_file
        .as_ref()
        .map(|p| format!("EnvironmentFile={}\n", p.display()))
        .unwrap_or_default();

    format!(
        "[Unit]\n\
         Description=Bastion Gateway (Web SSH/SFTP Bastion)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=notify\n\
         WorkingDirectory={}\n\
         {env_line}\
         Environment=RUST_LOG=info\n\
         ExecStart={exec_start}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         KillSignal=SIGTERM\n\
         TimeoutStopSec=25\n\
         LimitNOFILE=65535\n\
         NoNewPrivileges=true\n\
         \n\
         [Install]\n\
         WantedBy={wanted_by}\n",
        paths.work_dir.display()
    )
}

#[cfg(unix)]
fn systemd_unit_path(service_name: &str, user_scope: bool) -> Result<PathBuf> {
    if user_scope {
        let home = std::env::var_os("HOME").context("HOME is not set for --user unit")?;
        Ok(PathBuf::from(home)
            .join(".config/systemd/user")
            .join(format!("{service_name}.service")))
    } else {
        Ok(PathBuf::from("/etc/systemd/system").join(format!("{service_name}.service")))
    }
}

#[cfg(unix)]
fn run_systemctl(user_scope: bool, args: &[&str]) -> Result<()> {
    let mut cmd = Command::new("systemctl");
    if user_scope {
        cmd.arg("--user");
    }
    cmd.args(args);
    let status = cmd
        .status()
        .with_context(|| format!("failed to run systemctl {}", args.join(" ")))?;
    if !status.success() {
        bail!("systemctl {} failed with status {status}", args.join(" "));
    }
    Ok(())
}

pub fn install_service(paths: &ServicePaths) -> Result<()> {
    #[cfg(unix)]
    {
        let unit_path = systemd_unit_path(&paths.service_name, paths.user_scope)?;
        if let Some(parent) = unit_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let unit_content = render_systemd_unit(paths);
        std::fs::write(&unit_path, unit_content)
            .with_context(|| format!("failed to write unit file {}", unit_path.display()))?;
        println!("Wrote systemd unit: {}", unit_path.display());

        run_systemctl(paths.user_scope, &["daemon-reload"])?;
        let unit_name = format!("{}.service", paths.service_name);
        run_systemctl(paths.user_scope, &["enable", &unit_name])?;
        let scope_flag = if paths.user_scope { " --user" } else { "" };
        println!("Service enabled. Start it with: systemctl{scope_flag} start {unit_name}");
        Ok(())
    }

    #[cfg(windows)]
    {
        let mut bin_parts = vec![
            format!("\"{}\"", paths.exe_path.display()),
            "--windows-service".to_string(),
            "--work-dir".to_string(),
            format!("\"{}\"", paths.work_dir.display()),
            "--app-config".to_string(),
            format!("\"{}\"", paths.app_config.display()),
            "--config".to_string(),
            format!("\"{}\"", paths.config.display()),
        ];
        if let Some(env_file) = &paths.env_file {
            bin_parts.push("--env-file".to_string());
            bin_parts.push(format!("\"{}\"", env_file.display()));
        }
        let bin_path_arg = format!("binPath= {}", bin_parts.join(" "));
        let status = Command::new("sc.exe")
            .args([
                "create",
                &paths.service_name,
                &bin_path_arg,
                "start=",
                "auto",
                "DisplayName=",
                "Bastion Gateway Service",
            ])
            .status()
            .context("failed to invoke sc.exe create")?;
        if !status.success() {
            bail!("sc.exe create failed with status {status}");
        }
        let _ = Command::new("sc.exe")
            .args([
                "description",
                &paths.service_name,
                "Lightweight self-hosted Web SSH/SFTP Bastion Gateway",
            ])
            .status();
        let _ = Command::new("sc.exe")
            .args([
                "failure",
                &paths.service_name,
                "reset=",
                "86400",
                "actions=",
                "restart/5000/restart/10000/restart/30000",
            ])
            .status();
        println!(
            "Windows service '{}' installed. Start with: sc.exe start {}",
            paths.service_name, paths.service_name
        );
        Ok(())
    }
}

pub fn uninstall_service(service_name: &str, user_scope: bool) -> Result<()> {
    #[cfg(unix)]
    {
        let unit_name = format!("{service_name}.service");
        let _ = run_systemctl(user_scope, &["stop", &unit_name]);
        let _ = run_systemctl(user_scope, &["disable", &unit_name]);
        let unit_path = systemd_unit_path(service_name, user_scope)?;
        if unit_path.exists() {
            std::fs::remove_file(&unit_path)?;
            println!("Removed systemd unit: {}", unit_path.display());
        }
        let _ = run_systemctl(user_scope, &["daemon-reload"]);
        Ok(())
    }

    #[cfg(windows)]
    {
        let _ = user_scope;
        let _ = Command::new("sc.exe").args(["stop", service_name]).status();
        let status = Command::new("sc.exe")
            .args(["delete", service_name])
            .status()
            .context("failed to invoke sc.exe delete")?;
        if !status.success() {
            bail!("sc.exe delete failed with status {status}");
        }
        println!("Windows service '{service_name}' removed.");
        Ok(())
    }
}

pub fn service_status(service_name: &str, user_scope: bool) -> Result<()> {
    #[cfg(unix)]
    {
        let unit_name = format!("{service_name}.service");
        let mut cmd = Command::new("systemctl");
        if user_scope {
            cmd.arg("--user");
        }
        let status = cmd
            .args(["status", "--no-pager", &unit_name])
            .status()
            .context("failed to run systemctl status")?;
        if !status.success() {
            bail!("systemctl status returned non-zero exit status: {status}");
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        let _ = user_scope;
        let status = Command::new("sc.exe")
            .args(["query", service_name])
            .status()
            .context("failed to run sc.exe query")?;
        if !status.success() {
            bail!("sc.exe query failed with status {status}");
        }
        Ok(())
    }
}

/// 原生 Windows SCM 调度器入口（仅在 `--windows-service` / `--service` 下由 Windows SCM 唤醒）
#[cfg(windows)]
pub fn run_windows_service<F>(service_name: &str, runner: F) -> Result<()>
where
    F: FnOnce(tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>) -> Result<()>
        + Send
        + 'static,
{
    use std::ffi::c_void;
    use std::sync::Mutex;

    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    const SERVICE_STOPPED: u32 = 0x0000_0001;
    const SERVICE_START_PENDING: u32 = 0x0000_0002;
    const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
    const SERVICE_RUNNING: u32 = 0x0000_0004;
    const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
    const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
    const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
    const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;
    const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;

    #[repr(C)]
    struct ServiceStatus {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
    }

    #[repr(C)]
    struct ServiceTableEntryW {
        lp_service_name: *const u16,
        lp_service_proc: Option<extern "system" fn(u32, *mut *mut u16)>,
    }

    type HandlerEx = extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn StartServiceCtrlDispatcherW(lp_service_start_table: *const ServiceTableEntryW) -> i32;
        fn RegisterServiceCtrlHandlerExW(
            lp_service_name: *const u16,
            lp_handler_proc: HandlerEx,
            lp_context: *mut c_void,
        ) -> isize;
        fn SetServiceStatus(
            h_service_status: isize,
            lp_service_status: *const ServiceStatus,
        ) -> i32;
    }

    struct WinServiceCtx {
        name_wide: Vec<u16>,
        status_handle: isize,
        shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
        runner: Option<
            Box<
                dyn FnOnce(
                        tokio::sync::oneshot::Sender<()>,
                        tokio::sync::oneshot::Receiver<()>,
                    ) -> Result<()>
                    + Send,
            >,
        >,
    }

    static CTX: Mutex<Option<WinServiceCtx>> = Mutex::new(None);

    fn set_state(handle: isize, state: u32, accepted: u32, exit_code: u32, wait_hint: u32) {
        if handle == 0 {
            return;
        }
        let st = ServiceStatus {
            dw_service_type: SERVICE_WIN32_OWN_PROCESS,
            dw_current_state: state,
            dw_controls_accepted: accepted,
            dw_win32_exit_code: exit_code,
            dw_service_specific_exit_code: 0,
            dw_check_point: 0,
            dw_wait_hint: wait_hint,
        };
        // SAFETY: `st` lives for the duration of this synchronous FFI call.
        unsafe {
            SetServiceStatus(handle, &st);
        }
    }

    extern "system" fn ctrl_handler(
        dw_control: u32,
        _dw_event_type: u32,
        _lp_event_data: *mut c_void,
        _lp_context: *mut c_void,
    ) -> u32 {
        match dw_control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                if let Ok(mut guard) = CTX.lock()
                    && let Some(ctx) = guard.as_mut()
                {
                    set_state(ctx.status_handle, SERVICE_STOP_PENDING, 0, 0, 25000);
                    if let Some(tx) = ctx.shutdown_tx.take() {
                        let _ = tx.send(());
                    }
                }
                0
            }
            SERVICE_CONTROL_INTERROGATE => 0,
            _ => 120,
        }
    }

    extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let (name_wide, task_runner, shutdown_rx) = {
            let Ok(mut guard) = CTX.lock() else {
                return;
            };
            let Some(ctx) = guard.as_mut() else {
                return;
            };
            // SAFETY: `name_wide` is null-terminated UTF-16 owned inside CTX.
            let h = unsafe {
                RegisterServiceCtrlHandlerExW(
                    ctx.name_wide.as_ptr(),
                    ctrl_handler,
                    std::ptr::null_mut(),
                )
            };
            ctx.status_handle = h;
            set_state(h, SERVICE_START_PENDING, 0, 0, 10000);
            let (tx, rx) = tokio::sync::oneshot::channel();
            ctx.shutdown_tx = Some(tx);
            (ctx.name_wide.clone(), ctx.runner.take(), rx)
        };
        let _ = name_wide;

        let handle = CTX
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.status_handle))
            .unwrap_or(0);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();

        let monitor_thread = std::thread::spawn(move || {
            if ready_rx.blocking_recv().is_ok() {
                set_state(
                    handle,
                    SERVICE_RUNNING,
                    SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                    0,
                    0,
                );
            }
        });

        let res = match task_runner {
            Some(f) => f(ready_tx, shutdown_rx),
            None => Err(anyhow::anyhow!("missing service runner")),
        };
        let _ = monitor_thread.join();

        let exit_code = if res.is_ok() { 0 } else { 1066 };
        set_state(handle, SERVICE_STOPPED, 0, exit_code, 0);
    }

    let mut name_wide: Vec<u16> = service_name.encode_utf16().collect();
    name_wide.push(0);

    {
        let mut guard = CTX
            .lock()
            .map_err(|_| anyhow::anyhow!("service ctx poisoned"))?;
        *guard = Some(WinServiceCtx {
            name_wide: name_wide.clone(),
            status_handle: 0,
            shutdown_tx: None,
            runner: Some(Box::new(runner)),
        });
    }

    let table = [
        ServiceTableEntryW {
            lp_service_name: name_wide.as_ptr(),
            lp_service_proc: Some(service_main),
        },
        ServiceTableEntryW {
            lp_service_name: std::ptr::null(),
            lp_service_proc: None,
        },
    ];

    // SAFETY: `table` is valid and null-terminated for the blocking SCM dispatcher call.
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        bail!("StartServiceCtrlDispatcherW failed (must be started by Windows SCM)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_env_line_handles_quotes_comments_and_export() {
        assert_eq!(parse_env_line(""), None);
        assert_eq!(parse_env_line("  # comment"), None);
        assert_eq!(
            parse_env_line("export BASTION_JWT_SECRET=\"abc123\""),
            Some(("BASTION_JWT_SECRET".into(), "abc123".into()))
        );
        assert_eq!(
            parse_env_line("BASTION_VAULT_MASTER_KEY='xyz789'"),
            Some(("BASTION_VAULT_MASTER_KEY".into(), "xyz789".into()))
        );
    }

    #[test]
    fn render_systemd_unit_contains_notify_and_env() {
        let unit = render_systemd_unit(&ServicePaths {
            service_name: "bastion-gateway".into(),
            exe_path: PathBuf::from("/opt/bastion/bastion-gateway"),
            work_dir: PathBuf::from("/opt/bastion"),
            app_config: PathBuf::from("config/application.toml"),
            config: PathBuf::from("config/bastion.toml"),
            env_file: Some(PathBuf::from("/opt/bastion/data/secrets.env")),
            user_scope: false,
        });
        assert!(unit.contains("Type=notify"));
        assert!(unit.contains("KillSignal=SIGTERM"));
        assert!(unit.contains("EnvironmentFile=/opt/bastion/data/secrets.env"));
        assert!(unit.contains("ExecStart=/opt/bastion/bastion-gateway --service"));
    }
}
