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

/// 在启动异步运行时之前加载环境变量文件（单线程上下文，自动兼容并剥离 UTF-8 BOM）
pub fn load_env_file(path: &Path) -> Result<()> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read env file {}", path.display()))?;
    let content = content.strip_prefix('\u{feff}').unwrap_or(&content);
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

/// 去除 Windows `canonicalize` 可能带来的 `\\?\` 长路径前缀以及非根目录末尾反斜杠
#[cfg_attr(not(windows), allow(dead_code))]
pub fn clean_windows_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    if stripped.len() > 3 && (stripped.ends_with('\\') || stripped.ends_with('/')) {
        stripped.trim_end_matches(['\\', '/']).to_string()
    } else {
        stripped.to_string()
    }
}

/// 构造传给 Windows SCM (`sc.exe create ... binPath= <value>`) 的完整命令行
#[cfg_attr(not(windows), allow(dead_code))]
pub fn build_windows_bin_path(paths: &ServicePaths) -> String {
    let mut parts = vec![
        format!("\"{}\"", clean_windows_path(&paths.exe_path)),
        "--windows-service".to_string(),
        "--service-name".to_string(),
        format!("\"{}\"", paths.service_name),
        "--work-dir".to_string(),
        format!("\"{}\"", clean_windows_path(&paths.work_dir)),
        "--app-config".to_string(),
        format!("\"{}\"", clean_windows_path(&paths.app_config)),
        "--config".to_string(),
        format!("\"{}\"", clean_windows_path(&paths.config)),
    ];
    if let Some(env_file) = &paths.env_file {
        parts.push("--env-file".to_string());
        parts.push(format!("\"{}\"", clean_windows_path(env_file)));
    }
    parts.join(" ")
}

/// 在 Windows SCM 无控制台模式下，将致命启动/运行错误追加写入 `data/service-error.log`
#[cfg_attr(not(windows), allow(dead_code))]
pub fn append_service_error_log(work_dir: Option<&Path>, msg: &str) {
    let base = match work_dir {
        Some(dir) => dir.to_path_buf(),
        None => match std::env::current_dir() {
            Ok(dir) => dir,
            Err(_) => return,
        },
    };
    let data_dir = base.join("data");
    let _ = std::fs::create_dir_all(&data_dir);
    let log_path = data_dir.join("service-error.log");
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
    {
        use std::io::Write;
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "[{ts}] {msg}");
    }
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

/// 启动时清理上一次在线更新遗留的 `.old` 临时旧二进制（Windows 场景）
pub fn cleanup_old_update_artifacts(exe_path: &Path) {
    let mut old_os = exe_path.as_os_str().to_os_string();
    old_os.push(".old");
    let old_path = PathBuf::from(old_os);
    if old_path.exists() {
        let _ = std::fs::remove_file(&old_path);
    }
}

/// 校验服务名仅包含安全字符，防止在服务管理命令拼接中出现注入
pub fn validate_service_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        bail!("invalid service name '{name}': only [A-Za-z0-9_.-] allowed");
    }
    Ok(())
}

/// 构造 Windows 服务延迟拉起命令（无内部双引号，避免 MSVC/cmd.exe 转义破坏）
#[cfg_attr(not(windows), allow(dead_code))]
pub fn build_windows_service_restart_cmd(service_name: &str) -> Result<String> {
    validate_service_name(service_name)?;
    Ok(format!(
        "for /L %i in (1,1,5) do (ping 127.0.0.1 -n 4 >NUL & sc.exe start {service_name} >NUL 2>&1 && exit /b 0)"
    ))
}

/// 优雅停机完成后执行跨平台自重启
pub fn trigger_self_restart(
    service_mode: bool,
    service_name: &str,
    exe_path: &Path,
    initial_cwd: &Path,
) -> Result<()> {
    #[cfg(unix)]
    {
        let _ = service_name;
        let is_systemd =
            service_mode || std::env::var_os("NOTIFY_SOCKET").is_some_and(|v| !v.is_empty());
        if is_systemd {
            tracing::info!("exiting with status 75 so systemd restarts the updated binary");
            std::process::exit(75);
        }
        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        tracing::info!(exe = %exe_path.display(), cwd = %initial_cwd.display(), "re-execing updated binary");
        use std::os::unix::process::CommandExt;
        let err = Command::new(exe_path)
            .args(&args)
            .current_dir(initial_cwd)
            .exec();
        bail!(
            "failed to exec updated binary {}: {err}",
            exe_path.display()
        );
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Stdio;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

        if service_mode {
            let cmd_line = build_windows_service_restart_cmd(service_name)?;
            tracing::info!(service = %service_name, "scheduling delayed Windows service restart");
            Command::new("cmd.exe")
                .raw_arg("/C")
                .raw_arg(&cmd_line)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
                .spawn()
                .context("failed to spawn delayed Windows service restart helper")?;
            return Ok(());
        }

        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        tracing::info!(exe = %exe_path.display(), cwd = %initial_cwd.display(), "spawning updated binary for standalone restart");
        Command::new(exe_path)
            .args(&args)
            .current_dir(initial_cwd)
            .creation_flags(CREATE_NEW_PROCESS_GROUP)
            .spawn()
            .with_context(|| format!("failed to spawn updated binary {}", exe_path.display()))?;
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
         Description=SSHWard (Web SSH/SFTP Bastion Gateway)\n\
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
    validate_service_name(&paths.service_name)?;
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
        let bin_path_val = build_windows_bin_path(paths);
        let status = Command::new("sc.exe")
            .args([
                "create",
                &paths.service_name,
                "binPath=",
                &bin_path_val,
                "start=",
                "auto",
                "DisplayName=",
                "SSHWard Service",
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
                "SSHWard — Lightweight self-hosted Web SSH/SFTP Bastion Gateway",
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
        let _ = Command::new("sc.exe")
            .args(["failureflag", &paths.service_name, "1"])
            .status();
        println!(
            "Windows service '{}' installed. Start with: sc.exe start {}",
            paths.service_name, paths.service_name
        );
        Ok(())
    }
}

pub fn uninstall_service(service_name: &str, user_scope: bool) -> Result<()> {
    validate_service_name(service_name)?;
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
    validate_service_name(service_name)?;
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
    F: FnOnce(tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>) -> Result<bool>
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
    const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;
    const UPDATE_RESTART_SERVICE_EXIT_CODE: u32 = 75;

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
                    ) -> Result<bool>
                    + Send,
            >,
        >,
    }

    static CTX: Mutex<Option<WinServiceCtx>> = Mutex::new(None);

    fn set_state(
        handle: isize,
        state: u32,
        accepted: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        wait_hint: u32,
    ) {
        if handle == 0 {
            return;
        }
        let st = ServiceStatus {
            dw_service_type: SERVICE_WIN32_OWN_PROCESS,
            dw_current_state: state,
            dw_controls_accepted: accepted,
            dw_win32_exit_code: win32_exit_code,
            dw_service_specific_exit_code: service_specific_exit_code,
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
                    set_state(ctx.status_handle, SERVICE_STOP_PENDING, 0, 0, 0, 25000);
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
            set_state(h, SERVICE_START_PENDING, 0, 0, 0, 10000);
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
                    0,
                );
            }
        });

        let res = match task_runner {
            Some(f) => f(ready_tx, shutdown_rx),
            None => Err(anyhow::anyhow!("missing service runner")),
        };
        let _ = monitor_thread.join();

        let (win32_exit_code, svc_exit_code) = match res {
            Ok(false) => (0, 0),
            Ok(true) => {
                tracing::info!(
                    code = UPDATE_RESTART_SERVICE_EXIT_CODE,
                    "windows service exiting with update-restart status for SCM recovery"
                );
                (
                    ERROR_SERVICE_SPECIFIC_ERROR,
                    UPDATE_RESTART_SERVICE_EXIT_CODE,
                )
            }
            Err(ref err) => {
                tracing::error!(error = %err, "windows service exited with error");
                append_service_error_log(None, &format!("windows service error: {err:#}"));
                (ERROR_SERVICE_SPECIFIC_ERROR, 1)
            }
        };

        set_state(
            handle,
            SERVICE_STOPPED,
            0,
            win32_exit_code,
            svc_exit_code,
            0,
        );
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
            parse_env_line("export SSHWARD_JWT_SECRET=\"abc123\""),
            Some(("SSHWARD_JWT_SECRET".into(), "abc123".into()))
        );
        assert_eq!(
            parse_env_line("SSHWARD_VAULT_MASTER_KEY='xyz789'"),
            Some(("SSHWARD_VAULT_MASTER_KEY".into(), "xyz789".into()))
        );
    }

    #[test]
    fn render_systemd_unit_contains_notify_and_env() {
        let unit = render_systemd_unit(&ServicePaths {
            service_name: "sshward".into(),
            exe_path: PathBuf::from("/opt/sshward/sshward"),
            work_dir: PathBuf::from("/opt/sshward"),
            app_config: PathBuf::from("config/application.toml"),
            config: PathBuf::from("config/sshward.toml"),
            env_file: Some(PathBuf::from("/opt/sshward/data/secrets.env")),
            user_scope: false,
        });
        assert!(unit.contains("Type=notify"));
        assert!(unit.contains("KillSignal=SIGTERM"));
        assert!(unit.contains("EnvironmentFile=/opt/sshward/data/secrets.env"));
        assert!(unit.contains("ExecStart=/opt/sshward/sshward --service"));
    }

    #[test]
    fn load_env_file_strips_utf8_bom() {
        let dir = std::env::temp_dir().join(format!("sshward-env-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let env_path = dir.join("bom.env");
        std::fs::write(&env_path, "\u{feff}SSHWARD_BOM_TEST_KEY=\"bom-ok\"\n").unwrap();

        load_env_file(&env_path).unwrap();
        assert_eq!(std::env::var("SSHWARD_BOM_TEST_KEY").unwrap(), "bom-ok");
        // SAFETY: cleanup test-only environment variable.
        unsafe {
            std::env::remove_var("SSHWARD_BOM_TEST_KEY");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_windows_bin_path_quotes_args_and_strips_unc_prefix() {
        let bin = build_windows_bin_path(&ServicePaths {
            service_name: "SSHWard".into(),
            exe_path: PathBuf::from(r"\\?\C:\sshward\sshward.exe"),
            work_dir: PathBuf::from(r"\\?\C:\sshward\"),
            app_config: PathBuf::from(r"config\application.toml"),
            config: PathBuf::from(r"config\sshward.toml"),
            env_file: Some(PathBuf::from(r"\\?\C:\sshward\data\secrets.env")),
            user_scope: false,
        });
        assert_eq!(
            bin,
            r#""C:\sshward\sshward.exe" --windows-service --service-name "SSHWard" --work-dir "C:\sshward" --app-config "config\application.toml" --config "config\sshward.toml" --env-file "C:\sshward\data\secrets.env""#
        );
    }

    #[test]
    fn validate_service_name_rejects_shell_metacharacters() {
        assert!(validate_service_name("SSHWard").is_ok());
        assert!(validate_service_name("sshward-prod_01.svc").is_ok());
        assert!(validate_service_name("").is_err());
        assert!(validate_service_name("SSHWard\" & calc").is_err());
        assert!(validate_service_name("svc name").is_err());
    }

    #[test]
    fn build_windows_service_restart_cmd_omits_quotes_and_rejects_invalid_names() {
        let cmd = build_windows_service_restart_cmd("SSHWard").unwrap();
        assert!(cmd.contains("sc.exe start SSHWard"));
        assert!(!cmd.contains('"'));
        assert!(build_windows_service_restart_cmd("SSHWard\" & calc").is_err());
    }
}
