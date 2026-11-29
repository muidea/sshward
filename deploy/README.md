# Bastion Gateway 服务化部署说明

## 1. Linux (systemd `Type=notify`)

支持系统级与用户级（`~/.config/systemd/user`）安装：

```bash
# 查看生成的 unit 文件
./target/release/bastion-gateway --work-dir "$(pwd)" --env-file "$(pwd)/data/secrets.env" service render-systemd

# 用户级安装（无需 root）
./deploy/linux/install-service.sh "$(pwd)/target/release/bastion-gateway" --user
systemctl --user start bastion-gateway.service
systemctl --user status bastion-gateway.service

# 系统级安装（root / sudo）
sudo ./deploy/linux/install-service.sh "$(pwd)/target/release/bastion-gateway"
sudo systemctl start bastion-gateway.service
```

停止服务时 `systemd` 发送 `SIGTERM`，进程将发送 `STOPPING=1` 并执行检查式停机 (`shutdown_checked`) 排空会话与审计帧。

## 2. Windows (Win32 SCM Service)

需以管理员权限在 PowerShell 中执行：

```powershell
.\deploy\windows\install-service.ps1
```

卸载：

```powershell
.\deploy\windows\uninstall-service.ps1
```

Windows SCM 启动时会自动传入 `--windows-service --work-dir ... --env-file ...`，通过 Win32 Service Control Manager 接收 `STOP`/`SHUTDOWN` 控制码完成优雅排空停机。
