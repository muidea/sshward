# Bastion Gateway 安装与部署指南

本文档面向运维与开发者，按**获取程序 → 初始化密钥与配置 → 启动/服务化托管 → 反向代理 HTTPS → 验收与日常运维**的顺序提供可直接执行的部署指南。

所有配置项的完整字段、默认值与优先级说明，请另行查阅 **[配置参考手册](../docs/configuration.md)**。

---

## 第一步：确认部署架构与环境要求

- **单二进制嵌入式交付**：前端静态控制台已编译内嵌于主程序（`rust-embed`），无需额外安装 Nginx 托管静态文件或 Node.js 运行时。
- **内置嵌入式数据库**：使用自带 WAL 模式的 SQLite（`./data/bastion.db`），无需额外搭建外部数据库。
- **支持平台**：
  - Linux `x86_64` / `aarch64`（支持 `systemd Type=notify`）
  - Windows `x86_64`（支持原生 Win32 SCM 服务）
  - macOS `aarch64` / `x86_64`
- **最小运行目录结构**：

```text
bastion-gateway/
├── bastion-gateway(.exe)       # 主程序
├── config/
│   ├── application.toml        # Modorch 组件与停机编排配置
│   └── bastion.toml            # 网关业务、审计与安全规则配置
├── deploy/
│   ├── secrets.env.example     # 密钥与初始化环境变量模板
│   ├── linux/                  # Linux systemd 安装脚本与 unit 模板
│   └── windows/                # Windows 服务安装与卸载脚本
└── docs/
    └── configuration.md        # 完整配置参考手册
```

---

## 第二步：获取 Bastion Gateway

### 方式 A：下载 GitHub Releases 预编译包（推荐）

从仓库 **Releases** 页面下载对应平台压缩包及校验文件 `SHA256SUMS.txt`：

#### Linux / macOS

```bash
# 1. 校验文件完整性（macOS 可改用 shasum -a 256 -c）
sha256sum -c SHA256SUMS.txt --ignore-missing

# 2. 解压至目标部署目录（示例使用 /opt/bastion-gateway）
sudo mkdir -p /opt/bastion-gateway
sudo tar -xzf bastion-gateway-v0.1.0-linux-x86_64.tar.gz --strip-components=1 -C /opt/bastion-gateway
cd /opt/bastion-gateway

# 3. 验证可执行文件版本
./bastion-gateway --version
```

#### Windows PowerShell

```powershell
Get-FileHash .\bastion-gateway-v0.1.0-windows-x86_64.zip -Algorithm SHA256
Expand-Archive .\bastion-gateway-v0.1.0-windows-x86_64.zip -DestinationPath C:\bastion-gateway
cd C:\bastion-gateway\bastion-gateway-v0.1.0-windows-x86_64
.\bastion-gateway.exe --version
```

### 方式 B：从源码编译（可选）

仅当目标环境需要自定义编译时使用，需提前安装 Rust `>= 1.85` 与 Node.js `>= 20`：

```bash
cd frontend && npm run build && cd ..
cargo build --release --locked
./target/release/bastion-gateway --version
```

> **提示**：下文安装脚本（`deploy/linux/install-service.sh` 与 `deploy/windows/install-service.ps1`）会自动兼容 Release 解压目录与源码 `target/release/` 两种布局。

---

## 第三步：初始化密钥文件与基础配置

### 1. 创建 `data/secrets.env`

`BASTION_JWT_SECRET` 用于签名登录令牌，`BASTION_VAULT_MASTER_KEY` 用于信封加密资产凭证。**主密钥一旦创建并入库凭证后切勿丢失或随意更换**。

#### Linux / macOS

```bash
mkdir -p data
cat > data/secrets.env <<EOF
BASTION_JWT_SECRET="$(openssl rand -hex 32)"
BASTION_VAULT_MASTER_KEY="$(openssl rand -hex 32)"
BASTION_INIT_ADMIN_USER="admin"
BASTION_INIT_ADMIN_PASSWORD="ChangeMe@2026!"
RUST_LOG="info"
EOF
chmod 600 data/secrets.env
```

#### Windows PowerShell

```powershell
New-Item -ItemType Directory -Force -Path data | Out-Null
$jwt = -join ((1..32) | ForEach-Object { "{0:x2}" -f (Get-Random -Maximum 256) })
$key = -join ((1..32) | ForEach-Object { "{0:x2}" -f (Get-Random -Maximum 256) })
@"
BASTION_JWT_SECRET="$jwt"
BASTION_VAULT_MASTER_KEY="$key"
BASTION_INIT_ADMIN_USER="admin"
BASTION_INIT_ADMIN_PASSWORD="ChangeMe@2026!"
RUST_LOG="info"
"@ | Set-Content -Encoding UTF8 data\secrets.env
```

### 2. 检查 `config/bastion.toml` 关键项

常用调整项速查（完整字段详见 **[配置参考手册](../docs/configuration.md)**）：

- **监听地址**：默认 `[server].listen_addr = "127.0.0.1:8080"`（配合本机 Nginx/Caddy 反代最安全）；若内网直接暴露端口，可改为 `"0.0.0.0:8080"`。
- **可信反代 IP**：若反向代理位于本机，默认 `trusted_proxies = ["127.0.0.1", "::1"]` 即可透传真实客户端 IP；若反代位于另一台跳板/网关机（例如 `10.0.1.10`），请显式配置为精确 IP `trusted_proxies = ["10.0.1.10"]`。
- **SFTP 上传限制**：默认 `max_upload_size_mb = 512`，若需上传更大文件请同步调整 Nginx `client_max_body_size`。
- **审计录像策略**：默认启用且保留 `90` 天；后续可直接登录 Web 管理台 **审计录像** 页面在线开关录像并修改保留天数（`0` = 永久保留），无需重启服务。

---

## 第四步：启动与系统服务托管

### 4.1 Linux（systemd `Type=notify`）

程序在 `--service` 模式下会向 systemd 上报 `READY=1`/`STOPPING=1`，并在停机时执行优雅排空（默认宽限 `15s`，对应 unit 文件 `TimeoutStopSec=25`）。

#### 系统级服务（推荐生产服务器）

```bash
cd /opt/bastion-gateway
sudo ./deploy/linux/install-service.sh
sudo systemctl start bastion-gateway.service
sudo systemctl status bastion-gateway.service
```

#### 用户级服务（无需 `root` 权限）

```bash
./deploy/linux/install-service.sh --user
systemctl --user start bastion-gateway.service
systemctl --user status bastion-gateway.service
# 如需在退出当前 SSH 会话后继续常驻运行：
loginctl enable-linger "$USER"
```

#### 常用 systemd 运维命令

```bash
sudo journalctl -u bastion-gateway.service -f     # 实时查看日志
sudo systemctl restart bastion-gateway.service    # 重启
sudo systemctl stop bastion-gateway.service       # 停止
sudo ./bastion-gateway service uninstall          # 卸载服务
```

---

### 4.2 Windows（原生 Win32 SCM 服务）

使用 **管理员权限** 打开 PowerShell 进入部署根目录：

```powershell
# 如脚本被执行策略阻止，可先仅对当前窗口放行：
Set-ExecutionPolicy -Scope Process Bypass

# 注册并自动启动服务（服务名 BastionGateway，开机自启，崩溃自动重启）
.\deploy\windows\install-service.ps1

# 日常管理
.\bastion-gateway.exe service status
Restart-Service BastionGateway
Stop-Service BastionGateway

# 卸载服务
.\deploy\windows\uninstall-service.ps1
```

---

### 4.3 macOS / 前台与容器运行

```bash
./bastion-gateway \
  --work-dir "$(pwd)" \
  --env-file "$(pwd)/data/secrets.env" \
  --app-config config/application.toml \
  --config config/bastion.toml
```

如需在容器中或交由 `launchd` / `supervisord` 托管以捕获 `SIGTERM`，可追加 `--service` 参数。

---

## 第五步：生产环境配置 HTTPS / WSS 反向代理

生产环境强烈建议前置反向代理终结 TLS，为浏览器登录与 WebSocket SSH 终端提供 `HTTPS` + `WSS`。

### Nginx 配置示例

```nginx
server {
    listen 443 ssl http2;
    server_name bastion.example.com;

    ssl_certificate     /etc/ssl/certs/bastion.crt;
    ssl_certificate_key /etc/ssl/private/bastion.key;

    client_max_body_size 512m;

    location /ws/ {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

### Caddy 配置示例（自动签发 Let's Encrypt 证书）

```caddyfile
bastion.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

---

## 第六步：上线验收与首次安全加固

1. **探活校验**：

   ```bash
   curl -fsS http://127.0.0.1:8080/healthz
   # 返回 HTTP 200 OK
   ```

2. **登录 Web 管理台**：访问 `https://bastion.example.com`（或内网地址 `http://<IP>:8080`），使用 `data/secrets.env` 中配置的管理员账号密码登录。
3. **安全初始化建议**：
   - 点击右上角当前用户菜单 **修改密码**（若曾使用默认凭据请立即修改）。
   - 在 **用户权限** 中按需创建运维账号，开启 TOTP 双因素认证并分配最小权限资产授权与 SFTP 权限。
   - 在 **审计录像** 顶部检查 **录像存储策略**（启用/关闭状态与有效保留天数），按合规要求保存策略。

---

## 第七步：备份恢复、平滑升级与常见排障

### 数据备份清单

定期备份以下核心目录与文件：
- `data/bastion.db`（在线热备建议：`sqlite3 data/bastion.db ".backup 'bastion.bak.db'"`）
- `data/secrets.env`（离线异地保管，`BASTION_VAULT_MASTER_KEY` 丢失将无法解密已有凭证）
- `data/recordings/`（历史 `.cast` 会话录像）
- `config/`（个性化规则与服务端配置）

### 平滑升级步骤

1. 停止当前服务（`sudo systemctl stop bastion-gateway.service` 或 `Stop-Service BastionGateway`）。
2. 备份 `data/` 与 `config/` 目录。
3. 将新版 Release 包中的 `bastion-gateway(.exe)`（以及按需同步 `deploy/` 和 `docs/`）覆盖到部署目录，**保留原有 `data/` 与 `config/`**。
4. 重新启动服务（SQLite Schema 迁移与既有系统设置会自动幂等加载）。

### 常见排障

| 现象 | 排查要点 |
| --- | --- |
| 启动报 `required master key env ... is missing` | 确认命令携带 `--env-file data/secrets.env` 且文件内 `BASTION_JWT_SECRET`、`BASTION_VAULT_MASTER_KEY` 非空 |
| 终端连接失败提示 `server_allows=[publickey]` | 目标主机仅允许密钥登录而资产绑定了密码凭证；前往 **凭证管理** 编辑该凭证，将认证方式改为 `PrivateKey` 并填入私钥 |
| 审计事件客户端 IP 全是 `127.0.0.1` | 检查反代是否传递了 `X-Real-IP` / `X-Forwarded-For`，并确认反代机器 IP 已写入 `[server].trusted_proxies`（精确 IP） |
| SFTP 大文件上传报 `413` | 检查 Nginx `client_max_body_size` 与 `[sftp].max_upload_size_mb` 是否匹配 |
| WebSocket 终端打开即断或空闲提前断开 | 检查反代 `/ws/` 是否正确配置 `Upgrade` / `Connection` 头及长连接 `proxy_read_timeout` |
