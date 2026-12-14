# SSHWard 配置参考手册

本文档完整说明 `SSHWard` 的 **配置加载顺序**、**命令行参数**、**环境变量**、**[config/sshward.toml](../config/sshward.toml)** 业务配置、**[config/application.toml](../config/application.toml)** 运行时编排配置，以及 **管理台动态策略持久化** 机制。

---

## 1. 配置层级与生效优先级

配置按以下顺序加载并覆盖：

1. **TOML 静态配置文件**：启动时读取 `--app-config`（[config/application.toml](../config/application.toml)）与 `--config`（[config/sshward.toml](../config/sshward.toml)）。
2. **环境变量 / `--env-file`**：CLI 若传入 `--work-dir` 会先切换工作目录；随后若传入 `--env-file`，先同步加载到进程环境变量（支持密钥引用、首次初始化账号及 `RUST_LOG`）。
3. **CLI 命令行参数**：控制配置文件路径、工作目录以及是否以系统服务模式运行。
4. **运行时动态配置（管理台 / REST API）**：
   - **审计录像策略**（`enabled` 与 `retention_days`）：通过 Web 管理台或 `PUT /api/v1/audits/settings` 修改后，会写入 SQLite `system_settings` 表持久化保存；**下次重启时自动覆盖 `config/sshward.toml` 中的 `[audit].enabled` 与 `[audit].retention_days` 初始值**。
   - **高危命令拦截规则**：通过 Web 管理台或 `PUT /api/v1/security/rules` 修改后会实时热更新到内存生效；**仅作用于当前运行期**，重启后仍从 `config/sshward.toml` 重新加载，因此长期生效的规则请同步写入配置文件。

---

## 2. 命令行参数与服务子命令

主程序完整参数如下（可通过 `./sshward --help` 查看）：

| 参数 / 子命令 | 默认值 | 说明 |
| --- | --- | --- |
| `--app-config <PATH>` | `config/application.toml` | Modorch 框架组件、消息通道与优雅停机配置路径 |
| `--config <PATH>` | `config/sshward.toml` | 网关服务、存储、SSH 路由、审计、SFTP 与安全规则配置路径 |
| `--work-dir <DIR>` | 当前目录 | 启动或执行 `service` 子命令前先切换到指定工作目录（TOML 内相对路径如 `./data/sshward.db` 均以此目录为基准） |
| `--env-file <FILE>` | 无 | 启动前加载的环境变量文件（如 `data/secrets.env`）；支持 `#` 注释、空行、可选 `export ` 前缀以及单/双引号 |
| `--service` | `false` | 以 OS 服务模式运行（Linux 监听 `SIGTERM` 并向 systemd `NOTIFY_SOCKET` 上报 `READY=1`/`STOPPING=1`；Windows 进入 SCM 调度器） |
| `--service-name <NAME>` | `SSHWard` | Windows SCM 模式下使用的服务名 |
| `-V`, `--version` | — | 输出当前版本号（如 `sshward 0.5.5`） |
| `service install` | — | 注册系统服务（Linux 默认安装至 `/etc/systemd/system/sshward.service`，加 `--user` 安装至 `~/.config/systemd/user/`；Windows 通过 `sc.exe` 注册为自动启动且失败自动重启的原生服务） |
| `service uninstall` | — | 停止并卸载已注册的系统服务 |
| `service status` | — | 查询系统服务运行状态（`systemctl status` / `sc.exe query`） |
| `service render-systemd` | — | 仅向标准输出打印生成后的硬化 systemd unit 文件，不写入磁盘 |

`service` 子命令支持的可选参数：

- `--user`：仅 Linux 生效，安装/查询/卸载当前用户的用户级 systemd 服务。
- `--name <NAME>`：自定义服务名称（未指定时 Linux 默认 `sshward`，Windows 默认 `SSHWard`）。

---

## 3. 环境变量说明

可直接在 Shell 中导出，或写入 `--env-file` 指定的文件（模板见 [secrets.env.example](../deploy/secrets.env.example)）：

| 变量名 | 是否必需 | 默认值 / 示例 | 说明 |
| --- | --- | --- | --- |
| `SSHWARD_JWT_SECRET` | **必需** | 至少 32 字节随机串 | JWT 登录令牌签名密钥（变量名由 `[server].jwt_secret_env` 指定）。修改后所有已签发登录 Token 将失效，需重新登录 |
| `SSHWARD_VAULT_MASTER_KEY` | **必需** | 强随机口令 / 32 字节以上随机串 | 凭证库 `Argon2id + AES-256-GCM` 信封加密主密钥（变量名由 `[server].master_key_env` 指定）。**与已入库凭证强绑定，严禁丢失或随意更换** |
| `SSHWARD_INIT_ADMIN_USER` | 可选 | `admin` | 仅当首次启动且数据库 `users` 表为空时用于创建初始管理员用户名 |
| `SSHWARD_INIT_ADMIN_PASSWORD` | 可选 | `Admin@123456` | 仅当首次空库初始化时生效；生产环境强烈建议在首次启动前显式设置强密码，并在登录后及时修改 |
| `SSHWARD_GITHUB_TOKEN` | 可选 | `ghp_...` | 在线版本更新请求 GitHub Releases API 时使用的 Bearer Token，可避免匿名调用触发 GitHub 速率限制（`403 rate limit`）或用于私有镜像仓 |
| `RUST_LOG` | 可选 | `info` | 日志过滤级别（遵循 `tracing_subscriber::EnvFilter` 语法，如 `info`、`debug`、`sshward=debug,mod_ssh_router=debug`） |
| `NOTIFY_SOCKET` | 系统注入 | — | Linux systemd `Type=notify` 自动注入的 Unix Socket 路径，无需手动配置 |

`.env` 文件语法示例：

```dotenv
# 注释行与空行会被忽略
SSHWARD_JWT_SECRET="9f4c..."
export SSHWARD_VAULT_MASTER_KEY='3b8a...'
RUST_LOG=info
```

---

## 4. `config/sshward.toml` 详细配置

### 4.1 `[server]` 服务端与安全接入

| 配置项 | 类型 | 代码默认值 | `config/sshward.toml` 默认 | 说明 |
| --- | --- | --- | --- | --- |
| `listen_addr` | String | *(必填)* | `"127.0.0.1:8080"` | HTTP 与 WebSocket 监听地址（`IP:PORT`）。前置反代推荐保持 `127.0.0.1:8080`；无反代直连可改为 `"0.0.0.0:8080"` |
| `jwt_secret_env` | String | *(必填)* | `"SSHWARD_JWT_SECRET"` | 读取 JWT 签名密钥的环境变量名 |
| `master_key_env` | String | *(必填)* | `"SSHWARD_VAULT_MASTER_KEY"` | 读取凭证库主密钥的环境变量名 |
| `session_idle_timeout_sec` | u64 | `1800` | `1800` | Web 终端无键盘/控制消息交互的空闲超时时间（秒）；超时后主动断开并记入审计 |
| `ws_ticket_ttl_sec` | u64 | `30` | `30` | 一次性终端 WebSocket Ticket 有效期（秒），过期或重复使用会被拒绝 |
| `trusted_proxies` | Vec&lt;String&gt; | `["127.0.0.1", "::1"]` | 未显式写（采用代码默认） | 可信反向代理 IP 列表。**注意：当前为精确 IP 字符串匹配（不支持 CIDR 网段写法如 `/32` 或 `/24`）**；仅当直连 TCP Peer IP 命中此列表时，才会采信 `X-Real-IP` 或 `X-Forwarded-For` 首段作为审计客户端 IP |
| `allowed_origins` | Vec&lt;String&gt; | `[]` | `[]` | 额外允许跨域访问（CORS）的 Origin 列表，例如 `["https://sshward.example.com"]`；同源访问无需配置 |
| `allow_insecure_dev_defaults` | bool | `false` | `false` | 为 `true` 且未设置密钥环境变量时允许回退到本地开发默认密钥（**生产环境严禁开启**） |

### 4.2 `[storage]` SQLite 存储

| 配置项 | 类型 | 代码默认值 | `config/sshward.toml` 默认 | 说明 |
| --- | --- | --- | --- | --- |
| `sqlite_path` | String | *(必填)* | `"./data/sshward.db"` | SQLite WAL 模式数据库文件路径（也支持 `:memory:` 用于测试）；会自动创建父目录 |
| `max_connections` | u32 | `16` | `16` | SQLite 连接池最大连接数 |
| `busy_timeout_ms` | u64 | `5000` | `5000` | SQLite 写锁等待超时（毫秒） |

### 4.3 `[router]` SSH 连接池与 ProxyJump 路由

| 配置项 | 类型 | 代码默认值 | `config/sshward.toml` 默认 | 说明 |
| --- | --- | --- | --- | --- |
| `connect_timeout_sec` | u64 | `10` | `10` | 单跳 SSH TCP 建连及握手超时时间（秒） |
| `keepalive_interval_sec` | u64 | `30` | `30` | SSH 连接心跳保活间隔（秒） |
| `bastion_pool_max_idle_sec` | u64 | `300` | `300` | 跳板节点复用连接池最大空闲存活时间（秒） |
| `max_hops` | usize | `5` | `5` | 多级 ProxyJump 允许的最大跳数（必须 `>= 1`） |
| `max_conns_per_node` | usize | `4` | `4` | 同一资产/跳板节点与凭证组合允许缓存的 SSH 连接上限（必须 `>= 1`） |
| `max_channels_per_conn` | usize | `8` | `8` | 单条复用 SSH 连接允许并发打开的最大 Channel 数（必须 `>= 1`） |
| `terminal_lang` | String | `"C.UTF-8"` | `"C.UTF-8"` | 打开交互式 PTY 时通过 SSH `env` 请求发送的 `LANG` 环境变量（同时启用 PTY `IUTF8` 模式），避免远端缺少 UTF-8 locale 导致 `vim` 等工具中文乱码；仅允许 ASCII locale 字符集 `[A-Za-z0-9._@-]`（或设为空字符串 `""` 禁用全局注入）。注意：若目标为不含 `C.UTF-8` 且系统默认已是 `en_US.UTF-8` 的 CentOS 7 / RHEL 7 / macOS 等老旧主机，全局 `"C.UTF-8"` 会覆盖其原有 locale；除在全局改为 `"en_US.UTF-8"` 外，现已支持在 Web 资产管理中为单个资产单独指定 `terminal_lang` 或设为禁用注入以保留远端默认环境（需远端 `sshd_config` 允许 `AcceptEnv LANG`） |

### 4.4 `[audit]` 终端会话审计录像

| 配置项 | 类型 | 代码默认值 | `config/sshward.toml` 默认 | 说明 |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `true` | `true` | 初始是否开启 Asciicast v2 (`.cast`) 终端录像。若已在管理台保存过运行时策略，则以 SQLite 持久化值为准 |
| `storage_dir` | String | *(必填)* | `"./data/recordings"` | `.cast` 录像文件存放目录 |
| `channel_capacity` | usize | `4096` | `4096` | 终端输出旁路送到 `audit-recorder` 的有界 mpsc 队列容量（必须 `>= 1`） |
| `overflow_policy` | Enum | `"drop"` | `"drop"` | 录像队列满时的背压策略：`"drop"`（丢弃溢出帧并标记 `recording_incomplete`，保障终端不卡顿）或 `"block"`（等待落盘） |
| `retention_days` | u64 | `90` | `90` | 初始录像保留天数。`0` 表示永久保留，`> 0` 时按天清理过期 `.cast` 文件并拒绝超期录像回放（管理台支持设置 `0–3650`） |

### 4.5 `[sftp]` SFTP 文件传输管控

| 配置项 | 类型 | 代码默认值 | `config/sshward.toml` 默认 | 说明 |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `true` | `true` | 全局是否启用 SFTP 功能（同时受用户资产授权中的 `allow_sftp` 控制） |
| `max_upload_size_mb` | u64 | `512` | `512` | 单文件上传大小上限（MB）；若前置 Nginx 反代，需同步调大 `client_max_body_size` |
| `idle_timeout_sec` | u64 | `300` | `300` | SFTP 会话空闲超时（秒） |
| `denied_paths` | Vec&lt;String&gt; | `[]` | `["/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d", "/boot"]` | 禁止通过 SFTP 执行删除 (`rm`) 的敏感路径前缀（基于远端规范路径校验，命中会记入 `sftp_rm_denied` 审计事件） |

### 4.6 `[[security.command_rules]]` 高危命令实时拦截规则

支持多组规则数组，在用户输入回车前拆分子命令（按 `&&`、`||`、`;`、`|` 分段）并用 Rust `regex` 逐段匹配；命中即注入 `\x03` 阻断执行并记录 `command_blocked` 事件（当终端处于 `vim`/`top` 等全屏替代屏幕模式 `TUI` 时自动旁路，避免误杀编辑操作）：

```toml
[[security.command_rules]]
name = "block-root-rm"
pattern = '^(sudo\s+)?rm\s+.*(-[a-zA-Z]*[rf]|--recursive|--force).*\s+(/(\s|$)|/\*|/etc\b|/usr\b|/var\b|/boot\b|/home\b)'
action = "block"
```

- `name`：规则标识名称（显示在阻断提示、沙盒测试及安全事件详情中）。
- `pattern`：Rust 正则表达式，建议用 TOML 单引号字面量 `'...'` 避免双重转义。
- `action`：当前固定为 `"block"`。

### 4.7 `[update]` Web 端在线版本更新

控制管理员通过 Web UI「检查更新」与在线自更新行为（下载 GitHub Releases 归档、`SHA256SUMS.txt` 校验、替换二进制并触发服务自重启）：

| 配置项 | 类型 | 代码默认值 | `config/sshward.toml` 默认 | 说明 |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `true` | `true` | 是否允许通过 Web UI 执行在线检查与自更新；设为 `false` 时将禁用更新入口 |
| `github_repo` | String | `"muidea/sshward"` | `"muidea/sshward"` | 目标 GitHub 仓库（`owner/repo` 格式） |
| `api_base_url` | String | `"https://api.github.com"` | `"https://api.github.com"` | GitHub Releases API 根地址（可替换为内网镜像或代理地址） |
| `include_prerelease` | bool | `false` | `false` | 是否包含预发布版本（`prerelease`） |
| `timeout_sec` | u64 | `120` | `120` | 下载版本元信息与发行包归档的总请求超时（秒，内部限制在 `10..=600` 秒） |

---

## 5. `config/application.toml` 运行时编排配置

该文件由 `modorch-rs` 框架解析，控制微内核组件启用状态、消息总线背压与停机宽限时间：

| 配置段落 / 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `[application].name` | `"sshward"` | 应用名称标识 |
| `[initiators.*].enabled` | `true` | 基础设施组件开关：`config-store`、`sqlite-store`、`auth-vault`、`session-registry`、`ssh-router`、`sftp-gateway`（生产运行需全部保持 `true`） |
| `[modules.*].enabled` | `true` | 业务模块开关：`audit-recorder`、`terminal-proxy`、`http-ingress`（生产运行需全部保持 `true`） |
| `[messaging].default_queue_capacity` | `256` | 组件默认事件队列容量 |
| `[messaging].per_shard_capacity` | `64` | 并发处理器单分片队列容量 |
| `[messaging].publish_when_full` | `"reject"` | 队列满时发送策略（`"reject"` 快速返回拒绝，避免阻塞调用方） |
| `[shutdown].grace_period_secs` | `15` | 收到退出信号后执行检查式停机 (`shutdown_checked`) 的最大排空超时时间（秒）。注意 systemd 模板中 `TimeoutStopSec=25` 预留了大于 `15s` 的安全裕量 |

---

## 6. 典型场景配置示例

### 6.1 生产环境前置 Nginx / Caddy 反代（本机回环监听 + TLS）

`config/sshward.toml` 关键项：

```toml
[server]
listen_addr = "127.0.0.1:8080"
jwt_secret_env = "SSHWARD_JWT_SECRET"
master_key_env = "SSHWARD_VAULT_MASTER_KEY"
trusted_proxies = ["127.0.0.1", "::1"]
```

若反向代理部署在另一台内网网关 `10.0.1.10`，则改为：

```toml
trusted_proxies = ["10.0.1.10"]
```

### 6.2 内网无反代直接访问（局域网绑定 `0.0.0.0`）

```toml
[server]
listen_addr = "0.0.0.0:8080"
jwt_secret_env = "SSHWARD_JWT_SECRET"
master_key_env = "SSHWARD_VAULT_MASTER_KEY"
trusted_proxies = []
```

### 6.3 强审计合规模式（严禁丢帧 + 保留 365 天）

```toml
[audit]
enabled = true
storage_dir = "./data/recordings"
channel_capacity = 8192
overflow_policy = "block"
retention_days = 365
```
