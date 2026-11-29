# 基于 `modorch-rs` 的轻量级自托管跳板机（Bastion Gateway）系统架构设计文档

## 1. 文档概述与设计目标

### 1.1 背景与定位
本系统旨在构建一个基于 **Rust（>= 1.85，Edition 2024）**、**`modorch-rs`（0.0.3）** 模块编排框架与**嵌入式 SQLite** 的轻量级自托管跳板机（Web SSH / SFTP 网关，内置 Web 管理台）。系统面向中小型研发团队、混合云隔离内网运维以及私有化边缘节点管理场景，提供**零客户端 Web 终端接入、多级跳板穿透（ProxyJump）、信封加密凭证托管、基于 RBAC 的资产授权、防误操作指令护栏及 Asciicast v2 全量操作审计**能力，并支持单二进制零外置数据库开箱即用部署。

### 1.2 核心设计原则
* **契约驱动的微内核编排**：严格遵循 `modorch-rs` 0.0.3 的组件契约，通过 **`Initiator`（受控共享资源）** 与 **`Module`（业务消息与网络入口）** 角色分离、无副作用 Factory、拓扑依赖解析、`ServiceHandle`/`ServiceLease` 租约屏障、`activate_ingress` 统一入口激活以及 `shutdown_checked` 检查式停机，消除隐式全局状态与资源泄漏。
* **控制面与数据面物理分离**：控制面信令（强踢指令、规则热更新通知、高危拦截告警等）走 `modorch` 的 `EventHub`（遵循 MQTT 3.1.1/5.0 Topic 规范）；高吞吐字节流（PTY 录像流、512MB SFTP 分片文件）通过应用独立的有界 `mpsc` 通道与流式 I/O 旁路处理，绝不把大流塞入消息总线或反压实时交互。
* **真信封加密与纵深防御**：前端不接触任何目标服务器的真实密码或私钥。主密钥派生 `KEK`（在 `spawn_cpu` 中运行 `Argon2id`），每条凭据拥有独立随机 `DEK` 与独立随机 `96-bit Nonce`（配合 AES-GCM AAD 防篡改/防跨行替换），敏感结构体实现 `Zeroize` 内存清零。同时明确网关层 `CommandFilter` 定位为“**防误操作护栏 + 实时告警**”，与目标主机最小权限 / `sudoers` 共同构成纵深防线。
* **单二进制内置管理台交付**：依托嵌入式 SQLite（WAL 模式）与 `rust-embed` 编译期内嵌 Web 管理台构建产物，实现无独立数据库进程、无外部静态资源目录的便捷部署。

---

## 2. 总体系统架构

### 2.1 分层与组件拓扑图

严格遵守 `DEP-001`（`Initiator` 的 `requires` / `optional` 绝不指向 `Module`）与 `COMP-001`（仅有 `Initiator` 可通过 `ServicePublisher` 导出受控服务）：

```text
+---------------------------------------------------------------------------------+
|  浏览器接入层 (Web 管理台 + xterm.js 终端 + SFTP 文件管理器 + .cast 录像播放器)       |
+----------------------------------------+----------------------------------------+
                                         | HTTPS (REST API) / WSS (经反向代理终结 TLS)
                                         v
+---------------------------------------------------------------------------------+
|                 Rust 跳板机网关 (Single Binary, Tokio 宿主 + modorch 0.0.3)       |
|                                                                                 |
|  [Application 控制面]                                                            |
|   * CompositionConfig + ApplicationBuilder + ComponentSelection                 |
|   * EventHub (控制面 MQTT Topic): session/kick, rules/reloaded, security/alert   |
|   * Lifecycle & Ingress Barrier: setup -> start -> ready -> activate_ingress    |
|   * TaskScheduler (ctx.tasks): 受管会话任务 / interval 定时清理 / spawn_cpu      |
|                                                                                 |
|  [Modules: 业务编排、消息处理与网络入口层] (无 ServicePublisher 权限; 持 ServiceLease) |
|   +------------------------+    +------------------------+    +-------------------+ |
|   | http-ingress           |    | terminal-proxy         |    | audit-recorder    | |
|   | * Axum REST/WS         |    | * WS <-> PTY           |    | * Asciicast v2    | |
|   | * rust-embed UI        |    | * CommandFilter 护栏   |    | * 流式 UTF-8 落盘 | |
|   | * ready 后 listen      |    | * TUI 自动旁路         |    | * 过期归档清理    | |
|   +-----------+------------+    +-----------+------------+    +---------+---------+ |
|               |                             |                           ^           |
|               |     控制面: EventHub (external() / Handler)             |           |
|               +-----------------------------+                数据面: 有界 mpsc       |
|                                             |  ServiceHandle::acquire() |           |
|                                             v                           |           |
|  [Initiators: 基础设施与受控共享资源层] (仅可依赖其他 Initiator)                    |
|   +--------------+   +---------------+   +--------------+   +---------------------+ |
|   | config-store |<--| sqlite-store  |<--| auth-vault   |<--| ssh-router          | |
|   | * TOML 快照  |   | * WAL 连接池  |   | * KEK/DEK    |   | * ProxyJump DAG     | |
|   | * ArcSwap规则|   | * 迁移/恢复   |   | * JWT/TOTP   |   | * 多连接跳板池      | |
|   +--------------+   +-------+-------+   | * WS Ticket  |   | * CAS TOFU 校验     | |
|                              ^           +------+-------+   +----------+----------+ |
|                              |                  ^                      ^            |
|                     +--------+--------+         |                      |            |
|                     | session-registry|         |   +------------------+----------+ |
|                     | * 在线会话表    |         +---| sftp-gateway                | |
|                     | * 录像数据通道  |             | * 独立/复用 SFTP 会话       | |
|                     +-----------------+             | * realpath 拦截 & 流式传输  | |
|                                                     +-----------------------------+ |
+----------------------------------------------------------------------|----------+
                                                                       |
                                       SSH2 / direct-tcpip 嵌套加密隧道 |
                                                                       v
+---------------------------------------------------------------------------------+
|  隔离内网资产层: [DMZ 跳板机 A] ---> [内网跳板机 B] ---> [目标服务器 C]            |
+---------------------------------------------------------------------------------+
```

### 2.2 角色与依赖拓扑矩阵

| 组件名称 | `modorch` 角色 | `requires` 强依赖 | 核心职责 |
| :--- | :--- | :--- | :--- |
| `config-store` | `Initiator` | 无 | 加载 `bastion.toml` 与风控规则 `ArcSwap<Vec<CommandRule>>` 快照，支持校验后无感热更新 |
| `sqlite-store` | `Initiator` | `config-store` | 管理嵌入式 SQLite 连接池（WAL 模式）、执行 Schema 迁移、启动时清理僵尸 `active` 会话 |
| `auth-vault` | `Initiator` | `config-store`, `sqlite-store` | 主密钥 `Argon2id` KEK 派生、信封加解密、用户/RBAC/TOTP 校验、JWT 与一次性 WS Ticket 签发消费 |
| `session-registry` | `Initiator` | `config-store`, `sqlite-store` | 维护在线活跃会话注册表与单会话取消句柄、提供强踢控制与有界审计录像 `mpsc` 发送入口 |
| `ssh-router` | `Initiator` | `config-store`, `sqlite-store`, `auth-vault` | ProxyJump DAG 拨号、基于 `(asset_id, cred_id, cred_version)` 的多连接池与 TOFU 原子校验 |
| `sftp-gateway` | `Initiator` | `config-store`, `sqlite-store`, `auth-vault`, `ssh-router` | 独立于终端生命周期的 SFTP 会话管理与流式读写服务，导出 `SftpServiceRef` 执行 `allow_sftp` 与 `realpath` 校验 |
| `audit-recorder` | `Module` | `config-store`, `sqlite-store`, `session-registry` | 消费有界录像 `mpsc` 流并写 Asciicast v2 文件，通过 `ctx.tasks.interval` 定期清理过期录像 |
| `terminal-proxy` | `Module` | `config-store`, `sqlite-store`, `session-registry`, `ssh-router` | 驱动 WS <-> SSH PTY 全双工桥接、`CommandFilter` 护栏及 `EventHub` 强踢/规则同步响应 |
| `http-ingress` | `Module` | `config-store`, `sqlite-store`, `auth-vault`, `session-registry`, `ssh-router`, `sftp-gateway`, `terminal-proxy` | 挂载 Axum REST/WS 路由与 `rust-embed` 静态前端；`setup` 仅 `bind`，`activate_ingress` 启动监听 |

### 2.3 技术栈选型清单

| 领域 | 选型组件 | 职责与版本约束说明 |
| :--- | :--- | :--- |
| **微内核编排** | `modorch` (`0.0.3`) | Rust >= 1.85 / Edition 2024；提供 `Initiator`/`Module`、拓扑解析、`ServiceLease`、`EventHub` 与 `TaskScheduler` |
| **异步运行时** | `tokio` + `tokio-util` | 驱动全双工网络 I/O 与协作式取消（长生命周期任务必须通过 `ctx.tasks` 派发） |
| **Web 与 WS** | `axum` + `tower-http` | 提供 RESTful 管理接口、流式上传/下载体处理、限流/CORS/Trace 中间件及 WebSocket 升级 |
| **SSH 协议栈** | `russh` + `russh-sftp` | 纯 Rust 异步 SSH2 与 SFTP 客户端（注意：较新版本 `russh` 已整合密钥编解码能力，具体以锁定 `Cargo.lock` 为准） |
| **持久化存储** | `sqlx` (`sqlite` 特性) | 嵌入式单文件 SQLite（开启 `WAL`、`foreign_keys=ON`、`busy_timeout`）；MVP 专注 SQLite，不背负多数据库兼容包袱 |
| **并发与热更** | `dashmap` + `arc-swap` | 连接池/会话表并发管理与风控正则规则原子热更新（严禁跨 `.await` 持同步锁） |
| **安全与加密** | `aes-gcm` + `argon2` + `jsonwebtoken` + `totp-rs` + `zeroize` | 信封加解密、KEK/口令派生、JWT 与 TOTP 校验、敏感内存释放清零 |
| **资源嵌入** | `rust-embed` | 编译期将 `frontend/dist` 打包进二进制产物，实现零外部静态目录依赖 |

---

## 3. 工程目录结构（Cargo Workspace）

```text
bastion-gateway/
├── Cargo.toml                      # Workspace 根配置（Edition 2024, MSRV >= 1.85）与统一依赖管理
├── config/
│   ├── application.toml            # modorch::config::CompositionConfig 标准装配配置
│   └── bastion.toml                # 业务服务配置、SQLite 参数、SFTP 策略与高危指令规则
├── frontend/                       # Web 管理台、xterm.js 终端、SFTP 管理器与录像播放器源码
├── migrations/                     # SQLite 迁移脚本
│   └── 0001_init_schema.sql
├── crates/
│   ├── bastion-core/               # 领域模型、Topic 常量、错误码、DTO 与服务 Trait 契约（无资源生命周期）
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── error.rs            # 统一业务错误枚举 (thiserror)
│   │       ├── model.rs            # User, Asset, Credential, AuditEvent 等模型
│   │       ├── topics.rs           # MQTT 3.1.1/5.0 规范控制面 Topic 常量
│   │       └── traits.rs           # VaultService, RouterService, SessionService 等共享服务接口
│   ├── mod-config-store/           # Initiator: 配置加载与风控规则 ArcSwap 快照
│   ├── mod-sqlite-store/           # Initiator: SQLite WAL 连接池、迁移与僵尸会话恢复
│   ├── mod-auth-vault/             # Initiator: 信封加解密、JWT/TOTP、RBAC 与 WS Ticket
│   ├── mod-session-registry/       # Initiator: 在线会话注册表与有界录像流入口
│   ├── mod-ssh-router/             # Initiator: 多级 ProxyJump DAG 拨号、多连接池与 CAS TOFU
│   ├── mod-sftp-gateway/           # Initiator: SFTP 独立会话管理器与流式文件操作服务
│   ├── mod-audit-recorder/         # Module: Asciicast v2 异步流式录制与过期归档清理
│   ├── mod-terminal-proxy/         # Module: WS <-> PTY 桥接与防误操作 CommandFilter
│   └── mod-http-ingress/           # Module: Axum HTTP/WS 接入与 activate_ingress 生命周期管控
└── src/
    └── main.rs                     # 程序入口：加载配置、装配 ApplicationBuilder、等待信号与 shutdown_checked
```

---

## 4. 核心模块详细设计

### 4.1 `modorch-rs` 0.0.3 编排、生命周期与消息契约

系统彻底摒弃自定义模块接口与裸全局上下文，完全接入 `modorch` Facade 公开契约：

1. **组件角色与受控服务借用（`COMP-001` / `RES-001` / `RES-002`）**：
   * 共享基础设施（数据库池、加密保险箱、SSH 路由器、会话注册表）以 `Initiator` 实现，在 `export_services(&self, publisher: &mut ServicePublisher)` 中按 `(Owner, name, TypeId)` 导出窄接口。
   * 使用方在 `setup(&mut self, ctx: &SetupContext)` 阶段通过 `ctx.services.get(&ComponentRef::initiator(...), "...")` 获取 `ServiceHandle<T>`，并在每次实际业务操作期间调用 `handle.acquire()?` 持有 `ServiceLease<T>`。框架保证在所有租约归还前不会执行 Owner 的 `teardown`。
2. **注册、显式启用与统一入口激活屏障（`COMP-002` / `LIFE-INGRESS-001`）**：
   * `Factory::descriptor()` 与 `validate_config()` 严格保持无业务资源副作用。
   * `main.rs` 使用 `CompositionConfig::parse(...)` 解析 `config/application.toml` 后，通过 `ApplicationBuilder` 注册 Factory 并施加 `ComponentSelection`。`build()` 仅校验拓扑与依赖闭包；`start()` 按 DAG 顺序执行 `setup -> export_services -> handlers -> start -> ready`，直到全体选中组件 `ready` 通过后，才调用 `http-ingress` 的 **`activate_ingress`** 开启 TCP `listen` 接收外部 HTTP/WS 流量。
3. **受管任务与调度隔离（`SCH-001` / `SCH-003`）**：
   * 禁止使用裸 `tokio::spawn` 遗留脱离生命周期管控的后台任务。所有 HTTP 监听循环、WebSocket 终端桥接任务、周期性审计清理与连接池驱逐任务（`ctx.tasks.interval`）均通过组件上下文 `TaskScheduler` 派生并受 Owner 配额与代际约束。
   * `Argon2id` 密钥派生与口令校验等重 CPU 操作通过 `ctx.tasks.spawn_cpu` 执行，避免阻塞 Tokio 或消息 Handler 执行线程。
4. **控制面 `EventHub` 与数据面分离（`MSG-TOPIC-001`~`005`）**：
   * 控制面消息遵循 MQTT 3.1.1/5.0 Topic 规范（Name 禁止 `+`/`#`，Filter 使用 `+`/`#` 通配，`:id` 视为字面量）：
     * 管理员强踢命令：`bastion/session/kick/v1`（`Command`，目标 `Destination::Component(ComponentRef::module("terminal-proxy"))`，通过 `handle.event_hub().external()` 投递）。
     * 风控规则热更新事件：`bastion/rules/reloaded/v1`（`Event`）。
     * 高危命令阻断告警事件：`bastion/security/alert/v1`（`Event`）。
   * 高吞吐 PTY 录像流与 SFTP 文件流不经 `EventHub`，分别通过有界 `tokio::sync::mpsc` 通道与 Axum 流式体透传。
5. **优雅停机与退出检查（`LIFE-003` / `LIFE-004`）**：
   * 收到 `SIGINT`/`SIGTERM` 后，应用先停止新连接接入、向活跃会话广播关闭/强踢取消信号，再调用 `handle.shutdown_checked(ShutdownOptions { timeout: config.grace_period() }).await`。
   * 若超时返回 `StopIncomplete`，保留资源并可继续重试等待既有关闭事务；仅当强制兜底终止返回 `Forced` 时记录未正常排空告警，绝不将 `Forced` 当作正常刷盘与资源释放完成。

```rust
use modorch::{prelude::*, *};
use std::sync::Arc;

/// 例：auth-vault Initiator 声明强依赖并导出受控保险箱服务
impl InitiatorFactory for AuthVaultFactory {
    fn descriptor(&self) -> ComponentDescriptor {
        let mut d = ComponentDescriptor::new(ComponentRef::initiator("auth-vault"));
        d.requires.push(ComponentRef::initiator("config-store"));
        d.requires.push(ComponentRef::initiator("sqlite-store"));
        d
    }

    fn create(&self, _: &ComponentConfig) -> FrameworkResult<Box<dyn Initiator>> {
        Ok(Box::new(AuthVault::new()))
    }
}

impl Initiator for AuthVault {
    fn descriptor(&self) -> ComponentDescriptor {
        AuthVaultFactory.descriptor()
    }

    fn export_services(&self, publisher: &mut ServicePublisher) -> FrameworkResult<()> {
        let svc: Arc<dyn VaultService> = self.service();
        publisher.publish("vault", svc)
    }
}

/// 例：http-ingress Module 在 setup 仅绑定地址/准备服务句柄，在 activate_ingress 才开启对外监听
#[async_trait]
impl Lifecycle for HttpIngress {
    async fn setup(&mut self, ctx: &SetupContext) -> FrameworkResult<()> {
        self.vault = Some(ctx.services.get(&ComponentRef::initiator("auth-vault"), "vault")?);
        // 最多 bind 未 listen 的 TcpSocket，不对外接流
        self.bind_socket()?;
        Ok(())
    }
}

#[async_trait]
impl Module for HttpIngress {
    fn descriptor(&self) -> ComponentDescriptor {
        HttpIngressFactory.descriptor()
    }

    async fn activate_ingress(&mut self, ctx: &RuntimeContext) -> FrameworkResult<()> {
        let listener = self.take_bound_listener()?;
        let hub = ctx.event_hub.clone();
        // 监听任务纳入 TaskScheduler 托管，取消优先退出
        ctx.tasks.spawn(move |cancel| async move {
            let _ = (listener, hub, cancel);
            Ok(())
        })?;
        Ok(())
    }
}
```

### 4.2 凭证托管与零信任鉴权模块 (`mod-auth-vault`)

1. **真信封加密体系（彻底消除 Nonce Reuse）**：
   * **KEK 派生与持久化 Salt**：首次初始化时生成随机 16 字节 `kdf_salt` 写入 `vault_meta` 表（关联 `key_version`）。系统启动时从环境变量读取主密钥（`BASTION_VAULT_MASTER_KEY`），结合 `vault_meta.kdf_salt` 在 `spawn_cpu` 中通过 `Argon2id` 派生 256-bit `KEK`（Key Encryption Key）。
   * **DEK 独立密钥与单载荷密封**：每条 SSH 凭据入库时生成独立的随机 256-bit `DEK`（Data Encryption Key）：
     * `dek_enc`：使用 `KEK` + 独立随机 96-bit Nonce 加密 `DEK`，绑定 AAD `("dek", credential_id, key_version)`，存储格式为 `nonce(12B) || ciphertext || tag(16B)`。
     * `payload_enc`：将 `{ secret, passphrase }` 序列化（如 JSON/CBOR）后，使用 `DEK` + **另一份独立随机 96-bit Nonce** 单次加密，绑定 AAD `("payload", credential_id)`，存储格式同样自包含 `nonce(12B) || ciphertext || tag(16B)`。
   * **轮换与内存清零**：后续主密钥轮换仅需用新 `KEK` 重加密 `dek_enc` 并递增 `key_version`，无需重加密全部凭据载荷；所有包含明文密钥、密码、KEK/DEK 的结构体均实现 `zeroize::Zeroize` + `ZeroizeOnDrop`。
2. **用户认证、RBAC 与一次性 WebSocket Ticket**：
   * 内置 `users` 表（密码哈希采用 `Argon2id`，支持 `admin` / `operator` 角色与可选 `totp-rs` 双因素校验），登录接口实施基于 IP + 账号的滑动窗口限流。
   * `user_asset_grants` 表控制普通运维用户可访问的资产及是否允许 SFTP。
   * **WebSocket 鉴权**：由于浏览器原生 `WebSocket` API 不支持设置自定义 `Authorization` 请求头，前端在打开终端前须携带 JWT 调用 `POST /api/v1/sessions/ticket` 换取一次性 Ticket（内存/短期 TTL = 30 秒，单次消费即删，强绑定 `user_id + asset_id + client_ip`），随后通过 `/ws/terminal/:asset_id?ticket=<one_time_ticket>` 完成握手升级。
3. **HostKey 指纹校验（原子 TOFU + 重置机制）**：
   * 在 `russh::client::Handler::check_server_key` 中提取远端公钥 SHA-256 指纹。
   * 首次连接执行原子条件更新：`UPDATE assets SET host_fingerprint = ? WHERE id = ? AND host_fingerprint IS NULL`。若受影响行数为 0 且库中已有值与本次不匹配，立即阻断握手、写入安全告警事件并通知前端。
   * 当目标主机重装系统导致公钥合法变更时，支持管理员在后台审计确认后调用重置接口清空指纹并写入 `audit_events`。

### 4.3 多级跳板路由与连接池模块 (`mod-ssh-router`)

1. **拓扑校验与链式拨号**：
   * `assets.proxy_chain_json` 写入与实际拨号前均执行 **DAG 环路检测**（禁止 `A -> B -> A` 自环或交叉环）与 **最大跳数校验**（默认 `max_hops = 5`）。
   * 通过 `russh::client::Handle::channel_open_direct_tcpip` 在上一跳 SSH 会话上开启内网 TCP 转发信道，转换为异步流递归传递给下一跳的 `russh::client::connect_stream`。
2. **多连接跳板池与身份隔离**：
   * **池化键安全隔离**：`NodeKey` 必须定义为 `(asset_id, credential_id, cred_version)`，严禁仅按 `host:port` 复用，防止不同权限账号跨身份复用同一跳板连接；当凭据或资产配置修改时主动递增 `cred_version` 并驱逐旧缓存连接。
   * **规避 `MaxSessions` 与 HOL 阻塞**：OpenSSH 服务端默认限制单连接最多 10 个并发会话（`MaxSessions=10`）。连接池为每个 `NodeKey` 维护**多连接槽位**（如 `max_conns_per_node = 4`，单连接并发信道上限 `max_channels_per_conn = 8`），将交互终端与 SFTP 传输分散到不同底层连接，避免大文件传输阻塞按键响应。
   * **并发锁安全**：`DashMap` 仅用于短时间存取连接元信息，**严禁跨 `.await`（如 SSH TCP/握手过程）持有分片锁**；冷启动建连使用异步 Singleflight（按 `NodeKey` 协调唯一拨号 Future），避免高并发时重复发起几十次相同跳板握手。

### 4.4 WebSocket 终端代理与防误操作护栏 (`mod-terminal-proxy`)

1. **定位与安全边界说明**：
   * 明确将 `CommandFilter` 定位为**“防误操作护栏 + 实时告警”**，而非绝对防线——在流式 PTY 场景下，Tab 补全、历史命令回放（`Ctrl+R`/`!!`）、引号/反斜杠拆分（`r'm' -rf /`）、Base64 编码执行（`echo ... | sh`）及子 Shell 均可绕过键盘侧拦截，因此必须与目标主机最小权限 / `sudoers` 配合使用。
2. **TUI 自动旁路与精确行状态机**：
   * **Alternate Screen 感知**：监听远端 PTY 输出流中的终端模式切换序列（进入 `\x1b[?1049h` / `\x1b[?47h` 与退出 `\x1b[?1049l` / `\x1b[?47l`）。当用户处于 `vim`、`htop`、`less`、`tmux` 等全屏 TUI 程序时，自动切换为旁路模式，暂停命令缓冲拦截，防止误伤编辑器快捷键与回车换行。
   * **输入解析与阻断**：剥离 Bracketed Paste（`\x1b[200~` / `\x1b[201~`）并过滤 ANSI 转义序列；遇到 `\r`/`\n` 时扣留回车，按 `;`、`&&`、`||`、`|` 拆分命令并剥离常见前导修饰（如 `sudo`、`env`）后匹配 `ArcSwap<Vec<CommandRule>>`。
   * **可靠阻断方式**：命中高危规则时，向远端发送 **`\x03`（`Ctrl+C`）** 中断当前输入行（替代在 `vi` 模式或多行续行下不可靠的 `\x15\r`），向前端输出红色 ANSI 提示，同时递增 `session_audits.blocked_count`、落库 `audit_events` 并通过 `EventHub` 发布 `bastion/security/alert/v1` 事件。
3. **全双工托管循环**：
   * 每个终端会话作为受管任务提交给 `ctx.tasks`，循环期间持续持有 `ServiceLease`；`tokio::select!` 同时监听 WS 输入、SSH PTY 输出（旁路 `try_send` 投递录像数据通道）以及来自 `session-registry` / `EventHub` 的强踢取消信号。

### 4.5 异步审计录像与留存模块 (`mod-audit-recorder`)

1. **Asciicast v2 完整帧与流式 UTF-8 解码**：
   * 首行写入标准 Header（`version: 2`, `width`, `height`, `timestamp`）。
   * 同时记录 `"o"`（终端输出）和 `"r"`（前端触发 `resize` 时的尺寸变化事件 `[ts, "r", "140x42"]`），确保全屏或变窗会话回放不发生错行。
   * **流式 UTF-8 解码器**：SSH PTY 字节流可能将多字节中文字符切分在相邻两帧边界；录像模块内部按会话维护最多 3 字节的未完结 UTF-8 尾部缓冲，拼接下一帧后再解码写入 JSONL，杜绝乱码与 `U+FFFD`。
2. **背压策略与完整性可观测性**：
   * 有界 `mpsc` 数据通道支持配置 `overflow_policy`：
     * `drop`（默认，优先保障交互延迟）：`try_send` 满时丢弃录像帧并原子递增该会话的 `dropped_frames` 计数，同时将 `session_audits.recording_incomplete` 置为 `1`。
     * `block`（强合规模式）：允许短时阻塞写入直至通道空出，保证零丢帧。
   * 写入使用 `tokio::io::BufWriter`，定时 `flush` 并在会话结束时执行 `sync_data`。
3. **启动恢复与定期留存清理**：
   * `sqlite-store` 启动时自动扫描历史遗留 `status = 'active'` 的僵尸会话，将其更新为 `status = 'aborted'` 并落库结束时间。
   * `audit-recorder` 通过 `ctx.tasks.interval` 定期扫描超过 `retention_days` 的历史 `.cast` 文件执行清理或归档。

### 4.6 网页端 SFTP 文件管理网关 (`mod-sftp-gateway`)

1. **与终端生命周期解耦**：
   * 用户无需先打开 Web 终端即可直接使用 SFTP 文件管理器；SFTP 会话按 `(user_id, asset_id)` 独立管理或引用计数复用底层 SSH 路由能力，关闭终端标签页不会中断正在进行的 512MB 文件上传/下载。
   * 配置空闲超时自动回收（`sftp_idle_timeout_sec`），并发操作由会话互斥或独立 SFTP Channel 保护。
2. **流式传输与安全边界**：
   * 上传/下载严格使用 Axum `BodyStream` / `StreamBody` 分片流式透传（如 64KB~256KB Chunk），禁止整文件读入内存，防止 OOM。
   * 权限与路径校验：每次调用均校验当前用户对目标 `asset_id` 具备 `user_asset_grants.allow_sftp = 1`；对写入/删除/重命名操作，先调用远端 SFTP **`realpath`** 解析规范路径（消除 `/etc/../etc/shadow` 及符号链接逃逸），再与 `denied_paths` 严格比对。所有文件上传、下载、删除与拦截均记入 `audit_events`。

---

## 5. 嵌入式 SQLite 数据库表结构设计

系统启动初始化 `sqlx::sqlite::SqlitePool` 时，每条连接强制执行以下 PRAGMA：

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

核心表结构与索引（`migrations/0001_init_schema.sql`）：

```sql
-- 1. 保险箱主密钥元数据表（支持 KDF Salt 持久化与密钥轮换）
CREATE TABLE vault_meta (
    key_version     INTEGER PRIMARY KEY,
    kdf_algorithm   TEXT NOT NULL DEFAULT 'argon2id',
    kdf_salt        BLOB NOT NULL,                  -- 16字节随机盐值
    kdf_params_json TEXT NOT NULL,                  -- {"m_cost":65536,"t_cost":3,"p_cost":1}
    created_at      INTEGER NOT NULL
);

-- 2. 系统用户表
CREATE TABLE users (
    id              TEXT PRIMARY KEY,               -- UUID
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,                  -- Argon2id PHC 字符串
    role            TEXT NOT NULL,                  -- 'admin' | 'operator'
    totp_secret_enc BLOB,                           -- 经 KEK 加密的 TOTP Secret (可选)
    totp_enabled    INTEGER NOT NULL DEFAULT 0,
    disabled        INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

-- 3. 托管凭证表（真信封加密：DEK + 单载荷独立 Nonce，无共享 Nonce）
CREATE TABLE credentials (
    id              TEXT PRIMARY KEY,               -- UUID
    name            TEXT NOT NULL UNIQUE,
    auth_type       TEXT NOT NULL,                  -- 'password' | 'private_key'
    username        TEXT NOT NULL,
    key_version     INTEGER NOT NULL REFERENCES vault_meta(key_version),
    dek_enc         BLOB NOT NULL,                  -- nonce(12B) || KEK加密DEK密文 || tag(16B)
    payload_enc     BLOB NOT NULL,                  -- nonce(12B) || DEK加密{secret,passphrase} || tag(16B)
    version         INTEGER NOT NULL DEFAULT 1,     -- 凭据变更版本号，用于连接池驱逐
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

-- 4. 服务器资产表
CREATE TABLE assets (
    id                  TEXT PRIMARY KEY,           -- UUID
    name                TEXT NOT NULL UNIQUE,
    host                TEXT NOT NULL,
    port                INTEGER NOT NULL DEFAULT 22,
    credential_id       TEXT NOT NULL REFERENCES credentials(id) ON DELETE RESTRICT,
    proxy_chain_json    TEXT NOT NULL DEFAULT '[]', -- 有序跳板资产ID数组（写入与拨号前校验DAG无环）
    host_fingerprint    TEXT,                       -- SHA256 公钥指纹 (TOFU 原子CAS绑定)
    tags_json           TEXT NOT NULL DEFAULT '[]',
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

-- 5. 用户-资产访问授权表（RBAC 细粒度授权）
CREATE TABLE user_asset_grants (
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    asset_id        TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    allow_sftp      INTEGER NOT NULL DEFAULT 1,
    created_at      INTEGER NOT NULL,
    PRIMARY KEY (user_id, asset_id)
);

-- 6. 终端会话审计主表
CREATE TABLE session_audits (
    id                   TEXT PRIMARY KEY,          -- Session UUID
    user_id              TEXT NOT NULL REFERENCES users(id),
    asset_id             TEXT NOT NULL REFERENCES assets(id),
    client_ip            TEXT NOT NULL,
    status               TEXT NOT NULL,             -- 'active' | 'closed' | 'kicked' | 'aborted'
    recording_path       TEXT NOT NULL,             -- Asciicast v2 文件路径
    blocked_count        INTEGER NOT NULL DEFAULT 0,
    dropped_frames       INTEGER NOT NULL DEFAULT 0,
    recording_incomplete INTEGER NOT NULL DEFAULT 0,
    started_at           INTEGER NOT NULL,
    ended_at             INTEGER
);

-- 7. 细粒度安全与运维审计事件表（指令拦截、SFTP传输、强踢、HostKey重置）
CREATE TABLE audit_events (
    id              TEXT PRIMARY KEY,               -- UUID
    session_id      TEXT REFERENCES session_audits(id) ON DELETE SET NULL,
    user_id         TEXT NOT NULL REFERENCES users(id),
    asset_id        TEXT REFERENCES assets(id) ON DELETE SET NULL,
    event_type      TEXT NOT NULL,                  -- 'command_blocked' | 'sftp_upload' | 'sftp_download' | 'sftp_rm' | 'session_kicked' | 'hostkey_reset'
    detail_json     TEXT NOT NULL,                  -- 事件上下文（如命令、规则名、realpath、字节数）
    client_ip       TEXT NOT NULL,
    created_at      INTEGER NOT NULL
);

-- 高频查询索引
CREATE INDEX idx_assets_credential_id ON assets(credential_id);
CREATE INDEX idx_session_audits_user_started ON session_audits(user_id, started_at DESC);
CREATE INDEX idx_session_audits_asset_started ON session_audits(asset_id, started_at DESC);
CREATE INDEX idx_session_audits_status ON session_audits(status);
CREATE INDEX idx_audit_events_created ON audit_events(created_at DESC);
CREATE INDEX idx_audit_events_user_type ON audit_events(user_id, event_type, created_at DESC);
```

---

## 6. 声明式配置文件规范

系统将**框架装配配置**与**业务策略配置**职责分离：

### 6.1 框架装配配置 (`config/application.toml`，对应 `modorch::config::CompositionConfig`)

```toml
[application]
name = "bastion-gateway"

[initiators.config-store]
enabled = true
[initiators.sqlite-store]
enabled = true
[initiators.auth-vault]
enabled = true
[initiators.session-registry]
enabled = true
[initiators.ssh-router]
enabled = true
[initiators.sftp-gateway]
enabled = true

[modules.audit-recorder]
enabled = true
[modules.terminal-proxy]
enabled = true
[modules.http-ingress]
enabled = true

[messaging]
default_queue_capacity = 256
per_shard_capacity = 64
publish_when_full = "reject"

[shutdown]
grace_period_secs = 15
```

### 6.2 业务与风控配置文件 (`config/bastion.toml`)

```toml
[server]
# 默认仅监听本地回环，通过 Nginx / Caddy / Traefik 反代终结 TLS
listen_addr = "127.0.0.1:8080"
jwt_secret_env = "BASTION_JWT_SECRET"
master_key_env = "BASTION_VAULT_MASTER_KEY"
session_idle_timeout_sec = 1800
ws_ticket_ttl_sec = 30

[storage]
sqlite_path = "./data/bastion.db"
max_connections = 16
busy_timeout_ms = 5000

[router]
connect_timeout_sec = 10
keepalive_interval_sec = 30
bastion_pool_max_idle_sec = 300
max_hops = 5
max_conns_per_node = 4
max_channels_per_conn = 8

[audit]
enabled = true
storage_dir = "./data/recordings"
channel_capacity = 4096
overflow_policy = "drop" # "drop" | "block"
retention_days = 90

[sftp]
enabled = true
max_upload_size_mb = 512
idle_timeout_sec = 300
denied_paths = [
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/boot"
]

# 高危命令实时防误操作护栏规则（支持热更新）
[[security.command_rules]]
name = "block-root-rm"
pattern = '^(sudo\s+)?rm\s+.*(-[a-zA-Z]*[rf]|--recursive|--force).*\s+(/(\s|$)|/\*|/etc\b|/usr\b|/var\b|/boot\b|/home\b)'
action = "block"

[[security.command_rules]]
name = "block-disk-wipe"
pattern = '^(sudo\s+)?(mkfs(\.[a-z0-9]+)?\s+|dd\s+.*\bof=/dev/(sd|vd|nvme|hd|mapper/))'
action = "block"

[[security.command_rules]]
name = "block-fork-bomb"
pattern = ':\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:'
action = "block"
```

---

## 7. API 接口契约规范

### 7.1 RESTful 管理、SFTP 与审计接口（统一 `/api/v1` 前缀）

* **认证与门票**：
  * `POST /api/v1/auth/login`：账号密码 + 可选 TOTP 登录，签发短期 JWT。
  * `POST /api/v1/sessions/ticket`：校验用户对目标 `asset_id` 授权后，签发 30 秒有效、单次消费的一次性 WebSocket Ticket。
* **用户与授权管理（仅 `admin`）**：
  * `GET /api/v1/users` / `POST /api/v1/users`：用户列表与创建（支持禁用、重置 TOTP）。
  * `PUT /api/v1/users/:user_id/grants`：更新用户可访问资产与 `allow_sftp` 授权列表。
* **资产与凭证管理**：
  * `GET /api/v1/assets`：获取当前用户授权访问的资产列表与跳板拓扑摘要。
  * `POST /api/v1/assets` / `POST /api/v1/credentials`：录入资产（校验跳板 DAG 无环与 `max_hops`）及信封加密凭证。
  * `POST /api/v1/assets/:asset_id/host-key/reset`（仅 `admin`）：在目标机合法重装后重置 TOFU 指纹并记录审计事件。
* **在线会话与审计**：
  * `GET /api/v1/sessions/active`：查看当前活跃终端会话列表。
  * `POST /api/v1/sessions/:session_id/kick`（仅 `admin`）：通过 `event_hub.external()` 发送强踢指令终止会话。
  * `GET /api/v1/audits`：按操作人、资产、状态、时间范围分页检索历史会话与丢帧标记。
  * `GET /api/v1/audits/:session_id/cast`：流式拉取指定历史会话的 Asciicast v2 录像文件供前端回放。
  * `GET /api/v1/audits/events`：检索指令拦截、SFTP 传输与管理操作明细日志。
* **网页端 SFTP 接口（独立生命周期，校验 `allow_sftp` 与 `realpath`）**：
  * `GET /api/v1/sftp/:asset_id/ls?path=...`
  * `POST /api/v1/sftp/:asset_id/upload?path=...`（流式请求体）
  * `GET /api/v1/sftp/:asset_id/download?path=...`（流式响应体）
  * `DELETE /api/v1/sftp/:asset_id/rm?path=...`

### 7.2 WebSocket 终端通信协议 (`/ws/terminal/:asset_id?ticket=<one_time_ticket>`)
* **认证方式**：仅接受 URL 查询参数传递一次性短期 `ticket`（浏览器原生 `WebSocket` 不支持自定义 `Authorization` 请求头）；服务端原子核销该 Ticket 并校验 `asset_id` 与来源一致后建立会话。
* **Client -> Server 帧格式**：
  * `Binary Frame`：原始终端键盘输入或粘贴字节流。
  * `Text Frame (JSON)`：控制信令，例如 `{"type": "resize", "cols": 140, "rows": 42}` 或 `{"type": "ping"}`。
* **Server -> Client 帧格式**：
  * `Binary Frame`：远端 PTY 标准输出/错误流，或网关生成的 ANSI 拦截警告信息。
  * `Text Frame (JSON)`：状态通知，例如 `{"type": "connected", "session_id": "..."}` 或 `{"type": "kicked", "reason": "Terminated by admin"}`。

---

## 8. 构建、部署与安全加固指南

### 8.1 构建与静态打包说明
```bash
# 1. 构建前端静态资源并输出至 frontend/dist（由 rust-embed 编译期打包）
cd frontend && npm ci && npm run build && cd ..

# 2. 标准 Linux glibc 发布构建（推荐优先验证）
cargo build --release --locked

# 3. 如需完全静态链接的 musl 产物（需具备 musl C 工具链以编译 bundled SQLite）
cargo build --release --locked --target x86_64-unknown-linux-musl
```
> **工程提示**：`musl` 默认内存分配器在高并发多线程 Tokio 场景下存在锁竞争开销，若采用 `x86_64-unknown-linux-musl` 生产构建，建议在 `main.rs` 中评估启用 `mimalloc` 或 `tikv-jemallocator` 作为全局分配器。

### 8.2 Systemd 生产环境托管示例 (`/etc/systemd/system/bastion-gateway.service`)

严禁在全局可读的 `.service` Unit 文件中明文写入密钥，应使用 `chmod 600` 的独立环境文件或 Systemd `LoadCredential=` 注入：

```ini
[Unit]
Description=Rust Lightweight Bastion Gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=bastion
Group=bastion
WorkingDirectory=/opt/bastion
# /etc/bastion/secrets.env 权限必须为 0600，属主 bastion:bastion
EnvironmentFile=/etc/bastion/secrets.env
ExecStart=/opt/bastion/bastion-gateway --app-config /opt/bastion/config/application.toml --config /opt/bastion/config/bastion.toml
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```

`/etc/bastion/secrets.env` 示例（`chown bastion:bastion && chmod 600`）：
```env
BASTION_JWT_SECRET=replace-with-32-byte-random-secret
BASTION_VAULT_MASTER_KEY=replace-with-strong-master-passphrase
```

### 8.3 生产安全纵深防御建议
1. **TLS 终结与反向代理**：网关默认仅监听 `127.0.0.1:8080`，外部接入必须经反向代理（Nginx / Traefik / Caddy）启用严格 TLS 1.2/1.3 与 WSS，并正确传递 `X-Forwarded-For` / `X-Real-IP` 供审计与限流使用。
2. **目标主机最小权限**：网关托管的 SSH 账号应配置为普通运维用户（禁止直接托管 `root` 私钥），配合目标服务器的 `/etc/sudoers` 精细化提权策略，与网关层 `CommandFilter` 防误操作护栏形成双重防线。
3. **审计防篡改与在线备份**：开启 `audit.storage_dir` 的只追加属性（`chattr +a`）或定期将已关闭会话的 `.cast` 文件同步至开启版本控制的对象存储（S3 / MinIO）；SQLite 数据库通过内置 `sqlite3` 在线备份命令（`.backup`）定期备份，避免直接热拷贝 WAL 过程中产生损坏。
