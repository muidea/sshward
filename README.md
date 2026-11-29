# Bastion Gateway

基于 **Rust（Edition 2024）**、**[`modorch-rs`](https://github.com/muidea/modorch-rs)（0.0.3）** 与**嵌入式 SQLite（WAL）** 构建的轻量级自托管跳板机（Web SSH / SFTP 网关，内置 Web 管理台）。

## 文档导航

| 文档 | 适用场景 |
| --- | --- |
| **[安装与部署指南](deploy/README.md)** | 预编译包下载校验、Linux `systemd` / Windows 原生服务注册、Nginx/Caddy HTTPS 反代、备份升级与排障 |
| **[配置参考手册](docs/configuration.md)** | CLI 参数、环境变量、`config/bastion.toml` 与 `config/application.toml` 全字段默认值与典型场景模板 |
| **[架构与微内核设计](docs/modorch_rs.md)** | 基于 `modorch-rs` 的组件契约、`ServiceHandle` 生命周期、信封加密与异步流控设计 |

## 核心特性

- **微内核契约编排**：遵循 `modorch-rs` `Initiator` / `Module` 角色分离、`ServiceHandle` / `ServiceLease` 租约屏障、`activate_ingress` 入口激活屏障、`TaskScheduler` 受管任务与 `shutdown_checked` 排空检查。
- **信封加密凭证托管**：基于 `Argon2id`（`spawn_cpu`）派生 `KEK`，每条凭证独立随机 `DEK` 与独立 `96-bit Nonce` + AES-256-GCM AAD 封装，敏感内存 `Zeroize` 清零；支持在线切换密码/私钥认证方式。
- **多级 ProxyJump 与 TOFU**：支持 DAG 环路检测、多连接跳板池隔离 `(asset_id, credential_id, cred_version)` 及原子 CAS TOFU 主机指纹校验。
- **全功能 Web 终端与 SFTP**：主视图直接交互输入输出、选中复制/右键菜单/多行粘贴安全弹窗、命令历史与智能联想补全、深浅色主题与 5 种强调色实时切换（含终端主视图）。
- **细粒度审计与录像策略**：WebSocket 终端含 `CommandFilter` 防误操作护栏（支持 TUI 自动旁路）与 Asciicast v2（`.cast`）流式 UTF-8 录像，支持管理台在线开关录像、设置保留天数（`0`=永久）及自动/即时清理。
- **跨平台系统服务**：内置 Linux `systemd Type=notify`（`--service`）与 Windows 原生 Win32 SCM 服务调度器，及 `service install/uninstall/status/render-systemd` 管理子命令。

## 快速开始

### 方式一：使用 GitHub Releases 预编译包（推荐）

从仓库 **Releases** 页面下载对应平台归档（`linux-x86_64` / `linux-aarch64` / `windows-x86_64` / `macos-aarch64` / `macos-x86_64`）：

```bash
# 1. 校验并解压
sha256sum -c SHA256SUMS.txt --ignore-missing
mkdir -p bastion-gateway && tar -xzf bastion-gateway-v0.1.0-linux-x86_64.tar.gz --strip-components=1 -C bastion-gateway
cd bastion-gateway

# 2. 初始化密钥文件（请替换为随机 32 字节以上密钥，并 chmod 600 data/secrets.env）
mkdir -p data
cp deploy/secrets.env.example data/secrets.env

# 3. 启动（或按 deploy/README.md 注册为 systemd / Windows 服务）
./bastion-gateway --work-dir "$(pwd)" --env-file "$(pwd)/data/secrets.env"
```

### 方式二：从源码编译与运行

环境要求：Rust `>= 1.85`（Edition 2024）、Node.js `>= 20`。

```bash
# 1. 构建内嵌前端静态资源（供 rust-embed 编译嵌入）
cd frontend && npm run build && cd ..

# 2. 编译 Release 二进制
cargo build --release --locked

# 3. 初始化密钥文件并启动
mkdir -p data
cp deploy/secrets.env.example data/secrets.env
chmod 600 data/secrets.env
# 编辑 data/secrets.env 设置真实 BASTION_JWT_SECRET 与 BASTION_VAULT_MASTER_KEY

./target/release/bastion-gateway --work-dir "$(pwd)" --env-file "$(pwd)/data/secrets.env" --app-config config/application.toml --config config/bastion.toml
```

默认监听 `127.0.0.1:8080`（健康检查 `GET /healthz`；首次空库若未设置 `BASTION_INIT_ADMIN_*` 将初始化默认账号 `admin` / `Admin@123456`，登录后请立即修改）。

## 开发验证命令

```bash
# modorch 框架版本与指纹预检
cargo fetch --locked
python3 .agents/skills/modorch-app-development/scripts/preflight.py --manifest-path Cargo.toml

# 格式化、Clippy 与全量单元/端到端测试（含进程内 Mock SSHD 测试）
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## 版本发布 (GitHub Actions)

- **持续集成**：[ci.yml](.github/workflows/ci.yml) 在每次推送到 `master`/`main` 或提交 PR 时自动运行前端校验、`cargo fmt`、`cargo clippy`、全量测试与 Windows 编译检查。
- **多平台发布**：[release.yml](.github/workflows/release.yml) 在推送 `v*` 标签（或手动触发 `workflow_dispatch`）时校验 tag 与 [Cargo.toml](Cargo.toml) 版本一致，并发布 `linux-x86_64`、`linux-aarch64`、`windows-x86_64`、`macos-aarch64`、`macos-x86_64` 归档包及 `SHA256SUMS.txt`。

```bash
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin master --tags
```
