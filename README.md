# Bastion Gateway

基于 **Rust（Edition 2024）**、**[`modorch-rs`](https://github.com/muidea/modorch-rs)（0.0.3）** 与**嵌入式 SQLite（WAL）** 构建的轻量级自托管跳板机（Web SSH / SFTP 网关，内置 Web 管理台）。

架构设计详见 [docs/modorch_rs.md](docs/modorch_rs.md)。

## 核心特性

- **微内核契约编排**：遵循 `modorch-rs` `Initiator` / `Module` 角色分离、`ServiceHandle` / `ServiceLease` 租约屏障、`activate_ingress` 入口激活屏障、`TaskScheduler` 受管任务与 `shutdown_checked` 排空检查。
- **信封加密凭证托管**：基于 `Argon2id`（`spawn_cpu`）派生 `KEK`，每条凭证独立随机 `DEK` 与独立 `96-bit Nonce` + AES-256-GCM AAD 封装，敏感内存 `Zeroize` 清零。
- **多级 ProxyJump 与 TOFU**：支持 DAG 环路检测、多连接跳板池隔离 `(asset_id, credential_id, cred_version)` 及原子 CAS TOFU 主机指纹校验。
- **Web 终端、SFTP 与全量审计**：WebSocket 终端含 `CommandFilter` 防误操作护栏（支持 TUI 自动旁路）、独立生命周期的流式 SFTP 网关与 Asciicast v2（`.cast`）流式 UTF-8 录像。

## 快速开始

### 1. 构建内嵌前端静态资源
```bash
cd frontend && npm run build && cd ..
```

### 2. 配置环境变量并启动
```bash
export BASTION_JWT_SECRET="replace-with-32-byte-random-secret"
export BASTION_VAULT_MASTER_KEY="replace-with-strong-master-passphrase"
# 可选：首次空库启动自动初始化管理员账号（默认 admin / Admin@123456）
export BASTION_INIT_ADMIN_USER="admin"
export BASTION_INIT_ADMIN_PASSWORD="ChangeMe@123456"

cargo run --locked -- --app-config config/application.toml --config config/bastion.toml
```

默认监听 `127.0.0.1:8080`（生产环境建议前置 Nginx / Caddy / Traefik 反向代理终结 TLS/WSS）。

## 验证命令

```bash
# modorch 框架版本与指纹预检
python3 .agents/skills/modorch-app-development/scripts/preflight.py --manifest-path Cargo.toml

# 格式化、Clippy 与全量单元/端到端测试（含进程内 Mock SSHD 测试）
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## 版本发布 (GitHub Actions)

仓库已内置两条自动化工作流：

- **持续集成**：[ci.yml](.github/workflows/ci.yml) 在每次推送到 `master`/`main` 或提交 PR 时自动运行前端校验、`cargo fmt`、`cargo clippy`、全量测试与 Windows 编译检查。
- **多平台发布**：[release.yml](.github/workflows/release.yml) 在推送 `v*` 标签（或手动触发 `workflow_dispatch`）时自动执行全量校验并构建以下平台发布包及 `SHA256SUMS.txt`：
  - `linux-x86_64`（`.tar.gz`）
  - `linux-aarch64`（`.tar.gz`）
  - `windows-x86_64`（`.zip`）
  - `macos-aarch64`（`.tar.gz`）
  - `macos-x86_64`（`.tar.gz`）

标准发版流程（`Release` 工作流会校验 tag 版本号与 [Cargo.toml](Cargo.toml) 中 `[workspace.package].version` 一致）：

```bash
# 1. 更新 Cargo.toml 中的 workspace.package.version 并提交
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin master --tags
```
