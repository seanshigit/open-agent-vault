<p align="center">
  <img src="./assets/banner.svg" alt="Open Agent Vault Banner" width="100%" />
</p>

<h1 align="center">Open Agent Vault (<code>oav</code>)</h1>

<p align="center">
  <strong>把散落在本机各处的 AI Agent Skills、规则、习惯记忆与任务记录，放进你自己的 Cloudflare 私有云底座。</strong><br />
  <em>A self-hosted personal AI asset vault on Cloudflare Workers (D1 + R2) — unified via REST, MCP, Web Dashboard &amp; Zero-Dep CLI.</em>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Cloudflare-Workers-F38020?style=flat-square&logo=cloudflareworkers&logoColor=white" alt="Cloudflare Workers" />
  <img src="https://img.shields.io/badge/Storage-D1%20%2B%20R2-2563EB?style=flat-square" alt="D1 + R2" />
  <img src="https://img.shields.io/badge/Protocol-MCP%20JSON--RPC-10B981?style=flat-square" alt="MCP" />
  <img src="https://img.shields.io/badge/CLI-Zero--Dep%20Node%2020%2B-334155?style=flat-square&logo=node.js&logoColor=white" alt="Zero-Dep CLI" />
</p>

<p align="center">
  <a href="https://deploy.workers.cloudflare.com/?url=https://github.com/seanshigit/open-agent-vault">
    <img src="https://deploy.workers.cloudflare.com/button" alt="Deploy to Cloudflare" />
  </a>
</p>

---

## 为什么做这个项目？（解决的痛点）

如果你每天同时用 **Antigravity、Codex、Claude Code、Cursor** 等多个 AI 编程工具，还在公司电脑、家里电脑之间来回切换，大概率已经踩过这些坑：

1. **多 Agent 配置割裂**：Skills 在 `~/.agents/skills`，规则散落在 `~/.codex/AGENTS.md`、`~/.gemini/config/AGENTS.md`、`~/.claude/CLAUDE.md`，每个工具各自为政。
2. **换台设备 AI 就“失忆”**：在 A 电脑上沉淀好的工作流、编码习惯（Memories）、架构决策和任务复盘（Tasks），切到 B 电脑全得重新教一遍。
3. **土办法各有硬伤**：
   - **纯 Git 仓库**：能同步静态文件，但没有原生 **MCP 接口**，Agent 无法在对话中直接读写记忆与任务；也缺乏开箱即用的密钥拦截。
   - **iCloud / 网盘同步**：不同步非目录文件不说，跨端并发写入极易静默覆盖，更怕把 SQLite 数据库同步损坏或把本地密钥误传上网盘。
   - **第三方 SaaS Memory**：个人私有规则和工作流存在别人服务器上，既担心隐私，又受限于订阅费用和厂商锁定。

**Open Agent Vault** 的目标很简单：**用你自己的 Cloudflare 免费/极低成本账号，5 分钟搭一个只属于你自己的私有 AI 资产库**，同时提供本地同步 CLI、云端 MCP Server 和自带深色 Web 面板。

---

## 方案对比

| 维度 | Open Agent Vault (`oav`) | Private Git Repo | iCloud / 网盘同步 | 第三方 SaaS Memory |
| :--- | :--- | :--- | :--- | :--- |
| **原生 MCP 读写（记忆/任务/Skills）** | ✅ 内置 `POST /mcp`（7 个工具） | ❌ 无 | ❌ 无 | ⚠️ 部分支持 |
| **多设备冲突保护** | ✅ SHA-256 乐观锁（`409` + 本地基线） | ✅ 手动 merge | ❌ 易静默覆盖 / 损库 | ✅ 云端托管 |
| **防密钥误传拦截** | ✅ 服务端全量扫描拦截（`422`） | ⚠️ 需自配 pre-commit | ❌ 无 | ❌ 依赖平台 |
| **拉取路径安全（防 Prompt Injection 越权写盘）** | ✅ 路径校验 + 白名单 + 软链逃逸防护 | ✅ 仅限仓库目录 | ❌ 整目录同步 | N/A |
| **数据主权 & 成本** | ✅ 100% 私有部署，CF 免费额度够用 | ✅ 免费 | ⚠️ 受限平台 | ❌ 数据在第三方 |

---

## Architecture / 架构概览

```mermaid
flowchart LR
  subgraph Local["Local Devices (macOS / Linux / Windows)"]
    CLI["Zero-Dep CLI (oav)<br/>~/.agents/skills · AGENTS.md · CLAUDE.md<br/>~/.open-agent-vault-state.json"]
    MCP["AI Coding Agents<br/>Antigravity · Codex · Claude Code · Cursor"]
  end

  subgraph Edge["Cloudflare Worker (Hono · src/index.ts)"]
    AUTH["Default-Deny Auth<br/>Timing-Safe SHA-256 Bearer"]
    GUARD["Security & Sync Engine<br/>Secret Scan · targetPath Guard<br/>Optimistic Concurrency (409)"]
    UI["Built-in Web UI (/)<br/>XSS-Safe Dashboard"]
  end

  subgraph Storage["Cloudflare Storage"]
    D1[("D1 (VAULT_DB)<br/>vault_items · memories<br/>tasks · sync_events")]
    R2[("R2 (VAULT_BUCKET)<br/>Full Markdown / Skill Blobs")]
  end

  CLI -- "REST /api/sync/push & /api/items" --> AUTH
  MCP -- "JSON-RPC 2.0 POST /mcp" --> AUTH
  AUTH --> GUARD
  GUARD --> D1
  GUARD --> R2
  UI -. "Browser + VAULT_API_KEY" .-> AUTH
```

---

## v3 安全与同步硬核保障

把个人开发配置放上云端，最不能妥协的是**安全性**与**不丢数据**。当前 **v3** 经过多轮对抗审查与第一性原理精简，所有保障均已在代码与单测中落地：

- **默认拒绝鉴权（Default-Deny Bearer Auth）**：除 `GET /` 与 `GET /api/health` 外，所有 `/api/*` 与 `/mcp` 统一经过 `requireAuth`；Token 比对使用 SHA-256 摘要 + 常量时间比较（`timingSafeEqualStrings`），不泄露密钥长度或前缀。
- **全链路防密钥泄露拦截（Secret Leak Guard）**：`PUT /api/items/*`、`POST /api/memories`、`POST /api/tasks`、`POST /api/sync/push` 以及所有 MCP 写入工具默认扫描 Private Key、OpenAI/Stripe、Anthropic、GitHub、AWS、Google、Slack 等凭证模式，命中即阻断（REST 返回 `422`，MCP 返回 `isError: true`，批量推送归入 `blocked[]`）。
- **防 `oav pull` 越权写盘（防 Prompt Injection 本地 RCE）**：
  - 服务端 `validateTargetPath()` 严格拒绝空字节、反斜杠、`..` 路径段以及非 `~/` 开头的 `targetPath`。
  - CLI `resolveAllowedPullTarget()` 在写盘前解析真实规范路径，**仅允许**写入配置中明确声明的 `rules` / `knowledge` 路径，或严格位于 `skillRoots` 目录内部的文件；对真实软链逃逸与悬空软链（dangling symlink）均直接拦截拒写。
- **多设备并发冲突保护（拒绝静默覆盖）**：
  - CLI 在 `~/.open-agent-vault-state.json` 维护每项资产的同步基线 SHA-256。
  - `oav push` 携带 `expectedSha256`，若远端已被其他设备更新，服务端拒绝覆盖（单条 `PUT` 返回 `409`，批量推送归入 `conflicts[]`）且 CLI 非零退出；`oav pull` 检测到未推送的本地修改同样中止覆盖（除非显式 `--force`，且覆盖前默认保留 `.bak`）。
  - `POST /api/sync/push` 在写入任何 R2/D1 之前先完成整批预校验，杜绝“写一半报错”的脏状态。
- **杜绝 R2 缺失静默截断**：当 D1 元数据存在但对应 R2 对象丢失时，`getVaultItem()` 显式抛出 `VaultStorageError` 返回 HTTP `502`，绝不拿 600 字符的 `preview` 充当完整文件返回。
- **Web 控制台防存储型 XSS**：`esc()` 完整转义 `& < > " '`；移除全部内联 `onclick`，改用 `data-*` 属性与单个 `#app` 事件委托；Task ID 强制校验 `/^[a-zA-Z0-9_-]{1,64}$/`。

---

## Deploy to Cloudflare / 部署方式

### 方式 A（推荐）：一键部署 + 随仓库自动更新

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/seanshigit/open-agent-vault)

1. 点击上方按钮，登录 Cloudflare 并授权 GitHub，Cloudflare 会自动在你的账号下**克隆仓库、创建 D1 数据库 (`open-agent-vault-db`) 与 R2 存储桶 (`open-agent-vault-files`)** 并部署 Worker。
2. 在 Cloudflare Worker 设置中配置环境变量 Secret：`VAULT_API_KEY`（自定义一串强随机密钥）。
3. **零配置自动建表**：首次通过鉴权的 API / MCP 请求会自动幂等初始化 D1 表结构（`ensureSchema`），无需手动跑 migration。
4. **开启自动追更上游**：在你克隆出来的 GitHub 仓库里打开 **Actions → 启用 `Sync Upstream` 工作流**。之后每天（也可随时手动点 Run workflow）自动拉取上游 `open-agent-vault` 最新代码（保留你的 `wrangler.jsonc`），推送到你的 `main` 分支，进而自动触发 Cloudflare Workers Builds 重新部署。

---

### 方式 B：GitHub Actions 自动部署（Fork / 自托管）

在你的仓库 **Settings → Secrets and variables → Actions** 中添加：

- `CLOUDFLARE_API_TOKEN`（拥有 Workers + D1 + R2 部署权限）
- `CLOUDFLARE_ACCOUNT_ID`

之后每次推送到 `main`（或手动触发 `CI & Deploy`），工作流会自动运行 `typecheck` → `test` → `wrangler d1 migrations apply VAULT_DB --remote -y` → `wrangler deploy`。未配置密钥的 Fork 会自动跳过部署步骤，CI 依然保持绿色。

---

### 方式 C：本地 CLI 手动部署

```bash
npm install
npx wrangler login

# 1. 创建 D1 与 R2，并将返回的 database_id 填入 wrangler.jsonc（如需本地指定）
npx wrangler d1 create open-agent-vault-db
npx wrangler r2 bucket create open-agent-vault-files

# 2. 设置私有访问密钥，执行迁移并部署
npx wrangler secret put VAULT_API_KEY
npm run deploy:migrate
```

部署完成后，在浏览器打开 `https://open-agent-vault.<your-subdomain>.workers.dev`，输入 `VAULT_API_KEY` 即可进入控制台。

<details>
<summary>本地开发与测试命令</summary>

```bash
cp .dev.vars.example .dev.vars
npm run db:migrate:local
npm run dev

# 类型检查 + 单元测试（含安全、同步与自动建表回归测试）
npm run typecheck
npm test
```

</details>

---

## CLI Quickstart / 本地同步 CLI

零第三方依赖，Node.js 20+ 开箱即用（配置文件保存在 `~/.open-agent-vault.json`，权限 `0600`）：

```bash
# 1. 初始化连接到你的 Worker
node ./cli/index.mjs init \
  --url https://open-agent-vault.<your-subdomain>.workers.dev \
  --token <YOUR_VAULT_API_KEY>

# 2. 查看本机与云端的差异（默认发现 ~/.agents/skills 与 AGENTS.md / CLAUDE.md）
node ./cli/index.mjs status

# 3. 增量推送变更（自动拦截密钥、检测多端冲突）
node ./cli/index.mjs push
# 如需强制覆盖或允许特定文本跳过密钥检查：
# node ./cli/index.mjs push --force
# node ./cli/index.mjs push --allow-secrets

# 4. 在另一台设备安全拉取（白名单校验 + 冲突检测 + 默认 .bak 备份）
node ./cli/index.mjs pull
# 如需强制覆盖本地修改或跳过 .bak 备份：
# node ./cli/index.mjs pull --force --no-backup

# 5. 在终端随手记录习惯记忆与任务复盘
node ./cli/index.mjs memory add "Prefer minimal surgical diffs" --category habit
node ./cli/index.mjs memory list surgical
node ./cli/index.mjs task add "Deploy Open Agent Vault" --status done --project oav --notes "All checks green"
node ./cli/index.mjs task list
```

---

## MCP Config / 接入 AI Agent

将下面这段配置加入 **Antigravity、Claude Code、Codex、Cursor** 等支持 HTTP MCP 的客户端：

```json
{
  "mcpServers": {
    "open-agent-vault": {
      "url": "https://open-agent-vault.<your-subdomain>.workers.dev/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_VAULT_API_KEY>"
      }
    }
  }
}
```

已暴露的 7 个 MCP 工具：

| Tool | 说明 |
| :--- | :--- |
| `vault_list_items` | 按类型（`skill` / `rule` / `knowledge`）或关键词检索云端资产 |
| `vault_get_item` | 读取指定 Skill / Rule / Knowledge 文档完整正文 |
| `vault_put_item` | 写入或更新云端资产（强制密钥扫描 + `targetPath` 校验） |
| `memory_save` | 保存长期习惯、编码偏好或架构决策（强制密钥扫描） |
| `memory_search` | 按分类或关键词检索长期记忆 |
| `task_log` | 创建或更新任务记录与复盘（强制任务 ID 校验 + 密钥扫描） |
| `task_list` | 按状态、项目或关键词查询任务列表 |

---

## Project Structure / 项目结构

```text
open-agent-vault/
├── .github/workflows/
│   ├── ci-deploy.yml       # CI 测试 + 可选 Cloudflare 自动迁移与部署
│   └── sync-upstream.yml   # 下游克隆仓库每日自动同步上游更新
├── assets/
│   └── banner.svg          # README 矢量头图（适配 GitHub 深/浅色模式）
├── cli/
│   └── index.mjs           # 零依赖本地同步 CLI (oav)
├── migrations/
│   └── 0001_init.sql       # D1 数据库表结构（vault_items / memories / tasks / sync_events）
├── src/
│   ├── index.ts            # Hono 路由、默认拒绝鉴权、D1 自动建表、统一错误处理
│   ├── db.ts               # D1 + R2 持久化、幂等 schema 引导、路径/ID 校验与乐观锁冲突检测
│   ├── mcp.ts              # JSON-RPC 2.0 MCP Server 实现
│   ├── redaction.ts        # 密钥泄露正则扫描与 VaultSecretError 守卫
│   ├── auth.ts             # 常量时间 Bearer Token 比对与 SHA-256 工具
│   └── ui.ts               # 内置无构建深色 Web 控制台
├── test/
│   └── worker.test.ts      # Vitest 单元测试与安全/同步/自动建表回归测试
└── wrangler.jsonc          # Cloudflare Workers / D1 / R2 配置（兼容一键部署自动配额）
```

---

## Feedback & Contributing / 欢迎指正

这还是一个非常早期的开源小项目，起因只是自己被多设备、多 AI 工具的本地配置同步折腾得受不了，顺手撸了一个够用、安全、维护成本低的私有底座。

目前还有很多值得继续打磨的地方（例如客户端端到端加密 E2EE、更细粒度的双向三方合并、更多 Agent 路径预设等）。如果你也在用多台设备和多个 AI Coding Agent，**非常欢迎提 Issue 拍砖、指出安全或设计上的盲区，或者直接发 PR 一起完善**。

---

## License

[MIT](./LICENSE)
