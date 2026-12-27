<p align="center">
  <img src="https://cdn.jsdelivr.net/gh/seanshigit/open-agent-vault@b69bd7f/assets/hero.jpg" alt="Open Agent Vault — 把散落本地的 AI 资产，统一收进私有云" width="100%" />
</p>

<h1 align="center">Open Agent Vault (<code>oav</code>)</h1>

<p align="center">
  <strong>把散落在本机各处的 AI Agent Skills、规则、项目代码、会话上下文与可治理长期记忆，收进你自己的 Cloudflare 私有云底座。</strong><br />
  <em>A self-hosted personal AI asset vault on Cloudflare Workers (D1 + R2) — unified via REST, 17 MCP Tools, 7-Tab Web Console, Memory Governance, Outline→Section Retrieval &amp; Zero-Dep CLI.</em>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-3B82F6?style=for-the-badge" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Cloudflare-Workers-F38020?style=for-the-badge&logo=cloudflareworkers&logoColor=white" alt="Cloudflare Workers" />
  <img src="https://img.shields.io/badge/Storage-D1%20%2B%20R2-2563EB?style=for-the-badge&logoColor=white" alt="D1 + R2" />
  <img src="https://img.shields.io/badge/MCP-17%20Tools%20JSON--RPC-10B981?style=for-the-badge" alt="MCP 17 Tools" />
  <img src="https://img.shields.io/badge/CLI-Zero--Dep%20Node%2020%2B-1E293B?style=for-the-badge&logo=node.js&logoColor=white" alt="Zero-Dep CLI" />
  <a href="https://x.com/blockchain_shi"><img src="https://img.shields.io/badge/Follow%20%40blockchain__shi-Build--in--Public%20Updates-000000?style=for-the-badge&logo=x&logoColor=white" alt="Follow @blockchain_shi — Build-in-Public Updates" /></a>
</p>

<p align="center">
  <a href="https://open-agent-vault.ingkeceo.workers.dev/?demo=1">
    <img src="https://img.shields.io/badge/Try%20Live%20Demo-Zero%20Login%20Sandbox-F59E0B?style=for-the-badge&logo=cloudflare&logoColor=white" alt="Try Live Demo — Zero Login Sandbox" />
  </a>
  &nbsp;
  <a href="https://deploy.workers.cloudflare.com/?url=https://github.com/seanshigit/open-agent-vault">
    <img src="https://deploy.workers.cloudflare.com/button" alt="Deploy to Cloudflare" />
  </a>
</p>

<p align="center">
  <sub>✨ <a href="https://open-agent-vault.ingkeceo.workers.dev/?demo=1"><strong>在线免登录交互体验（Try Live Demo）</strong></a>：100% 纯前端沙盒、0 后端请求、0 凭据写入，5 秒体验全部 7 标签页（记忆生命周期治理与快速反馈 · Unified/Side-by-Side Diff · 代码阅读器 · Markdown 预览 · Insights 治理看板 · 中英双语检索）。</sub>
</p>

<p align="center">
  <a href="#preview">在线 Demo 与预览</a> &nbsp;·&nbsp;
  <a href="#why">解决的痛点</a> &nbsp;·&nbsp;
  <a href="#architecture">系统架构</a> &nbsp;·&nbsp;
  <a href="#security-performance">安全与实测性能</a> &nbsp;·&nbsp;
  <a href="#deploy">一键部署</a> &nbsp;·&nbsp;
  <a href="#cli">v5 CLI &amp; MCP</a> &nbsp;·&nbsp;
  <a href="#acknowledgments">致谢</a>
</p>

---

<a id="preview"></a>

## 产品预览 · 免登录 Live Demo &amp; 7-Tab Web 控制台

无需单独构建前端，部署 Worker 即自带基于 [`DESIGN.md`](./DESIGN.md) 打造的 **7 标签页零外链控制台**（Assets · Projects · Contexts · Memories · Tasks · Insights · MCP &amp; Access）。打开登录页点击 **Try Live Demo** 或直达 [**`/?demo=1`**](https://open-agent-vault.ingkeceo.workers.dev/?demo=1)，即可在 100% 纯浏览器沙盒中零登录体验：

- **记忆 &amp; 上下文治理视图（v5 新增）**：状态徽章（`Active` / `Pending` / `Outdated` / `Archived`）、安全作用域微标签（`Analogy Only` / `Reference Only`）、分段状态筛选、`Used` / `Verify` / `Stale` 一键反馈，以及 **Insights 记忆治理健康卡**（`STALE_MEMORIES` / `LOW_ADOPTION_MEMORY`）
- **可视化版本行级 Diff（Unified / Side-by-Side）与一键回滚**
- **带行号高亮与文件内搜索的项目代码阅读器**
- **上下文在线编辑（Write / Preview / Split 安全 Markdown 预览）与只读分享**
- **4 客户端 MCP 一键配置中心、Scoped Token 管理、中英双语检索（`EN ↔ 中文`）与快捷键（`/`、`Cmd/Ctrl+K`、`1`–`7`、`Esc`）**

<p align="center">
  <img src="https://cdn.jsdelivr.net/gh/seanshigit/open-agent-vault@b69bd7f/assets/dashboard-showcase.jpg" alt="Open Agent Vault Web Dashboard and CLI Preview" width="100%" />
</p>

---

<a id="why"></a>

## 为什么做这个项目？（解决的痛点）

如果你每天同时开着 **Antigravity、Codex、Claude Code、Cursor**，还在公司与家里的电脑之间来回切换，这些痛点一定很熟悉：

- **多 Agent 配置割裂 &amp; 记忆失控腐化**：Skills 散落在 `~/.agents/skills`，规则分散在多个 IDE，而长期记忆和会话总结一旦没人治理，过时结论和跨项目经验就会悄悄误导 Agent 执行危险操作。
- **整篇灌上下文既费 Token 又容易漏重点**：动辄几十 KB 的规则或上下文整篇塞进对话，浪费大量 Token；缺少写前冲突检测又会导致同类笔记反复覆盖或自相矛盾。
- **土办法各有硬伤**：纯 Git 没有原生 MCP、没有渐进式 Outline→Section 按需读取，也不懂中英双语混合召回；网盘同步易静默覆盖且缺密钥拦截；第三方 SaaS 又有隐私与厂商锁定焦虑。

> **Open Agent Vault** 让你用自己的 Cloudflare 账号，**1 分钟一键部署**一套私有 AI 资产与可治理记忆库（仅 `hono` 单运行时依赖、零 Python/ML 依赖、完全在 Cloudflare Free 额度内），打通**生命周期治理与 96 格安全矩阵**、**Outline→Section 省 Token 渐进读取**、**写前冲突调解**、**Claude / Codex / Antigravity 三端原生 Stop 钩子**与 **17 个 MCP 工具**。

| 维度 | Open Agent Vault (`oav` v5) | Private Git Repo | iCloud / 网盘同步 | 第三方 SaaS Memory |
| :--- | :--- | :--- | :--- | :--- |
| **原生 MCP + 三端 Stop 钩子** | ✅ `POST /mcp`（17 工具）+ Claude / Codex / Antigravity / Git 自动钩子 | ❌ 无 | ❌ 无 | ⚠️ 部分支持 |
| **记忆治理 &amp; 渐进读取（v5）** | ✅ 4 状态生命周期 + 安全元数据 + `Outline → Section` 省 Token 切片 + 写前调解 | ❌ 整文件读取 | ❌ 无 | ⚠️ 少见透明治理 |
| **中英双语混合召回（`EN ↔ 中文`）** | ✅ 内置 46 组概念簇 + CJK 二元组重排（0 额外 D1 往返） | ❌ 仅字面 `grep` | ❌ 无 | ⚠️ 需付费向量库 |
| **多设备冲突保护与三方合并** | ✅ SHA-256 乐观锁（`409`）+ `oav diff` + `oav resolve --keep merge` | ✅ 手动 merge | ❌ 易静默覆盖 / 损库 | ✅ 云端托管 |
| **智能密钥拦截 &amp; 数据主权** | ✅ 10 规则双端一致 + UUID/哈希/占位符豁免 + 100% 私有 CF Free 免费额度 | ⚠️ 需自配钩子 | ❌ 无 | ❌ 数据在第三方 |

---

<a id="architecture"></a>

## 系统架构 · Architecture

<p align="center">
  <img src="https://cdn.jsdelivr.net/gh/seanshigit/open-agent-vault@b69bd7f/assets/architecture.jpg" alt="Open Agent Vault Architecture on Cloudflare Edge" width="100%" />
</p>

<details>
<summary>查看文本 Mermaid 架构图</summary>

```mermaid
flowchart LR
  subgraph Local["Local Devices (macOS / Linux / Windows)"]
    CLI["Zero-Dep CLI (oav)<br/>oav outline/section · oav note --reconcile · oav feedback<br/>oav hooks (Claude/Codex/Antigravity/Git) · watch · diff/resolve · doctor"]
    MCP["AI Coding Agents<br/>Antigravity · Codex · Claude Code · Cursor"]
  end

  subgraph Edge["Cloudflare Worker (Hono only · ~220 KiB raw / ~77.3 KiB gz)"]
    SEC["src/security.ts &amp; src/redaction.ts<br/>2-Tier Brute-Force Guard · Strict Nonce CSP3 · PATCH CORS<br/>10-Rule Smart Secret Scanner (UUID/Hash Exempt)"]
    CORE["Modular Engines<br/>src/db/* · src/markdown.ts (O(N) Outline/Section) · src/reconcile.ts<br/>src/search.ts (46 CN<->EN Clusters) · mcp (17 Tools) · insights"]
    UI["7-Tab Web Console (src/ui/* + demo.ts)<br/>Governance Pills &amp; Feedback · Zero-Login /?demo=1 · Code Reader"]
  end

  subgraph Storage["Cloudflare Free-Tier Storage"]
    D1[("D1 (VAULT_DB · 0001..0006)<br/>vault_items · versions · projects · contexts · memories (+governance)<br/>telemetry_events · mcp_usage_hourly · auth_rate_limits")]
    R2[("R2 (VAULT_BUCKET)<br/>Full Asset, Project &amp; Version Blobs")]
  end

  CLI -- "REST /api/* (Outline/Section CAS · Reconcile · Feedback · 1-RTT Sync)" --> SEC
  MCP -- "JSON-RPC 2.0 POST /mcp (17 Scoped Tools)" --> SEC
  SEC --> CORE
  CORE --> D1
  CORE --> R2
  UI -. "Browser + Nonce CSP3 + Bearer (or 0-Net /?demo=1)" .-> SEC
```

</details>

---

<a id="security-performance"></a>

## 安全加固与实测性能 · v5 Hardened &amp; Benchmarked

把个人开发配置、源码与长期记忆放上云端，最不能妥协的是**安全底线**、**不误导 Agent**和**够快够省**。v5 在全栈 **108 项自动化 Vitest 测试**与 Node-24-ready CI 门禁守护下，将治理与安全红线直接落到代码层：

<p align="center">
  <img src="https://cdn.jsdelivr.net/gh/seanshigit/open-agent-vault@b69bd7f/assets/security-performance.jpg" alt="Open Agent Vault v3 Security Guarantees and Benchmarked Performance" width="100%" />
</p>

### 核心安全底线（Worker + CLI 纵深加固）
- **96 格记忆安全元数据矩阵（防跨项目/未验证误导执行）**：所有召回的记忆与上下文统一由服务端计算 `scopeStatus`、`canAuthorizeAction`、`referenceOnly`、`analogyOnly`；任何 `pending_verification`、`outdated`、`archived`、`project_context_unknown` 或 `cross_project_analogy` 条目永远返回 `canAuthorizeAction: false`，且默认召回自动排除 `outdated` / `archived`。
- **默认拒绝鉴权 + 边缘防暴力破解（`src/security.ts`）**：除 `GET /`、`GET /api/health` 与只读 `/c/:token` 外，全部 `/api/*` 与 `/mcp` 统一经由常量时间 SHA-256 鉴权与最小权限 Scope 校验（`POST /api/*/reconcile` 仅需 `read`，`PATCH` 与 `POST /api/feedback` 严格要求 `write`，`project:<slug>` 隔离全局记忆与上下文）；2-Tier 边缘限流器在 5 分钟内 10 次 `401` 或 20 次无效 `/c/:token` 枚举后返回 `429` + `Retry-After`，锁定后**零 D1 查询直接拦截**。
- **严格每请求 Nonce CSP3 与零网络 Demo 隔离**：`GET /` 与 `GET /?demo=1` 均现生成 128-bit 随机 Nonce，CI 强制校验零 `onclick=`/`onchange=`/`onsubmit=`/`onerror=`/`onload=`/`javascript:`、零双引号与单引号内联 `style="..."` / `style='...'`、零外部 CDN；全路由返回 `HSTS` / `X-Frame-Options: DENY` / `nosniff` / `no-referrer` / `Cache-Control: no-store` 且移除通配 `CORS *`（支持 `PATCH` 的白名单 `CORS_ALLOWED_ORIGINS`）。
- **智能 10 规则双端一致防密钥拦截 + E2EE 强保护**：服务端与 CLI 共享同一套 10 规则（含 Vault 自身 `oav_*` Token），自动豁免通用赋值中的标准 UUID、纯 MD5/SHA-1/SHA-256/SHA-512 哈希与占位符模板，单行 `oav:allow-secret` **永不豁免 PEM 私钥**；遇到 `oav-e2ee-v1:` 密文时，`view=outline` 仅返回 `{ encrypted: true, sections: [] }`，`view=section`、`append`、`oav note` 与 `reconcile` 全部 Fail-Closed，绝不破坏密文。
- **零 `execSync` / 零 `shell: true` &amp; 逐段软链拒绝**：Claude (`0600`)、Codex (`hooks.json` + TOML `[features] hooks = true` 保注释/`[[array]]` 手术)、Antigravity 托管插件（`<50ms` 脱离启动、永不死锁 IDE、校验 `managedBy: "open-agent-vault"`）、Git `post-commit` (`0700`)、零 PII 凭证去重回执（`~/.open-agent-vault-hook-receipts/` `0700`/`0600`）以及 3 根目录 transcript 路径 containment 均逐段 `lstatSync` 拒绝软链逃逸；`oav upgrade` 仅查固定 HTTPS 官方源，严禁 `curl | sh`。

### 实测同步、检索与产物体积（Cloudflare Free Plan ≤ 50 子请求 / 请求）

| 场景 / 指标 | 优化前基线 | 当前 v5 实现 | 实测表现 |
| :--- | :--- | :--- | :--- |
| **Worker 精简包体（`minify: true`）** | 仅 `hono` 单运行时依赖 | **`~220 KiB` raw / `~77.3 KiB` gzip**（上限 `280 / 78 KiB`） | **含 17 MCP 工具、Markdown 切片、调解与 7-Tab 控制台** |
| **渐进式 `Outline → Section` 读取** | 整篇拉取大文档消耗完整上下文窗口 | **`O(N)` 无回溯解析 + UTF-8 安全字节分片 + `expectedSha256` CAS** | **0 `U+FFFD` 乱码 · 文档漂移精确 `409 Conflict`** |
| **`oav watch` 单文件热路径同步** | `3,827ms`（全盘扫描 + `GET /api/items`） | **定向单 RTT 直推（`87.3ms` / 无变更 `1.36ms`）** | **延迟 -85.1% · 本地增量 `--auto-mirror` `1.12ms`** |
| **中英双语混合召回（`src/search.ts`）** | FTS5 `unicode61` 漏召回中文子串与跨语种 | **46 组 CN↔EN 概念簇 + CJK 二元组 + 5 级重排** | **0 额外 D1 往返（≤ 2 查询 · `<10ms` CPU）** |
| **`GET /api/insights` 治理聚合** | 客户端串联拉取 | **单次 D1 Batch（10 管理员 / 9 非管理员 SQL · 1 子请求）** | **一次返回库存 / WoW 趋势 / 5 阶段漏斗 / 治理健康与摩擦告警** |

---

<a id="deploy"></a><a id="one-click-deploy"></a>

## 部署方式 · Deploy to Cloudflare

### 方式 A（推荐）：一键部署 + 随仓库自动更新

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/seanshigit/open-agent-vault)

1. **点击一键部署**：登录 Cloudflare 并授权 GitHub，平台会自动克隆仓库、创建 D1 (`open-agent-vault-db`) 与 R2 (`open-agent-vault-files`) 并部署上线（`wrangler.jsonc` 保持纯净不含 `database_id`、`account_id` 或 `"ai"` 绑定，开启 `"minify": true`，当前产物体积 **`~220 KiB` raw / `~77.3 KiB` gzip**，严格低于 `280 KiB / 78 KiB` 上限）。
2. **设置访问密钥**：在 Cloudflare Worker 设置中添加 Secret：`VAULT_API_KEY`（自定义强随机字符串）。
3. **零配置自动建表与平滑升级**：首次通过鉴权的 API / MCP 请求会自动幂等初始化 `0001`–`0006` 全部表与治理列（`ensureSchema` 通过 `PRAGMA table_info` 增量补齐 `0006_v5_memory_governance.sql` 列与索引，v1–v4 老库零停机无缝升级）。
4. **开启随上游自动更新**：在克隆出的仓库打开 **Actions → 启用 `Sync Upstream` 工作流**（Node-24-native `actions/checkout@v6`），每日自动同步上游并保留你的 `wrangler.jsonc`。

<details>
<summary>方式 B：GitHub Actions Node-24 CI 安全门禁、自动部署与 <code>v*.*.*</code> 自动发布</summary>

- **`.github/workflows/ci-deploy.yml`**（Node-24-native `actions/checkout@v6` + `actions/setup-node@v6` + Node 22 + 直调 `npx wrangler deploy`）：每次 Push / PR 自动执行 `npm ci` → `typecheck` → `test`（13 文件 / 108 用例）→ 本地 D1 迁移验证（`0001`–`0006`）→ 运行时仅 `hono` &amp; `wrangler.jsonc` 纯净检查 → 静态安全扫描（`0 execSync`、`0 shell: true`、`0` 内联 JS 事件处理器/`javascript:`、`0` 单双引号 `style=["']` 覆盖 `markup/client/demo`）→ README 4 张固定配图校验 → `wrangler deploy --dry-run` 体积门禁（`≤ 280 KiB raw / ≤ 78 KiB gzip`）。同时配置 `CLOUDFLARE_API_TOKEN` 与 `CLOUDFLARE_ACCOUNT_ID` Secrets 即开启 `main` 自动部署。
- **`.github/workflows/release.yml`**：推送 `v*.*.*` 标签（或 `workflow_dispatch`）时校验标签与 `package.json` 版本一致并跑完全量门禁，随后通过 `gh release create --generate-notes` 创建 GitHub Release，并在配置了 `NPM_TOKEN` Secret 时自动执行 `npm publish --access public`（未配置则优雅跳过）。

</details>

<details>
<summary>方式 C：本地 CLI 手动部署（<code>wrangler.local.jsonc</code>）&amp; 本地开发测试</summary>

```bash
npm install
npx wrangler login

# 1. 创建 D1 与 R2，并将个人 database_id 写入 gitignored 的 wrangler.local.jsonc
npx wrangler d1 create open-agent-vault-db
npx wrangler r2 bucket create open-agent-vault-files

# 2. 设置密钥、执行增量迁移（含 0006_v5_memory_governance.sql）并部署
npx wrangler secret put VAULT_API_KEY -c wrangler.local.jsonc
npx wrangler d1 migrations apply VAULT_DB --remote -y -c wrangler.local.jsonc
npx wrangler deploy -c wrangler.local.jsonc
```

本地开发与回归测试：
```bash
cp .dev.vars.example .dev.vars
npm run db:migrate:local
npm run dev

npm run typecheck
npm test
```

</details>

---

<a id="cli"></a>

## v5 CLI 快速上手 &amp; MCP 接入

### 1. 日常同步、8 项体检与自更新（零依赖 · Node.js 20+）

配置文件保存在 `~/.open-agent-vault.json`（权限 `0600`），默认自动发现 `~/.agents/skills` 与 `AGENTS.md` / `CLAUDE.md`：

```bash
# 初始化连接 & 8 项全链路体检（含 Check #8 rules_drift）
node ./cli/index.mjs init --url https://open-agent-vault.<your-subdomain>.workers.dev --token <YOUR_VAULT_API_KEY>
node ./cli/index.mjs doctor [--json]

# 差异对比 / 分片并发推送 / 安全批量拉取 / 自更新检查
node ./cli/index.mjs status
node ./cli/index.mjs push
node ./cli/index.mjs pull
node ./cli/index.mjs upgrade --check [--json]
```

### 2. v5 核心治理与工作流命令（全部零依赖）

#### A. 渐进式 `Outline → Section` 省 Token 检索（REST / MCP / CLI）
先取标题大纲（含 `sectionId`、行号与字节数），再按需精准拉取单节切片（UTF-8 边界安全、0 `U+FFFD`、支持 `expectedSha256` 漂移校验返回 `409 Conflict`，E2EE 密文自动 Fail-Closed）：

```bash
# 1. 查看 Skill / Rule / Knowledge / Context 的 Markdown 标题大纲
node ./cli/index.mjs outline context v4-launch-handoff [--json]
node ./cli/index.mjs outline rule codex/AGENTS.md

# 2. 按 sectionId 与字节上限精准读取单节（可带 --expected-sha256 防止读到漂移内容）
node ./cli/index.mjs section context v4-launch-handoff s0001 --max-bytes 4096 [--offset 0] [--expected-sha256 <sha>] [--json]
```

#### B. 写前冲突调解 &amp; 安全章节追加（`oav note`）
写入前可选调用 `POST /api/contexts/reconcile`（`read` 权限、`≤ 64 KiB`）检查重复/冲突（`create_new | update_existing | review_conflict`，冲突时默认退出码 `2` 且 **0 写入**）；本地与服务端双重执行 10 规则密钥扫描（PEM 私钥不可豁免），围栏感知插入目标标题并带 CAS `expectedSha256`：

```bash
# 推荐通过 --stdin 传入笔记（避免暴露在 ps 进程参数中），带写前调解与章节定位
printf '%s\n' "D1 migration 0006 is strictly additive and rollback-safe." \
  | node ./cli/index.mjs note ops-runbook --section "Database Notes" --stdin --project open-agent-vault --status active --reconcile

# 也支持 --text 或 --file（lstatSync 拒绝软链，上限 256 KiB）及 --force 跳过冲突/CAS
node ./cli/index.mjs note ops-runbook --section "Checklist" --text "Verify /api/health after deploy" [--reconcile] [--force] [--json]
```

#### C. 记忆 &amp; 上下文生命周期治理与采用反馈闭环（`oav feedback`）
支持 4 态生命周期（`active | pending_verification | outdated | archived`）、项目隔离（`--project <slug>`）与 `PATCH /api/memories/:id` / `PATCH /api/contexts/:slug`；通过 `oav feedback` / `POST /api/feedback` / MCP `memory_feedback` 记录召回采纳并在云端 `GET /api/insights` 汇总治理健康度（`STALE_MEMORIES`、`LOW_ADOPTION_MEMORY`）：

```bash
# 带项目作用域与生命周期状态写入 / 检索记忆与上下文（默认排除 outdated/archived）
node ./cli/index.mjs memory add "Prefer additive D1 migrations" --category architecture --project open-agent-vault --status active
node ./cli/index.mjs memory list "migration" --project open-agent-vault [--status pending_verification] [--include-inactive] [--include-cross-project]
node ./cli/index.mjs context list "handoff" --project open-agent-vault [--status active] [--include-inactive]

# 记录召回采纳反馈（--verify 仅将 pending_verification 晋升为 active，绝不复活 archived/outdated）
node ./cli/index.mjs feedback used <memory-id> --verify [--json]
node ./cli/index.mjs feedback used v4-launch-handoff --kind context --verify
node ./cli/index.mjs feedback outdated <old-id> --kind memory --superseded-by <new-id>
node ./cli/index.mjs feedback rejected <memory-id> --kind memory

# 查看含治理健康度的云端洞察（单次 D1 Batch）
node ./cli/index.mjs insights --days 7 [--upload-telemetry] [--json]
```

#### D. 多宿主原生 Stop 钩子（Claude Code / Codex / Antigravity）&amp; Git `post-commit`
一条命令接入 3 大 AI 宿主会话结束钩子与链式 Git 提交钩子：Antigravity 托管插件采用官方 `hooks.md` 扁平 `"Stop"` 处理器数组、`<50ms` 脱离启动永不阻塞 IDE，仅在 3 个可信 transcript 根目录内读取会话并写入零 PII `0700`/`0600` 去重回执（自动沉淀内容默认为 `pending_verification`）：

```bash
# 预览并一键安装全部 3 宿主 Stop 钩子（Claude ~/.claude/settings.json · Codex ~/.codex/hooks.json + [features] hooks = true · Antigravity 托管插件）
node ./cli/index.mjs hooks install --agent all --dry-run
node ./cli/index.mjs hooks install --agent all

# 也可按需单独安装某宿主或链式 Git post-commit 钩子（0700、保留 Husky、后台 <30ms）
node ./cli/index.mjs hooks install --agent antigravity
node ./cli/index.mjs hooks install --git .

# 检查全部钩子状态 / 安全卸载（仅移除 OAV 托管条目与 managedBy 插件）
node ./cli/index.mjs hooks status --agent all [--json]
node ./cli/index.mjs hooks uninstall --agent all --git .
```

#### E. 只读规则编译、跨设备三方合并、项目云盘与多网盘桥接
```bash
# 只读规则编译（0444，Cursor .mdc 注释置于 frontmatter 后）、漂移巡检与 watch 防循环自动重编译
node ./cli/index.mjs rules sync ./master/AGENTS.md --readonly
node ./cli/index.mjs rules drift ./master/AGENTS.md [--json]
node ./cli/index.mjs watch --master-rules ./master/AGENTS.md --readonly --auto-mirror icloud
node ./cli/index.mjs daemon install --auto-mirror icloud --auto-capture

# 跨设备行级 Diff 与基于 vault_versions 共同祖先的真三方合并（冲突绝不推上云端）
node ./cli/index.mjs diff [kind] [slug]
node ./cli/index.mjs resolve rule codex/AGENTS.md --keep merge   # 或 --keep local | remote

# 项目源码云盘、中英双语符号检索、通用上下文分享与多网盘桥接（iCloud/WebDAV/rclone/aliyunpan/BaiduPCS）
node ./cli/index.mjs project push . --slug my-app
node ./cli/index.mjs project search "限流" --project my-app
node ./cli/index.mjs context save oav-handoff --file ./notes.md --project my-app --share
node ./cli/index.mjs drive detect && node ./cli/index.mjs drive push --all
```

> **平台级能力一览**：客户端零知识加密（`oav push/pull --e2ee`，AES-256-GCM + PBKDF2-SHA256）、自动版本快照与回滚（`oav history` / `oav revert`）、审计日志（`oav audit`）、细粒度 Scoped Token（`oav token create`）、移动端/IM Webhook（`POST /api/ingress/webhook` 支持 iOS 快捷指令 / Telegram / 飞书）以及 macOS 系统代理自动兼容（`scutil --proxy`）。

### 3. 接入 AI Agent（`oav mcp install` 一键配置 · 17 个 MCP 工具）

**推荐：一条命令为 Codex / Claude Code / Antigravity / Cursor 自动生成最小权限 Scoped Token 并写入本地配置**（默认仅授予 `read,write`，绝不默认写入 Master Key，写前创建 `0600` `.bak` 备份且保留原有配置与 Codex TOML 注释/`[[array]]`）：

```bash
node ./cli/index.mjs mcp install --client all --dry-run
node ./cli/index.mjs mcp install --client all        # 或 --client codex|claude|antigravity|cursor [--read-only] [--project <slug>]
node ./cli/index.mjs mcp status
node ./cli/index.mjs mcp uninstall --client cursor
```

如需手动配置 HTTP MCP 客户端（建议使用 `oav token create --name mcp --scopes read,write` 生成的 Scoped Token）：

```json
{
  "mcpServers": {
    "open-agent-vault": {
      "url": "https://open-agent-vault.<your-subdomain>.workers.dev/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_SCOPED_OAV_TOKEN>"
      }
    }
  }
}
```

<details>
<summary>查看已暴露的 17 个 MCP 工具（按 Scope 隔离：write/admin 17 · read 12 · project 2 · webhook 0）与 v5 项目目录结构</summary>

| Tool | Scope | 说明 |
| :--- | :---: | :--- |
| `vault_list_items` | `read` | 按类型或中英双语关键词检索云端 Skills / Rules / Knowledge |
| `vault_get_item` | `read` | 读取指定资产正文，支持 `view=full\|outline\|section`、`sectionId`、`maxBytes`、`expectedSha256` |
| `vault_get_outline` | `read` | **(v5)** 获取 Skill / Rule / Knowledge / Context 的 Markdown 标题大纲（省 Token 首选） |
| `vault_get_section` | `read` | **(v5)** 按 `sectionId` 与字节上限精准读取单节切片（UTF-8 安全 + CAS `409` 漂移校验） |
| `vault_put_item` | `write` | 写入或更新云端资产（智能 10 规则密钥扫描 + `targetPath` 校验） |
| `memory_save` | `write` | 保存长期记忆（支持 `projectSlug`、`status`、`supersededBy` + 强制密钥扫描） |
| `memory_search` | `read` | 中英双语检索记忆，支持状态/项目筛选并返回 96 格安全元数据（`canAuthorizeAction` 等） |
| `memory_reconcile` | `read` | **(v5)** 写前冲突调解，返回 `create_new \| update_existing \| review_conflict` 及候选对比 |
| `memory_feedback` | `write` | **(v5)** 记录召回采纳反馈（`used \| rejected \| outdated`、`verify`、`supersededBy`） |
| `task_log` | `write` | 创建或更新任务记录与复盘（强制任务 ID 校验 + 密钥扫描） |
| `task_list` | `read` | 按状态、项目或关键词查询任务列表 |
| `project_list` | `read` | 列出已归档到云盘的本地项目、文件数与元数据 |
| `project_search` | `read` / `project` | 按符号名、路径或中英双语关键词检索项目索引 |
| `project_get_file` | `read` / `project` | 直接调用并读取指定云端项目文件的完整源码（R2 缺失显式返回错误） |
| `context_save` | `write` | 保存、更新或追加通用 AI 上下文（支持 `status`、`expectedSha256` + E2EE 追加防破坏） |
| `context_list` | `read` | 按项目、状态、来源 Agent 或中英双语关键词检索 AI 上下文（含安全元数据） |
| `context_get` | `read` | 召回上下文，支持 `view=full\|outline\|section`、Markdown/JSON 与 `expectedSha256` |

```text
open-agent-vault/
├── .github/workflows/
│   ├── ci-deploy.yml                 # Node-24 CI、D1 0001..0006 校验、V5 安全门禁（280/78 KiB）+ 直调部署
│   ├── release.yml                   # Tag v*.*.* 全量门禁校验 → GitHub Release + NPM_TOKEN 自动发布
│   └── sync-upstream.yml             # 下游克隆仓库每日自动同步上游更新（actions/checkout@v6）
├── assets/
│   ├── hero.jpg                      # 顶部主视觉海报
│   ├── dashboard-showcase.jpg        # Web 控制台 + CLI 实景预览图
│   ├── architecture.jpg              # 系统架构信息图
│   └── security-performance.jpg      # 安全加固与性能 Bento 图
├── cli/
│   ├── index.mjs                     # CLI 入口、定向 fast-path push、pull 与代理兼容（零依赖）
│   ├── commands.mjs                  # 全量子命令路由（outline/section/note/feedback/hooks/rules/diff/...）
│   ├── note.mjs                      # (v5) oav outline / section / note (--stdin --reconcile) / feedback
│   ├── hooks.mjs                     # (v5) Claude / Codex / Antigravity 三端原生 Stop 钩子、零 PII 回执与 Git 钩子
│   ├── adapters.mjs                  # 0444 只读规则编译与漂移检测、双端一致 10 规则脱敏、会话捕获
│   ├── merge.mjs                     # 统一行级 Diff（oav diff）与 diff3 三方合并（oav resolve）
│   ├── upgrade.mjs                   # 固定 HTTPS 源版本检查与安全自更新（oav upgrade）
│   ├── mcp-installer.mjs             # 4 客户端（Codex/Claude/Antigravity/Cursor）一键 MCP 安装与卸载
│   ├── doctor.mjs                    # 8 项全链路健康、规则漂移与安全体检（支持 --json）
│   ├── watch.mjs                     # 定向映射、防循环自动重编译、防抖监听与 LaunchAgent 守护
│   ├── drives.mjs                    # 多网盘桥接与本地增量镜像（local / WebDAV / rclone / aliyunpan / BaiduPCS）
│   ├── telemetry.mjs                 # 隐私安全本地遥测、Opt-in 云端上报与 oav insights 报告渲染
│   └── e2ee.mjs                      # 客户端 AES-256-GCM + PBKDF2-SHA256 零知识加密模块
├── migrations/
│   ├── 0001_init.sql                 # D1 基础表结构（vault_items / memories / tasks / sync_events）
│   ├── 0002_projects.sql             # D1 项目云盘与代码索引表（projects / project_files）
│   ├── 0003_contexts.sql             # D1 通用 AI 上下文与可吊销只读分享哈希表（contexts）
│   ├── 0004_v2_platform.sql          # D1 版本快照 / 审计日志 / Scoped Token / FTS5 BM25 索引
│   ├── 0005_v3_observability.sql     # D1 遥测聚合 / MCP 小时级用量 / 边缘防爆破表
│   └── 0006_v5_memory_governance.sql # (v5) 纯增量记忆/上下文生命周期、项目隔离与采纳计数列及索引
├── src/
│   ├── index.ts                      # Hono Worker 路由总入口、Scope 守卫（含 reconcile/PATCH/feedback）
│   ├── markdown.ts                   # (v5) O(N) 围栏感知 Markdown 大纲提取与 UTF-8 安全字节切片引擎
│   ├── reconcile.ts                  # (v5) 双语写前冲突调解引擎（复用 search.ts 概念簇 + 极性线索）
│   ├── search.ts                     # 零依赖 46 组 CN↔EN 双语混合召回、CJK 二元组与 5 级重排
│   ├── redaction.ts                  # 智能 10 规则密钥扫描（UUID/哈希/占位符豁免 + 非 PEM 单行注解）
│   ├── security.ts                   # Per-Request Nonce CSP3、PATCH CORS、安全响应头与 2-Tier 防爆破
│   ├── insights.ts                   # GET /api/insights 单批聚合（含 governance 指标）、POST /api/telemetry
│   ├── db.ts & src/db/*              # 100% 导出兼容 Barrel + 模块化存储层（types / schema / items / records）
│   ├── ui.ts & src/ui/*              # 7-Tab 治理控制台（styles / markup / client）+ 零登录沙盒（demo.ts）
│   ├── platform.ts                   # 版本快照读取与回滚、Scoped Token、审计日志与 Webhook 入口
│   ├── projects.ts                   # 项目源码云盘、符号索引、双语检索与 R2 存储
│   ├── contexts.ts                   # 通用 AI 上下文治理、双语检索与可吊销只读分享（/c/:token）
│   ├── mcp.ts                        # JSON-RPC 2.0 MCP Server（17 个按 Scope 隔离的工具）
│   ├── export.ts                     # 分片导出清单与 Blobs 接口（Free Plan ≤50 子请求安全）
│   └── auth.ts                       # SHA-256 常量时间比对工具
├── test/                             # 108 项 Vitest 测试套件（13 文件：worker/platform/drives/cli-extras/v3-*/v4-*/v5-*）
├── DESIGN.md                         # Stitch 视觉与交互设计规范
└── wrangler.jsonc                    # Cloudflare Workers / D1 / R2 纯净一键部署配置（minify: true）
```

</details>

---

<a id="acknowledgments"></a>

## 致谢与灵感来源 · Acknowledgments

Open Agent Vault v5 的记忆生命周期治理（`active | pending_verification | outdated | archived` 与安全元数据）、`Outline → Section` 渐进式省 Token 检索、写前冲突调解以及多宿主原生 Stop 钩子等架构思路，深受开源项目 **[Mote (`mcncarl/Mote`, MIT License)](https://github.com/mcncarl/Mote)** 的启发，在此致以诚挚谢意。Open Agent Vault v5 基于 TypeScript / ESM、Cloudflare Workers（D1 + R2）与零外部依赖的 Node.js CLI 从零原生实现，无需任何 Python 或 ML 运行时依赖。

---

## 欢迎指正 · Feedback &amp; Contributing

这是一个持续演进的开源个人基础设施项目，起因是被多设备、多 AI 工具的本地配置同步与记忆沉淀折腾得受不了，干脆在 Cloudflare 免费额度上打磨了一套够快、够安全、零外部 SaaS 依赖的私有底座。

如果你也在用多台设备和多个 AI Coding Agent，欢迎先点开 [**Try Live Demo**](https://open-agent-vault.ingkeceo.workers.dev/?demo=1) 体验，也**非常欢迎提 Issue 拍砖、指出安全或设计上的盲区，或者直接发 PR 一起完善**。

- **Build-in-Public Updates（构建与踩坑日志）**：在 X (Twitter) 关注 [**`@blockchain_shi`**](https://x.com/blockchain_shi) 获取架构拆解、性能实测与版本更新动态。

---

## License

[MIT](./LICENSE)
