<p align="center">
  <img src="https://cdn.jsdelivr.net/gh/seanshigit/open-agent-vault@b69bd7f/assets/hero.jpg" alt="Open Agent Vault — 把散落本地的 AI 资产，统一收进私有云" width="100%" />
</p>

<h1 align="center">Open Agent Vault (<code>oav</code>)</h1>

<p align="center">
  <strong>把散落在本机各处的 AI Agent Skills、规则、习惯记忆与任务记录，放进你自己的 Cloudflare 私有云底座。</strong><br />
  <em>A self-hosted personal AI asset vault on Cloudflare Workers (D1 + R2) — unified via REST, MCP, 7-Tab Web Console &amp; Zero-Dep CLI.</em>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-3B82F6?style=for-the-badge" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Cloudflare-Workers-F38020?style=for-the-badge&logo=cloudflareworkers&logoColor=white" alt="Cloudflare Workers" />
  <img src="https://img.shields.io/badge/Storage-D1%20%2B%20R2-2563EB?style=for-the-badge" alt="D1 + R2" />
  <img src="https://img.shields.io/badge/Protocol-MCP%20JSON--RPC-10B981?style=for-the-badge" alt="MCP" />
  <img src="https://img.shields.io/badge/CLI-Zero--Dep%20Node%2020%2B-1E293B?style=for-the-badge&logo=node.js&logoColor=white" alt="Zero-Dep CLI" />
</p>

<p align="center">
  <a href="https://deploy.workers.cloudflare.com/?url=https://github.com/seanshigit/open-agent-vault">
    <img src="https://deploy.workers.cloudflare.com/button" alt="Deploy to Cloudflare" />
  </a>
</p>

<p align="center">
  <a href="#preview">产品预览</a> &nbsp;·&nbsp;
  <a href="#why">解决的痛点</a> &nbsp;·&nbsp;
  <a href="#architecture">系统架构</a> &nbsp;·&nbsp;
  <a href="#security-performance">安全与实测性能</a> &nbsp;·&nbsp;
  <a href="#deploy">一键部署</a> &nbsp;·&nbsp;
  <a href="#cli">CLI &amp; MCP</a>
</p>

---

<a id="preview"></a>

## 产品预览 · 7-Tab Web 控制台 &amp; 零依赖 CLI

无需单独构建前端，部署 Worker 即自带基于 [`DESIGN.md`](./DESIGN.md) 打造的 **7 标签页零外链控制台**（Assets · Projects · Contexts · Memories · Tasks · Insights · MCP &amp; Access），内置**可视化版本行级 Diff 与一键回滚**、**带行号高亮的项目代码阅读器**、**上下文在线编辑与安全 Markdown 预览**、**云端使用洞察与转化漏斗**、**4 客户端 MCP 一键接入与 Scoped Token 管理**及快捷键（`/`、`Cmd/Ctrl+K`、`1`–`7`、`Esc`）；本地零依赖 Node 20+ CLI 一条命令完成跨机增量同步与全链路体检。

<p align="center">
  <img src="https://cdn.jsdelivr.net/gh/seanshigit/open-agent-vault@b69bd7f/assets/dashboard-showcase.jpg" alt="Open Agent Vault Web Dashboard and CLI Preview" width="100%" />
</p>

---

<a id="why"></a>

## 为什么做这个项目？（解决的痛点）

如果你每天同时开着 **Antigravity、Codex、Claude Code、Cursor**，还在公司与家里的电脑之间来回切换，这些痛点一定很熟悉：

- **多 Agent 配置割裂**：Skills 在 `~/.agents/skills`，规则散落在 `~/.codex/AGENTS.md`、`~/.gemini/config/AGENTS.md`、`~/.claude/CLAUDE.md`，各管各的。
- **换台电脑 AI 就“失忆”**：在 A 电脑上沉淀好的工作流、编码习惯（Memories）、踩坑知识库和任务复盘（Tasks），切到 B 电脑全得重新交代。
- **土办法各有硬伤**：纯 Git 没有原生 MCP 接口，Agent 对话中读不到习惯和任务；iCloud / 网盘同步容易静默覆盖、损毁 SQLite，还怕误传本地密钥；第三方 SaaS 又存在隐私与厂商锁定焦虑。

> **Open Agent Vault** 让你用自己的 Cloudflare 账号，**1 分钟一键部署**一套私有 AI 资产库（个人使用完全在免费额度内），同时打通本地 CLI、云端 MCP Server、多网盘增量镜像与 Web 控制台。

| 维度 | Open Agent Vault (`oav`) | Private Git Repo | iCloud / 网盘同步 | 第三方 SaaS Memory |
| :--- | :--- | :--- | :--- | :--- |
| **原生 MCP 读写（记忆/任务/Skills/项目/上下文）** | ✅ 内置 `POST /mcp`（13 个工具 + `oav mcp install` 一键写入 4 客户端） | ❌ 无 | ❌ 无 | ⚠️ 部分支持 |
| **多设备冲突保护** | ✅ SHA-256 乐观锁（`409` + 本地基线 + 可视化 Diff/回滚） | ✅ 手动 merge | ❌ 易静默覆盖 / 损库 | ✅ 云端托管 |
| **防密钥误传拦截** | ✅ 服务端全量扫描拦截（`422`，含自身 `oav_*` Token） | ⚠️ 需自配 pre-commit | ❌ 无 | ❌ 依赖平台 |
| **拉取路径安全（防 Prompt Injection 越权写盘）** | ✅ 路径校验 + 白名单 + 软链逃逸防护 | ✅ 仅限仓库目录 | ❌ 整目录同步 | N/A |
| **数据主权 &amp; 成本** | ✅ 100% 私有部署，CF 免费额度够用 | ✅ 免费 | ⚠️ 受限平台 | ❌ 数据在第三方 |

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
    CLI["Zero-Dep CLI (oav)<br/>watch Fast-Path · --auto-mirror · oav doctor<br/>oav mcp install (Codex/Claude/Antigravity/Cursor)"]
    MCP["AI Coding Agents<br/>Antigravity · Codex · Claude Code · Cursor"]
  end

  subgraph Edge["Cloudflare Worker (Hono · src/index.ts)"]
    SEC["src/security.ts<br/>2-Tier Edge Brute-Force Guard · Strict Nonce CSP3<br/>Default-Deny Timing-Safe &amp; Scoped Auth"]
    CORE["Modular Engines<br/>src/db/* · projects · contexts · platform · mcp<br/>src/insights.ts (/api/insights &amp; /api/telemetry)"]
    UI["7-Tab Stitch Web Console (src/ui/*)<br/>Diff/Revert · Code Reader · Insights · MCP Center"]
  end

  subgraph Storage["Cloudflare Free-Tier Storage"]
    D1[("D1 (VAULT_DB · 0001..0005)<br/>vault_items · versions · projects · contexts<br/>telemetry_events · mcp_usage_hourly · auth_rate_limits")]
    R2[("R2 (VAULT_BUCKET)<br/>Full Asset, Project &amp; Version Blobs")]
  end

  CLI -- "REST /api/* (1-RTT Targeted Sync &amp; Insights)" --> SEC
  MCP -- "JSON-RPC 2.0 POST /mcp (13 Scoped Tools)" --> SEC
  SEC --> CORE
  CORE --> D1
  CORE --> R2
  UI -. "Browser + Nonce CSP3 + Bearer" .-> SEC
```

</details>

---

<a id="security-performance"></a>

## 安全加固与实测性能 · v3 Hardened &amp; Benchmarked

把个人开发配置放上云端，最不能妥协的是**安全底线**、**不丢数据**和**够快够省**。v3 将后端存储层与前端控制台彻底模块化，配合全套 Vitest 单元/安全/UI 自动化测试与 CI 硬门禁，将安全与性能红线直接落到代码层：

<p align="center">
  <img src="https://cdn.jsdelivr.net/gh/seanshigit/open-agent-vault@b69bd7f/assets/security-performance.jpg" alt="Open Agent Vault v3 Security Guarantees and Benchmarked Performance" width="100%" />
</p>

### 核心安全底线（v3 纵深加固）
- **默认拒绝鉴权 + 边缘防暴力破解（`src/security.ts`）**：除 `GET /`、`GET /api/health` 与公开只读 `/c/:token` 外，全部 `/api/*` 与 `/mcp` 统一经过 `requireAuth`（SHA-256 常量时间比对 + Scoped Token 哈希校验）；2-Tier 边缘限流器（内存隔离缓存 + D1 `auth_rate_limits`）对 5 分钟内 10 次 `401` 鉴权失败或 20 次无效 `/c/:token` 枚举自动触发 `429` + `Retry-After`，锁定后**零 D1 查询直接拦截**，且正常合法请求**零额外 D1 往返**。
- **严格每请求 Nonce CSP3 与全响应安全头**：每次 `GET /` 现生成 128-bit 随机 Nonce 注入 `<style>` / `<script>` 与 `Content-Security-Policy`（零内联 `onclick=`、零内联 `style="..."`、零外部 CDN 脚本/字体），全路由统一返回 `X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`Strict-Transport-Security`、`Permissions-Policy`、`Cache-Control: no-store`，并默认移除通配 `Access-Control-Allow-Origin: *`（支持通过 `CORS_ALLOWED_ORIGINS` 显式白名单开启）。
- **全链路防密钥泄露拦截（含 `oav_*` 自保护）**：所有资产、记忆、任务、上下文、Webhook 与 MCP 写入默认扫描 Private Key、OpenAI/Stripe、Anthropic、GitHub、AWS、Google、Slack 及 Vault 自身的 `oav_*` Scoped Token，命中直接阻断（`422` / MCP `isError` / `blocked[]`）。
- **防越权写盘、防 TOML 注入与安全 E2EE**：`oav pull` / `project pull` / `--auto-mirror` 严格通过 `lstatSync` + `realpathSync` 拦截路径穿越与软链逃逸；`oav mcp install` 采用 `JSON.stringify` 防 TOML 注入、拒绝软链目标、原子写入并强制 `0600` `.bak` 备份；浏览器 E2EE 强制校验 PBKDF2 迭代上限（`10k–1M`）与防静默明文降级；CLI 全仓零 `execSync` / `shell: true`。
- **多设备并发冲突保护**：CLI 在 `~/.open-agent-vault-state.json` 记录基线与远端 SHA-256；推送携带 `expectedSha256`，远端已变即拒写（`409` / `conflicts[]`）；R2 对象缺失显式报 `502`，绝不拿预览截断充数。

### 实测同步性能（Cloudflare Free Plan ≤ 50 子请求 / 请求）

| 同步与观测场景 | 优化前基线 | 当前 v3 实现 | 实测提升 |
| :--- | :--- | :--- | :--- |
| **`oav watch` 单文件热路径同步** | `3,827ms`（全盘 61 文件扫描 + `GET /api/items` + `POST`） | **定向单 RTT 直推（`< 1s`）/ 无变更 `< 50ms` 零网络短路** | **延迟大幅削减 ≥ 75% · 增量本地 `--auto-mirror` `< 100ms`** |
| **`oav pull`（30 × 2 KB 资产）** | `1551.3ms` · 31 HTTP / 31 D1 | **`374.4ms`** · 3 HTTP / 3 D1 | **提速 4.1×（-75.9%）· 请求数 -90.3%** |
| **`oav push`（30 × 2 KB 资产）** | `1221.2ms` · 62 D1（触碰 50 上限） | **`380.4ms`** · 5 D1（单批 ≤22 子请求） | **提速 3.2×（-68.8%）· D1 往返 -91.9%** |
| **`GET /api/insights` 云端聚合** | 客户端多次串联拉取 | **单次 D1 Batch（≤ 10 条 SQL · 1 子请求 · 0 R2）** | **一次返回库存 / WoW 趋势 / 5 阶段漏斗 / p95 延迟 / 摩擦告警** |

---

<a id="deploy"></a>

## 部署方式 · Deploy to Cloudflare

### 方式 A（推荐）：一键部署 + 随仓库自动更新

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/seanshigit/open-agent-vault)

1. **点击一键部署**：登录 Cloudflare 并授权 GitHub，平台会自动在你的账号下**克隆仓库、创建 D1 数据库 (`open-agent-vault-db`) 与 R2 存储桶 (`open-agent-vault-files`)** 并部署上线（仓库内 `wrangler.jsonc` 保持纯净不含个人 `database_id`，且开启 `"minify": true` 将产物压缩至 `< 175 KiB` raw / `< 60 KiB` gzip）。
2. **设置访问密钥**：在 Cloudflare Worker 设置中添加 Secret：`VAULT_API_KEY`（自定义强随机字符串）。
3. **零配置自动建表**：首次通过鉴权的 API / MCP 请求会自动幂等初始化全部 v1–v3 D1 表结构（`ensureSchema` 与 `migrations/0001..0005` 严格对齐），无需手动执行 SQL 迁移。
4. **开启随上游自动更新**：在克隆出的仓库打开 **Actions → 启用 `Sync Upstream` 工作流**。之后每天（也可随时手动 Run workflow）自动同步本仓库最新代码并**保留你的 `wrangler.jsonc`**，推送到你的 `main` 分支后自动触发 Cloudflare Workers Builds 重新部署。

<details>
<summary>方式 B：GitHub Actions CI 安全门禁 &amp; 可选自动部署</summary>

`.github/workflows/ci-deploy.yml` 在每次 Push / PR 自动执行完整门禁：`npm ci` → `typecheck` → `test` → 本地 D1 迁移验证（`wrangler d1 migrations apply VAULT_DB --local -y`）→ 零新增生产依赖检查（仅 `hono`）→ `wrangler.jsonc` 纯净检查 → 静态安全扫描（零 `execSync`、零内联 `onclick=` 与 `style="..."`）→ README 固定配图校验 → `wrangler deploy --dry-run` 体积上限校验（`< 260 KiB` raw / `< 60 KiB` gzip）。

如需开启 `main` 分支推送自动部署，在仓库 **Settings → Secrets and variables → Actions** 同时添加：
- `CLOUDFLARE_API_TOKEN`（Workers + D1 + R2 部署权限）
- `CLOUDFLARE_ACCOUNT_ID`

未配置这两个密钥的 Fork 会优雅跳过部署步骤，CI 保持绿色。

</details>

<details>
<summary>方式 C：本地 CLI 手动部署（<code>wrangler.local.jsonc</code>）&amp; 本地开发测试</summary>

```bash
npm install
npx wrangler login

# 1. 创建 D1 与 R2，并将个人 database_id 写入 gitignored 的 wrangler.local.jsonc
npx wrangler d1 create open-agent-vault-db
npx wrangler r2 bucket create open-agent-vault-files

# 2. 设置密钥、执行迁移并部署
npx wrangler secret put VAULT_API_KEY -c wrangler.local.jsonc
npx wrangler d1 migrations apply VAULT_DB --remote -c wrangler.local.jsonc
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

## CLI 快速上手 &amp; MCP 接入

### 1. 本地同步 CLI（零依赖 · Node.js 20+）

配置文件保存在 `~/.open-agent-vault.json`（权限 `0600`），默认自动发现 `~/.agents/skills` 与 `AGENTS.md` / `CLAUDE.md`：

```bash
# 初始化连接 & 7 项全链路一键体检
node ./cli/index.mjs init \
  --url https://open-agent-vault.<your-subdomain>.workers.dev \
  --token <YOUR_VAULT_API_KEY>
node ./cli/index.mjs doctor [--json]

# 查看本机与云端差异 / 分片并发推送 / 安全批量拉取
node ./cli/index.mjs status
node ./cli/index.mjs push
node ./cli/index.mjs pull

# 终端随手记录习惯记忆与任务复盘
node ./cli/index.mjs memory add "Prefer minimal surgical diffs" --category habit
node ./cli/index.mjs task add "Deploy Open Agent Vault" --status done --project oav

# 本地项目上云、建索引与直接调用（默认忽略 .git / node_modules / .env / 二进制 / >256KB）
node ./cli/index.mjs project push . --slug my-app
node ./cli/index.mjs project list
node ./cli/index.mjs project search "calculateQuantumSettlement" --project my-app
node ./cli/index.mjs project get my-app src/billing.ts
node ./cli/index.mjs project pull my-app ./restored-app [--force]

# 通用 AI 上下文存储与跨 AI 共享（支持 MCP、只读分享链接 /c/:token、以及 iCloud/Google Drive/Obsidian 导出）
node ./cli/index.mjs context save oav-handoff --file ./notes.md --title "Architecture Handoff" --project oav --share
node ./cli/index.mjs context list
node ./cli/index.mjs context get oav-handoff --raw | pbcopy
node ./cli/index.mjs context share oav-handoff [--revoke]
node ./cli/index.mjs context export ~/Library/Mobile\ Documents/com~apple~CloudDocs/AI-Contexts
```

> **通用 AI 上下文（Universal AI Contexts）**：把任意对话背景、架构决策或工作进度存入 Cloudflare（D1 + R2），既可以让支持 MCP 的 Agent 直接通过 `context_save` / `context_list` / `context_get` 读写，也可以生成**可随时吊销的只读 Markdown 链接**（`GET /c/<token>`，自带 `no-store` + `noindex`，默认私有）直接丢给 ChatGPT / Gemini / Perplexity / Claude 网页版读取，还可以通过 `oav context export <dir>` 或网盘镜像导出为标准 `.md` + `_INDEX.md` 到 iCloud / Google Drive / Dropbox / Obsidian。

### 1.5 多网盘无缝集成（Cloud Drive Bridges · 零依赖）

一键将整个 Vault（`_INDEX.md`、`skills/`、`rules/`、`knowledge/`、`contexts/*.md`、`memories.md`、`tasks.md` 及可选 `projects/`）同步到 **100+ 网盘与开源工具**，也支持从网盘双向拉回 `contexts/*.md`：

| Driver | 覆盖网盘 / 开源工具 | 协议 / 实现 |
| :--- | :--- | :--- |
| `local` | iCloud Drive · Google Drive · OneDrive · Dropbox · 坚果云 · Obsidian | 本地挂载目录直写（含规范路径、软链逃逸防护与 `<100ms` 增量镜像） |
| `webdav` | **Alist / OpenList**（阿里云盘·夸克·百度·115·天翼）· 坚果云 · Nextcloud | 原生 Node 20 `fetch` WebDAV（`MKCOL`/`PUT`/`PROPFIND`/`GET`） |
| `rclone` | **rclone**（70+ 云端存储：GDrive / OneDrive / S3 / OSS / COS / SFTP） | 自动发现 `rclone listremotes`，严格 `execFileSync` 数组调用 |
| `aliyunpan` / `baidupcs` | `tickstep/aliyunpan`（阿里云盘）· `BaiduPCS-Go`（百度网盘） | 开箱即用预设，支持 `--bin` 自定义路径 |

```bash
# 自动扫描本机已挂载网盘与已安装的 rclone / aliyunpan / BaiduPCS-Go
node ./cli/index.mjs drive detect

# 注册网盘桥接（示例：iCloud / Alist WebDAV / rclone）
node ./cli/index.mjs drive add icloud --driver local --path "~/Library/Mobile Documents/com~apple~CloudDocs/OpenAgentVault"
node ./cli/index.mjs drive add alist  --driver webdav --url "https://alist.example.com/dav/OpenAgentVault" --user admin --pass "<token>"
node ./cli/index.mjs drive add gdrive --driver rclone --remote "gdrive:OpenAgentVault"

# 一键推送便携 AI 目录树到指定网盘或全部网盘（可选 --include-projects）
node ./cli/index.mjs drive push --all
# 从网盘反向拉回编辑后的 contexts/*.md 到 Cloudflare Vault
node ./cli/index.mjs drive pull icloud
```

### 1.6 v3 全栈与平台级能力（极速热路径 · 一键体检 · 云端洞察 · 7-Tab 控制台 · E2EE · 细粒度 Token）

- **`oav watch` 定向极速同步 & 增量 `--auto-mirror`**：`oav watch [--debounce 3000] [--auto-mirror icloud|all]` 与 `oav daemon install [--auto-mirror icloud]` 直接将变更文件映射到 `kind:slug`，无内容变化 `<50ms` 零网络短路，有变更跳过全盘扫描与 `GET /api/items` 单 RTT 直推，并在推送成功后 `<100ms` 本地增量写入目标网盘目录（零 R2 回拉、严格路径 Containment 校验）。
- **7 项全链路体检（`oav doctor [--json]`）**：3 秒内一键核验本地配置与 `0600` 权限、系统代理与 `/api/health` 连通延迟、鉴权主体与 Scopes、本地/云端漂移、macOS LaunchAgent 守护状态、已配网盘挂载/CLI、以及 4 大 MCP 客户端配置一致性，全程零密钥输出。
- **7 标签页 Stitch Web 控制台（`DESIGN.md`）**：服务端内置零外链深色控制台，提供**版本历史抽屉 + 客户端行级 Diff + 一键回滚**（基于 `GET /api/versions/:kind/:slug/:version` 与 `POST .../revert`）、**带行号高亮与文件内搜索的项目代码阅读器**、**上下文在线编辑与 XSS 安全 Markdown 预览**、**Insights &amp; Health 周同比看板**、**MCP 4 客户端配置与 Scoped Token 中心**以及按 `principal.scopes` 自动显隐的 RBAC 交互控制。
- **云端聚合洞察 & 隐私安全遥测（`GET /api/insights` · `POST /api/telemetry`）**：单次 D1 Batch（≤ 10 条 SQL）汇总库存、周同比趋势（`syncEvents` / `itemWrites` / `mcpCalls`）、5 阶段能力采用漏斗（`items → projects → contexts → mcp → webhooks`）、`mcp_usage_hourly` 读写统计、最近秩 p50/p95 命令耗时与 10 类确定性摩擦信号；本地 JSONL 遥测可通过 `OAV_TELEMETRY=0` 随时关闭，云端上传严格采用显式 Opt-in（`oav insights --upload-telemetry`，需 `write` 权限、≤ 16 KiB、闭合字段白名单、90 天 / 10,000 行自动裁剪）。
- **多工具规则编译 · 会话捕获 · E2EE · 审计与 Webhook**：支持 `oav rules compile|sync`（含 Cursor `.mdc`）、`oav capture` 自动脱敏捕获会话、`oav push/pull --e2ee`（AES-256-GCM + PBKDF2-SHA256，与 Web 端 Web Crypto 互通）、`oav history/revert/audit/token`、`POST /api/ingress/webhook`（iOS 快捷指令 / Telegram / 飞书）、D1 FTS5 BM25 全文检索以及 macOS 系统代理自动兼容。

> **项目云盘与直接调用说明**：`oav project push` 会自动过滤 `.git`、`node_modules`、`dist`、`build`、`.wrangler`、`.env*`、lockfile、二进制文件（含空字节）与超过 256 KB 的大文件，并对剩余源码执行 `scanForSecrets()` 密钥拦截；服务端将正文存入 R2（`projects/<slug>/<relPath>`），同时在 D1 建立函数/类/标题符号索引，可通过 CLI、Web **Projects** 代码阅读器或 MCP 工具直接检索与读取完整源码。

### 2. 接入 AI Agent（`oav mcp install` 一键配置 · MCP Server）

**推荐：一条命令为 Codex / Claude Code / Antigravity / Cursor 自动生成最小权限 Scoped Token 并写入本地配置**（默认仅授予 `read,write`，永不默认写入 Master Key，写前自动创建 `0600` `.bak` 备份且保留原有配置与 TOML 注释）：

```bash
# 预览将要写入的配置（零 API 调用、零文件修改）
node ./cli/index.mjs mcp install --client all --dry-run

# 一键配置单个或全部客户端（可选 --read-only 或 --project <slug>）
node ./cli/index.mjs mcp install --client codex
node ./cli/index.mjs mcp install --client claude --read-only
node ./cli/index.mjs mcp install --client all

# 检查 4 大客户端配置状态 / 安全卸载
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
<summary>查看已暴露的 13 个 MCP 工具与 v3 项目目录结构</summary>

| Tool | 说明 |
| :--- | :--- |
| `vault_list_items` | 按类型（`skill` / `rule` / `knowledge`）或关键词检索云端资产 |
| `vault_get_item` | 读取指定 Skill / Rule / Knowledge 文档完整正文 |
| `vault_put_item` | 写入或更新云端资产（强制密钥扫描 + `targetPath` 校验） |
| `memory_save` | 保存长期习惯、编码偏好或架构决策（强制密钥扫描） |
| `memory_search` | 按分类或关键词检索长期记忆 |
| `task_log` | 创建或更新任务记录与复盘（强制任务 ID 校验 + 密钥扫描） |
| `task_list` | 按状态、项目或关键词查询任务列表 |
| `project_list` | 列出已归档到云盘的本地项目、文件数与元数据 |
| `project_search` | 按符号名（函数/类/标题）、路径或代码关键词检索项目索引 |
| `project_get_file` | 直接调用并读取指定云端项目文件的完整源码（R2 缺失显式返回错误） |
| `context_save` | 保存、更新或追加通用 AI 工作上下文（强制密钥扫描） |
| `context_list` | 按项目、来源 Agent 或关键词检索已保存的 AI 上下文 |
| `context_get` | 直接召回完整上下文（默认返回带 YAML frontmatter 的 Markdown，也支持 JSON） |

```text
open-agent-vault/
├── .github/workflows/
│   ├── ci-deploy.yml              # CI 测试、本地 D1 迁移、安全/配图/体积门禁 + 可选主干部署
│   └── sync-upstream.yml          # 下游克隆仓库每日自动同步上游更新
├── assets/
│   ├── hero.jpg                   # 顶部主视觉海报
│   ├── dashboard-showcase.jpg     # Web 控制台 + CLI 实景预览图
│   ├── architecture.jpg           # 系统架构信息图
│   └── security-performance.jpg   # 安全加固与性能 Bento 图
├── cli/
│   ├── index.mjs                  # CLI 入口、定向 fast-path push、pull 与代理兼容（零依赖）
│   ├── commands.mjs               # 全量子命令路由（watch / daemon / mcp / doctor / insights / ...）
│   ├── mcp-installer.mjs          # 4 客户端（Codex/Claude/Antigravity/Cursor）一键 MCP 安装与卸载
│   ├── doctor.mjs                 # 7 项全链路健康与安全体检（支持 --json）
│   ├── watch.mjs                  # 定向文件映射、防抖监听与 macOS LaunchAgent（含 --auto-mirror）
│   ├── drives.mjs                 # 多网盘桥接与本地增量镜像（local / WebDAV / rclone / aliyunpan / BaiduPCS）
│   ├── telemetry.mjs              # 隐私安全本地遥测、Opt-in 云端上报与 oav insights 报告渲染
│   ├── e2ee.mjs                   # 客户端 AES-256-GCM + PBKDF2-SHA256 零知识加密模块
│   └── adapters.mjs               # 多 Agent 规则编译器（含 Cursor .mdc）与会话捕获脱敏器
├── migrations/
│   ├── 0001_init.sql              # D1 基础表结构（vault_items / memories / tasks / sync_events）
│   ├── 0002_projects.sql          # D1 项目云盘与代码索引表（projects / project_files）
│   ├── 0003_contexts.sql          # D1 通用 AI 上下文与可吊销只读分享哈希表（contexts）
│   ├── 0004_v2_platform.sql       # D1 版本快照 / 审计日志 / Scoped Token / FTS5 BM25 索引
│   └── 0005_v3_observability.sql  # D1 遥测聚合 / MCP 小时级用量 / 边缘防爆破表（纯增量迁移）
├── src/
│   ├── index.ts                   # Hono Worker 路由总入口、鉴权与 Scope 守卫
│   ├── security.ts                # Per-Request Nonce CSP3、安全响应头矩阵、2-Tier 边缘防爆破与 CORS
│   ├── insights.ts                # GET /api/insights 单批聚合、POST /api/telemetry 上报与 MCP 用量统计
│   ├── db.ts                      # 100% 导出兼容 Barrel（聚合 src/db/*）
│   ├── db/                        # 模块化存储层（types.ts / schema.ts / items.ts / records.ts）
│   ├── ui.ts                      # Web 控制台渲染 Barrel（注入 Nonce 组装 src/ui/*）
│   ├── ui/                        # 7-Tab 零外链控制台（styles.ts / markup.ts / client.ts）
│   ├── platform.ts                # 版本快照读取与回滚、Scoped Token、审计日志与 Webhook 入口
│   ├── projects.ts                # 项目源码云盘、符号索引与 R2 存储
│   ├── contexts.ts                # 通用 AI 上下文与可吊销只读分享（/c/:token）
│   ├── mcp.ts                     # JSON-RPC 2.0 MCP Server（13 个工具 + 异步用量统计）
│   ├── export.ts                  # 分片导出清单与 Blobs 接口（Free Plan ≤50 子请求安全）
│   ├── redaction.ts               # 全链路密钥扫描拦截器（含 oav_* 自保护）
│   └── auth.ts                    # SHA-256 常量时间比对工具
├── test/                          # Vitest 测试套件（worker / platform / drives / cli-extras / v3-*）
├── DESIGN.md                      # Stitch 视觉与交互设计规范
└── wrangler.jsonc                 # Cloudflare Workers / D1 / R2 纯净一键部署配置（minify: true）
```

</details>

---

## 欢迎指正 · Feedback &amp; Contributing

这是一个持续演进的开源个人基础设施项目，起因是被多设备、多 AI 工具的本地配置同步折腾得受不了，干脆在 Cloudflare 免费额度上打磨了一套够快、够安全、零外部 SaaS 依赖的私有底座。

如果你也在用多台设备和多个 AI Coding Agent，**非常欢迎提 Issue 拍砖、指出安全或设计上的盲区，或者直接发 PR 一起完善**。

---

## License

[MIT](./LICENSE)
