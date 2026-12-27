<p align="center">
  <img src="https://cdn.jsdelivr.net/gh/seanshigit/open-agent-vault@b69bd7f/assets/hero.jpg" alt="Open Agent Vault — 把散落本地的 AI 资产，统一收进私有云" width="100%" />
</p>

<h1 align="center">Open Agent Vault (<code>oav</code>)</h1>

<p align="center">
  <strong>把散落在本机各处的 AI Agent Skills、规则、项目代码、会话上下文与习惯记忆，收进你自己的 Cloudflare 私有云底座。</strong><br />
  <em>A self-hosted personal AI asset vault on Cloudflare Workers (D1 + R2) — unified via REST, MCP, 7-Tab Web Console, Bilingual Hybrid Recall &amp; Zero-Dep CLI.</em>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-3B82F6?style=for-the-badge" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Cloudflare-Workers-F38020?style=for-the-badge&logo=cloudflareworkers&logoColor=white" alt="Cloudflare Workers" />
  <img src="https://img.shields.io/badge/Storage-D1%20%2B%20R2-2563EB?style=for-the-badge" alt="D1 + R2" />
  <img src="https://img.shields.io/badge/Protocol-MCP%20JSON--RPC-10B981?style=for-the-badge" alt="MCP" />
  <img src="https://img.shields.io/badge/CLI-Zero--Dep%20Node%2020%2B-1E293B?style=for-the-badge&logo=node.js&logoColor=white" alt="Zero-Dep CLI" />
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
  <sub>✨ <a href="https://open-agent-vault.ingkeceo.workers.dev/?demo=1"><strong>在线免登录交互体验（Try Live Demo）</strong></a>：100% 纯前端沙盒、0 后端请求、0 凭据写入，5 秒体验全部 7 标签页（Unified/Side-by-Side Diff · 代码阅读器 · Markdown 预览 · Insights · 中英双语检索）。</sub>
</p>

<p align="center">
  <a href="#preview">在线 Demo 与预览</a> &nbsp;·&nbsp;
  <a href="#why">解决的痛点</a> &nbsp;·&nbsp;
  <a href="#architecture">系统架构</a> &nbsp;·&nbsp;
  <a href="#security-performance">安全与实测性能</a> &nbsp;·&nbsp;
  <a href="#deploy">一键部署</a> &nbsp;·&nbsp;
  <a href="#cli">v4 CLI &amp; MCP</a>
</p>

---

<a id="preview"></a>

## 产品预览 · 免登录 Live Demo &amp; 7-Tab Web 控制台

无需单独构建前端，部署 Worker 即自带基于 [`DESIGN.md`](./DESIGN.md) 打造的 **7 标签页零外链控制台**（Assets · Projects · Contexts · Memories · Tasks · Insights · MCP &amp; Access）。打开登录页点击 **Try Live Demo** 或直达 [**`/?demo=1`**](https://open-agent-vault.ingkeceo.workers.dev/?demo=1)，即可在 100% 纯浏览器沙盒中零登录体验：

- **可视化版本行级 Diff（Unified / Side-by-Side）与一键回滚**
- **带行号高亮与文件内搜索的项目代码阅读器**
- **上下文在线编辑（Write / Preview / Split 安全 Markdown 预览）与只读分享**
- **云端 Insights &amp; 5 阶段采用漏斗（`7d`/`30d` 周同比）与中英双语检索（`EN ↔ 中文`）**
- **4 客户端 MCP 一键配置中心、Scoped Token 管理与快捷键（`/`、`Cmd/Ctrl+K`、`1`–`7`、`Esc`）**

<p align="center">
  <img src="https://cdn.jsdelivr.net/gh/seanshigit/open-agent-vault@b69bd7f/assets/dashboard-showcase.jpg" alt="Open Agent Vault Web Dashboard and CLI Preview" width="100%" />
</p>

---

<a id="why"></a>

## 为什么做这个项目？（解决的痛点）

如果你每天同时开着 **Antigravity、Codex、Claude Code、Cursor**，还在公司与家里的电脑之间来回切换，这些痛点一定很熟悉：

- **多 Agent 配置割裂 &amp; 误改编译产物**：Skills 在 `~/.agents/skills`，规则散落在 `~/.codex/AGENTS.md`、`~/.gemini/config/AGENTS.md`、`~/.claude/CLAUDE.md` 与 Cursor `.mdc`，一不小心就手改了派生文件。
- **换台电脑 AI 就“失忆”，手动同步难坚持**：习惯记忆（Memories）、项目源码索引和会话上下文需要靠人手工录入，忙起来就断档。
- **土办法各有硬伤**：纯 Git 没有原生 MCP 接口，也不懂中英跨语言语义召回；iCloud / 网盘同步容易静默覆盖、损毁 SQLite，还怕误传本地密钥；第三方 SaaS 又有隐私与厂商锁定焦虑。

> **Open Agent Vault** 让你用自己的 Cloudflare 账号，**1 分钟一键部署**一套私有 AI 资产库（完全在 Cloudflare Free 免费额度内），打通**无感自动捕获钩子**、**只读规则编译与漂移巡检**、**中英双语混合召回**、**跨设备三方合并**、**MCP Server** 与 **7-Tab Web 控制台**。

| 维度 | Open Agent Vault (`oav`) | Private Git Repo | iCloud / 网盘同步 | 第三方 SaaS Memory |
| :--- | :--- | :--- | :--- | :--- |
| **原生 MCP + 无感自动捕获** | ✅ `POST /mcp`（13 工具 + `oav mcp install`）+ Git/Claude 自动钩子 | ❌ 无 | ❌ 无 | ⚠️ 部分支持 |
| **中英双语混合召回（`EN ↔ 中文`）** | ✅ 内置 46 组概念簇 + CJK 二元组重排（0 额外 D1 往返） | ❌ 仅字面 `grep` | ❌ 无 | ⚠️ 需付费向量库 |
| **多设备冲突保护与三方合并** | ✅ SHA-256 乐观锁（`409`）+ `oav diff` + `oav resolve --keep merge` | ✅ 手动 merge | ❌ 易静默覆盖 / 损库 | ✅ 云端托管 |
| **智能密钥拦截（零误报）** | ✅ 10 规则双端一致 + UUID/哈希/占位符自动豁免 + 单行 `oav:allow-secret` | ⚠️ 需自配 pre-commit | ❌ 无 | ❌ 依赖平台 |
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
    CLI["Zero-Dep CLI (oav)<br/>watch Fast-Path &amp; Auto-Recompile · --auto-mirror<br/>oav hooks (Git/Claude) · oav diff/resolve · oav doctor (8)"]
    MCP["AI Coding Agents<br/>Antigravity · Codex · Claude Code · Cursor"]
  end

  subgraph Edge["Cloudflare Worker (Hono · src/index.ts · <= 72 KiB gz)"]
    SEC["src/security.ts &amp; src/redaction.ts<br/>2-Tier Brute-Force Guard · Strict Nonce CSP3<br/>10-Rule Smart Secret Scanner (UUID/Hash Exempt)"]
    CORE["Modular Engines<br/>src/db/* · src/search.ts (46 CN<->EN Clusters)<br/>projects · contexts · platform · mcp · src/insights.ts"]
    UI["7-Tab Web Console (src/ui/* + demo.ts)<br/>Zero-Login /?demo=1 · Diff/Revert · Code Reader · Insights"]
  end

  subgraph Storage["Cloudflare Free-Tier Storage"]
    D1[("D1 (VAULT_DB · 0001..0005)<br/>vault_items · versions · projects · contexts<br/>telemetry_events · mcp_usage_hourly · auth_rate_limits")]
    R2[("R2 (VAULT_BUCKET)<br/>Full Asset, Project &amp; Version Blobs")]
  end

  CLI -- "REST /api/* (1-RTT Targeted Sync &amp; 3-Way Ancestor)" --> SEC
  MCP -- "JSON-RPC 2.0 POST /mcp (13 Scoped Tools)" --> SEC
  SEC --> CORE
  CORE --> D1
  CORE --> R2
  UI -. "Browser + Nonce CSP3 + Bearer (or 0-Net /?demo=1)" .-> SEC
```

</details>

---

<a id="security-performance"></a>

## 安全加固与实测性能 · v4 Hardened &amp; Benchmarked

把个人开发配置与源码放上云端，最不能妥协的是**安全底线**、**不丢数据**和**够快够省**。v4 在全栈 79 项自动化 Vitest 测试与 Node-24-ready CI 门禁守护下，将安全与性能红线直接落到代码层：

<p align="center">
  <img src="https://cdn.jsdelivr.net/gh/seanshigit/open-agent-vault@b69bd7f/assets/security-performance.jpg" alt="Open Agent Vault v3 Security Guarantees and Benchmarked Performance" width="100%" />
</p>

### 核心安全底线（Worker + CLI 纵深加固）
- **默认拒绝鉴权 + 边缘防暴力破解（`src/security.ts`）**：除 `GET /`、`GET /api/health` 与公开只读 `/c/:token` 外，全部 `/api/*` 与 `/mcp` 统一经过 `requireAuth`（SHA-256 常量时间比对 + Scoped Token 哈希校验）；2-Tier 边缘限流器对 5 分钟内 10 次 `401` 或 20 次无效 `/c/:token` 枚举自动触发 `429` + `Retry-After`，锁定后**零 D1 查询直接拦截**，正常合法请求**零额外 D1 往返**。
- **严格每请求 Nonce CSP3 与零网络 Demo 隔离**：`GET /` 与 `GET /?demo=1` 均现生成 128-bit 随机 Nonce（零 `onclick=`、零 `style="..."`、零 `'unsafe-inline'`、零外部 CDN），全路由发送 `HSTS` / `X-Frame-Options: DENY` / `nosniff` / `no-referrer` / `Cache-Control: no-store` 且移除通配 `CORS *`；进入 Demo 沙盒触发 **0 次 `fetch()`** 且绝不读写 `localStorage`/`sessionStorage` 中的真实密钥。
- **智能 10 规则双端一致防密钥拦截（`src/redaction.ts` ↔ `cli/adapters.mjs`）**：服务端与 CLI 共享同一套 10 规则（含 Private Key、OpenAI/Stripe、Anthropic、GitHub、AWS、Google、Slack 及 Vault 自身 `oav_*` Token）；自动豁免通用赋值中的标准 **UUID**、纯 **MD5/SHA-1/SHA-256/SHA-512** 十六进制哈希与占位符模板（如 `<YOUR_API_KEY>`、`placeholder`），彻底消除文档同步误报 `422`，同时保持对所有真实凭证 **100% 阻断**；支持严格**单行** `oav:allow-secret` 注解（绝不支持整文件绕过，**绝不豁免 PEM 私钥**）。
- **零 `execSync` / 零 `shell: true` &amp; 软链逃逸防护**：`oav pull`、`project pull`、`--auto-mirror`、`oav rules sync --readonly`（`0444`）、`oav hooks install`（Git `post-commit` `0700` / Claude `settings.json` `0600`）、`oav mcp install`（防 TOML 注入、`0600` `.bak`）与 `oav resolve` 全部强制 `lstatSync` 拒绝软链目标与路径穿越；`oav upgrade` 仅查询固定 HTTPS 官方源，严禁 `curl | sh`。
- **多设备并发冲突保护与 E2EE**：推送携带 `expectedSha256`（远端已变即 `409`），`oav resolve --keep merge` 遇到重叠冲突仅写本地 Git 标记并退出 `1`，**绝不将冲突标记推上云端**；浏览器 E2EE 强制校验 PBKDF2 迭代范围（`10k–1M`）并阻止静默明文降级。

### 实测同步与检索性能（Cloudflare Free Plan ≤ 50 子请求 / 请求）

| 场景 | 优化前基线 | 当前 v4 实现 | 实测提升 |
| :--- | :--- | :--- | :--- |
| **`oav watch` 单文件热路径同步** | `3,827ms`（全盘扫描 + `GET /api/items` + `POST`） | **定向单 RTT 直推（实测 `87.3ms` / 无变更 `1.36ms`）** | **延迟 -85.1% · 本地增量 `--auto-mirror` `1.12ms`** |
| **中英双语混合召回（`src/search.ts`）** | FTS5 `unicode61` 漏召回中文子串与跨语种词 | **46 组 CN↔EN 概念簇 + CJK 二元组 + 5 级重排** | **0 额外 D1 往返（≤ 2 查询 · `<10ms` CPU）** |
| **Git `post-commit` 自动捕获钩子** | 手工 `oav project push` + `oav context save` | **后台脱离执行（前台 `< 30ms` · 离线绝不阻断提交）** | **零感知沉淀项目索引与提交摘要** |
| **`oav pull` / `oav push`（30 × 2 KB）** | `1551ms` / `1221ms`（62 D1 超限） | **`374.4ms` / `380.4ms`**（单批 ≤22 子请求） | **提速 3.2×–4.1× · D1 往返 -90%+** |
| **`GET /api/insights` 云端聚合** | 客户端串联拉取 | **单次 D1 Batch（≤ 10 条 SQL · 1 子请求 · 0 R2）** | **一次返回库存 / WoW 趋势 / 5 阶段漏斗 / p95 / 摩擦告警** |

---

<a id="deploy"></a><a id="one-click-deploy"></a>

## 部署方式 · Deploy to Cloudflare

### 方式 A（推荐）：一键部署 + 随仓库自动更新

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/seanshigit/open-agent-vault)

1. **点击一键部署**：登录 Cloudflare 并授权 GitHub，平台会自动克隆仓库、创建 D1 (`open-agent-vault-db`) 与 R2 (`open-agent-vault-files`) 并部署上线（`wrangler.jsonc` 保持纯净不含 `database_id`、`account_id` 或 `[ai]` 绑定，开启 `"minify": true`，产物体积 ~`193 KiB` raw / `67 KiB` gzip，严格低于 `260 KiB / 72 KiB` 上限）。
2. **设置访问密钥**：在 Cloudflare Worker 设置中添加 Secret：`VAULT_API_KEY`（自定义强随机字符串）。
3. **零配置自动建表**：首次通过鉴权的 API / MCP 请求会自动幂等初始化全部 D1 表结构（`ensureSchema` 与 `migrations/0001..0005` 严格一致，v4 零新增破坏性迁移）。
4. **开启随上游自动更新**：在克隆出的仓库打开 **Actions → 启用 `Sync Upstream` 工作流**（已升级 Node-24-native `actions/checkout@v6`），每日自动同步上游并保留你的 `wrangler.jsonc`。

<details>
<summary>方式 B：GitHub Actions Node-24 CI 安全门禁、自动部署与 <code>v*.*.*</code> 自动发布</summary>

- **`.github/workflows/ci-deploy.yml`**（Node-24-native `actions/checkout@v6` + `actions/setup-node@v6` + Node 22 + 直调 `npx wrangler deploy`）：在每次 Push / PR 自动执行 `npm ci` → `typecheck` → `test` → 本地 D1 迁移验证 → 依赖仅 `hono` &amp; `wrangler.jsonc` 纯净检查 → 静态安全扫描（`0 execSync`、`0 shell: true`、`0 onclick=`、`0 style="` 覆盖 `markup/client/demo`）→ README 4 张固定配图校验 → `wrangler deploy --dry-run` 体积门禁（`≤ 260 KiB raw / ≤ 72 KiB gzip`）。在仓库 Secrets 同时配置 `CLOUDFLARE_API_TOKEN` 与 `CLOUDFLARE_ACCOUNT_ID` 即可开启 `main` 自动部署，未配置时优雅跳过。
- **`.github/workflows/release.yml`**：推送 `v*.*.*` 标签（或手动 `workflow_dispatch`）时自动校验标签与 `package.json` 版本一致并跑完全量 CI/安全/体积门禁，随后通过 `gh release create --generate-notes` 创建 GitHub Release，并在配置了 `NPM_TOKEN` Secret 时自动执行 `npm publish --access public`（未配置则优雅跳过）。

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

## v4 CLI 快速上手 &amp; MCP 接入

### 1. 日常同步、8 项体检与自更新（零依赖 · Node.js 20+）

配置文件保存在 `~/.open-agent-vault.json`（权限 `0600`），默认自动发现 `~/.agents/skills` 与 `AGENTS.md` / `CLAUDE.md`：

```bash
# 初始化连接 & 8 项全链路体检（含 Check #8 rules_drift）
node ./cli/index.mjs init --url https://open-agent-vault.<your-subdomain>.workers.dev --token <YOUR_VAULT_API_KEY>
node ./cli/index.mjs doctor [--json]

# 查看差异 / 分片并发推送 / 安全批量拉取
node ./cli/index.mjs status
node ./cli/index.mjs push
node ./cli/index.mjs pull

# 检查官方 npm / GitHub Release 新版本并安全升级（零 execSync / 零 curl|sh；.git 仓库内自动引导 git pull）
node ./cli/index.mjs upgrade --check [--json]
node ./cli/index.mjs upgrade
```

### 2. v4 四大核心工作流（开箱即用命令）

#### A. 只读规则编译、漂移巡检与 Watch 自动重编译
单份 `master/AGENTS.md` 编译分发至 Codex / Antigravity / Claude Code / Cursor（自动插入 `GENERATED BY OAV` 注释，Cursor `.mdc` 精确置于 YAML frontmatter 之后），支持 `0444` 只读锁防手误编辑：

```bash
# 编译并锁定目标文件为 0444 只读（拒绝软链、原子安全重编译不报 EACCES）
node ./cli/index.mjs rules sync ./master/AGENTS.md --readonly

# 校验磁盘规则是否与 master 发生漂移（存在漂移返回退出码 1，同步集成至 oav doctor Check #8）
node ./cli/index.mjs rules drift ./master/AGENTS.md [--json]

# 监听 master 规则变更：自动只读重编译 + 定向单 RTT 推送（内置防死循环保护）+ 增量本地网盘镜像
node ./cli/index.mjs watch --master-rules ./master/AGENTS.md --readonly --auto-mirror icloud
```

#### B. 零手工自动捕获钩子（Git `post-commit` &amp; AI 会话自动沉淀）
非破坏性接入开发与对话闭环，持续自动点亮云端 `projects` / `contexts` 漏斗：

```bash
# 预览并安装链式 Git post-commit 钩子（0700、保留 Husky 等既有钩子、后台脱离 <30ms、仅上报元数据摘要）
node ./cli/index.mjs hooks install --git . --dry-run
node ./cli/index.mjs hooks install --git .

# 安装 Claude Code Stop 会话结束钩子（原子更新 0600 ~/.claude/settings.json + .bak 备份）
node ./cli/index.mjs hooks install --agent claude

# 开启后台守护进程的跨 Agent（Claude / Codex / Antigravity）静默会话自动捕获 + iCloud 增量镜像
node ./cli/index.mjs daemon install --auto-mirror icloud --auto-capture

# 查看全部钩子状态 / 安全卸载（仅移除 OAV 托管区块）
node ./cli/index.mjs hooks status [--json]
node ./cli/index.mjs hooks uninstall --git . --agent claude
```

#### C. 中英双语混合召回 &amp; 跨设备三方合并（`oav diff` / `oav resolve`）
- **中英双语混合召回（`src/search.ts`）**：内置 **46 组**工程/安全/运维 CN↔EN 概念簇与 CJK 二元组匹配，覆盖 Vault 资产、Memories、Contexts、Projects 与 MCP 全部检索入口（如搜 `rate limit` 命中 `防爆破限流`、搜 `上线回滚` 命中 `wrangler rollback`），**0 额外 D1 往返**；支持自托管者按需注入 `env.AI` 扩展钩子（默认无需绑定）。
- **跨设备真三方合并（`cli/merge.mjs`）**：基于 `vault_versions` 共同祖先自动执行 diff3 行级合并，非重叠改动无损合并并回推，重叠冲突仅写入本地 Git 标记（绝不污染云端）：

```bash
# 查看本地与远端的统一行级 Diff 与 3-Way 冲突状态
node ./cli/index.mjs diff
node ./cli/index.mjs diff rule codex/AGENTS.md

# 安全解决冲突：保留本地 / 采纳远端（自动 .bak） / 执行真三方行级合并
node ./cli/index.mjs resolve rule codex/AGENTS.md --keep merge
node ./cli/index.mjs resolve rule codex/AGENTS.md --keep local
node ./cli/index.mjs resolve rule codex/AGENTS.md --keep remote
```

#### D. 项目云盘、通用上下文、多网盘桥接与云端洞察
```bash
# 习惯记忆 / 任务复盘 / 项目源码云盘与符号检索
node ./cli/index.mjs memory add "Prefer minimal surgical diffs" --category habit
node ./cli/index.mjs task add "Ship Open Agent Vault v4" --status done --project oav
node ./cli/index.mjs project push . --slug my-app
node ./cli/index.mjs project search "限流" --project my-app
node ./cli/index.mjs project get my-app src/security.ts
node ./cli/index.mjs project pull my-app ./restored-app [--force]

# 通用 AI 上下文（MCP 读写 + 可吊销只读分享链接 /c/:token + 导出到网盘/Obsidian）
node ./cli/index.mjs context save oav-handoff --file ./notes.md --title "Architecture Handoff" --share
node ./cli/index.mjs context get oav-handoff --raw | pbcopy
node ./cli/index.mjs context share oav-handoff [--revoke]

# 多网盘桥接（local: iCloud/GDrive/Obsidian · webdav: Alist/Nextcloud · rclone 70+ · aliyunpan · BaiduPCS）
node ./cli/index.mjs drive detect
node ./cli/index.mjs drive add icloud --driver local --path "~/Library/Mobile Documents/com~apple~CloudDocs/OpenAgentVault"
node ./cli/index.mjs drive push --all
node ./cli/index.mjs drive pull icloud

# 云端聚合洞察 + 显式 Opt-in 脱敏遥测上报（OAV_TELEMETRY=0 可彻底关闭本地记录）
node ./cli/index.mjs insights --days 7 [--upload-telemetry] [--json]
```

> **平台级能力一览**：内置客户端零知识加密（`oav push/pull --e2ee`，AES-256-GCM + PBKDF2-SHA256，与 Web 控制台 Web Crypto 互通）、全自动版本快照与一键回滚（`oav history` / `oav revert`）、审计日志（`oav audit`）、细粒度 Scoped Token（`oav token create`）、移动端/IM Webhook（`POST /api/ingress/webhook` 支持 iOS 快捷指令 / Telegram / 飞书）以及 macOS 系统代理自动兼容（`scutil --proxy`）。

### 3. 接入 AI Agent（`oav mcp install` 一键配置 · MCP Server）

**推荐：一条命令为 Codex / Claude Code / Antigravity / Cursor 自动生成最小权限 Scoped Token 并写入本地配置**（默认仅授予 `read,write`，绝不默认写入 Master Key，写前创建 `0600` `.bak` 备份且保留原有配置与 Codex TOML 注释/`[[array]]`）：

```bash
# 预览将要写入的配置（零 API 调用、零文件修改）
node ./cli/index.mjs mcp install --client all --dry-run

# 一键配置单个或全部客户端（可选 --read-only、--project <slug> 组合最小权限）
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
<summary>查看已暴露的 13 个 MCP 工具与 v4 项目目录结构</summary>

| Tool | 说明 |
| :--- | :--- |
| `vault_list_items` | 按类型或中英双语关键词检索云端 Skills / Rules / Knowledge |
| `vault_get_item` | 读取指定 Skill / Rule / Knowledge 文档完整正文 |
| `vault_put_item` | 写入或更新云端资产（智能 10 规则密钥扫描 + `targetPath` 校验） |
| `memory_save` | 保存长期习惯、编码偏好或架构决策（强制密钥扫描） |
| `memory_search` | 按分类或中英双语关键词检索长期记忆 |
| `task_log` | 创建或更新任务记录与复盘（强制任务 ID 校验 + 密钥扫描） |
| `task_list` | 按状态、项目或关键词查询任务列表 |
| `project_list` | 列出已归档到云盘的本地项目、文件数与元数据 |
| `project_search` | 按符号名、路径或中英双语关键词检索项目索引 |
| `project_get_file` | 直接调用并读取指定云端项目文件的完整源码（R2 缺失显式返回错误） |
| `context_save` | 保存、更新或追加通用 AI 工作上下文（强制密钥扫描） |
| `context_list` | 按项目、来源 Agent 或中英双语关键词检索 AI 上下文 |
| `context_get` | 直接召回完整上下文（默认返回带 YAML frontmatter 的 Markdown，也支持 JSON） |

```text
open-agent-vault/
├── .github/workflows/
│   ├── ci-deploy.yml              # Node-24 CI、本地 D1 迁移、安全/配图/72 KiB 体积门禁 + 直调部署
│   ├── release.yml                # Tag v*.*.* 全量门禁校验 → GitHub Release + NPM_TOKEN 自动发布
│   └── sync-upstream.yml          # 下游克隆仓库每日自动同步上游更新（actions/checkout@v6）
├── assets/
│   ├── hero.jpg                   # 顶部主视觉海报
│   ├── dashboard-showcase.jpg     # Web 控制台 + CLI 实景预览图
│   ├── architecture.jpg           # 系统架构信息图
│   └── security-performance.jpg   # 安全加固与性能 Bento 图
├── cli/
│   ├── index.mjs                  # CLI 入口、定向 fast-path push、pull 与代理兼容（零依赖）
│   ├── commands.mjs               # 全量子命令路由（rules/hooks/diff/resolve/mcp/doctor/upgrade/...）
│   ├── adapters.mjs               # 0444 只读规则编译与漂移检测、双端一致 10 规则脱敏、会话捕获
│   ├── hooks.mjs                  # 链式 Git post-commit (0700)、Claude Stop (0600) 与静默捕获
│   ├── merge.mjs                  # 统一行级 Diff（oav diff）与 diff3 三方合并（oav resolve）
│   ├── upgrade.mjs                # 固定 HTTPS 源版本检查与安全自更新（oav upgrade）
│   ├── mcp-installer.mjs          # 4 客户端（Codex/Claude/Antigravity/Cursor）一键 MCP 安装与卸载
│   ├── doctor.mjs                 # 8 项全链路健康、规则漂移与安全体检（支持 --json）
│   ├── watch.mjs                  # 定向映射、防循环自动重编译、防抖监听与 LaunchAgent 守护
│   ├── drives.mjs                 # 多网盘桥接与本地增量镜像（local / WebDAV / rclone / aliyunpan / BaiduPCS）
│   ├── telemetry.mjs              # 隐私安全本地遥测、Opt-in 云端上报与 oav insights 报告渲染
│   └── e2ee.mjs                   # 客户端 AES-256-GCM + PBKDF2-SHA256 零知识加密模块
├── migrations/
│   ├── 0001_init.sql              # D1 基础表结构（vault_items / memories / tasks / sync_events）
│   ├── 0002_projects.sql          # D1 项目云盘与代码索引表（projects / project_files）
│   ├── 0003_contexts.sql          # D1 通用 AI 上下文与可吊销只读分享哈希表（contexts）
│   ├── 0004_v2_platform.sql       # D1 版本快照 / 审计日志 / Scoped Token / FTS5 BM25 索引
│   └── 0005_v3_observability.sql  # D1 遥测聚合 / MCP 小时级用量 / 边缘防爆破表（v4 零新增迁移）
├── src/
│   ├── index.ts                   # Hono Worker 路由总入口、鉴权与 Scope 守卫
│   ├── search.ts                  # 零依赖 46 组 CN↔EN 双语混合召回、CJK 二元组与 5 级重排
│   ├── redaction.ts               # 智能 10 规则密钥扫描（UUID/哈希/占位符豁免 + 单行 oav:allow-secret）
│   ├── security.ts                # Per-Request Nonce CSP3、安全响应头矩阵、2-Tier 边缘防爆破与 CORS
│   ├── insights.ts                # GET /api/insights 单批聚合、POST /api/telemetry 上报与 MCP 用量统计
│   ├── db.ts & src/db/*           # 100% 导出兼容 Barrel + 模块化存储层（types / schema / items / records）
│   ├── ui.ts & src/ui/*           # 7-Tab 控制台（styles / markup / client）+ 零登录沙盒（demo.ts）
│   ├── platform.ts                # 版本快照读取与回滚、Scoped Token、审计日志与 Webhook 入口
│   ├── projects.ts                # 项目源码云盘、符号索引、双语检索与 R2 存储
│   ├── contexts.ts                # 通用 AI 上下文、双语检索与可吊销只读分享（/c/:token）
│   ├── mcp.ts                     # JSON-RPC 2.0 MCP Server（13 个工具 + 异步用量统计）
│   ├── export.ts                  # 分片导出清单与 Blobs 接口（Free Plan ≤50 子请求安全）
│   └── auth.ts                    # SHA-256 常量时间比对工具
├── test/                          # 79 项 Vitest 测试套件（worker / platform / drives / cli-extras / v3-* / v4-*）
├── DESIGN.md                      # Stitch 视觉与交互设计规范
└── wrangler.jsonc                 # Cloudflare Workers / D1 / R2 纯净一键部署配置（minify: true）
```

</details>

---

## 欢迎指正 · Feedback &amp; Contributing

这是一个持续演进的开源个人基础设施项目，起因是被多设备、多 AI 工具的本地配置同步折腾得受不了，干脆在 Cloudflare 免费额度上打磨了一套够快、够安全、零外部 SaaS 依赖的私有底座。

如果你也在用多台设备和多个 AI Coding Agent，欢迎先点开 [**Try Live Demo**](https://open-agent-vault.ingkeceo.workers.dev/?demo=1) 体验，也**非常欢迎提 Issue 拍砖、指出安全或设计上的盲区，或者直接发 PR 一起完善**。

---

## License

[MIT](./LICENSE)
