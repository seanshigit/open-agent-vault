<p align="center">
  <img src="https://cdn.jsdelivr.net/gh/seanshigit/open-agent-vault@b69bd7f/assets/hero.jpg" alt="Open Agent Vault — 把散落本地的 AI 资产，统一收进私有云" width="100%" />
</p>

<h1 align="center">Open Agent Vault (<code>oav</code>)</h1>

<p align="center">
  <strong>把散落在本机各处的 AI Agent Skills、规则、习惯记忆与任务记录，放进你自己的 Cloudflare 私有云底座。</strong><br />
  <em>A self-hosted personal AI asset vault on Cloudflare Workers (D1 + R2) — unified via REST, MCP, Web Dashboard &amp; Zero-Dep CLI.</em>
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

## 产品预览 · Web 控制台 &amp; 零依赖 CLI

无需单独构建前端，部署 Worker 即自带深色控制台；本地零依赖 Node 20+ CLI 一条命令完成跨机增量同步。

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

> **Open Agent Vault** 让你用自己的 Cloudflare 账号，**1 分钟一键部署**一套私有 AI 资产库（个人使用基本在免费额度内），同时打通本地 CLI、云端 MCP Server 与 Web 面板。

| 维度 | Open Agent Vault (`oav`) | Private Git Repo | iCloud / 网盘同步 | 第三方 SaaS Memory |
| :--- | :--- | :--- | :--- | :--- |
| **原生 MCP 读写（记忆/任务/Skills）** | ✅ 内置 `POST /mcp`（7 个工具） | ❌ 无 | ❌ 无 | ⚠️ 部分支持 |
| **多设备冲突保护** | ✅ SHA-256 乐观锁（`409` + 本地基线） | ✅ 手动 merge | ❌ 易静默覆盖 / 损库 | ✅ 云端托管 |
| **防密钥误传拦截** | ✅ 服务端全量扫描拦截（`422`） | ⚠️ 需自配 pre-commit | ❌ 无 | ❌ 依赖平台 |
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
    CLI["Zero-Dep CLI (oav)<br/>~/.agents/skills · AGENTS.md · CLAUDE.md<br/>~/.open-agent-vault-state.json"]
    MCP["AI Coding Agents<br/>Antigravity · Codex · Claude Code · Cursor"]
  end

  subgraph Edge["Cloudflare Worker (Hono · src/index.ts)"]
    AUTH["Default-Deny Auth<br/>Timing-Safe SHA-256 Bearer"]
    GUARD["Security & Sync Engine<br/>Secret Scan · targetPath Guard<br/>Batch Sync · 409 Conflict Lock"]
    UI["Built-in Web UI (/)<br/>XSS-Safe Dashboard"]
  end

  subgraph Storage["Cloudflare Storage"]
    D1[("D1 (VAULT_DB)<br/>vault_items · memories<br/>tasks · sync_events")]
    R2[("R2 (VAULT_BUCKET)<br/>Full Markdown / Skill Blobs")]
  end

  CLI -- "REST /api/sync/push & /api/sync/pull & /api/items?compact=1" --> AUTH
  MCP -- "JSON-RPC 2.0 POST /mcp" --> AUTH
  AUTH --> GUARD
  GUARD --> D1
  GUARD --> R2
  UI -. "Browser + VAULT_API_KEY" .-> AUTH
```

</details>

---

<a id="security-performance"></a>

## 安全加固与实测性能 · v3 Hardened &amp; Benchmarked

把个人开发配置放上云端，最不能妥协的是**安全底线**、**不丢数据**和**够快够省**。经过多轮对抗审查与数据驱动压测优化，核心保障全部落实在代码与 11 项自动化测试中：

<p align="center">
  <img src="https://cdn.jsdelivr.net/gh/seanshigit/open-agent-vault@b69bd7f/assets/security-performance.jpg" alt="Open Agent Vault v3 Security Guarantees and Benchmarked Performance" width="100%" />
</p>

### 核心安全底线
- **默认拒绝鉴权（Default-Deny Bearer Auth）**：除 `GET /` 与 `GET /api/health` 外，全部 `/api/*` 与 `/mcp` 统一经过 `requireAuth`；采用 SHA-256 摘要 + 常量时间比对（`timingSafeEqualStrings`），且未鉴权请求不触发 D1 访问。
- **全链路防密钥泄露拦截**：所有资产、记忆、任务与批量推送接口及 MCP 写入工具，默认扫描 Private Key、OpenAI/Stripe、Anthropic、GitHub、AWS、Google、Slack 等凭证模式，命中直接阻断（`422` / MCP `isError` / `blocked[]`）。
- **防 `oav pull` 越权写盘（防 Prompt Injection 本地 RCE）**：服务端 `validateTargetPath()` 拒绝 `\0`、`\`、`..` 及非 `~/` 路径；CLI `resolveAllowedPullTarget()` 通过 `lstatSync` + `realpathSync` 严格校验白名单目录，同时阻断软链逃逸与悬空软链（dangling symlink）。
- **多设备并发冲突保护**：CLI 在 `~/.open-agent-vault-state.json` 记录基线 SHA-256；推送携带 `expectedSha256`，远端已变即拒写（`409` / `conflicts[]`）；拉取发现本地未推送改动默认跳过（除非 `--force`，覆盖前默认留 `.bak`）；R2 对象缺失显式报 `502`，绝不拿 600 字节预览充数。
- **Web 控制台防存储型 XSS**：完整转义 `& < > " '`，移除全部内联 `onclick`，采用 `data-*` 单一事件委托并强制校验 `task.id` 格式。

### 实测同步性能（N=30 × 2 KB 资产，5 轮中位数，模拟边缘 RTT）

| 同步场景 | 原始串行版 | 当前 v3 批量并发版 | 实测提升 |
| :--- | :--- | :--- | :--- |
| **`oav pull`（30 份资产）** | `1551.3ms` · 31 HTTP / 31 D1 | **`374.4ms`** · 3 HTTP / 3 D1 | **提速 4.1×（-75.9%）· 请求数 -90.3%** |
| **`oav push`（30 份资产）** | `1221.2ms` · 62 D1（触碰 50 子请求上限） | **`380.4ms`** · 5 D1（单批 ≤22 子请求） | **提速 3.2×（-68.8%）· D1 往返 -91.9%** |
| **`GET /api/summary` + `oav status`** | 4 D1 · `30,960 B` | **1 D1** · **`12,721 B`** (`?compact=1`) | **D1 -75.0% · 响应体积 -58.9%** |

---

<a id="deploy"></a>

## 部署方式 · Deploy to Cloudflare

### 方式 A（推荐）：一键部署 + 随仓库自动更新

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/seanshigit/open-agent-vault)

1. **点击一键部署**：登录 Cloudflare 并授权 GitHub，平台会自动在你的账号下**克隆仓库、创建 D1 数据库 (`open-agent-vault-db`) 与 R2 存储桶 (`open-agent-vault-files`)** 并部署上线。
2. **设置访问密钥**：在 Cloudflare Worker 设置中添加 Secret：`VAULT_API_KEY`（自定义强随机字符串）。
3. **零配置自动建表**：首次通过鉴权的 API / MCP 请求会自动幂等初始化 D1 表结构（`ensureSchema`），无需手动执行 SQL 迁移。
4. **开启随上游自动更新**：在克隆出的仓库打开 **Actions → 启用 `Sync Upstream` 工作流**。之后每天（也可随时手动 Run workflow）自动同步本仓库最新代码并**保留你的 `wrangler.jsonc`**，推送到你的 `main` 分支后自动触发 Cloudflare Workers Builds 重新部署。

<details>
<summary>方式 B：GitHub Actions 自动部署（Fork / 自托管）</summary>

在仓库 **Settings → Secrets and variables → Actions** 中添加：
- `CLOUDFLARE_API_TOKEN`（Workers + D1 + R2 部署权限）
- `CLOUDFLARE_ACCOUNT_ID`

每次推送 `main` 或手动触发 `CI & Deploy`，会自动运行 `typecheck` → `test` → `wrangler d1 migrations apply VAULT_DB --remote -y` → `wrangler deploy`。未配置密钥的 Fork 会优雅跳过部署步骤，CI 保持绿色。

</details>

<details>
<summary>方式 C：本地 CLI 手动部署 &amp; 本地开发测试</summary>

```bash
npm install
npx wrangler login

# 1. 创建 D1 与 R2（如需本地固定 ID，将 database_id 写入 wrangler.jsonc）
npx wrangler d1 create open-agent-vault-db
npx wrangler r2 bucket create open-agent-vault-files

# 2. 设置密钥、执行迁移并部署
npx wrangler secret put VAULT_API_KEY
npm run deploy:migrate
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
# 初始化连接
node ./cli/index.mjs init \
  --url https://open-agent-vault.<your-subdomain>.workers.dev \
  --token <YOUR_VAULT_API_KEY>

# 查看本机与云端差异
node ./cli/index.mjs status

# 分片并发推送变更（自动拦截密钥、检测多端冲突）
node ./cli/index.mjs push

# 在另一台设备安全批量拉取（白名单校验 + 冲突保护 + 默认 .bak 备份）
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

> **通用 AI 上下文（Universal AI Contexts）**：把任意对话背景、架构决策或工作进度存入 Cloudflare（D1 + R2），既可以让支持 MCP 的 Agent 直接通过 `context_save` / `context_list` / `context_get` 读写，也可以生成**可随时吊销的只读 Markdown 链接**（`GET /c/<token>`，自带 `no-store` + `noindex`，默认私有）直接丢给 ChatGPT / Gemini / Perplexity / Claude 网页版读取，还可以通过 `oav context export <dir>` 或 `--mirror-dir` 导出为标准 `.md` + `_INDEX.md` 到 iCloud / Google Drive / Dropbox / Obsidian。

### 1.5 多网盘无缝集成（Cloud Drive Bridges · 零依赖）

一键将整个 Vault（`_INDEX.md`、`skills/`、`rules/`、`knowledge/`、`contexts/*.md`、`memories.md`、`tasks.md` 及可选 `projects/`）同步到 **100+ 网盘与开源工具**，也支持从网盘双向拉回 `contexts/*.md`：

| Driver | 覆盖网盘 / 开源工具 | 协议 / 实现 |
| :--- | :--- | :--- |
| `local` | iCloud Drive · Google Drive · OneDrive · Dropbox · 坚果云 · Obsidian | 本地挂载目录直写（含规范路径与软链逃逸防护） |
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

### 1.6 v2 平台级能力（后台静默同步 · 规则编译 · E2EE · 版本回滚 · 细粒度 Token · 移动端 Webhook）

- **自动静默同步 & 全文检索（D1 FTS5 BM25）**：`oav watch [--debounce 3000]` 监听本地规则与 Skills 变更并防抖合并推送；`oav daemon install|uninstall|status` 一键生成 macOS LaunchAgent；D1 `0004_v2_platform.sql` 内置 `vault_items_fts` / `memories_fts` / `contexts_fts` BM25 排序（不支持 FTS5 的环境自动回退 `LIKE` 相关性排序）。
- **多工具规则编译 & 会话捕获**：`oav rules compile|sync [masterPath]` 支持在单一 `master/AGENTS.md` 中用 `<!-- target: codex|antigravity|claude|cursor -->...<!-- /target -->` 编译分发（Cursor 自动生成 `.mdc` YAML frontmatter）；`oav capture [--file <path>] [--slug <slug>]` 只读解析本地会话记录并自动脱敏密钥后写入 `contexts`。
- **客户端 E2EE · 版本历史回滚 · 审计日志**：`oav push --e2ee` / `oav pull --e2ee` 使用 AES-256-GCM + PBKDF2-SHA256（`oav-e2ee-v1:` 封装，与 Web 控制台内置 Web Crypto `Decrypt E2EE` 完全互通）；每次资产写入自动快照到 `vault_versions` + R2，支持 `oav history <kind> <slug>` 与 `oav revert <kind> <slug> <version>` 一键回滚；`oav audit` / `GET /api/audit` 记录所有写操作与 Webhook 行为。
- **细粒度 Scoped API Tokens & 移动端/IM Webhook**：`oav token create --name <name> --scopes read,write,project:<slug>,webhook,admin`（数据库仅存 SHA-256 哈希，REST 与 `/mcp` 工具双端强制鉴权并记录审计日志，越权返回 `403` / MCP `isError`）；`POST /api/ingress/webhook` 原生支持 **iOS 快捷指令**、**Telegram Bot** 与 **飞书/Lark**（含 `url_verification` 挑战校验与 `422` 密钥拦截）；`GET /api/export/bundle?manifestOnly=1` + `POST /api/export/blobs` 分片导出配合增量网盘同步与 CLI 超时重试，完全适配 Cloudflare Free 50 子请求限制；`package.json` 已就绪支持 `npx open-agent-vault`。
- **真实使用遥测 & 场景驱动迭代（`oav insights` + macOS 系统代理自动兼容）**：CLI 默认将脱敏操作耗时与错误分类写入本地 `~/.open-agent-vault-telemetry.jsonl`（零正文/零密钥，可通过 `OAV_TELEMETRY=0` 关闭），运行 `oav insights [--days 7] [--save-report <file>]` 聚合本地 CLI 延迟/失败率与云端审计/漂移数据并输出摩擦点报告；同时在 macOS 上自动识别系统代理（`scutil --proxy`）并绕过 `localhost`/`127.0.0.1`，解决代理环境下 `*.workers.dev` 超时问题。

> **项目云盘与直接调用说明**：`oav project push` 会自动过滤 `.git`、`node_modules`、`dist`、`build`、`.wrangler`、`.env*`、lockfile、二进制文件（含空字节）与超过 256 KB 的大文件，并对剩余源码执行 `scanForSecrets()` 密钥拦截；服务端将正文存入 R2（`projects/<slug>/<relPath>`），同时在 D1 建立函数/类/标题符号索引。需要复用时，可通过 CLI（`oav project search` / `get` / `pull`）、Web 控制台的 **Projects** 标签页，或直接让 AI Agent 通过 MCP 工具检索并读取完整源码。`oav project pull` 强制校验规范路径与符号链接（含悬空软链），杜绝越权写盘。

### 2. 接入 AI Agent（MCP Server）

将以下配置加入 **Antigravity、Claude Code、Codex、Cursor** 等支持 HTTP MCP 的客户端：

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

<details>
<summary>查看已暴露的 13 个 MCP 工具与项目目录结构</summary>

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
│   ├── ci-deploy.yml           # CI 测试 + 可选 Cloudflare 自动迁移与部署
│   └── sync-upstream.yml       # 下游克隆仓库每日自动同步上游更新
├── assets/
│   ├── hero.jpg                # 顶部主视觉海报
│   ├── dashboard-showcase.jpg  # Web 控制台 + CLI 实景预览图
│   ├── architecture.jpg        # 系统架构信息图
│   └── security-performance.jpg# 安全加固与 v3 性能 Bento 图
├── cli/
│   ├── index.mjs               # 精简 CLI 入口与核心 push/pull（零依赖，Node 18+）
│   ├── commands.mjs            # 全量子命令路由（project / context / drive / watch / rules / token / audit）
│   ├── drives.mjs              # 多网盘桥接引擎（local / WebDAV / rclone / aliyunpan / BaiduPCS-Go）
│   ├── e2ee.mjs                # 客户端 AES-256-GCM + PBKDF2-SHA256 零知识加密模块
│   ├── adapters.mjs            # 多 Agent 规则编译器（含 Cursor .mdc）与会话捕获脱敏器
│   ├── watch.mjs               # 防抖文件监听与 macOS LaunchAgent 守护进程生成器
│   └── telemetry.mjs           # 本地隐私安全使用遥测、oav insights 摩擦诊断与 macOS 代理自动兼容
├── migrations/
│   ├── 0001_init.sql           # D1 基础表结构（vault_items / memories / tasks / sync_events）
│   ├── 0002_projects.sql       # D1 项目云盘与代码索引表（projects / project_files）
│   ├── 0003_contexts.sql       # D1 通用 AI 上下文与可吊销只读分享哈希表（contexts）
│   └── 0004_v2_platform.sql    # D1 版本快照 / 审计日志 / Scoped Token / FTS5 BM25 索引
├── src/                        # Hono Worker 源码（index / db / projects / contexts / export / platform / mcp / redaction / auth / ui）
├── test/                       # Vitest 单元测试（worker / platform / drives / cli-extras）
└── wrangler.jsonc              # Cloudflare Workers / D1 / R2 自动配额配置
```

</details>

---

## 欢迎指正 · Feedback &amp; Contributing

这还是一个很早期的开源小项目，起因只是自己被多设备、多 AI 工具的本地配置同步折腾得受不了，顺手搭了一套够用、安全、维护成本低的私有底座。

目前还有很多值得继续打磨的地方（例如客户端端到端加密 E2EE、更细粒度的三方合并、更多 Agent 路径预设等）。如果你也在用多台设备和多个 AI Coding Agent，**非常欢迎提 Issue 拍砖、指出安全或设计上的盲区，或者直接发 PR 一起完善**。

---

## License

[MIT](./LICENSE)
