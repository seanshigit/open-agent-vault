# Open Agent Vault (`oav`)

开源的**个人 AI 资产云同步服务**，一键部署在 **Cloudflare Workers + D1 + R2** 上。  
帮你把散落在本机各处的 **Agent Skills、编码习惯规则（`AGENTS.md` / `CLAUDE.md`）、知识库、长期记忆和任务记录** 统一同步到云端，并通过 **REST API、MCP Server、Web 控制台与本地 CLI** 在多台设备和多个 AI 工具之间无缝共享。

An open-source personal AI asset vault running on **Cloudflare Workers (D1 + R2)**. Sync local agent skills, global rules (`AGENTS.md` / `CLAUDE.md`), knowledge docs, habits/memories, and task logs across machines and AI coding agents via REST, MCP, Web UI, and CLI.

---

## Features / 核心特性

- **Zero-Ops Cloudflare Edge Stack**：基于 Hono + Cloudflare Workers + D1（结构化索引/记忆/任务）+ R2（Markdown/Skill 正文存储），个人使用几乎零成本。
- **Native MCP Server (`POST /mcp`)**：一条配置接入 Antigravity、Claude Code、Codex、Cursor，让任意 Agent 直接读写你的云端 Skills、习惯记忆与任务记录。
- **Secret Leak Guard（防密钥泄露拦截）**：服务端与同步接口默认扫描 OpenAI / Anthropic / GitHub / AWS / Private Key 等敏感凭证，防止本地配置误传泄露。
- **Built-in Web Dashboard (`/`)**：无需单独构建前端，部署即带深色控制台，随时在浏览器查阅、搜索和编辑你的 AI 资产。
- **Zero-Dependency Sync CLI (`oav`)**：原生 Node 20+ CLI，自动发现本机 `~/.agents/skills`、`~/.codex/AGENTS.md`、`~/.gemini/config/AGENTS.md`、`~/.claude/CLAUDE.md`，基于 SHA-256 增量推送，拉取时自动生成 `.bak` 备份。

---

## Architecture / 架构概览

```
Local Devices (Mac / Linux / Windows)
  ├── CLI (`oav push` / `oav pull`) ──▶ ~/.agents/skills, AGENTS.md, CLAUDE.md
  └── AI Agents (MCP Client) ─────────▶ POST /mcp (JSON-RPC 2.0)
                                              │
                                              ▼
                               Cloudflare Worker (Hono)
                                 ├── Timing-Safe Bearer Auth + Secret Guard
                                 ├── D1 (VAULT_DB): metadata, memories, tasks, sync_events
                                 ├── R2 (VAULT_BUCKET): full skill/rule/knowledge blobs
                                 └── Web UI (`/`): dashboard & quick editor
```

---

## Deploy to Cloudflare / 部署到 Cloudflare

### 1. Install dependencies / 安装依赖

```bash
npm install
npx wrangler login
```

### 2. Create D1 database & R2 bucket / 创建 D1 数据库与 R2 存储桶

```bash
npx wrangler d1 create open-agent-vault-db
npx wrangler r2 bucket create open-agent-vault-files
```

Copy the returned `database_id` into `wrangler.jsonc` (`d1_databases[0].database_id`).

### 3. Apply D1 migrations & set API key / 初始化表结构并设置密钥

```bash
npm run db:migrate:remote
npx wrangler secret put VAULT_API_KEY
```

### 4. Deploy / 部署上线

```bash
npm run deploy
```

Open `https://open-agent-vault.<your-subdomain>.workers.dev` in your browser and connect with your `VAULT_API_KEY`.

---

## Local Development / 本地开发

```bash
cp .dev.vars.example .dev.vars
npm run db:migrate:local
npm run dev
```

Run tests and typecheck:

```bash
npm run typecheck
npm test
```

---

## CLI Quickstart / 本地同步 CLI

```bash
# 1. Connect to your deployed Worker
node ./cli/index.mjs init \
  --url https://open-agent-vault.<your-subdomain>.workers.dev \
  --token <YOUR_VAULT_API_KEY>

# 2. Check diff between local skills/rules and cloud
node ./cli/index.mjs status

# 3. Push changed local skills & rules (automatically blocks secrets)
node ./cli/index.mjs push

# 4. Restore on another machine (creates .bak backup before overwriting)
node ./cli/index.mjs pull

# 5. Save habits/memories or log tasks from terminal
node ./cli/index.mjs memory add "Prefer minimal surgical diffs" --category habit
node ./cli/index.mjs task add "Ship Open Agent Vault MVP" --status done
```

---

## Connect via MCP / 接入 AI Agent（MCP）

Add the following to your Antigravity / Claude Code / Cursor / Codex MCP config:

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

Exposed MCP tools:
- `vault_list_items` / `vault_get_item` / `vault_put_item`
- `memory_save` / `memory_search`
- `task_log` / `task_list`

---

## License

MIT
