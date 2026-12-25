export function renderDashboardHtml(vaultName: string): string {
  const safeName = vaultName
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${safeName}</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0b0e14;
      --panel: #121722;
      --panel-2: #181f2e;
      --border: #263044;
      --text: #e6edf7;
      --muted: #8b9bb4;
      --accent: #4f8cff;
      --accent-2: #22c55e;
      --danger: #ef4444;
      --warn: #f59e0b;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--sans);
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 14px 24px;
      border-bottom: 1px solid var(--border);
      background: var(--panel);
      position: sticky;
      top: 0;
      z-index: 10;
    }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; }
    .badge {
      font-size: 11px;
      padding: 2px 8px;
      border-radius: 999px;
      background: rgba(79, 140, 255, 0.15);
      color: #8ab4ff;
      border: 1px solid rgba(79, 140, 255, 0.35);
    }
    main { max-width: 1120px; margin: 0 auto; padding: 24px; }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px;
      margin-bottom: 16px;
    }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 18px; }
    .stat { background: var(--panel-2); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
    .stat .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
    .stat .num { font-size: 26px; font-weight: 700; margin-top: 4px; }
    .tabs { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 18px; }
    .tab {
      background: var(--panel);
      color: var(--muted);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 14px;
      cursor: pointer;
      font-size: 13px;
      font-weight: 600;
    }
    .tab.active { background: var(--accent); color: #fff; border-color: var(--accent); }
    .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
    input, textarea, select {
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 9px 12px;
      font-family: inherit;
      font-size: 13px;
    }
    textarea { width: 100%; min-height: 140px; font-family: var(--mono); }
    button {
      background: var(--accent);
      color: #fff;
      border: none;
      border-radius: 8px;
      padding: 9px 14px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
    }
    button.secondary { background: var(--panel-2); border: 1px solid var(--border); color: var(--text); }
    button.danger { background: rgba(239, 68, 68, 0.16); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.35); }
    .item {
      border: 1px solid var(--border);
      background: var(--panel-2);
      border-radius: 10px;
      padding: 14px;
      margin-bottom: 10px;
    }
    .item-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
    .meta { font-size: 12px; color: var(--muted); font-family: var(--mono); }
    pre {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      overflow-x: auto;
      font-family: var(--mono);
      font-size: 12px;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .pill {
      display: inline-block;
      font-size: 11px;
      padding: 2px 8px;
      border-radius: 999px;
      border: 1px solid var(--border);
      color: var(--muted);
      margin-right: 6px;
    }
    .pill.done { color: #86efac; border-color: rgba(34, 197, 94, 0.4); }
    .pill.in_progress { color: #fcd34d; border-color: rgba(245, 158, 11, 0.4); }
    .hidden { display: none; }
    .toast {
      position: fixed; bottom: 20px; right: 20px;
      background: var(--panel-2); border: 1px solid var(--accent);
      padding: 10px 14px; border-radius: 8px; font-size: 13px;
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span>${safeName}</span>
      <span class="badge">Cloudflare Workers · D1 + R2 · MCP</span>
    </div>
    <div class="row">
      <input id="e2eePass" type="password" placeholder="E2EE passphrase (optional)" class="hidden" style="width:185px" />
      <button id="e2eeDecryptBtn" class="secondary hidden">Decrypt E2EE</button>
      <button id="exportBundleBtn" class="secondary hidden">Export AI Bundle</button>
      <button id="refreshBtn" class="secondary hidden">Refresh</button>
      <button id="logoutBtn" class="secondary hidden">Disconnect</button>
    </div>
  </header>

  <main>
    <section id="authCard" class="card">
      <h2 style="margin-top:0">Connect to Your Vault</h2>
      <p style="color:var(--muted);margin-top:0">Enter your <code>VAULT_API_KEY</code> (stored locally in your browser's <code>localStorage</code>).</p>
      <div class="row">
        <input id="tokenInput" type="password" placeholder="Paste VAULT_API_KEY..." style="flex:1;min-width:240px" />
        <button id="connectBtn">Connect</button>
      </div>
    </section>

    <section id="app" class="hidden">
      <div class="grid" id="statsGrid"></div>

      <div class="tabs">
        <button class="tab active" data-tab="items">Skills / Rules / Knowledge</button>
        <button class="tab" data-tab="projects">Projects</button>
        <button class="tab" data-tab="contexts">Contexts</button>
        <button class="tab" data-tab="memories">Memories & Habits</button>
        <button class="tab" data-tab="tasks">Tasks</button>
        <button class="tab" data-tab="connect">MCP & CLI Setup</button>
      </div>

      <div id="tab-items">
        <div class="card">
          <div class="row" style="margin-bottom:12px">
            <select id="itemKindFilter">
              <option value="">All kinds</option>
              <option value="skill">Skills</option>
              <option value="rule">Rules</option>
              <option value="knowledge">Knowledge</option>
            </select>
            <input id="itemQuery" placeholder="Search slug, title, preview..." style="flex:1;min-width:200px" />
            <button id="itemSearchBtn" class="secondary">Search</button>
            <button id="toggleNewItemBtn">+ New Asset</button>
          </div>
          <div id="newItemForm" class="hidden" style="margin-top:12px;border-top:1px solid var(--border);padding-top:12px">
            <div class="row" style="margin-bottom:8px">
              <select id="newItemKind">
                <option value="rule">rule</option>
                <option value="skill">skill</option>
                <option value="knowledge">knowledge</option>
              </select>
              <input id="newItemSlug" placeholder="slug (e.g. codex/AGENTS.md)" style="flex:1" />
              <input id="newItemTarget" placeholder="local target path (optional)" style="flex:1" />
            </div>
            <textarea id="newItemContent" placeholder="Markdown content..."></textarea>
            <div class="row" style="margin-top:8px">
              <button id="saveItemBtn">Save Asset</button>
            </div>
          </div>
        </div>
        <div id="itemsList"></div>
      </div>

      <div id="tab-projects" class="hidden">
        <div class="card">
          <div class="row">
            <input id="projSearchQuery" placeholder="Search indexed symbols, paths, or code..." style="flex:1;min-width:220px" />
            <button id="projSearchBtn" class="secondary">Search Index</button>
          </div>
          <div id="projSearchResults" style="margin-top:12px"></div>
        </div>
        <div id="projFileViewer" class="card hidden">
          <div class="item-head" style="margin-bottom:8px">
            <strong id="projFileTitle"></strong>
            <button id="closeProjFileBtn" class="secondary">Close</button>
          </div>
          <pre id="projFileContent"></pre>
        </div>
        <div id="projectsList"></div>
      </div>

      <div id="tab-contexts" class="hidden">
        <div class="card">
          <div class="row" style="margin-bottom:10px">
            <input id="ctxQuery" placeholder="Search contexts by slug, title, summary..." style="flex:1;min-width:200px" />
            <button id="ctxSearchBtn" class="secondary">Search</button>
            <button id="toggleNewCtxBtn">+ Save Context</button>
          </div>
          <div id="newCtxForm" class="hidden" style="margin-top:12px;border-top:1px solid var(--border);padding-top:12px">
            <div class="row" style="margin-bottom:8px">
              <input id="ctxSlug" placeholder="slug (e.g. oav-handoff)" style="flex:1" />
              <input id="ctxTitle" placeholder="title (optional)" style="flex:1" />
              <input id="ctxProject" placeholder="project (optional)" style="flex:1" />
            </div>
            <input id="ctxSummary" placeholder="Short summary for quick AI recall (optional)" style="width:100%;margin-bottom:8px" />
            <textarea id="ctxContent" placeholder="Paste conversation summary, architecture context, or working notes..."></textarea>
            <div class="row" style="margin-top:8px">
              <label style="font-size:13px;color:var(--muted);display:flex;align-items:center;gap:6px">
                <input id="ctxAppend" type="checkbox" /> Append to existing
              </label>
              <button id="saveCtxBtn">Save Context</button>
            </div>
          </div>
        </div>
        <div id="ctxShareBox" class="card hidden">
          <div class="item-head">
            <strong>Read-Only AI Share URL (shown once — paste into ChatGPT / Gemini / Claude)</strong>
            <button id="closeCtxShareBtn" class="secondary">Close</button>
          </div>
          <pre id="ctxShareUrl" style="margin-top:8px"></pre>
        </div>
        <div id="contextsList"></div>
      </div>

      <div id="tab-memories" class="hidden">
        <div class="card">
          <div class="row" style="margin-bottom:8px">
            <input id="memCategory" value="habit" placeholder="category" style="width:140px" />
            <input id="memContent" placeholder="Add a coding habit, preference, or decision..." style="flex:1;min-width:240px" />
            <button id="addMemBtn">Save Memory</button>
          </div>
        </div>
        <div id="memoriesList"></div>
      </div>

      <div id="tab-tasks" class="hidden">
        <div class="card">
          <div class="row" style="margin-bottom:8px">
            <input id="taskTitle" placeholder="Task title..." style="flex:2;min-width:220px" />
            <input id="taskProject" placeholder="project (optional)" style="flex:1;min-width:140px" />
            <select id="taskStatus">
              <option value="open">open</option>
              <option value="in_progress">in_progress</option>
              <option value="done">done</option>
            </select>
            <button id="addTaskBtn">Log Task</button>
          </div>
          <input id="taskNotes" placeholder="Notes / outcome..." style="width:100%" />
        </div>
        <div id="tasksList"></div>
      </div>

      <div id="tab-connect" class="hidden">
        <div class="card">
          <h3 style="margin-top:0">MCP Endpoint (Antigravity / Claude Code / Codex / Cursor)</h3>
          <pre id="mcpSnippet"></pre>
          <h3>Local Sync CLI</h3>
          <pre id="cliSnippet"></pre>
        </div>
      </div>
    </section>
  </main>

  <div id="toast" class="toast hidden"></div>

  <script>
    const TOKEN_KEY = "oav_api_key";
    const $ = (id) => document.getElementById(id);
    const toast = (msg) => {
      const el = $("toast");
      el.textContent = msg;
      el.classList.remove("hidden");
      setTimeout(() => el.classList.add("hidden"), 2600);
    };

    function getToken() { return localStorage.getItem(TOKEN_KEY) || ""; }

    async function api(path, opts = {}) {
      const res = await fetch(path, {
        ...opts,
        headers: {
          "Content-Type": "application/json",
          "Authorization": "Bearer " + getToken(),
          ...(opts.headers || {}),
        },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
      return data;
    }

    function esc(s) {
      return String(s ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    async function loadAll() {
      const summary = await api("/api/summary");
      const c = summary.counts;
      $("statsGrid").innerHTML = [
        ["Skills", c.skills],
        ["Rules", c.rules],
        ["Knowledge", c.knowledge],
        ["Projects", c.projects ?? 0],
        ["Contexts", c.contexts ?? 0],
        ["Memories", c.memories],
        ["Tasks", c.tasks],
      ].map(([l, n]) => '<div class="stat"><div class="label">' + l + '</div><div class="num">' + n + '</div></div>').join("");

      await Promise.all([loadItems(), loadProjects(), loadContexts(), loadMemories(), loadTasks()]);

      const origin = location.origin;
      $("mcpSnippet").textContent = JSON.stringify({
        mcpServers: {
          "open-agent-vault": {
            url: origin + "/mcp",
            headers: { Authorization: "Bearer <YOUR_VAULT_API_KEY>" }
          }
        }
      }, null, 2);
      $("cliSnippet").textContent =
        "npx oav init --url " + origin + " --token <YOUR_VAULT_API_KEY>\\n" +
        "npx oav status\\n" +
        "npx oav push\\n" +
        "npx oav pull\\n" +
        "npx oav drive detect\\n" +
        "npx oav drive push --all";
    }

    async function loadItems() {
      const kind = $("itemKindFilter").value;
      const q = $("itemQuery").value.trim();
      const params = new URLSearchParams();
      if (kind) params.set("kind", kind);
      if (q) params.set("q", q);
      const { items } = await api("/api/items?" + params.toString());
      $("itemsList").innerHTML = items.length ? items.map((it) =>
        '<div class="item">' +
          '<div class="item-head">' +
            '<div><span class="pill">' + esc(it.kind) + '</span><strong>' + esc(it.slug) + '</strong></div>' +
            '<div class="row">' +
              '<span class="meta">v' + it.version + ' · ' + esc(it.sourceDevice) + ' · ' + esc(it.updatedAt.slice(0,16)) + '</span>' +
              '<button class="secondary" data-action="view-item" data-kind="' + esc(it.kind) + '" data-slug="' + esc(it.slug) + '">View</button>' +
              '<button class="danger" data-action="del-item" data-kind="' + esc(it.kind) + '" data-slug="' + esc(it.slug) + '">Delete</button>' +
            '</div>' +
          '</div>' +
          (it.targetPath ? '<div class="meta" style="margin-top:4px">local: ' + esc(it.targetPath) + '</div>' : '') +
          '<pre style="margin-top:8px">' + esc(it.preview) + '</pre>' +
        '</div>'
      ).join("") : '<div class="card" style="color:var(--muted)">No synced assets yet. Use CLI <code>oav push</code> or click "+ New Asset".</div>';
    }

    async function viewItem(kind, slug) {
      const { item } = await api("/api/items/" + encodeURIComponent(kind) + "/" + encodeURIComponent(slug));
      $("newItemForm").classList.remove("hidden");
      $("newItemKind").value = item.kind;
      $("newItemSlug").value = item.slug;
      $("newItemTarget").value = item.targetPath || "";
      $("newItemContent").value = item.content || "";
      window.scrollTo({ top: 0, behavior: "smooth" });
    }

    async function delItem(kind, slug) {
      if (!confirm("Delete " + kind + "/" + slug + "?")) return;
      await api("/api/items/" + encodeURIComponent(kind) + "/" + encodeURIComponent(slug), { method: "DELETE" });
      toast("Deleted " + slug);
      await loadAll();
    }

    async function loadMemories() {
      const { memories } = await api("/api/memories");
      $("memoriesList").innerHTML = memories.length ? memories.map((m) =>
        '<div class="item"><div class="item-head">' +
          '<div><span class="pill">' + esc(m.category) + '</span><span>' + esc(m.content) + '</span></div>' +
          '<div class="row"><span class="meta">' + esc(m.sourceAgent) + '</span>' +
          '<button class="danger" data-action="del-mem" data-id="' + esc(m.id) + '">Delete</button></div>' +
        '</div></div>'
      ).join("") : '<div class="card" style="color:var(--muted)">No memories yet.</div>';
    }

    async function delMem(id) {
      await api("/api/memories/" + encodeURIComponent(id), { method: "DELETE" });
      toast("Memory deleted");
      await loadAll();
    }

    async function loadTasks() {
      const { tasks } = await api("/api/tasks");
      $("tasksList").innerHTML = tasks.length ? tasks.map((t) =>
        '<div class="item"><div class="item-head">' +
          '<div><span class="pill ' + esc(t.status) + '">' + esc(t.status) + '</span><strong>' + esc(t.title) + '</strong>' +
          (t.project ? ' <span class="meta">[' + esc(t.project) + ']</span>' : '') + '</div>' +
          '<div class="row"><span class="meta">' + esc(t.updatedAt.slice(0,16)) + '</span>' +
          '<button class="danger" data-action="del-task" data-id="' + esc(t.id) + '">Delete</button></div>' +
        '</div>' + (t.notes ? '<div style="margin-top:6px;color:var(--muted);font-size:13px">' + esc(t.notes) + '</div>' : '') + '</div>'
      ).join("") : '<div class="card" style="color:var(--muted)">No tasks logged yet.</div>';
    }

    async function delTask(id) {
      await api("/api/tasks/" + encodeURIComponent(id), { method: "DELETE" });
      toast("Task deleted");
      await loadAll();
    }

    async function loadProjects() {
      const { projects } = await api("/api/projects");
      $("projectsList").innerHTML = projects.length ? projects.map((p) =>
        '<div class="item">' +
          '<div class="item-head">' +
            '<div><span class="pill">project</span><strong>' + esc(p.slug) + '</strong>' +
            (p.description ? ' <span class="meta">— ' + esc(p.description) + '</span>' : '') + '</div>' +
            '<div class="row">' +
              '<span class="meta">' + p.fileCount + ' files · ' + Math.round(p.totalBytes / 1024) + ' KB · ' + esc(p.updatedAt.slice(0,16)) + '</span>' +
              '<button class="secondary" data-action="view-proj" data-project="' + esc(p.slug) + '">Files</button>' +
              '<button class="danger" data-action="del-proj" data-project="' + esc(p.slug) + '">Delete</button>' +
            '</div>' +
          '</div>' +
          '<div id="proj-files-' + esc(p.slug) + '" class="hidden" style="margin-top:8px"></div>' +
        '</div>'
      ).join("") : '<div class="card" style="color:var(--muted)">No cloud projects yet. Run <code>oav project push .</code> in a local repo.</div>';
    }

    async function viewProjectFiles(slug) {
      const box = document.getElementById("proj-files-" + slug);
      if (!box) return;
      if (!box.classList.contains("hidden")) { box.classList.add("hidden"); return; }
      const { files } = await api("/api/projects/" + encodeURIComponent(slug) + "?compact=1");
      box.innerHTML = files.map((f) =>
        '<div class="row" style="justify-content:space-between;padding:4px 0;border-top:1px solid var(--border)">' +
          '<span class="meta">' + esc(f.relPath) + (f.symbols ? ' · ' + esc(f.symbols.slice(0, 80)) : '') + '</span>' +
          '<button class="secondary" data-action="view-proj-file" data-project="' + esc(slug) + '" data-path="' + esc(f.relPath) + '">Open</button>' +
        '</div>'
      ).join("") || '<span class="meta">Empty project</span>';
      box.classList.remove("hidden");
    }

    async function viewProjectFile(slug, relPath) {
      const { file } = await api("/api/projects/" + encodeURIComponent(slug) + "/file?path=" + encodeURIComponent(relPath));
      $("projFileTitle").textContent = slug + "/" + relPath + " (" + file.language + ")";
      $("projFileContent").textContent = file.content || "";
      $("projFileViewer").classList.remove("hidden");
      $("projFileViewer").scrollIntoView({ behavior: "smooth" });
    }

    async function delProject(slug) {
      if (!confirm("Delete project " + slug + " and all its cloud files?")) return;
      await api("/api/projects/" + encodeURIComponent(slug), { method: "DELETE" });
      toast("Deleted project " + slug);
      await loadAll();
    }

    async function searchProjects() {
      const q = $("projSearchQuery").value.trim();
      if (!q) { $("projSearchResults").innerHTML = ""; return; }
      const { files } = await api("/api/projects/search?q=" + encodeURIComponent(q));
      $("projSearchResults").innerHTML = files.length ? files.map((f) =>
        '<div class="item" style="margin-bottom:6px"><div class="item-head">' +
          '<div><span class="pill">' + esc(f.projectSlug) + '</span><strong>' + esc(f.relPath) + '</strong>' +
          (f.symbols ? ' <span class="meta">' + esc(f.symbols.slice(0, 80)) + '</span>' : '') + '</div>' +
          '<button class="secondary" data-action="view-proj-file" data-project="' + esc(f.projectSlug) + '" data-path="' + esc(f.relPath) + '">Open</button>' +
        '</div></div>'
      ).join("") : '<div class="meta">No matching indexed files.</div>';
    }

    async function loadContexts() {
      const q = $("ctxQuery").value.trim();
      const qs = q ? "?q=" + encodeURIComponent(q) : "";
      const { contexts } = await api("/api/contexts" + qs);
      $("contextsList").innerHTML = contexts.length ? contexts.map((ctx) =>
        '<div class="item">' +
          '<div class="item-head">' +
            '<div><span class="pill">' + esc(ctx.project || "general") + '</span><strong>' + esc(ctx.title) + '</strong> <span class="meta">(' + esc(ctx.slug) + ' · v' + ctx.version + ')</span>' +
            (ctx.shared ? ' <span class="pill done">shared</span>' : '') + '</div>' +
            '<div class="row">' +
              '<button class="secondary" data-action="copy-ctx" data-slug="' + esc(ctx.slug) + '">Copy for Any AI</button>' +
              '<button class="secondary" data-action="share-ctx" data-slug="' + esc(ctx.slug) + '">Share Link</button>' +
              (ctx.shared ? '<button class="secondary" data-action="revoke-ctx" data-slug="' + esc(ctx.slug) + '">Revoke</button>' : '') +
              '<button class="secondary" data-action="edit-ctx" data-slug="' + esc(ctx.slug) + '">Edit</button>' +
              '<button class="danger" data-action="del-ctx" data-slug="' + esc(ctx.slug) + '">Delete</button>' +
            '</div>' +
          '</div>' +
          (ctx.summary ? '<div style="margin-top:6px;color:var(--muted);font-size:13px">' + esc(ctx.summary) + '</div>' : '') +
          '<pre style="margin-top:8px">' + esc(ctx.preview) + '</pre>' +
        '</div>'
      ).join("") : '<div class="card" style="color:var(--muted)">No saved AI contexts yet. Click "+ Save Context" or use <code>oav context save</code>.</div>';
    }

    async function copyContextForAi(slug) {
      const res = await fetch("/api/contexts/" + encodeURIComponent(slug) + "?format=markdown", {
        headers: { Authorization: "Bearer " + getToken() },
      });
      if (!res.ok) throw new Error("HTTP " + res.status);
      const md = await res.text();
      await navigator.clipboard.writeText(md);
      toast("Copied Markdown context for " + slug);
    }

    async function shareContext(slug) {
      const data = await api("/api/contexts/" + encodeURIComponent(slug) + "/share", { method: "POST" });
      $("ctxShareUrl").textContent = location.origin + data.sharePath;
      $("ctxShareBox").classList.remove("hidden");
      toast("Generated read-only AI share link");
      await loadContexts();
    }

    async function revokeContext(slug) {
      await api("/api/contexts/" + encodeURIComponent(slug) + "/share", { method: "DELETE" });
      toast("Revoked share link for " + slug);
      await loadContexts();
    }

    async function editContext(slug) {
      const { context } = await api("/api/contexts/" + encodeURIComponent(slug));
      $("newCtxForm").classList.remove("hidden");
      $("ctxSlug").value = context.slug;
      $("ctxTitle").value = context.title || "";
      $("ctxProject").value = context.project || "";
      $("ctxSummary").value = context.summary || "";
      $("ctxContent").value = context.content || "";
      $("ctxAppend").checked = false;
      window.scrollTo({ top: 0, behavior: "smooth" });
    }

    async function delContext(slug) {
      if (!confirm("Delete context " + slug + "?")) return;
      await api("/api/contexts/" + encodeURIComponent(slug), { method: "DELETE" });
      toast("Deleted context " + slug);
      await loadAll();
    }

    $("app").addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-action]");
      if (!btn) return;
      const { action, kind, slug, id, project, path } = btn.dataset;
      const run =
        action === "view-item" ? viewItem(kind, slug) :
        action === "del-item" ? delItem(kind, slug) :
        action === "del-mem" ? delMem(id) :
        action === "del-task" ? delTask(id) :
        action === "view-proj" ? viewProjectFiles(project) :
        action === "del-proj" ? delProject(project) :
        action === "view-proj-file" ? viewProjectFile(project, path) :
        action === "copy-ctx" ? copyContextForAi(slug) :
        action === "share-ctx" ? shareContext(slug) :
        action === "revoke-ctx" ? revokeContext(slug) :
        action === "edit-ctx" ? editContext(slug) :
        action === "del-ctx" ? delContext(slug) : null;
      if (run) run.catch((err) => toast(err.message));
    });

    async function connect() {
      const tok = $("tokenInput").value.trim() || getToken();
      if (!tok) return toast("Please enter VAULT_API_KEY");
      localStorage.setItem(TOKEN_KEY, tok);
      try {
        await loadAll();
        $("authCard").classList.add("hidden");
        $("app").classList.remove("hidden");
        $("e2eePass").classList.remove("hidden");
        $("e2eeDecryptBtn").classList.remove("hidden");
        $("exportBundleBtn").classList.remove("hidden");
        $("refreshBtn").classList.remove("hidden");
        $("logoutBtn").classList.remove("hidden");
      } catch (e) {
        localStorage.removeItem(TOKEN_KEY);
        toast("Auth failed: " + e.message);
      }
    }

    async function decryptE2eeEnvelope(envelopeStr, passphrase) {
      const prefix = "oav-e2ee-v1:";
      if (!envelopeStr.startsWith(prefix)) return envelopeStr;
      const envObj = JSON.parse(atob(envelopeStr.slice(prefix.length).trim()));
      const b64ToBytes = (b) => Uint8Array.from(atob(b), (c) => c.charCodeAt(0));
      const enc = new TextEncoder();
      const baseKey = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
      const aesKey = await crypto.subtle.deriveKey(
        { name: "PBKDF2", salt: b64ToBytes(envObj.salt), iterations: envObj.iter || 100000, hash: "SHA-256" },
        baseKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["decrypt"],
      );
      const plain = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: b64ToBytes(envObj.iv) },
        aesKey,
        b64ToBytes(envObj.ct),
      );
      return new TextDecoder().decode(plain);
    }

    $("connectBtn").onclick = connect;
    $("e2eeDecryptBtn").onclick = async () => {
      const pass = $("e2eePass").value;
      if (!pass) return toast("Enter E2EE passphrase first");
      let count = 0;
      for (const el of [$("newItemContent"), $("ctxContent")]) {
        if (el && el.value.startsWith("oav-e2ee-v1:")) {
          try {
            el.value = await decryptE2eeEnvelope(el.value, pass);
            count += 1;
          } catch { return toast("Decryption failed: wrong passphrase"); }
        }
      }
      toast(count ? "Decrypted " + count + " E2EE editor(s)" : "Open an encrypted item/context first");
    };
    $("exportBundleBtn").onclick = async () => {
      try {
        const bundle = await api("/api/export/bundle?manifestOnly=1");
        const keys = [
          ...(bundle.items || []).map((it) => it.r2Key),
          ...(bundle.contexts || []).map((cx) => cx.r2Key),
        ].filter(Boolean);
        const blobs = {};
        const chunks = [];
        for (let i = 0; i < keys.length; i += 25) {
          chunks.push(keys.slice(i, i + 25));
        }
        const chunkResults = await Promise.all(
          chunks.map((chunk) =>
            api("/api/export/blobs", {
              method: "POST",
              body: JSON.stringify({ keys: chunk }),
            }),
          ),
        );
        for (const res of chunkResults) {
          Object.assign(blobs, res.blobs || {});
        }
        for (const it of bundle.items || []) {
          if (it.r2Key && blobs[it.r2Key] !== undefined) it.content = blobs[it.r2Key];
        }
        for (const cx of bundle.contexts || []) {
          if (cx.r2Key && blobs[cx.r2Key] !== undefined) cx.content = blobs[cx.r2Key];
        }
        delete bundle.manifestOnly;
        const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "open-agent-vault-bundle.json";
        a.click();
        URL.revokeObjectURL(url);
        toast("Exported AI bundle JSON (" + keys.length + " blobs)");
      } catch (e) { toast(e.message); }
    };
    $("refreshBtn").onclick = () => loadAll().then(() => toast("Refreshed"));
    $("logoutBtn").onclick = () => { localStorage.removeItem(TOKEN_KEY); location.reload(); };
    $("itemSearchBtn").onclick = loadItems;
    $("itemKindFilter").onchange = loadItems;
    $("projSearchBtn").onclick = () => searchProjects().catch((err) => toast(err.message));
    $("closeProjFileBtn").onclick = () => $("projFileViewer").classList.add("hidden");
    $("ctxSearchBtn").onclick = () => loadContexts().catch((err) => toast(err.message));
    $("toggleNewCtxBtn").onclick = () => $("newCtxForm").classList.toggle("hidden");
    $("closeCtxShareBtn").onclick = () => $("ctxShareBox").classList.add("hidden");
    $("saveCtxBtn").onclick = async () => {
      const slug = $("ctxSlug").value.trim();
      const content = $("ctxContent").value;
      if (!slug || !content.trim()) return toast("Slug and content are required");
      try {
        await api("/api/contexts/" + encodeURIComponent(slug), {
          method: "PUT",
          body: JSON.stringify({
            title: $("ctxTitle").value.trim() || undefined,
            project: $("ctxProject").value.trim(),
            summary: $("ctxSummary").value.trim(),
            content,
            append: $("ctxAppend").checked,
            sourceAgent: "web",
          }),
        });
        toast("Saved context " + slug);
        $("newCtxForm").classList.add("hidden");
        await loadAll();
      } catch (e) { toast(e.message); }
    };
    $("toggleNewItemBtn").onclick = () => $("newItemForm").classList.toggle("hidden");

    $("saveItemBtn").onclick = async () => {
      const kind = $("newItemKind").value;
      const slug = $("newItemSlug").value.trim();
      const targetPath = $("newItemTarget").value.trim();
      const content = $("newItemContent").value;
      if (!slug) return toast("Slug is required");
      try {
        await api("/api/items/" + kind + "/" + encodeURIComponent(slug), {
          method: "PUT",
          body: JSON.stringify({ content, targetPath, sourceDevice: "web" }),
        });
        toast("Saved " + slug);
        $("newItemForm").classList.add("hidden");
        await loadAll();
      } catch (e) { toast(e.message); }
    };

    $("addMemBtn").onclick = async () => {
      const content = $("memContent").value.trim();
      if (!content) return;
      try {
        await api("/api/memories", {
          method: "POST",
          body: JSON.stringify({ category: $("memCategory").value.trim() || "habit", content, sourceAgent: "web" }),
        });
        $("memContent").value = "";
        toast("Memory saved");
        await loadAll();
      } catch (e) { toast(e.message); }
    };

    $("addTaskBtn").onclick = async () => {
      const title = $("taskTitle").value.trim();
      if (!title) return;
      try {
        await api("/api/tasks", {
          method: "POST",
          body: JSON.stringify({
            title,
            project: $("taskProject").value.trim(),
            status: $("taskStatus").value,
            notes: $("taskNotes").value.trim(),
            sourceAgent: "web",
          }),
        });
        $("taskTitle").value = "";
        $("taskNotes").value = "";
        toast("Task logged");
        await loadAll();
      } catch (e) { toast(e.message); }
    };

    document.querySelectorAll(".tab").forEach((btn) => {
      btn.onclick = () => {
        document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        const name = btn.dataset.tab;
        ["items", "projects", "contexts", "memories", "tasks", "connect"].forEach((t) => {
          $("tab-" + t).classList.toggle("hidden", t !== name);
        });
      };
    });

    if (getToken()) connect();
  </script>
</body>
</html>`;
}
