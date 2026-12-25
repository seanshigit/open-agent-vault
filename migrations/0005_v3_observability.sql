-- Open Agent Vault D1 Schema: v3 Observability, MCP Rollups & Edge Auth Guard
-- Strictly additive migration mirrored verbatim in src/db/schema.ts (ensureSchema).

CREATE TABLE IF NOT EXISTS telemetry_events (
  id TEXT PRIMARY KEY,
  ts TEXT NOT NULL,
  cmd TEXT NOT NULL,
  sub TEXT NOT NULL DEFAULT '',
  duration_ms INTEGER NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
  ok INTEGER NOT NULL CHECK (ok IN (0, 1)),
  error_category TEXT NOT NULL DEFAULT '',
  http_retries INTEGER NOT NULL DEFAULT 0 CHECK (http_retries >= 0),
  proxy_active INTEGER NOT NULL DEFAULT 0 CHECK (proxy_active IN (0, 1)),
  mode TEXT NOT NULL DEFAULT '' CHECK (mode IN ('', 'fast', 'full', 'noop')),
  client_hash TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_telemetry_events_ts
  ON telemetry_events (ts DESC);

CREATE TABLE IF NOT EXISTS mcp_usage_hourly (
  hour_bucket TEXT NOT NULL,
  tool TEXT NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('read', 'write')),
  actor TEXT NOT NULL,
  call_count INTEGER NOT NULL DEFAULT 0,
  error_count INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (hour_bucket, tool, actor)
);

CREATE INDEX IF NOT EXISTS idx_mcp_usage_hourly_bucket
  ON mcp_usage_hourly (hour_bucket DESC);

CREATE TABLE IF NOT EXISTS auth_rate_limits (
  client_key TEXT PRIMARY KEY,
  bucket TEXT NOT NULL CHECK (bucket IN ('auth', 'share')),
  fail_count INTEGER NOT NULL DEFAULT 0,
  window_start_ms INTEGER NOT NULL DEFAULT 0,
  blocked_until_ms INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_blocked
  ON auth_rate_limits (blocked_until_ms);

CREATE INDEX IF NOT EXISTS idx_audit_logs_action_created
  ON audit_logs (action, created_at DESC);
