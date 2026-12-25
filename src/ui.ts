import { DASHBOARD_CLIENT_SCRIPT as J } from "./ui/client";
import { renderDashboardMarkup as M } from "./ui/markup";
import { DASHBOARD_STYLES as S } from "./ui/styles";
const e = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
export function renderDashboardHtml(v: string, o?: { nonce?: string }): string {
  const s = e(v), n = o?.nonce ? ` nonce="${e(o.nonce)}"` : "";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><meta name="color-scheme" content="dark"/><title>${s}</title><style${n}>${S}</style></head><body>${M(s)}<script${n}>${J}</script></body></html>`;
}
