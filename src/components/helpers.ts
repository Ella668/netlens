export function esc(v: unknown): string {
  return String(v ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function scoreTone(score: number): "ok" | "warn" | "danger" {
  if (score >= 80) return "ok";
  if (score >= 55) return "warn";
  return "danger";
}

export function severityLabel(sev: string): string {
  switch (sev) {
    case "critical":
      return "严重";
    case "warning":
      return "建议优化";
    case "info":
      return "提示";
    case "ok":
      return "正常";
    default:
      return sev;
  }
}

export function severityBadgeClass(sev: string): string {
  switch (sev) {
    case "critical":
      return "danger";
    case "warning":
      return "warn";
    case "info":
      return "accent";
    case "ok":
      return "ok";
    default:
      return "muted";
  }
}

export function fmtMs(ms: number | undefined, fallback = "-"): string {
  if (ms === undefined || ms === null || ms <= 0) return fallback;
  return `${ms.toFixed(1)} ms`;
}

export function fmtTime(iso: string): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString("zh-CN", { hour12: false });
}
