import type { AssetRiskLevel, FindingStatus, RiskLevel } from "./api/types";

export const RISK_LEVELS: RiskLevel[] = ["critical", "high", "medium", "low"];
export const ASSET_RISK_LEVELS: AssetRiskLevel[] = [...RISK_LEVELS, "none", "not_assessed"];

const LEVEL_LABELS: Record<string, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  none: "No open findings",
  not_assessed: "Not assessed",
  unknown: "Not scored",
};

export function levelLabel(level: string): string {
  return LEVEL_LABELS[level] ?? level;
}

const STATUS_LABELS: Record<FindingStatus, string> = {
  open: "Open",
  resolved: "Resolved",
  accepted_risk: "Accepted risk",
  false_positive: "False positive",
};

export function statusLabel(status: FindingStatus): string {
  return STATUS_LABELS[status] ?? status;
}

export function humanize(value: string): string {
  const text = value.replace(/_/g, " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function formatDate(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value.length === 10 ? `${value}T00:00:00` : value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleDateString(undefined, { dateStyle: "medium" });
}

export function hostLabel(hostname: string | null | undefined, ip: string): string {
  return hostname ? `${hostname} (${ip})` : ip;
}

/** Only http(s) links are rendered; anything else (javascript:, data:) is dropped. */
export function safeUrl(url: string): string | null {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.href : null;
  } catch {
    return null;
  }
}
