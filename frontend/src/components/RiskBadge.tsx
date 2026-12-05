import type { AssetRiskLevel, Severity } from "../api/types";
import { levelLabel } from "../format";

type Level = AssetRiskLevel | Severity;

const COLOR_VAR: Record<string, string> = {
  critical: "var(--risk-critical)",
  high: "var(--risk-high)",
  medium: "var(--risk-medium)",
  low: "var(--risk-low)",
  none: "var(--risk-none)",
  not_assessed: "var(--risk-not-assessed)",
  unknown: "var(--risk-not-assessed)",
};

/**
 * A distinct shape per level, so the level never relies on colour alone:
 * critical = octagon with "!", high = triangle, medium = diamond, low = small dot,
 * none = tick, not assessed / not scored = hollow circle.
 */
export function LevelIcon({ level, size = 14 }: { level: Level; size?: number }) {
  const fill = COLOR_VAR[level] ?? "var(--risk-not-assessed)";
  let shape;
  switch (level) {
    case "critical":
      shape = (
        <>
          <polygon points="5,0.5 11,0.5 15.5,5 15.5,11 11,15.5 5,15.5 0.5,11 0.5,5" style={{ fill }} />
          <path d="M8 4v4.8" stroke="#ffffff" strokeWidth="2" strokeLinecap="round" />
          <circle cx="8" cy="11.6" r="1.15" fill="#ffffff" />
        </>
      );
      break;
    case "high":
      shape = <polygon points="8,1 15.5,14.5 0.5,14.5" style={{ fill }} />;
      break;
    case "medium":
      shape = <polygon points="8,0.5 15.5,8 8,15.5 0.5,8" style={{ fill }} />;
      break;
    case "low":
      shape = <circle cx="8" cy="8" r="4.5" style={{ fill }} />;
      break;
    case "none":
      shape = (
        <>
          <circle cx="8" cy="8" r="7.5" style={{ fill }} />
          <path d="m4.5 8.2 2.3 2.3 4.7-4.9" fill="none" stroke="#ffffff" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
        </>
      );
      break;
    default:
      shape = <circle cx="8" cy="8" r="6" fill="none" style={{ stroke: fill }} strokeWidth="2" />;
  }
  return (
    <svg className="status-icon" width={size} height={size} viewBox="0 0 16 16" aria-hidden="true">
      {shape}
    </svg>
  );
}

export function RiskBadge({ level, score }: { level: Level | null | undefined; score?: number | null }) {
  if (!level) return <span className="muted">—</span>;
  return (
    <span className="badge">
      <LevelIcon level={level} />
      {levelLabel(level)}
      {score !== undefined && score !== null && <span className="risk-score">{score.toFixed(1)}</span>}
    </span>
  );
}
