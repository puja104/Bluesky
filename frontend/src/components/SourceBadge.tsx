import type { DataSource } from "../api/types";

/**
 * Marks where a record came from. Demo data always gets a visible badge so it
 * can never be mistaken for a real scan result.
 */
export function SourceBadge({ source }: { source: DataSource }) {
  if (source === "demo") {
    return (
      <span className="badge pill demo" title="Demonstration data: fictional, not a real result">
        Demo
      </span>
    );
  }
  const label = { manual: "Manual", scan: "Scan", import: "Import" }[source] ?? source;
  return (
    <span className="badge pill" title={source === "scan" ? "Found by a real scan" : undefined}>
      {label}
    </span>
  );
}

export function KevBadge() {
  return (
    <span className="badge pill kev" title="Listed in CISA's Known Exploited Vulnerabilities catalogue">
      Actively exploited
    </span>
  );
}
