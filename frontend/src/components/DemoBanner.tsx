import type { Overview } from "../api/types";

export function DemoBanner({ overview }: { overview: Overview | undefined }) {
  if (!overview?.demo_data_present) return null;
  const assets = overview.assets_by_source.demo;
  const findings = overview.findings_by_source.demo;
  return (
    <div className="demo-banner" role="status">
      <strong>Demo data present.</strong>
      <span>
        {assets} demo asset{assets === 1 ? "" : "s"} and {findings} demo finding
        {findings === 1 ? "" : "s"} are fictional devices paired with real CVE records, marked{" "}
        <em>Demo</em> throughout. Remove them with <code>python -m app.demo clear</code>.
      </span>
    </div>
  );
}
