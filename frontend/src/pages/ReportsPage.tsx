import { useState } from "react";

import { API_BASE, query } from "../api/client";
import type { Overview } from "../api/types";
import { useApi } from "../api/useApi";

const FORMATS = [
  {
    format: "pdf",
    title: "PDF report",
    description: "The full report, ready to print or send: summary, priority actions, assets, every finding in detail, scope, scans and methodology.",
  },
  {
    format: "html",
    title: "HTML report",
    description: "The same report as a single web page, with clickable links. Opens in any browser.",
  },
  {
    format: "csv",
    title: "Findings (CSV)",
    description: "One row per finding, for spreadsheets. Cells are protected against formula injection.",
  },
] as const;

/** Build the download URL for a report. Exported for tests. */
export function reportUrl(format: string, includeDemo: boolean, organisation: string): string {
  return (
    `${API_BASE}/reports/security` +
    query({ format, include_demo: includeDemo ? "true" : undefined, organisation: organisation.trim() })
  );
}

export function ReportsPage() {
  const overview = useApi<Overview>("/overview");
  const [organisation, setOrganisation] = useState("");
  const [includeDemo, setIncludeDemo] = useState(false);

  const o = overview.data;
  const demoPresent = o?.demo_data_present ?? false;
  const realAssets = o ? o.assets_total - o.assets_by_source.demo : 0;

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Reports</h1>
          <p>Download a security assessment report built from the current data.</p>
        </div>
      </div>

      <div className="stack">
        <section className="card" aria-labelledby="report-options">
          <h2 id="report-options">Options</h2>
          <div className="form-grid">
            <div className="field">
              <label htmlFor="report-org">Organisation name (optional)</label>
              <input
                id="report-org"
                maxLength={100}
                value={organisation}
                placeholder="Printed on the report"
                onChange={(e) => setOrganisation(e.target.value.replace(/[\u0000-\u001f\u007f]/g, ""))}
              />
            </div>
          </div>
          {demoPresent && (
            <div className="field" style={{ flexDirection: "row", alignItems: "center", gap: "0.5rem" }}>
              <input
                id="report-demo"
                type="checkbox"
                checked={includeDemo}
                onChange={(e) => setIncludeDemo(e.target.checked)}
              />
              <label htmlFor="report-demo">Include demo data (every page will be marked as demonstration data)</label>
            </div>
          )}
          {o && realAssets === 0 && !includeDemo && (
            <p className="message info small">
              There is no real data yet, so the report will be empty
              {demoPresent ? " unless you include the demo data" : ""}. Scan an authorized network first.
            </p>
          )}
        </section>

        <div className="grid grid-2">
          {FORMATS.map((item) => (
            <section key={item.format} className="card" aria-labelledby={`report-${item.format}`}>
              <h2 id={`report-${item.format}`}>{item.title}</h2>
              <p className="small muted">{item.description}</p>
              <a className="button primary-link" href={reportUrl(item.format, includeDemo, organisation)} download>
                Download {item.format.toUpperCase()}
              </a>
            </section>
          ))}
        </div>

        <p className="small muted">
          Reports describe weaknesses in your systems. Store and share them as confidential documents.
        </p>
      </div>
    </>
  );
}
