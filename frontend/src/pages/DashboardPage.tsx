import { Link } from "react-router-dom";

import type { FindingStatus, Overview, RiskSummary } from "../api/types";
import { useApi } from "../api/useApi";
import { LevelBarChart } from "../components/LevelBarChart";
import { ErrorMessage, Loading } from "../components/Messages";
import { RiskBadge } from "../components/RiskBadge";
import { KevBadge, SourceBadge } from "../components/SourceBadge";
import { StatTile } from "../components/StatTile";
import {
  ASSET_RISK_LEVELS,
  RISK_LEVELS,
  formatDate,
  formatDateTime,
  hostLabel,
  levelLabel,
  statusLabel,
} from "../format";

export function DashboardPage() {
  const summary = useApi<RiskSummary>("/risk/summary");
  const overview = useApi<Overview>("/overview");

  const error = summary.error ?? overview.error;
  if (error) {
    return (
      <ErrorMessage
        error={error}
        onRetry={() => {
          summary.reload();
          overview.reload();
        }}
      />
    );
  }
  if (!summary.data || !overview.data) return <Loading what="Loading the dashboard" />;

  const s = summary.data;
  const o = overview.data;

  if (s.assets_total === 0) return <GettingStarted />;

  const notAssessed = s.assets_by_risk_level.not_assessed;
  const findingRows = RISK_LEVELS.map((level) => ({ level, count: s.open_findings_by_risk_level[level] }));
  const assetRows = ASSET_RISK_LEVELS.map((level) => ({ level, count: s.assets_by_risk_level[level] }));

  return (
    <div className={summary.loading ? "loading-dim" : undefined}>
      <div className="page-header">
        <div>
          <h1>Security dashboard</h1>
          <p>Open vulnerabilities ranked by risk to your business, and what to fix first.</p>
        </div>
      </div>

      {s.known_exploited_open > 0 && (
        <div className="message error" role="alert" style={{ marginBottom: "1rem" }}>
          <strong>
            {s.known_exploited_open} open finding{s.known_exploited_open === 1 ? " is" : "s are"} being
            actively exploited by attackers
          </strong>{" "}
          (listed in CISA&apos;s Known Exploited Vulnerabilities catalogue). Deal with these first.
        </div>
      )}

      <section className="kpis" aria-label="Key figures">
        <StatTile
          label="Open findings"
          value={s.open_findings}
          note={`${s.open_findings_by_risk_level.critical} critical, ${s.open_findings_by_risk_level.high} high risk`}
        />
        <StatTile label="Actively exploited" value={s.known_exploited_open} note="Listed by CISA as exploited" />
        <StatTile
          label="Assets assessed"
          value={`${s.assets_assessed} of ${s.assets_total}`}
          note={notAssessed ? `${notAssessed} never scanned and assessed` : "All assets assessed"}
        />
        <StatTile
          label="Last completed scan"
          value={o.scans_by_status.completed ? formatDate(o.last_scan_finished_at) : "None yet"}
          note={
            o.scans_by_status.completed
              ? `${formatDateTime(o.last_scan_finished_at)} · ${o.scans_total} scan${o.scans_total === 1 ? "" : "s"} in total`
              : "Scans only ever show real results"
          }
        />
      </section>

      <div className="grid grid-2" style={{ marginBottom: "1rem" }}>
        <LevelBarChart
          title="Open findings by risk level"
          subtitle="Risk combines NVD's CVSS score with your context (asset importance, exposure, active exploitation)."
          rows={findingRows}
          unit={["finding", "findings"]}
          description={`Open findings by risk level: ${findingRows.map((r) => `${levelLabel(r.level)} ${r.count}`).join(", ")}.`}
        />
        <LevelBarChart
          title="Assets by risk level"
          subtitle="Each asset takes the level of its riskiest open finding. Not assessed means never checked, not safe."
          rows={assetRows}
          unit={["asset", "assets"]}
          description={`Assets by risk level: ${assetRows.map((r) => `${levelLabel(r.level)} ${r.count}`).join(", ")}.`}
        />
      </div>

      <div className="stack">
        <FixFirst summary={s} />
        <div className="grid grid-2">
          <RiskiestAssets summary={s} />
          <FindingsByStatus counts={s.findings_by_status} />
        </div>
      </div>
    </div>
  );
}

function FixFirst({ summary }: { summary: RiskSummary }) {
  return (
    <section className="card" aria-labelledby="fix-first">
      <div className="card-header">
        <div>
          <h2 id="fix-first">Fix first</h2>
          <p>The highest-risk open findings. Open one for why it matters and what to do.</p>
        </div>
        <Link to="/findings">All findings</Link>
      </div>
      {summary.top_findings.length === 0 ? (
        <p className="empty">No open findings.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Risk</th>
                <th scope="col">Vulnerability</th>
                <th scope="col">Asset</th>
                <th scope="col">Service</th>
                <th scope="col">Source</th>
              </tr>
            </thead>
            <tbody>
              {summary.top_findings.map((f) => (
                <tr key={f.finding_id}>
                  <td>
                    <RiskBadge level={f.risk_level} score={f.risk_score} />
                  </td>
                  <td>
                    <div className="row">
                      <Link to={`/findings/${f.finding_id}`}>{f.cve_id}</Link>
                      {f.known_exploited && <KevBadge />}
                    </div>
                  </td>
                  <td>
                    <Link to={`/assets/${f.asset_id}`}>{hostLabel(f.asset_hostname, f.asset_ip)}</Link>
                  </td>
                  <td>
                    {f.product ?? "Unknown"} <span className="muted">{`${f.port}/${f.protocol}`}</span>
                  </td>
                  <td>
                    <SourceBadge source={f.source} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function RiskiestAssets({ summary }: { summary: RiskSummary }) {
  return (
    <section className="card" aria-labelledby="riskiest-assets">
      <div className="card-header">
        <div>
          <h2 id="riskiest-assets">Riskiest assets</h2>
          <p>Assets with open findings, highest risk first.</p>
        </div>
        <Link to="/assets">All assets</Link>
      </div>
      {summary.riskiest_assets.length === 0 ? (
        <p className="empty">No assets have open findings.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Asset</th>
                <th scope="col">Risk</th>
                <th scope="col" className="num">
                  Open
                </th>
              </tr>
            </thead>
            <tbody>
              {summary.riskiest_assets.map((a) => (
                <tr key={a.asset_id}>
                  <td>
                    <div className="row">
                      <Link to={`/assets/${a.asset_id}`}>{a.hostname ?? a.ip_address}</Link>
                      <SourceBadge source={a.source} />
                    </div>
                  </td>
                  <td>
                    <RiskBadge level={a.risk_level} score={a.risk_score} />
                  </td>
                  <td className="num">{a.open_findings}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function FindingsByStatus({ counts }: { counts: Record<FindingStatus, number> }) {
  const statuses = Object.keys(counts) as FindingStatus[];
  return (
    <section className="card" aria-labelledby="by-status">
      <div className="card-header">
        <div>
          <h2 id="by-status">Findings by status</h2>
          <p>Accepted risks and false positives need a note explaining why.</p>
        </div>
      </div>
      <table>
        <tbody>
          {statuses.map((status) => (
            <tr key={status}>
              <td>
                <Link to={`/findings?status=${status}`}>{statusLabel(status)}</Link>
              </td>
              <td className="num">{counts[status]}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function GettingStarted() {
  return (
    <div className="card">
      <h1>Welcome to SecureStart</h1>
      <p>There are no assets yet. To get started:</p>
      <ol>
        <li>
          Record a network you are authorized to assess on the <Link to="/scope">Authorized scope</Link> page.
        </li>
        <li>
          Run a scan of it from the <Link to="/scans">Scans</Link> page, then assess the results for known
          vulnerabilities.
        </li>
        <li>
          Or explore with demonstration data: run <code>python -m app.demo seed</code> in the backend folder. Demo
          records are always marked <em>Demo</em>.
        </li>
      </ol>
    </div>
  );
}
