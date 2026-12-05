import { Link, useSearchParams } from "react-router-dom";

import { query } from "../api/client";
import type { Finding, Page } from "../api/types";
import { useApi } from "../api/useApi";
import { ErrorMessage, Loading } from "../components/Messages";
import { Pagination } from "../components/Pagination";
import { RiskBadge } from "../components/RiskBadge";
import { KevBadge, SourceBadge } from "../components/SourceBadge";
import { hostLabel, statusLabel } from "../format";

const PAGE_SIZE = 50;

export function FindingsPage() {
  const [params, setParams] = useSearchParams();
  const status = params.get("status") ?? "open";
  const sort = params.get("sort") ?? "risk";
  const exploited = params.get("known_exploited") ?? "";
  const assetId = params.get("asset_id") ?? "";
  const offset = Number(params.get("offset") ?? 0) || 0;

  const path =
    "/findings" +
    query({
      status: status === "all" ? undefined : status,
      sort,
      known_exploited: exploited || undefined,
      asset_id: assetId || undefined,
      limit: PAGE_SIZE,
      offset,
    });
  const { data, error, loading, reload } = useApi<Page<Finding>>(path);

  const update = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key !== "offset") next.delete("offset");
    setParams(next);
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Findings</h1>
          <p>Known vulnerabilities (CVEs) that apply to software found on your assets.</p>
        </div>
      </div>

      {assetId && (
        <p className="small">
          Showing one asset&apos;s findings.{" "}
          <button type="button" className="link" onClick={() => update("asset_id", "")}>
            Show all assets
          </button>
        </p>
      )}

      <div className="filters" role="search">
        <div className="field">
          <label htmlFor="f-status">Status</label>
          <select id="f-status" value={status} onChange={(e) => update("status", e.target.value)}>
            <option value="open">Open</option>
            <option value="resolved">Resolved</option>
            <option value="accepted_risk">Accepted risk</option>
            <option value="false_positive">False positive</option>
            <option value="all">All</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-sort">Order by</label>
          <select id="f-sort" value={sort} onChange={(e) => update("sort", e.target.value)}>
            <option value="risk">Risk (your context)</option>
            <option value="severity">NVD severity</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-kev">Actively exploited</label>
          <select id="f-kev" value={exploited} onChange={(e) => update("known_exploited", e.target.value)}>
            <option value="">Any</option>
            <option value="true">Only actively exploited</option>
          </select>
        </div>
      </div>

      {error && <ErrorMessage error={error} onRetry={reload} />}
      {!data && !error && <Loading what="Loading findings" />}
      {data && (
        <section className={`card${loading ? " loading-dim" : ""}`} aria-label="Findings">
          {data.items.length === 0 ? (
            <p className="empty">No findings match these filters.</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Risk</th>
                    <th scope="col">Vulnerability</th>
                    <th scope="col">NVD severity</th>
                    <th scope="col">Asset</th>
                    <th scope="col">Service</th>
                    <th scope="col">Status</th>
                    <th scope="col">Source</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((f) => (
                    <tr key={f.id}>
                      <td>
                        <RiskBadge level={f.risk_level} score={f.risk_score} />
                      </td>
                      <td>
                        <div className="row">
                          <Link to={`/findings/${f.id}`}>{f.vulnerability.cve_id}</Link>
                          {f.vulnerability.known_exploited && <KevBadge />}
                        </div>
                      </td>
                      <td className="nowrap">
                        <RiskBadge level={f.vulnerability.severity} />{" "}
                        {f.vulnerability.cvss_score !== null && (
                          <span className="risk-score">{f.vulnerability.cvss_score.toFixed(1)}</span>
                        )}
                      </td>
                      <td>
                        <Link to={`/assets/${f.asset.id}`}>{hostLabel(f.asset.hostname, f.asset.ip_address)}</Link>
                      </td>
                      <td>
                        {[f.product, f.version].filter(Boolean).join(" ") || "Unknown"}{" "}
                        <span className="muted">{`${f.port}/${f.protocol}`}</span>
                      </td>
                      <td>{statusLabel(f.status)}</td>
                      <td>
                        <SourceBadge source={f.source} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <Pagination
            total={data.total}
            limit={data.limit}
            offset={data.offset}
            onChange={(o) => update("offset", String(o))}
          />
        </section>
      )}
    </>
  );
}
