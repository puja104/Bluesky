import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import { request } from "../api/client";
import type { Asset, AssetRisk, AssetServices, Criticality } from "../api/types";
import { useApi } from "../api/useApi";
import { ErrorMessage, Loading } from "../components/Messages";
import { RiskBadge } from "../components/RiskBadge";
import { KevBadge, SourceBadge } from "../components/SourceBadge";
import { formatDateTime, humanize } from "../format";

export function AssetDetailPage() {
  const assetId = Number(useParams().id);
  const asset = useApi<Asset>(`/assets/${assetId}`);
  const risk = useApi<AssetRisk>(`/assets/${assetId}/risk`);
  const services = useApi<AssetServices>(`/assets/${assetId}/services`);

  const error = asset.error ?? risk.error;
  if (error) return <ErrorMessage error={error} onRetry={() => (asset.reload(), risk.reload())} />;
  if (!asset.data || !risk.data) return <Loading what="Loading the asset" />;

  const a = asset.data;
  const r = risk.data;

  return (
    <div className={asset.loading || risk.loading ? "loading-dim" : undefined}>
      <p className="small">
        <Link to="/assets">← Assets</Link>
      </p>
      <div className="page-header">
        <div>
          <div className="row">
            <h1 style={{ margin: 0 }}>{a.hostname ?? a.ip_address}</h1>
            <SourceBadge source={a.source} />
          </div>
          <p className="mono">{a.ip_address}</p>
        </div>
      </div>

      <div className="detail-grid">
        <div className="stack">
          <section className="card" aria-labelledby="asset-findings">
            <div className="card-header">
              <div>
                <h2 id="asset-findings">Open findings</h2>
                <p>Highest risk first.</p>
              </div>
              {r.open_findings > 0 && <Link to={`/findings?asset_id=${a.id}`}>All</Link>}
            </div>
            {r.top_findings.length === 0 ? (
              <p className="empty">
                {r.risk_level === "not_assessed"
                  ? "This asset has not been scanned and assessed yet, so its vulnerabilities are unknown."
                  : "No open findings."}
              </p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Risk</th>
                      <th scope="col">Vulnerability</th>
                      <th scope="col">Service</th>
                    </tr>
                  </thead>
                  <tbody>
                    {r.top_findings.map((f) => (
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
                          {f.product ?? "Unknown"} <span className="muted">{`${f.port}/${f.protocol}`}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="card" aria-labelledby="services">
            <h2 id="services">Services from the latest scan</h2>
            {services.error && <ErrorMessage error={services.error} onRetry={services.reload} />}
            {services.data &&
              (services.data.ports.length === 0 ? (
                <p className="empty">
                  {services.data.scan_id === null ? "Not scanned yet." : "No open ports were found."}
                </p>
              ) : (
                <>
                  <p className="small muted">
                    Scan #{services.data.scan_id}, {formatDateTime(services.data.scanned_at)}
                  </p>
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th scope="col">Port</th>
                          <th scope="col">Service</th>
                          <th scope="col">Product</th>
                          <th scope="col">Detected by</th>
                        </tr>
                      </thead>
                      <tbody>
                        {services.data.ports.map((p) => (
                          <tr key={`${p.protocol}-${p.port}`}>
                            <td className="mono">{`${p.port}/${p.protocol}`}</td>
                            <td>{p.service_name ?? "—"}</td>
                            <td>{[p.product, p.version, p.extra_info].filter(Boolean).join(" ") || "—"}</td>
                            <td>{p.detection_method === "probed" ? "Probe" : "Port number only"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              ))}
          </section>
        </div>

        <div className="stack">
          <section className="card" aria-labelledby="asset-risk">
            <h2 id="asset-risk">Risk</h2>
            <p>
              <RiskBadge level={r.risk_level} score={r.risk_score} />
            </p>
            <p className="small muted">
              {r.open_findings} open finding{r.open_findings === 1 ? "" : "s"}
              {r.known_exploited_open > 0 && `, ${r.known_exploited_open} actively exploited`}.
            </p>
          </section>
          <section className="card" aria-labelledby="details">
            <h2 id="details">Details</h2>
            <dl className="facts">
              <dt>Type</dt>
              <dd>{humanize(a.device_type)}</dd>
              <dt>Operating system</dt>
              <dd>{a.os_name ?? "—"}</dd>
              <dt>MAC address</dt>
              <dd className="mono">{a.mac_address ?? "—"}</dd>
              <dt>Owner</dt>
              <dd>{a.owner ?? "—"}</dd>
              <dt>First seen</dt>
              <dd>{formatDateTime(a.first_seen)}</dd>
              <dt>Last seen</dt>
              <dd>{formatDateTime(a.last_seen)}</dd>
              {a.notes && (
                <>
                  <dt>Notes</dt>
                  <dd>{a.notes}</dd>
                </>
              )}
            </dl>
          </section>
          <CriticalityForm
            asset={a}
            onSaved={() => {
              asset.reload();
              risk.reload();
            }}
          />
        </div>
      </div>
    </div>
  );
}

function CriticalityForm({ asset, onSaved }: { asset: Asset; onSaved: () => void }) {
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string>();

  async function change(value: Criticality) {
    setSaving(true);
    setError(undefined);
    try {
      await request(`/assets/${asset.id}`, { method: "PATCH", body: { criticality: value } });
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="card" aria-labelledby="importance">
      <h2 id="importance">Importance to the business</h2>
      <div className="field">
        <label htmlFor="criticality">Criticality</label>
        <select
          id="criticality"
          value={asset.criticality}
          disabled={saving}
          onChange={(e) => change(e.target.value as Criticality)}
        >
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <span className="hint">Changes the risk score of this asset&apos;s findings straight away.</span>
      </div>
      {error && (
        <p role="alert" className="small">
          <strong>{error}</strong>
        </p>
      )}
    </section>
  );
}
