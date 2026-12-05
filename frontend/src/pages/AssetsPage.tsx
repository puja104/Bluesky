import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { query } from "../api/client";
import type { Asset, Page } from "../api/types";
import { useApi } from "../api/useApi";
import { ErrorMessage, Loading } from "../components/Messages";
import { Pagination } from "../components/Pagination";
import { SourceBadge } from "../components/SourceBadge";
import { formatDateTime, humanize } from "../format";

const PAGE_SIZE = 50;

export function AssetsPage() {
  const [params, setParams] = useSearchParams();
  const search = params.get("search") ?? "";
  const source = params.get("source") ?? "";
  const criticality = params.get("criticality") ?? "";
  const offset = Number(params.get("offset") ?? 0) || 0;
  const [searchText, setSearchText] = useState(search);

  const { data, error, loading, reload } = useApi<Page<Asset>>(
    "/assets" + query({ search, source, criticality, limit: PAGE_SIZE, offset }),
  );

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
          <h1>Assets</h1>
          <p>Devices on your network, found by scans or added by hand.</p>
        </div>
      </div>

      <div className="filters">
        <form
          role="search"
          className="field"
          onSubmit={(e) => {
            e.preventDefault();
            update("search", searchText.trim());
          }}
        >
          <label htmlFor="a-search">Search</label>
          <input
            id="a-search"
            type="search"
            placeholder="IP address or hostname"
            maxLength={253}
            value={searchText}
            onChange={(e) => setSearchText(e.target.value)}
          />
        </form>
        <div className="field">
          <label htmlFor="a-source">Source</label>
          <select id="a-source" value={source} onChange={(e) => update("source", e.target.value)}>
            <option value="">Any</option>
            <option value="scan">Scan</option>
            <option value="manual">Manual</option>
            <option value="demo">Demo</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="a-crit">Importance</label>
          <select id="a-crit" value={criticality} onChange={(e) => update("criticality", e.target.value)}>
            <option value="">Any</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
      </div>

      {error && <ErrorMessage error={error} onRetry={reload} />}
      {!data && !error && <Loading what="Loading assets" />}
      {data && (
        <section className={`card${loading ? " loading-dim" : ""}`} aria-label="Assets">
          {data.items.length === 0 ? (
            <p className="empty">No assets match.</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Asset</th>
                    <th scope="col">IP address</th>
                    <th scope="col">Type</th>
                    <th scope="col">Importance</th>
                    <th scope="col">Owner</th>
                    <th scope="col">Last seen</th>
                    <th scope="col">Source</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((a) => (
                    <tr key={a.id}>
                      <td>
                        <Link to={`/assets/${a.id}`}>{a.hostname ?? a.ip_address}</Link>
                        {a.os_name && <div className="small muted">{a.os_name}</div>}
                      </td>
                      <td className="mono">{a.ip_address}</td>
                      <td>{humanize(a.device_type)}</td>
                      <td>{humanize(a.criticality)}</td>
                      <td>{a.owner ?? "—"}</td>
                      <td>{formatDateTime(a.last_seen)}</td>
                      <td>
                        <SourceBadge source={a.source} />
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
