import { type FormEvent, useState } from "react";

import { request } from "../api/client";
import type { ScopeEntry } from "../api/types";
import { useApi } from "../api/useApi";
import { ErrorMessage, Loading } from "../components/Messages";
import { formatDateTime } from "../format";

export function ScopePage() {
  const { data, error, reload } = useApi<ScopeEntry[]>("/scope");

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Authorized scope</h1>
          <p>The networks you have permission to scan. SecureStart refuses to scan anything else.</p>
        </div>
      </div>
      <div className="stack">
        <AddScope onAdded={reload} />
        {error && <ErrorMessage error={error} onRetry={reload} />}
        {!data && !error && <Loading what="Loading scope" />}
        {data && (
          <section className="card" aria-labelledby="scope-list">
            <h2 id="scope-list">Scope entries</h2>
            {data.length === 0 ? (
              <p className="empty">No networks authorized yet.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Name</th>
                      <th scope="col">Network</th>
                      <th scope="col" className="num">
                        Addresses
                      </th>
                      <th scope="col">Authorized by</th>
                      <th scope="col">Expires</th>
                      <th scope="col">Scanning</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.map((s) => (
                      <tr key={s.id}>
                        <td>
                          {s.name}
                          {s.description && <div className="small muted">{s.description}</div>}
                        </td>
                        <td className="mono">
                          {s.cidr}
                          {!s.is_private && <div className="small">Public range</div>}
                        </td>
                        <td className="num">{s.num_addresses.toLocaleString()}</td>
                        <td>
                          {s.authorized_by}
                          {s.authorization_reference && (
                            <div className="small muted">{s.authorization_reference}</div>
                          )}
                          <div className="small muted">{formatDateTime(s.authorized_at)}</div>
                        </td>
                        <td>{s.expires_at ? formatDateTime(s.expires_at) : "Never"}</td>
                        <td>{s.is_effective ? "Allowed" : s.is_expired ? "Expired" : "Disabled"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}
      </div>
    </>
  );
}

function AddScope({ onAdded }: { onAdded: () => void }) {
  const [name, setName] = useState("");
  const [cidr, setCidr] = useState("");
  const [authorizedBy, setAuthorizedBy] = useState("");
  const [reference, setReference] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string>();

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!name.trim() || !cidr.trim() || !authorizedBy.trim()) {
      setError("Name, network and who authorized it are required.");
      return;
    }
    if (!confirmed) {
      setError("Confirm that you have permission to scan this network.");
      return;
    }
    setSubmitting(true);
    setError(undefined);
    try {
      await request("/scope", {
        method: "POST",
        body: {
          name: name.trim(),
          cidr: cidr.trim(),
          authorized_by: authorizedBy.trim(),
          authorization_reference: reference.trim() || null,
          authorization_confirmed: confirmed,
        },
      });
      setName("");
      setCidr("");
      setReference("");
      setConfirmed(false);
      onAdded();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section className="card" aria-labelledby="add-scope">
      <h2 id="add-scope">Add an authorized network</h2>
      <p className="small muted">
        Only scan networks you own or have written permission to test. Scanning other networks may be illegal.
      </p>
      <form onSubmit={submit} noValidate>
        <div className="form-grid">
          <div className="field">
            <label htmlFor="scope-name">Name</label>
            <input id="scope-name" maxLength={100} value={name} onChange={(e) => setName(e.target.value)} placeholder="Office LAN" />
          </div>
          <div className="field">
            <label htmlFor="scope-cidr">Network (IP or CIDR)</label>
            <input id="scope-cidr" maxLength={64} value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder="192.168.1.0/24" />
          </div>
          <div className="field">
            <label htmlFor="scope-by">Authorized by</label>
            <input id="scope-by" maxLength={200} value={authorizedBy} onChange={(e) => setAuthorizedBy(e.target.value)} placeholder="Name of the owner or manager" />
          </div>
          <div className="field">
            <label htmlFor="scope-ref">Reference (optional)</label>
            <input id="scope-ref" maxLength={200} value={reference} onChange={(e) => setReference(e.target.value)} placeholder="e.g. signed engagement letter" />
          </div>
        </div>
        <div className="field" style={{ flexDirection: "row", alignItems: "center", gap: "0.5rem" }}>
          <input id="scope-confirm" type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
          <label htmlFor="scope-confirm">
            I confirm I own this network or have written permission to assess it.
          </label>
        </div>
        {error && (
          <p role="alert" className="small">
            <strong>{error}</strong>
          </p>
        )}
        <button type="submit" className="primary" disabled={submitting}>
          {submitting ? "Saving…" : "Add network"}
        </button>
      </form>
    </section>
  );
}
