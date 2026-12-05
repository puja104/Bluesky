import { type FormEvent, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { request } from "../api/client";
import type { FindingRisk, FindingStatus, Recommendation } from "../api/types";
import { useApi } from "../api/useApi";
import { ExternalLink } from "../components/ExternalLink";
import { ErrorMessage, Loading } from "../components/Messages";
import { RiskBadge } from "../components/RiskBadge";
import { KevBadge, SourceBadge } from "../components/SourceBadge";
import { formatDate, formatDateTime, hostLabel, statusLabel } from "../format";

const BASIS_LABELS: Record<Recommendation["basis"], string> = {
  cisa_kev: "CISA required action",
  nvd_reference: "From NVD references",
  scan_evidence: "From the scan evidence",
  general_practice: "General security practice",
};

export function FindingDetailPage() {
  const { id } = useParams();
  const { data, error, loading, reload } = useApi<FindingRisk>(`/findings/${Number(id)}/risk`);

  if (error) return <ErrorMessage error={error} onRetry={reload} />;
  if (!data) return <Loading what="Loading the finding" />;

  const { finding } = data;
  const vuln = finding.vulnerability;

  return (
    <div className={loading ? "loading-dim" : undefined}>
      <p className="small">
        <Link to="/findings">← Findings</Link>
      </p>
      <div className="page-header">
        <div>
          <div className="row">
            <h1 style={{ margin: 0 }}>{vuln.cve_id}</h1>
            {vuln.known_exploited && <KevBadge />}
            <SourceBadge source={finding.source} />
          </div>
          <p>
            {[finding.product, finding.version].filter(Boolean).join(" ") || "Unknown software"} on{" "}
            <Link to={`/assets/${finding.asset.id}`}>{hostLabel(finding.asset.hostname, finding.asset.ip_address)}</Link>
            , port {finding.port}/{finding.protocol}
          </p>
        </div>
      </div>

      {finding.source === "demo" && (
        <div className="message info" style={{ marginBottom: "1rem" }}>
          <strong>Demonstration finding.</strong> The device is fictional; the CVE details below are NVD&apos;s real
          record. Nothing was scanned.
        </div>
      )}

      <div className="detail-grid">
        <div className="stack">
          <section className="card" aria-labelledby="why">
            <h2 id="why">Why it matters</h2>
            <ul>
              {data.explanation.map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          </section>

          <section className="card" aria-labelledby="todo">
            <h2 id="todo">What to do</h2>
            <ol className="recommendations">
              {data.recommendations.map((r) => (
                <li key={`${r.basis}-${r.action}`}>
                  <div className="basis">{BASIS_LABELS[r.basis] ?? r.basis}</div>
                  <strong>{r.action}</strong>
                  <div>{r.detail}</div>
                  {r.links.length > 0 && (
                    <ul className="links">
                      {r.links.map((link) => (
                        <li key={link}>
                          <ExternalLink href={link} />
                        </li>
                      ))}
                    </ul>
                  )}
                </li>
              ))}
            </ol>
          </section>

          <section className="card" aria-labelledby="nvd">
            <h2 id="nvd">NVD description</h2>
            <p>{vuln.description ?? "NVD has not published a description."}</p>
            <dl className="facts">
              <dt>CVSS</dt>
              <dd>
                {vuln.cvss_score !== null ? `${vuln.cvss_score} (version ${vuln.cvss_version})` : "Not scored"}
              </dd>
              {vuln.cvss_vector && (
                <>
                  <dt>Vector</dt>
                  <dd className="mono">{vuln.cvss_vector}</dd>
                </>
              )}
              <dt>Weakness</dt>
              <dd>{vuln.cwe_ids.length ? vuln.cwe_ids.join(", ") : "—"}</dd>
              <dt>Published</dt>
              <dd>{formatDate(vuln.published_at)}</dd>
              {vuln.known_exploited && (
                <>
                  <dt>CISA KEV</dt>
                  <dd>
                    Added {formatDate(vuln.kev_date_added)}; federal deadline {formatDate(vuln.kev_due_date)}
                  </dd>
                </>
              )}
              <dt>Record</dt>
              <dd>
                <ExternalLink href={vuln.nvd_url}>View on NVD</ExternalLink>
                <span className="muted small"> · copied {formatDateTime(vuln.fetched_at)}</span>
              </dd>
            </dl>
          </section>
        </div>

        <div className="stack">
          <section className="card" aria-labelledby="risk">
            <h2 id="risk">Risk</h2>
            <div className="row" style={{ alignItems: "baseline", gap: "0.75rem" }}>
              <span className="score-hero">{data.risk_score.toFixed(1)}</span>
              <RiskBadge level={data.risk_level} />
            </div>
            <p className="muted small">Out of 100. How the score was worked out:</p>
            <table>
              <tbody>
                {data.factors.map((factor) => (
                  <tr key={factor.name}>
                    <td>
                      <strong>{factor.name}</strong>
                      <div className="small muted">{factor.explanation}</div>
                    </td>
                    <td className="num factor-effect">{factor.effect}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          <section className="card" aria-labelledby="evidence">
            <h2 id="evidence">Evidence</h2>
            <dl className="facts">
              <dt>Service</dt>
              <dd>{finding.service_name ?? "—"}</dd>
              <dt>Product</dt>
              <dd>{[finding.product, finding.version].filter(Boolean).join(" ") || "—"}</dd>
              <dt>CPE</dt>
              <dd className="mono">{finding.cpe23}</dd>
              <dt>Confidence</dt>
              <dd>{finding.confidence === "high" ? "High" : "Medium"}</dd>
              <dt>First seen</dt>
              <dd>{formatDateTime(finding.first_detected_at)}</dd>
              <dt>Last seen</dt>
              <dd>{formatDateTime(finding.last_detected_at)}</dd>
              {finding.scan_id !== null && (
                <>
                  <dt>Scan</dt>
                  <dd>#{finding.scan_id}</dd>
                </>
              )}
            </dl>
            {finding.evidence_note && <p className="small" style={{ marginTop: "0.75rem" }}>{finding.evidence_note}</p>}
          </section>

          <StatusForm
            findingId={finding.id}
            status={finding.status}
            note={finding.status_note}
            onSaved={reload}
          />
        </div>
      </div>
    </div>
  );
}

const NOTE_REQUIRED: FindingStatus[] = ["accepted_risk", "false_positive"];

function StatusForm({
  findingId,
  status,
  note,
  onSaved,
}: {
  findingId: number;
  status: FindingStatus;
  note: string | null;
  onSaved: () => void;
}) {
  const [newStatus, setNewStatus] = useState<FindingStatus>(status);
  const [newNote, setNewNote] = useState(note ?? "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string>();
  const [saved, setSaved] = useState(false);

  const needsNote = NOTE_REQUIRED.includes(newStatus);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (needsNote && !newNote.trim()) {
      setError("Explain why, so others can review the decision.");
      return;
    }
    setSaving(true);
    setError(undefined);
    setSaved(false);
    try {
      await request(`/findings/${findingId}`, {
        method: "PATCH",
        body: { status: newStatus, status_note: newNote.trim() || null },
      });
      setSaved(true);
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="card" aria-labelledby="status">
      <h2 id="status">Status</h2>
      <p className="small muted">Currently: {statusLabel(status)}</p>
      <form onSubmit={submit} noValidate>
        <div className="field">
          <label htmlFor="status-select">Change status</label>
          <select
            id="status-select"
            value={newStatus}
            onChange={(e) => setNewStatus(e.target.value as FindingStatus)}
          >
            {(["open", "resolved", "accepted_risk", "false_positive"] as FindingStatus[]).map((s) => (
              <option key={s} value={s}>
                {statusLabel(s)}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="status-note">Note{needsNote ? " (required)" : ""}</label>
          <textarea
            id="status-note"
            rows={3}
            maxLength={2000}
            value={newNote}
            onChange={(e) => setNewNote(e.target.value)}
            aria-invalid={Boolean(error)}
          />
          <span className="hint">
            Accepted risk and false positive need a reason. A re-assessment reopens resolved findings that are
            detected again.
          </span>
        </div>
        {error && (
          <p role="alert" className="small">
            <strong>{error}</strong>
          </p>
        )}
        {saved && (
          <p role="status" className="small">
            Saved.
          </p>
        )}
        <button type="submit" className="primary" disabled={saving}>
          {saving ? "Saving…" : "Save status"}
        </button>
      </form>
    </section>
  );
}
