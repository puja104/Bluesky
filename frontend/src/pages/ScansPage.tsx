import { type FormEvent, useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { request } from "../api/client";
import type { Assessment, Engine, Page, Scan, ScanProfile, ScanProfileInfo, ScopeEntry } from "../api/types";
import { useApi } from "../api/useApi";
import { ErrorMessage, Loading } from "../components/Messages";
import { formatDateTime, humanize } from "../format";

const POLL_MS = 3000;

export function ScansPage() {
  const scans = useApi<Page<Scan>>("/scans?limit=50");
  const assessments = useApi<Page<Assessment>>("/assessments?limit=50");
  const engine = useApi<Engine>("/scans/engine");
  const profiles = useApi<ScanProfileInfo[]>("/scans/profiles");
  const scope = useApi<ScopeEntry[]>("/scope");
  const [actionError, setActionError] = useState<string>();

  // While a scan or assessment is running, check for progress.
  const busy =
    scans.data?.items.some((s) => s.status === "pending" || s.status === "running") ||
    assessments.data?.items.some((a) => a.status === "pending" || a.status === "running");
  const { reload: reloadScans } = scans;
  const { reload: reloadAssessments } = assessments;
  useEffect(() => {
    if (!busy) return;
    const timer = setInterval(() => {
      reloadScans();
      reloadAssessments();
    }, POLL_MS);
    return () => clearInterval(timer);
  }, [busy, reloadScans, reloadAssessments]);

  const assessmentsByScan = new Map<number, Assessment>();
  for (const a of assessments.data?.items ?? []) {
    if (a.scan_id !== null && !assessmentsByScan.has(a.scan_id)) assessmentsByScan.set(a.scan_id, a);
  }

  async function assess(scanId: number) {
    setActionError(undefined);
    try {
      await request("/assessments", { method: "POST", body: { scan_id: scanId } });
      reloadAssessments();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Could not start the assessment.");
    }
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Scans</h1>
          <p>Nmap scans of networks you are authorized to assess, and their vulnerability assessments.</p>
        </div>
      </div>

      <div className="stack">
        <NewScan
          engine={engine.data}
          profiles={profiles.data ?? []}
          scope={scope.data ?? []}
          onStarted={reloadScans}
        />

        {actionError && <ErrorMessage error={actionError} />}
        {scans.error && <ErrorMessage error={scans.error} onRetry={reloadScans} />}
        {!scans.data && !scans.error && <Loading what="Loading scans" />}
        {scans.data && (
          <section className="card" aria-labelledby="scan-history">
            <h2 id="scan-history">Scan history</h2>
            {scans.data.items.length === 0 ? (
              <p className="empty">No scans yet. Scan results only ever come from real scans.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">#</th>
                      <th scope="col">Target</th>
                      <th scope="col">Profile</th>
                      <th scope="col">Status</th>
                      <th scope="col" className="num">
                        Hosts up
                      </th>
                      <th scope="col" className="num">
                        Open ports
                      </th>
                      <th scope="col">Finished</th>
                      <th scope="col">Vulnerability assessment</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scans.data.items.map((scan) => {
                      const assessment = assessmentsByScan.get(scan.id);
                      const canAssess = scan.status === "completed" && scan.profile !== "discovery";
                      return (
                        <tr key={scan.id}>
                          <td className="num">{scan.id}</td>
                          <td className="mono">{scan.target}</td>
                          <td>{humanize(scan.profile)}</td>
                          <td>
                            {humanize(scan.status)}
                            {scan.error_message && <div className="small muted">{scan.error_message}</div>}
                          </td>
                          <td className="num">{scan.hosts_up ?? "—"}</td>
                          <td className="num">{scan.open_ports ?? "—"}</td>
                          <td>{formatDateTime(scan.finished_at)}</td>
                          <td>
                            {assessment ? (
                              <AssessmentStatus assessment={assessment} />
                            ) : canAssess ? (
                              <button type="button" onClick={() => assess(scan.id)}>
                                Assess
                              </button>
                            ) : (
                              <span className="muted small">
                                {scan.profile === "discovery" ? "Discovery finds hosts only" : "—"}
                              </span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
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

function AssessmentStatus({ assessment }: { assessment: Assessment }) {
  if (assessment.status === "completed") {
    return (
      <span className="small">
        Done: {assessment.services_assessed} of {assessment.services_total} services checked,{" "}
        <Link to="/findings">{assessment.findings_new} new findings</Link>
        {assessment.lookups_failed > 0 && `, ${assessment.lookups_failed} lookups failed`}
      </span>
    );
  }
  if (assessment.status === "failed") {
    return <span className="small">Failed: {assessment.error_message ?? "unknown error"}</span>;
  }
  return <span className="small">{humanize(assessment.status)}…</span>;
}

function NewScan({
  engine,
  profiles,
  scope,
  onStarted,
}: {
  engine: Engine | undefined;
  profiles: ScanProfileInfo[];
  scope: ScopeEntry[];
  onStarted: () => void;
}) {
  const [target, setTarget] = useState("");
  const [profile, setProfile] = useState<ScanProfile>("quick");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string>();

  const effective = scope.filter((s) => s.is_effective);
  const selected = profiles.find((p) => p.name === profile);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!target.trim()) {
      setError("Enter an IP address or network inside your authorized scope.");
      return;
    }
    setSubmitting(true);
    setError(undefined);
    try {
      await request("/scans", { method: "POST", body: { target: target.trim(), profile } });
      setTarget("");
      onStarted();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start the scan.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section className="card" aria-labelledby="new-scan">
      <h2 id="new-scan">New scan</h2>
      {engine && !engine.available && (
        <div className="message error" role="alert" style={{ marginBottom: "0.75rem" }}>
          <strong>Nmap is not installed</strong> on the server, so scans cannot run.
        </div>
      )}
      {effective.length === 0 ? (
        <p>
          You can only scan networks you are authorized to assess. Add one on the{" "}
          <Link to="/scope">Authorized scope</Link> page first.
        </p>
      ) : (
        <form onSubmit={submit} noValidate>
          <div className="form-grid">
            <div className="field">
              <label htmlFor="scan-target">Target</label>
              <input
                id="scan-target"
                value={target}
                maxLength={64}
                placeholder="e.g. 192.168.1.0/24"
                onChange={(e) => setTarget(e.target.value)}
                list="scope-cidrs"
              />
              <datalist id="scope-cidrs">
                {effective.map((s) => (
                  <option key={s.id} value={s.cidr}>
                    {s.name}
                  </option>
                ))}
              </datalist>
              <span className="hint">Must be inside: {effective.map((s) => s.cidr).join(", ")}</span>
            </div>
            <div className="field">
              <label htmlFor="scan-profile">Profile</label>
              <select id="scan-profile" value={profile} onChange={(e) => setProfile(e.target.value as ScanProfile)}>
                {profiles.map((p) => (
                  <option key={p.name} value={p.name}>
                    {p.title}
                  </option>
                ))}
              </select>
              {selected && <span className="hint">{selected.description}</span>}
            </div>
          </div>
          {error && (
            <p role="alert" className="small">
              <strong>{error}</strong>
            </p>
          )}
          <button type="submit" className="primary" disabled={submitting || engine?.available === false}>
            {submitting ? "Starting…" : "Start scan"}
          </button>
        </form>
      )}
    </section>
  );
}
