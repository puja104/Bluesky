// Types mirroring the backend's response schemas (backend/app/schemas/).

export type DataSource = "manual" | "scan" | "import" | "demo";
export type Criticality = "low" | "medium" | "high" | "critical";
export type RiskLevel = "critical" | "high" | "medium" | "low";
export type AssetRiskLevel = RiskLevel | "none" | "not_assessed";
export type Severity = RiskLevel | "none" | "unknown";
export type FindingStatus = "open" | "resolved" | "accepted_risk" | "false_positive";
export type Confidence = "high" | "medium";
export type ScanStatus = "pending" | "running" | "completed" | "failed";
export type ScanProfile = "discovery" | "quick" | "standard";

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface Overview {
  assets_total: number;
  assets_by_source: Record<DataSource, number>;
  findings_total: number;
  findings_by_source: Record<DataSource, number>;
  scope_entries: number;
  scans_total: number;
  scans_by_status: Record<ScanStatus, number>;
  last_scan_finished_at: string | null;
  assessments_completed: number;
  last_assessment_finished_at: string | null;
  demo_data_present: boolean;
}

export interface RiskFindingSummary {
  finding_id: number;
  asset_id: number;
  asset_ip: string;
  asset_hostname: string | null;
  source: DataSource;
  cve_id: string;
  severity: Severity;
  cvss_score: number | null;
  known_exploited: boolean;
  port: number;
  protocol: string;
  product: string | null;
  confidence: Confidence;
  risk_score: number;
  risk_level: RiskLevel;
}

export interface AssetRiskSummary {
  asset_id: number;
  ip_address: string;
  hostname: string | null;
  criticality: Criticality;
  source: DataSource;
  assessed: boolean;
  risk_level: AssetRiskLevel;
  risk_score: number | null;
  open_findings: number;
  open_by_risk_level: Record<RiskLevel, number>;
  known_exploited_open: number;
}

export interface AssetRisk extends AssetRiskSummary {
  top_findings: RiskFindingSummary[];
}

export interface RiskSummary {
  assets_total: number;
  assets_assessed: number;
  assets_by_risk_level: Record<AssetRiskLevel, number>;
  open_findings: number;
  open_findings_by_risk_level: Record<RiskLevel, number>;
  known_exploited_open: number;
  findings_by_status: Record<FindingStatus, number>;
  top_findings: RiskFindingSummary[];
  riskiest_assets: AssetRiskSummary[];
}

export interface Asset {
  id: number;
  ip_address: string;
  hostname: string | null;
  mac_address: string | null;
  os_name: string | null;
  device_type: string;
  criticality: Criticality;
  owner: string | null;
  notes: string | null;
  source: DataSource;
  first_seen: string;
  last_seen: string;
  created_at: string;
  updated_at: string;
}

export interface ScanPort {
  port: number;
  protocol: string;
  state: string;
  reason: string | null;
  service_name: string | null;
  product: string | null;
  version: string | null;
  extra_info: string | null;
  detection_method: string | null;
  confidence: number | null;
  cpes: string[];
}

export interface AssetServices {
  asset_id: number;
  scan_id: number | null;
  scanned_at: string | null;
  ports: ScanPort[];
}

export interface Vulnerability {
  cve_id: string;
  description: string | null;
  severity: Severity;
  cvss_score: number | null;
  cvss_version: string | null;
  cvss_vector: string | null;
  published_at: string | null;
  last_modified_at: string | null;
  nvd_status: string | null;
  cwe_ids: string[];
  references: string[];
  known_exploited: boolean;
  kev_date_added: string | null;
  kev_due_date: string | null;
  kev_required_action: string | null;
  fetched_at: string;
  nvd_url: string;
}

export interface Finding {
  id: number;
  asset: { id: number; ip_address: string; hostname: string | null };
  vulnerability: Vulnerability;
  source: DataSource;
  port: number;
  protocol: string;
  service_name: string | null;
  product: string | null;
  version: string | null;
  cpe23: string;
  confidence: Confidence;
  evidence_note: string | null;
  scan_id: number | null;
  assessment_id: number | null;
  status: FindingStatus;
  status_note: string | null;
  first_detected_at: string;
  last_detected_at: string;
  resolved_at: string | null;
  risk_score: number | null;
  risk_level: RiskLevel | null;
}

export interface RiskFactor {
  name: string;
  effect: string;
  explanation: string;
}

export interface Recommendation {
  priority: number;
  action: string;
  detail: string;
  basis: "cisa_kev" | "nvd_reference" | "scan_evidence" | "general_practice";
  links: string[];
}

export interface FindingRisk {
  finding: Finding;
  risk_score: number;
  risk_level: RiskLevel;
  factors: RiskFactor[];
  explanation: string[];
  recommendations: Recommendation[];
}

export interface Scan {
  id: number;
  target: string;
  profile: ScanProfile;
  status: ScanStatus;
  scope_target_id: number | null;
  scope_cidr: string;
  scope_authorized_by: string;
  command_line: string | null;
  nmap_version: string | null;
  raw_output_file: string | null;
  error_message: string | null;
  hosts_up: number | null;
  hosts_down: number | null;
  open_ports: number | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface ScanProfileInfo {
  name: ScanProfile;
  title: string;
  description: string;
  nmap_arguments: string[];
  detects_services: boolean;
}

export interface Engine {
  available: boolean;
  version: string | null;
}

export interface Assessment {
  id: number;
  scan_id: number | null;
  status: ScanStatus;
  error_message: string | null;
  services_total: number;
  services_assessed: number;
  services_skipped: number;
  lookups_failed: number;
  findings_new: number;
  findings_updated: number;
  findings_reopened: number;
  findings_resolved: number;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface ScopeEntry {
  id: number;
  name: string;
  cidr: string;
  description: string | null;
  authorized_by: string;
  authorization_reference: string | null;
  authorized_at: string;
  expires_at: string | null;
  is_active: boolean;
  num_addresses: number;
  is_private: boolean;
  is_expired: boolean;
  is_effective: boolean;
}
