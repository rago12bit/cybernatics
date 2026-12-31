// Mirrors the Sekurova API schemas (docs/openapi.json). Anything a scanned repository can influence
// (titles, snippets, paths, URLs) is untrusted and must only ever be rendered as text.

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type ScanStatus = "queued" | "running" | "completed" | "partial" | "failed";
export type ToolState = "ok" | "timeout" | "error" | "skipped";

export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
export const CATEGORIES = ["sast", "sca", "secrets", "iac", "container"] as const;
export const TOOLS = ["bandit", "semgrep", "gitleaks", "trivy", "osv-scanner"] as const;
// Tier 2: available but off by default (heavier images). Dockle needs a built image: CLI `scan-image` only.
export const OPTIONAL_TOOLS = ["grype", "checkov", "gosec"] as const;
export const FILTER_TOOLS = [...TOOLS, ...OPTIONAL_TOOLS, "dockle"] as const;
export const TERMINAL: ScanStatus[] = ["completed", "partial", "failed"];

export interface ToolStatus {
  status: ToolState;
  findings: number;
  exit_code: number | null;
  duration_seconds: number | null;
  error: string | null;
  warnings?: string[]; // finished, but possibly incomplete
  raw_artifact: "available" | "withheld" | null;
}

export interface ScanView {
  id: string;
  status: ScanStatus;
  source_type: string;
  source_label: string;
  tools: string[];
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  tool_status: Record<string, ToolStatus>;
  severity_counts: Partial<Record<Severity, number>>;
  raw_findings: number;
  unique_findings: number;
  dedup_rate: number;
  /** Findings by Issue lifecycle state (ADR-0012): "new" here for the first time, "open" seen
   * before, "reintroduced" after having been fixed. Empty for scans that aren't "completed", or
   * from before this tracking existed. */
  issue_counts?: Partial<Record<"new" | "open" | "reintroduced", number>>;
  /** No earlier full scan of this project completed, so "new" means "found for the first time". */
  first_scan_of_project?: boolean;
}

export type TriageStatus = "open" | "not_a_risk" | "accepted";

/** Which side of an Issue's lifecycle a finding is on right now (ADR-0012). Absent ("null") means
 * this scan predates Issue tracking, or has no asset. A "fixed" issue never appears here — it has
 * no occurrence in the scan that would carry this field. Triage (plan §28.3) is a human decision
 * layered on top of `state`, not a replacement for it. */
export interface IssueRef {
  id: string;
  state: "new" | "open" | "reintroduced";
  triage_status?: TriageStatus;
  triage_reason?: string | null;
  triage_justification?: VexJustification | null;
  triage_expires_at?: string | null;
  first_seen_at?: string | null;
  /** Set once a DAST campaign's own finding matched this Issue on the same route+CWE (plan §22.4,
   * Week 49 task 4) -- a static finding a real HTTP request actually reached. */
  confirmed_at_runtime_at?: string | null;
  /** The Issue's SLA under its project's policy (plan §44.1, Week 61). */
  sla?: IssueSla;
  /** What the issues table ranks by (plan §44.3, Week 63). Null for an Issue not ranked yet. */
  priority?: IssuePriority | null;
  /** The retest workflow (plan §43.3, Week 64). */
  retest_status?: RetestStatus | null;
}

export type PriorityBand = "P1" | "P2" | "P3" | "P4";

/** One factor behind a priority: with no saved policy only `text` is set (the v2 reasons). */
export interface PriorityFactor {
  factor?: string;
  label?: string;
  weight?: number;
  /** The multiplier applied after the weight; for known exploitation, the floor. */
  effect?: number;
  text: string;
}

export interface IssuePriority {
  score: number | null;
  band: PriorityBand | null;
  /** The project's priority policy version; 0: no policy, the v2 risk score. */
  version: number;
  factors: PriorityFactor[];
}

export interface PriorityRecompute {
  status: "pending" | "running" | "done" | "failed" | "superseded";
  total: number;
  processed: number;
  /** Issues whose band moved. */
  changed: number;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
}

export interface PriorityContext {
  internet_facing: boolean | null;
  data_sensitivity: string | null;
  criticality: string | null;
}

export interface PriorityOverview {
  version: number;
  weights: Record<string, number>;
  context: PriorityContext;
  starter: Record<string, number>;
  max_weight: number;
  factors: { key: string; label: string; description: string }[];
  bands: Record<PriorityBand, number>;
  sensitivity_levels: string[];
  criticality_levels: string[];
  locked: boolean;
  recompute: PriorityRecompute | null;
  history: {
    version: number;
    weights: Record<string, number>;
    context: PriorityContext;
    note: string | null;
    changed_at: string;
    changed_by: string | null;
    recompute: PriorityRecompute;
  }[];
}

export interface PriorityRank {
  rank: number | null;
  score: number | null;
  band: PriorityBand | null;
}

export interface PriorityPreviewRow {
  issue_id: string;
  title: string;
  severity: string;
  path: string;
  before: PriorityRank | null;
  after: PriorityRank | null;
}

export interface PriorityPreview {
  open_issues: number;
  current_version: number;
  moved: number;
  top: PriorityPreviewRow[];
  dropped: PriorityPreviewRow[];
  bands_before: Record<PriorityBand, number>;
  bands_after: Record<PriorityBand, number>;
}

export type SlaState = "on_track" | "due_soon" | "breached" | "met" | "missed" | "exempt" | "none";

export interface IssueSla {
  state: SlaState;
  due_at: string | null;
  started_at: string | null;
  /** The band's window, in days from first detection. */
  days: number | null;
}

export interface SlaBand {
  days: number | null;
  warn: number;
}

export interface SlaPolicyVersion {
  version: number;
  enabled: boolean;
  basis?: SlaBasis;
  bands: Record<string, SlaBand>;
  note: string | null;
  changed_at: string;
  changed_by: string | null;
}

export type SlaBasis = "severity" | "priority";

export interface SlaOverview {
  enabled: boolean;
  basis: SlaBasis;
  /** 0 until someone saves a policy; the starter values are shown. */
  version: number;
  bands: Record<string, SlaBand>;
  starter: Record<string, SlaBand>;
  /** Starter values for deadlines by priority band (Week 63). */
  starter_by_priority?: Record<string, SlaBand>;
  counts: Record<"on_track" | "due_soon" | "breached" | "exempt" | "met" | "missed", number>;
  history: SlaPolicyVersion[];
}

export type RiskDecision = "accept" | "mitigate" | "transfer" | "avoid";
export type RiskAcceptanceState = "requested" | "approved" | "rejected" | "withdrawn" | "expired" | "extended";

/** A risk acceptance (plan §44.2, Week 62): requested by one person, approved by another. */
export interface RiskAcceptance {
  id: string;
  project_id: string;
  project: string;
  decision: RiskDecision;
  justification: string;
  controls: string;
  proof_links: string[];
  proof_files: { id: string; file_name: string; content_type: string; active_content: boolean; size_bytes: number; created_at: string }[];
  expires_at: string;
  days: number;
  restart_sla: boolean;
  state: RiskAcceptanceState;
  requested_by: string;
  requested_at: string;
  approver: string | null;
  decided_by: string | null;
  decided_at: string | null;
  decision_note: string | null;
  ended_at: string | null;
  ended_by: string | null;
  ended_reason: string | null;
  extends_id: string | null;
  legacy: boolean;
  issue_count: number;
  issues: { id: string; title: string; severity: string; path: string; state: string; triage_status: string }[];
  trail: { at: string; actor: string; action: string }[];
  /** Whether the caller may approve or reject it (the server decides). */
  can_decide: boolean;
  /** Each actor's token name ("token:abc123" -> "Bob"), so people are shown, not prefixes. */
  names?: Record<string, string>;
}

export interface RiskAcceptancePolicy {
  max_days: number;
  you: string;
  approvers: { actor: string; name: string }[];
  /** False with the shared token: it could be anyone. */
  can_approve: boolean;
}

export interface RiskAcceptanceInput {
  issue_ids: string[];
  decision: RiskDecision;
  justification: string;
  controls: string;
  proof_links: string[];
  expires_at: string;
  restart_sla: boolean;
  approver?: string;
}

export interface IssueHistoryEvent {
  at: string;
  label: string;
}

export interface BulkTriageResult {
  updated: string[];
  failed: { issue_id: string; error: string }[];
}

/** Guidance for one finding. `source` says whether a model wrote it; `label` is always displayed with it. */
export interface Remediation {
  source: "ai" | "static";
  label: string;
  explanation: string;
  impact: string;
  fix_summary: string;
  suggested_patch: string | null; // a unified diff, shown as text: Sekurova never applies it
  confidence: string; // confidence in the fix, not in whether the finding is real
  model: string | null;
  degraded_reason: string | null;
  warnings: string[];
  patch_status: "verified" | "unverified" | null; // was the patch checked against the code it fixes?
  references: { title: string; url: string }[];
  from_cache: boolean;
  generated_at: string | null;
}

export interface Guidance {
  finding_id: string;
  static: Remediation;
  ai: Remediation | null;
  ai_enabled: boolean;
  model: string | null;
}

export interface GuidanceApi {
  get(scanId: string, findingId: string): Promise<Guidance>;
  request(scanId: string, findingId: string): Promise<Remediation>;
}

export interface ScanSummary {
  id: string;
  status: ScanStatus;
  source_type: string;
  source_label: string;
  created_at: string;
  finished_at: string | null;
  unique_findings: number;
  severity_counts: Partial<Record<Severity, number>>;
}

/** Plan §23's cost-per-scan dashboard (Week 50) -- an estimate, not a bill; see
 * core/observability/cost.py's own docstring for what it does and doesn't account for. */
export interface ScanCost {
  scan_id: string;
  compute_seconds: number;
  compute_usd: number;
  llm_tokens: number;
  llm_usd: number;
  total_usd: number;
}

export interface CostSummaryRow {
  scan_id: string;
  source_label: string;
  created_at: string;
  compute_seconds: number;
  llm_tokens: number;
  total_usd: number;
}

export interface CostSummary {
  days: number;
  scan_count: number;
  total_compute_seconds: number;
  total_llm_tokens: number;
  total_compute_usd: number;
  total_llm_usd: number;
  total_usd: number;
  scans: CostSummaryRow[];
}

export interface ComparedIssue {
  id: string;
  title: string;
  severity: string;
  category: string;
  path: string;
}

export interface ScanComparisonSide {
  scan_id: string;
  source_label: string;
  finished_at: string | null;
  github_pr_number: number | null;
}

/** Plan §28.6's scan comparison screen. */
export interface ScanComparison {
  earlier: ScanComparisonSide;
  later: ScanComparisonSide;
  new: ComparedIssue[];
  fixed: ComparedIssue[];
  reintroduced: ComparedIssue[];
  unchanged: ComparedIssue[];
}

export interface Finding {
  id: string;
  fingerprint: string;
  title: string;
  description: string;
  // A DAST finding has no file: its place is `host` + `route` (ADR-0041), and `path` is "".
  location: { path: string; start_line: number; end_line: number; snippet: string; route?: string | null; host?: string | null };
  taxonomy: {
    category: string;
    cwe: string[];
    owasp_top_10_2021: string[];
    cve: string[];
    aliases: string[];
  };
  scoring: {
    native_severity: Record<string, string>;
    normalized_severity: Severity;
    cvss_v3_1: number | null;
    risk_score: number | null;
    epss_score?: number | null; // chance of exploitation in 30 days (FIRST.org EPSS)
    in_cisa_kev?: boolean; // known exploited in the wild (CISA KEV)
    risk_factors?: string[]; // human-readable reasons behind risk_score
    reachable?: boolean | null; // false only when something positively ruled it out; unknown otherwise
    confidence: number;
  };
  evidence: {
    reported_by: string[];
    agreement_count: number;
    rule_ids: Record<string, string[]>;
  };
  remediation: { summary: string; references: string[]; generated_by: string };
  package: { name: string; version: string; ecosystem: string } | null;
  /** A concrete source-to-sink path (plan §20.3/§28.3), empty when taint analysis found none for
   * this finding -- absence here means "no confirmed path found," never "confirmed unreachable." */
  taint_path: { path: string; line: number; description: string; is_sink: boolean; snippet: string }[];
  issue?: IssueRef | null;
  /** Only present on /assets/.../issues responses (Week 34): the scan this occurrence came from,
   * so the issue detail screen can reuse the existing scan-scoped guidance API without a second
   * round trip to look it up. */
  scan_id?: string;
}

export interface FindingsPage {
  total: number;
  limit: number;
  offset: number;
  items: Finding[];
}

export interface FindingsQuery {
  severity: Severity[];
  category: string;
  tool: string;
  path: string;
  sort: "severity" | "path" | "risk";
  page: number; // zero-based
}

/** A project (plan §27): one distinct repository, most recently scanned first. */
export interface AssetSummary {
  id: string;
  label: string;
  source_type: string;
  last_scanned_at: string;
  latest_scan_id: string | null;
  latest_scan_status: ScanStatus | null;
  open_issue_count: number;
}

export interface ScannedTool {
  tool: string;
  status: ToolState;
  findings: number;
}

export interface TrendPoint {
  scan_id: string;
  finished_at: string;
  open_count: number;
}

/** Plan §28.1's project overview screen -- see api/schemas.py's ProjectOverview for how the server
 * derives each field from existing scan/issue data (nothing here is a new source of truth). */
export interface ProjectOverview {
  asset: AssetSummary;
  verdict_count: number;
  fix_first: Finding[];
  more_at_lower_risk: number;
  since_previous_scan: { fixed: number; new: number; returned: number };
  trend: TrendPoint[];
  scanned: ScannedTool[];
  latest_scan_id: string | null;
  latest_scan_finished_at: string | null;
}

export type DependencyRelation = "direct" | "transitive" | "root" | "unknown";

export interface DependencyScorecard {
  score: number;
  checks: Record<string, number>;
  date: string;
}

/** One SBOM package (plan §20.5) -- `purl` is this package's own stable identity; `depends_on`
 * lists the purls it depends on, which is all the Dependencies screen needs to walk the graph
 * (root to any package) client-side, the same way `core.supplychain.dependency_view.path_to` does
 * server-side. */
export interface DependencyPackage {
  name: string;
  version: string;
  ecosystem: string;
  purl: string;
  license: string;
  path: string;
  relation: DependencyRelation;
  depends_on: string[];
  scorecard: DependencyScorecard | null;
}

/** Plan §20.5's Dependencies screen: `scan_id`/`components` are 0/empty (not missing) when no
 * scan has opted "syft" into its tools yet -- see api/schemas.py's DependenciesView. */
export interface DependenciesView {
  scan_id: string | null;
  generated_at: string | null;
  components: number;
  ecosystems: Record<string, number>;
  packages: DependencyPackage[];
}

export type ProgressEvent =
  | ({ type: "snapshot" } & ScanView) // the server's full view when the socket connects
  | { type: "scan.started"; tools: string[] }
  | ({ type: "tool.finished"; tool: string } & Partial<ToolStatus>)
  | { type: "scan.finished"; status: ScanStatus; findings?: number; error?: string };

/** The verified-fix agent (plan §21.2, §28.4). `status` is one of Temporal's own terminal/
 * non-terminal states, mirrored onto the DB row `core.fixagent.store` writes. */
export type VerifiedFixStatus =
  | "running"
  | "awaiting_approval"
  | "approved"
  | "rejected"
  | "opened_pr"
  | "failed"
  | "inconclusive";

export interface VerifiedFixPatch {
  explanation: string;
  patch: string;
  confidence: "high" | "medium" | "low";
  tokens_used: number;
}

export interface VerifiedFixStep {
  name: "rerun_rule" | "rerun_scanners" | "run_tests";
  passed: boolean;
  detail: string;
}

export interface VerifiedFixAttempt {
  attempt: number;
  steps: VerifiedFixStep[];
  feedback?: string;
}

export interface VerifiedFixView {
  run_id: string;
  issue_id: string;
  status: VerifiedFixStatus;
  attempts: number;
  latest_patch: VerifiedFixPatch | null;
  verification_record: VerifiedFixAttempt[];
  ended_reason:
    | "overall_timeout"
    | "per_attempt_timeout"
    | "max_attempts_exhausted"
    | "approval_timeout"
    | null;
  pr_url: string | null;
  created_at: string;
  updated_at: string;
}

export interface VerifiedFixStarted {
  run_id: string;
  workflow_id: string;
}

/** The triage assistant's verdict on one Issue (plan §21.3) -- advisory only, distinct from
 * `IssueRef.triage_status` (a human decision). `null` until someone asks for one. */
export interface TriageAssistantView {
  verdict: "likely_real" | "likely_false_positive" | "unsure";
  confidence: "high" | "medium" | "low";
  rationale: string;
  supporting_lines: number[];
  model: string;
  generated_at: string;
}

/** One Hypotheses-lane candidate (plan §21.4) -- off by default, its own tab, excluded from the
 * risk score until a person promotes it. */
export interface Hypothesis {
  id: string;
  route_method: string;
  route_path: string;
  file: string;
  line: number;
  evidence: string;
  suggested_check: string;
  confidence: "high" | "medium" | "low";
  model: string;
  status: "open" | "promoted" | "dismissed";
  promoted_issue_id: string | null;
  created_at: string;
}

export interface GenerateHypothesesResult {
  generated: number;
  hypotheses: Hypothesis[];
}

/** The security copilot (plan §21.5): tool-grounded chat about one project, every answer cited
 * against real issues/code -- never shown until the citation checks out. */
export interface Citation {
  kind: "issue" | "code";
  issue_id: string | null;
  path: string | null;
  line: number | null;
}

export interface CopilotMessage {
  id: string;
  role: "user" | "assistant";
  content: string;
  citations: Citation[] | null;
  created_at: string;
}

export interface CopilotConversation {
  id: string;
  asset_id: string;
  context_kind: "issue" | "scan" | null;
  context_id: string | null;
  created_at: string;
  last_message_at: string;
}

/** An attack path (plan §21.6, §28.5): a chain from an entry point through the project's own open
 * issues to real impact, computed deterministically -- the narrative is a best-effort description
 * of it, never the source of the chain itself. */
export interface AttackPathNode {
  id: string;
  kind: "entrypoint" | "issue" | "secret" | "cloud_resource";
  label: string;
  issue_id: string | null;
  detail: string;
}

export interface AttackPathEdge {
  kind: "reachable_from" | "grants_access_to" | "exposes";
  source: string;
  target: string;
  rule_id: string;
}

export interface AttackPath {
  id: string;
  likelihood: "low" | "medium" | "high";
  impact: "low" | "medium" | "high" | "critical";
  rank_score: number;
  cheapest_link: string;
  narrative: string | null;
  nodes: AttackPathNode[];
  edges: AttackPathEdge[];
}

/** A project's threat-model draft (plan §21.7): a Mermaid data-flow diagram plus a STRIDE table,
 * generated from code intelligence -- a starting point for a person's own review, editable and
 * stored, never silently overwritten except by an explicit regenerate. */
export interface StrideRow {
  element: string;
  element_kind: "external_entity" | "process" | "data_store" | "external_interactor";
  category: string;
  prompt: string;
}

export interface ThreatModel {
  asset_id: string;
  mermaid: string;
  stride: StrideRow[];
  version: number;
  source: "generated" | "edited";
  updated_at: string;
  updated_by: string | null;
}

/** How long this organization keeps a scan's encrypted artifacts before crypto-shredding them
 * (plan §22.2) -- always has a value, the plan's own default (7 days) when never set explicitly. */
export interface RetentionSettings {
  org_id: string;
  retention_days: number;
}

/** Proof that whoever registered a web/DAST target actually controls it (plan §22.4) -- required
 * before any campaign can run against it (Week 49 task 3). */
export interface AssetVerification {
  asset_id: string;
  domain: string;
  method: "dns_txt" | "well_known";
  status: "pending" | "verified" | "failed";
  record_name: string | null;
  record_value: string | null;
  well_known_url: string | null;
  file_content: string | null;
  created_at: string;
  verified_at: string | null;
  last_checked_at: string | null;
  last_error: string | null;
  /** The code project this site runs, if linked (plan §22.4). */
  source_asset_id?: string | null;
  source_label?: string | null;
}

// --- Importing reports (Week 54, plan §42.1, ADR-0040) -------------------------------------------

export type ImportCounts = {
  new: number;
  unchanged: number;
  reopened: number;
  closed: number;
  /** Issues the file stopped listing that stay open because another source still reports them. */
  detached: number;
  /** Issues the file stopped listing at a place its tool only samples (ZAP), while the same rule
   * still fires on the same host: held open. */
  held: number;
};

export type ImportStatus =
  | "queued" | "processing" | "previewed" | "applied" | "duplicate" | "failed" | "cancelled" | "reverted";

export type ImportCreated = {
  import_id: string;
  status: ImportStatus;
  parser: string;
  /** How sure format detection was; null when the caller named the parser. */
  confidence: number | null;
  test_id: string;
  duplicate: boolean;
};

export type ImportView = {
  id: string;
  status: ImportStatus;
  mode: "apply" | "preview";
  parser: string;
  file_name: string | null;
  test_id: string;
  engagement_id: string | null;
  counts: ImportCounts | null;
  reopened_issue_ids: string[];
  closed_issue_ids: string[];
  detached_issue_ids: string[];
  held_issue_ids: string[];
  ids_truncated: boolean;
  warnings: string[];
  error: string | null;
  close_missing: boolean;
  scope: "test" | "engagement";
  dedup_complete: boolean;
  created_at: string;
  reverted_at: string | null;
};

export type ParserInfo = {
  name: string;
  label: string;
  formats: string[];
  categories: string[];
  recommended_dedup?: string;
};

// --- Matching: deduplication per source (Week 58, plan §42.3, ADR-0042) ------------------------------

export type DedupStrategyName = "fingerprint_v2" | "tool_id" | "hash_fields" | "tool_id_or_hash" | "package";
export type DedupSource = {
  source: string;
  strategy: DedupStrategyName;
  fields: string[];
  version: number;
  recommended: DedupStrategyName | null;
  issues_seen: number;
  changed_at: string | null;
  changed_by: string | null;
  effect: Record<string, number | string>;
};
export type DedupOverview = {
  default: DedupStrategyName;
  strategies: { name: DedupStrategyName; description: string }[];
  fields: string[];
  sources: DedupSource[];
};
export type DedupChangeRequest = { source: string; strategy: DedupStrategyName; fields: string[] };
export type DedupPreview = {
  source: string;
  from: { strategy: DedupStrategyName; version: number };
  to: { strategy: DedupStrategyName; version: number; fields: string[] };
  summary: string;
  issues_before: number;
  issues_after: number;
  merge_groups: number;
  issues_merged_away: number;
  issues_split: number;
  new_issues_from_split: number;
  skipped_multi_source: number;
  triage_conflicts: number;
  conflicts: string[];
  examples: {
    kind: "merge" | "split";
    issues: string[];
    issue_count: number;
    titles: string[];
    occurrences: number;
  }[];
  digest: string;
  changes_anything: boolean;
};
export type DedupApplied = { source: string; version: number; effect: Record<string, number>; summary: string };
export type DedupHistoryEntry = {
  source: string;
  version: number;
  strategy: DedupStrategyName;
  fields: string[];
  note: string | null;
  created_by: string | null;
  created_at: string;
  effect: Record<string, number | string>;
};

export type ProjectTest = {
  id: string;
  name: string;
  parser: string | null;
  engagement_id: string;
  engagement_name: string;
  engagement_type: string;
  last_import: { id: string; status: ImportStatus; created_at: string; counts: ImportCounts } | null;
};

export type RevertView = { import_id: string; status: ImportStatus; restored: number; deleted: number; skipped: number };

/** What the API sends back (422) when a file's format could not be identified with confidence. */
export type FormatCandidates = {
  message: string;
  /** A saved mapping (`universal:<id>`) can appear here, with its name as `label`; never picked. */
  detected: { parser: string; confidence: number; label?: string }[];
  available: string[];
};

// --- The universal mapper (Week 59, plan §42.4, ADR-0043) -----------------------------------------
export type MappingFormat = "json" | "csv" | "xml";
export type MappingField =
  | "title" | "severity" | "description" | "path" | "line" | "rule" | "cwe" | "cve" | "url"
  | "package" | "version" | "ecosystem" | "recommendation" | "references";
export type MappingCategory = "sast" | "sca" | "secrets" | "iac" | "container" | "dast";
export type MappingSpec = {
  format: MappingFormat;
  source: string;
  records: string | null;
  category: MappingCategory;
  fields: Partial<Record<MappingField, string>>;
  severity_map: Record<string, string>;
  default_ecosystem?: string;
};
export type SampleField = { path: string; examples: string[]; filled: number };
export type SampleCandidate = { records: string | null; count: number; fields: SampleField[] };
export type SampleAnalysis = {
  format: MappingFormat | null;
  candidates: SampleCandidate[];
  error: string | null;
};
export type MappingDraft = { spec: MappingSpec; proposed_by: string; notes: string[] };
export type AnalyzeResult = {
  analysis: SampleAnalysis;
  proposal: MappingDraft | null;
  sample_digest: string;
  suggested_source: string;
  model_available: boolean;
  fields: MappingField[];
};
export type PreviewIssue = {
  title: string;
  severity: Severity;
  native_severity: string | null;
  category: string;
  location: string;
  cwe: string[];
  cve: string[];
  rule: string | null;
};
export type MappingPreview = {
  total: number;
  issues: PreviewIssue[];
  by_severity: Partial<Record<Severity, number>>;
  warnings: string[];
  error: string | null;
};
export type SavedMapping = {
  id: string;
  parser: string;
  name: string;
  version: number;
  source: string;
  format: MappingFormat;
  spec: MappingSpec;
  proposed_by: string | null;
  created_at: string;
  created_by: string | null;
  versions: { id: string; version: number; created_at: string; created_by: string | null }[];
};

// --- Manual findings (Week 59, plan §43.2, ADR-0044) ----------------------------------------------
export type CvssScore = { vector: string; score: number; rating: string; severity: Severity };
export type CweEntry = { id: string; name: string };
export type ProjectRoute = { method: string; route: string; path: string; line: number; symbol: string; framework: string };
export type ProjectRoutes = { scan_id: string | null; routes: ProjectRoute[] };
export type ManualFindingInput = {
  title: string;
  cwe?: string | null;
  cvss_vector?: string | null;
  severity?: Severity | null;
  location_kind: "route" | "file";
  method?: string | null;
  route?: string | null;
  host?: string | null;
  path?: string | null;
  line?: number | null;
  steps: string;
  impact: string;
  recommendation: string;
  references: string[];
  engagement_id?: string | null;
};
export type EvidenceFile = {
  id: string;
  file_name: string;
  declared_type: string | null;
  sniffed_type: string;
  active_content: boolean;
  size_bytes: number;
  sha256: string;
  encrypted: boolean;
  created_at: string;
};
export type ManualFindingView = {
  id: string;
  issue_id: string;
  import_id: string | null;
  asset_id: string;
  test_id: string;
  title: string;
  cwe: string | null;
  cwe_name: string | null;
  severity: Severity;
  cvss_vector: string | null;
  cvss_score: number | null;
  location_kind: "route" | "file";
  method: string | null;
  route: string | null;
  host: string | null;
  path: string | null;
  line: number | null;
  steps: string;
  impact: string;
  recommendation: string;
  references: string[];
  related_issue_id: string | null;
  related_source: string | null;
  created_by: string | null;
  created_at: string;
  attachments: EvidenceFile[];
};
export type ManualRecorded = { manual: ManualFindingView; issue_id: string; import_id: string; created: boolean };
export type FieldError = { field: string; message: string };

// --- Connectors (Week 60, plan §42.5, §55.7, ADR-0045) ---------------------------------------------
export type ConnectorKind = {
  name: string;
  label: string;
  direction: "pull" | "push";
  needs_credential: boolean;
  fields: string[];
  permissions: string;
};
export type ConnectorRunView = {
  id: string;
  started_at: string;
  finished_at: string | null;
  outcome: "ok" | "empty" | "failed";
  items: number;
  requests: number;
  import_id: string | null;
  counts: Record<string, unknown>;
  warnings: string[];
  error: string | null;
};
export type ConnectorStatus = "never_run" | "ok" | "empty" | "failing" | "disabled";
export type ConnectorView = {
  id: string;
  project_id: string;
  project: string;
  kind: string;
  kind_label: string;
  direction: "pull" | "push";
  name: string;
  config: Record<string, unknown>;
  enabled: boolean;
  interval_minutes: number;
  close_on_empty: boolean;
  credential_store: "none" | "openbao" | "database";
  test_id: string | null;
  status: ConnectorStatus;
  warning: string | null;
  last_run_at: string | null;
  last_success_at: string | null;
  next_run_at: string | null;
  last_items: number | null;
  max_items_seen: number;
  consecutive_failures: number;
  last_error: string | null;
  runs: ConnectorRunView[];
};
export type ConnectorInput = {
  project_id: string;
  kind: string;
  name: string;
  config: Record<string, unknown>;
  credential?: string;
  interval_minutes: number;
  close_on_empty: boolean;
};

// --- Engagements, retests, notes and tags (Week 64, plan §43.1, §43.3, §49) -----------------------

export type EngagementStatus = "planned" | "in_progress" | "reporting" | "closed";

export interface ChecklistSummary {
  id: string;
  name: string;
  total: number;
  /** Passed, failed or not applicable. */
  done: number;
  pass: number;
  fail: number;
  not_applicable: number;
  in_progress: number;
  attribution: string;
}

export interface Engagement {
  id: string;
  project_id: string;
  project: string;
  name: string;
  engagement_type: string;
  status: EngagementStatus;
  scope_targets: string[];
  scope_routes: string[];
  out_of_scope: string | null;
  lead: string | null;
  testers: string[];
  starts_at: string | null;
  ends_at: string | null;
  checklist: ChecklistSummary | null;
  closed_at: string | null;
  report_generated_at: string | null;
  created_by: string | null;
  created_at: string;
  names: Record<string, string>;
}

export interface EngagementFinding {
  issue_id: string;
  title: string;
  severity: string;
  path: string;
  state: string;
  triage_status: string;
  retest_status: RetestStatus | null;
  retest_requested_by: string | null;
  priority_band: string | null;
  test: string;
  manual_finding_id: string | null;
  /** Other sources reporting the same Issue: a scanner, or another engagement's Test. */
  also_found_by: string[];
  first_seen_at: string;
  fixed_at: string | null;
}

export interface EngagementTestRow {
  id: string;
  name: string;
  parser: string | null;
  findings: number;
  uploads: number;
  last_upload_at: string | null;
}

export interface EngagementDetail extends Engagement {
  findings: EngagementFinding[];
  tests: EngagementTestRow[];
}

export interface EngagementInput {
  name?: string;
  engagement_type?: string;
  status?: EngagementStatus;
  scope_targets?: string[];
  scope_routes?: string[];
  out_of_scope?: string | null;
  lead?: string | null;
  testers?: string[];
  starts_at?: string | null;
  ends_at?: string | null;
  checklist?: string | null;
}

export type ChecklistResult = "in_progress" | "pass" | "fail" | "not_applicable";

export interface ChecklistItem {
  id: string;
  group: string;
  title: string;
  level: number | null;
  cwe: string | null;
  reference: string | null;
  status: ChecklistResult | null;
  note: string | null;
  updated_by: string | null;
  updated_at: string | null;
}

export interface ChecklistCatalogue {
  id: string;
  name: string;
  items: number;
  source: string;
  attribution: string;
}

export type RetestStatus = "requested" | "passed" | "failed";
export type RetestAction = "request" | "confirm_fixed" | "reproduced" | "cancel";

export interface RetestRun {
  id: string;
  kind: "rule" | "dast";
  tool: string;
  rule: string;
  location: string;
  /** failed: the check itself could not run. */
  status: "queued" | "running" | "done" | "failed";
  result: "still_present" | "gone" | null;
  detail: string | null;
  requested_by: string | null;
  created_at: string;
  finished_at: string | null;
}

export interface Retest {
  issue_id: string;
  state: string;
  status: RetestStatus | null;
  requested_at: string | null;
  requested_by: string | null;
  note: string | null;
  decided_at: string | null;
  decided_by: string | null;
  targeted: {
    available: boolean;
    kind: "rule" | "dast" | null;
    tool: string | null;
    rule: string | null;
    location: string | null;
    reason: string | null;
  };
  runs: RetestRun[];
  names: Record<string, string>;
}

export interface Person {
  actor: string;
  name: string;
  handle: string;
}

export interface NoteFile {
  id: string;
  file_name: string;
  sniffed_type: string;
  active_content: boolean;
  size_bytes: number;
  encrypted: boolean;
}

export interface Note {
  id: string;
  issue_id: string;
  parent_id: string | null;
  /** Plain text, as written; shown as text, never as HTML. Empty once deleted. */
  body: string;
  author: string;
  mentions: string[];
  created_at: string;
  edited_at: string | null;
  deleted: boolean;
  files: NoteFile[];
}

export interface NotesView {
  notes: Note[];
  names: Record<string, string>;
  you: string;
}

export interface Mention {
  note: Note;
  issue_title: string;
  project_id: string;
}

export interface InheritedTag {
  name: string;
  from: "portfolio" | "project";
  source: string;
}

export interface TagsView {
  own: string[];
  inherited: InheritedTag[];
  portfolio?: { id: string; name: string } | null;
}

export interface Portfolio {
  id: string;
  name: string;
  description: string | null;
  tags: string[];
}

// --- Rules (Week 65, plan §45) ------------------------------------------------------------------

export type RuleTrigger =
  | "issue.created" | "issue.reopened" | "issue.closed" | "issue.assigned"
  | "issue.retest_requested" | "issue.retest_decided" | "sla.due_soon" | "sla.breached"
  | "risk_acceptance.expiring" | "risk_acceptance.expired" | "scan.completed" | "project.quiet"
  | "schedule";

export type RuleAction =
  | { type: "assign"; to: string }
  | { type: "set_priority"; band: string }
  | { type: "tag"; tags: string[] }
  | { type: "request_retest"; note?: string | null }
  | { type: "request_fix"; max_per_day?: number }
  | { type: "notify"; message?: string | null; people?: string[] }
  | { type: "group"; name: string }
  | { type: "ticket" };

export type RuleInput = {
  name: string;
  description?: string | null;
  project_id?: string | null;
  enabled?: boolean;
  trigger: RuleTrigger;
  trigger_params?: Record<string, unknown>;
  condition: string;
  actions: RuleAction[];
  confirm_over?: number;
  template?: string | null;
};

export type Rule = Required<Omit<RuleInput, "description" | "project_id" | "template">> & {
  id: string;
  description: string | null;
  project_id: string | null;
  project_name: string | null;
  template: string | null;
  trigger_label: string;
  rego: string;
  summary: string[];
  version: number;
  created_by: string | null;
  created_at: string;
  updated_by: string | null;
  updated_at: string;
  last_fired_at: string | null;
  names: Record<string, string>;
};

export type RuleSubject = {
  id: string;
  text: string;
  project: string;
  title?: string | null;
  severity?: string | null;
  priority_band?: string | null;
  asset_id?: string | null;
};

export type RuleRunStatus = "running" | "applied" | "held" | "confirmed" | "dismissed" | "depth_limited" | "failed";

export type RuleRun = {
  id: string;
  rule_id: string;
  rule_name: string;
  rule_version: number;
  trigger: string;
  cause: string;
  cause_label: string;
  depth: number;
  status: RuleRunStatus;
  subject_ids: string[];
  subjects: RuleSubject[];
  results: { action: string; subject: string; outcome: "changed" | "unchanged" | "skipped" | "failed"; detail?: string }[];
  error: string | null;
  created_at: string;
  decided_by: string | null;
  decided_at: string | null;
  names: Record<string, string>;
};

export type RuleDryRun = {
  subject: "issue" | "project";
  matched: number;
  runs: number;
  would_hold: number;
  checked: number;
  window_days: number;
  sample: RuleSubject[];
  note: string;
  sentence: string;
};

export type RulesCatalogue = {
  triggers: { key: RuleTrigger; label: string; subject: "issue" | "project"; params: string[]; help: string }[];
  actions: { key: RuleAction["type"]; label: string; subjects: string[]; params: string[]; help: string }[];
  fields: Record<string, { path: string; help: string }[]>;
  limits: { max_actions: number; max_depth: number; default_confirm_over: number; max_confirm_over: number };
};

export type IssueOwner = {
  assignee: string | null;
  assignee_name: string | null;
  assignee_handle: string | null;
  assigned_at: string | null;
  priority_override: string | null;
  priority_override_by: string | null;
  computed_band: string | null;
  names: Record<string, string>;
};

export type RuleTemplate = { key: string; name: string; description: string; needs: string[]; draft: RuleInput };

// --- Notifications, tickets and groups (Week 66, plan §49) --------------------------------------

export type NotificationItem = {
  id: string;
  kind: string;
  title: string;
  body: string | null;
  link: string | null;
  issue_id: string | null;
  actor: string | null;
  created_at: string;
  read: boolean;
  email: string | null;
};

export type Inbox = { notifications: NotificationItem[]; unread: number; you: string; person: boolean; names: Record<string, string> };

export type NotificationPrefsView = {
  owner: string;
  email: string | null;
  digest_hour: number;
  kinds: { key: string; label: string; modes: Record<string, string> }[];
  channels: Record<string, string[]>;
  email_available: boolean;
  person?: boolean;
};

export type Watchers = { watchers: { actor: string; reason: string }[]; watching: boolean; names: Record<string, string> };

export type TicketLink = {
  provider: "jira" | "github";
  id: string;
  url: string;
  status: string | null;
  closed: boolean;
  assignee: string | null;
  synced_at: string | null;
  group_id: string | null;
};

export type IssueTicket = {
  ticket: TicketLink | null;
  group: { id: string; name: string; count: number } | null;
  configured: boolean;
  provider: "jira" | "github" | null;
  status_source: "ticket" | "platform" | null;
};

export type TicketConfigView = {
  configured: boolean;
  provider: "jira" | "github" | null;
  target: string | null;
  issue_type: string | null;
  status_source: "ticket" | "platform";
  status_map: Record<string, string>;
  effective_map: Record<string, string>;
  enabled: boolean;
  updated_by: string | null;
  updated_at: string | null;
  credentials: { jira: boolean; github: boolean };
};

export type TicketConfigInput = {
  provider: "jira" | "github";
  target: string;
  issue_type?: string | null;
  status_source: "ticket" | "platform";
  status_map: Record<string, string>;
  enabled: boolean;
};

export type IssueGroupSummary = { id: string; name: string; project_id: string; count: number; created_at: string };

// --- The calendar (plan §49) --------------------------------------------------------------------

export type CalendarKind = "engagement" | "sla" | "acceptance";
export type CalendarEntry = {
  kind: CalendarKind;
  start: string; // YYYY-MM-DD, UTC
  end: string;
  title: string;
  project_id: string;
  project: string;
  link: string;
  detail: string;
  severity: string | null;
  state: string | null;
};
export type CalendarView = { start: string; end: string; entries: CalendarEntry[]; counts: Record<CalendarKind, number>; truncated: string[] };

/** The component inventory (plan §46.1). */
export type LibraryRef = { id: string; ecosystem: string; name: string; purl: string };
export type LibrarySummary = LibraryRef & { projects: number; versions: number };
export type ComponentUse = {
  project_id: string;
  project: string;
  portfolio: string | null;
  version: string;
  relation: "direct" | "transitive" | "root" | "unknown";
  paths: string[];
  reachable: boolean | null;
  reachable_reason: string;
  exposure: "internet" | "internal" | "unset";
  source: string;
  scan_id: string;
  seen_at: string;
};
export type ComponentSearch = {
  library: LibraryRef | null;
  constraint: string | null;
  summary: {
    projects: number;
    portfolios: number;
    internet_facing: number;
    exposure_unset: number;
    imported_by_app: number;
    direct: number;
    versions: number;
  };
  versions: { version: string; projects: number; matches: boolean | null; advisories?: string[] }[];
  uses: ComponentUse[];
  uncomparable: string[];
  truncated: boolean;
  elapsed_ms: number;
};

/** The advisory engine (plan §46.2, §55.5). */
export type AdvisorySummary = {
  vuln_key: string;
  ids: string[];
  summary: string;
  severity: string;
  cvss: number | null;
  kev: boolean;
  malicious: boolean;
  published: string | null;
  first_seen_at: string;
  state: "new" | "issues";
  projects: number;
  libraries: string[];
  imported_by_app: number;
  internet_facing: number;
  uncertain: number;
};
export type AdvisoryUse = {
  project_id: string;
  project: string;
  portfolio: string | null;
  library: string;
  ecosystem: string;
  purl: string;
  version: string;
  fixed_version: string | null;
  certain: boolean;
  resolved_at: string | null;
  first_seen_at: string;
  relation: string;
  paths: string[];
  reachable: boolean | null;
  reachable_reason: string;
  exposure: "internet" | "internal" | "unset";
  owner: string | null;
  issues: { id: string; state: string; triage_status?: string }[];
  vex?: VexUse | null;
};
export type AdvisoryImpact = {
  vuln_key: string;
  ids: string[];
  aliases: string[];
  cves: string[];
  summary: string;
  details: string;
  severity: string;
  cvss: number | null;
  cvss_vector: string;
  malicious: boolean;
  kev: { cve: string; date_added: string; due_date: string; name: string; ransomware: string } | null;
  published: string | null;
  modified: string;
  references: string[];
  withdrawn: boolean;
  state: "new" | "issues";
  first_seen_at: string;
  uses: AdvisoryUse[];
  no_longer_affected: AdvisoryUse[];
  summary_counts: {
    projects: number; portfolios: number; imported_by_app: number; internet_facing: number;
    uncertain: number; with_fix: number; with_issues: number; vex_draftable?: number;
  };
};
export type AdvisoryIssuesCreated = { projects: number; issues: number; tickets: number; ticket_errors: string[]; issue_ids: Record<string, string[]> };
export type AdvisoryFeeds = {
  feeds: { source: string; last_run_at: string | null; last_success_at: string | null; records: number; last_error: string | null }[];
  advisories: number;
  kev_entries: number;
};
export type ProjectOwner = { project_id: string; owner: string | null; owner_name: string | null };

/** VEX (plan §46.3). */
export type VexJustification =
  | "component_not_present"
  | "vulnerable_code_not_present"
  | "vulnerable_code_not_in_execute_path"
  | "vulnerable_code_cannot_be_controlled_by_adversary"
  | "inline_mitigations_already_exist";
export type VexEvidence = {
  kind: "symbols" | "imports";
  label: string;
  summary: string;
  details: Record<string, unknown>;
  caveats: string[];
};
export type VexStatement = {
  id: string;
  asset_id: string;
  vuln_key: string;
  library: string | null;
  ecosystem: string | null;
  version: string;
  status: "not_affected" | "affected" | "fixed" | "under_investigation";
  justification: VexJustification | null;
  impact_statement: string;
  evidence: VexEvidence | Record<string, never>;
  state: "proposed" | "confirmed" | "rejected" | "withdrawn";
  proposed_by: string;
  proposed_at: string;
  decided_by: string | null;
  decided_at: string | null;
  note: string | null;
};
export type VexUse = {
  draftable: boolean;
  evidence: VexEvidence | null;
  summary: string;
  uses_code: boolean | null;
  where: string;
  statement: VexStatement | null;
};
export type VexDrafted = { proposed: number; already: number; skipped: Record<string, number>; ids: string[] };
export type ProjectVex = {
  project_id: string;
  project: string;
  counts: Partial<Record<VexStatement["status"], number>>;
  statements: VexStatement[];
  exported: {
    vuln_key: string; library: string; version: string; purl: string; status: VexStatement["status"];
    justification: VexJustification | null; basis: string; impact_statement: string | null; action_statement: string | null;
  }[];
};

/** Compliance (plan §47). */
export type AsvsStatus = "met" | "not_met" | "not_applicable" | "issues_open" | "tested" | "not_assessed";
export type AsvsRequirement = {
  id: string; group: string; title: string; level: number | null; cwe: string | null;
  status: AsvsStatus; source: "" | "person" | "assessment" | "issues";
  issues: number; issue_ids: string[];
  assessment: { status: string; engagement_id: string; engagement: string; at: string; by: string | null } | null;
  note: string; links: string[]; set_by: string | null; set_at: string | null; conflict: boolean;
};
export type AsvsBenchmark = {
  project_id: string; project: string; level: number;
  counts: Partial<Record<AsvsStatus, number>>;
  requirements: AsvsRequirement[];
  disclaimer: string;
  framework: { id: string; name: string; source: Record<string, string>; mapping_version: number };
};
export type ComplianceFramework = {
  id: string; name: string; framework_version: string; source: Record<string, string>;
  mapping_version: number; mapping_date: string; controls: number;
};
export type EvidenceSummary = {
  projects: number; scanned: number;
  sla: { met: number; missed: number; open_past_deadline: number; exempt: number; adherence: number | null };
  risk_acceptances: number; open_issues: number; vex_confirmed: number; engagements: number;
  audit: { entries: number; disclosed: number; ok: boolean; anchored_at: number[]; linked_only: number };
  frameworks: string[];
};
export type EvidencePreview = EvidenceSummary & { signing: boolean; disclaimer: string };
export type EvidencePack = {
  id: string; period_start: string; period_end: string; frameworks: string[]; summary: EvidenceSummary;
  sha256: string; signed: boolean; size: number; created_by: string; created_at: string;
};
