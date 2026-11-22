export type Band = "critical" | "high" | "medium" | "low";
export type Role = "viewer" | "analyst" | "admin";

export interface Me { id: number; username: string; role: Role; mfa_enabled: boolean; passkeys?: number; sso?: boolean; name?: string; avatar_color?: string; has_photo?: boolean; photo_v?: number | null; availability?: string; prefs?: { timezone: string; time_format: string; date_format: string; landing_page: string }; mfa_setup_required: boolean; push_enabled?: boolean; mfa_required?: string; mfa_strength?: string; must_change: boolean; csrf: string; session_ends?: number }
export interface Org { name: string; kind: "college" | "retailer" | "clinic"; size: string; tags: string[] }
export interface Domain { key: string; name: string; chapter: string; score: number; controls: number; answered: number }
export interface Risk {
  id: string; domain: string; title: string; desc: string; L: number; I: number; inherent: number; effectiveness: number;
  residual: number; live: number; bump: number; observed: number; band: Band; inherent_band: Band; status: string;
  owner: string; note: string; controls: string[]; laws: string[]; attack: string;
}
export interface Overview {
  org: Org | null; posture: number; maturity: { level: number; name: string }; domains: Domain[]; assessed: number;
  controls_total: number; capped: number; stale: number; residual_index: number; live_index: number; risk_counts: Record<Band, number>; risks_total: number;
  top_risks: Risk[]; compliance: { met: number; partial: number; gap: number }; compliance_total: number;
  roadmap_preview: RoadItem[]; heatmap: { id: string; title: string; L: number; I: number; band: Band }[];
}
export interface Control {
  id: string; domain: string; title: string; question: string; type: string; effort: number; weight: number; iso: string;
  guide: string; level: number | null; note: string; risks: string[]; laws: string[]; evidence: string; reviewed_by: string; updated: number | null;
  updated_by: string; capped: boolean; no_evidence: boolean; stale: boolean;
}
export interface Law {
  id: string; law: string; ref: string; obligation: string; controls: string[]; deadline: string; penalty: string; source: string;
  verify: boolean; note: string; coverage: number; status: "met" | "partial" | "gap";
  control_detail: { id: string; title: string; level: number | null }[];
}
export interface RoadItem {
  control_id: string; title: string; domain: string; type: string; current: number; target: number; effort: number; guide: string;
  risks: string[]; laws: string[]; priority: number; quick_win: boolean; phase: string; rank: number;
  why: { sentence: string; risk_titles: string[]; law_names: string[]; benefit: number; gap: number; effort: number; formula: string };
}
export interface Procedure {
  id: string; title: string; purpose: string; trigger: string; org: string; applies: boolean;
  steps: { phase: string; step: string; owner: string; sla: string }[];
  control_detail: { id: string; title: string; level: number | null }[];
  law_detail: { id: string; law: string; ref: string }[];
}
export interface SiemEvent {
  id: number; ts: number; source: string; kind: string; severity: number; actor: string | null; ip: string | null;
  msg: string; data: Record<string, unknown>; sim: number;
}
export interface Alert {
  id: number; ts: number; rule: string; title: string; severity: number; tactic: string; technique: string; risk_id: string | null;
  status: "new" | "ack" | "incident" | "closed" | "false_positive"; score: number; summary: string; entity: string;
  incident_id: number | null; action?: string; sim: number; event_ids?: number[]; count?: number; last_ts?: number | null;
}
export interface AlertDetail extends Alert {
  events: SiemEvent[]; reportable: boolean; risk: { id: string; title: string; controls: string[] } | null;
}
export interface Stats {
  by_source: Record<string, number>; last_seen: Record<string, number>; series: number[]; sev_series: number[];
  tactics: { tactic: string; n: number }[]; techniques: { technique: string; n: number }[];
  open_alerts: number; open_incidents: number; events_15m: number; sim: { running: boolean; paused: boolean };
}
export interface ChecklistItem { id: string; proc: string; phase: string; step: string; owner: string; sla: string; done: boolean; done_at: number | null }
export interface Incident {
  id: number; ts_open: number; ts_close: number | null; title: string; severity: number; status: "open" | "contained" | "closed";
  alert_ids: number[]; assignee: string; personal_data: number; certin_deadline: number | null; dpdp_deadline: number | null;
  certin_reported: number | null; dpdp_reported: number | null; notes: string; progress?: number; rev?: number;
}
export interface IncidentDetail extends Incident {
  checklist: ChecklistItem[]; alerts: Alert[]; timeline: SiemEvent[]; comments: Comment[]; attachments: IncidentFile[]; case?: { id: number; title: string } | null; blocked?: BlockedUpload[];
}
export interface IncidentFile { id: number; name: string; size: number; sha256: string; scanned: string; note: string; added: number; by: string }
export interface HistoryEntry { id: number; ts: number; actor: string; action: "created" | "updated" | "deleted" | "restored"; changes: Record<string, unknown> }
export interface TrashItem { kind: "task" | "vendor" | "asset" | "incident" | "evidence" | "user"; id: number; label: string; deleted: number; expires: number }
export interface DriftModel { model: string; label: string; n: number; baseline_n: number; base_flag_rate: number; psi: number | null; flag_rate: number | null; mean_score: number | null; status: "collecting" | "stable" | "watch" | "drift" }
export interface DriftReport { current: DriftModel[]; history: { ts: number; model: string; psi: number; flag_rate: number; status: string }[]; thresholds: { watch: number; drift: number }; min_records: number; caveat: string }
export type WidgetId = "urgent" | "next" | "kpis" | "domains" | "detections" | "extras";
export interface DashboardLayout { order: WidgetId[]; hidden: WidgetId[] }
export interface DashboardResp { layout: DashboardLayout; source: "you" | "role" | "default"; widgets: { id: WidgetId; title: string; desc: string }[]; role_layouts: Record<Role, DashboardLayout> | null }
export interface Device { id: string; name: string; kind: string; created: number; last_seen: number | null; readings: number }
export interface AuditRow {
  id: number; ts: string; actor: string; actor_name?: string; ip: string; category: string; event: string; severity: string;
  detail: string; hash: string;
}
export interface UserRow { id: number; username: string; role: Role; mfa_enabled: number; must_change: number; locked_until: number; disabled?: number; disabled_until?: number; expires?: number; created: number }
export interface Meta {
  tags: Record<string, string>; profiles: Record<string, { label: string; size: string; tags: string[]; blurb: string }>;
  domains: Record<string, { name: string; chapter: string }>; levels: string[]; maturity: string[];
  scenarios: Record<string, string>; rules: Record<string, { title: string; tactic: string; tech: string; action: string }>;
}
export interface PostureCheck { name: string; detail: string; ok: boolean }

export interface BinaryBlock {
  threshold: number; threshold_rule: string; roc_auc: number; pr_auc: number; validation_rows: number;
  at_threshold: { precision: number; recall: number; f1: number; false_positive_rate: number };
  at_0_5: { precision: number; recall: number };
  pr_curve: { r: number; p: number }[];
  out_of_distribution?: { urls: number; accuracy: number; legit_flagged: number; phishing_missed: number; errors: { url: string; p: number; expected: string }[] };
}
export interface ModelMetrics {
  name: string; dataset: string; model: string; split: string; train_rows: number; test_rows: number; features: number; test_accuracy: number; note: string;
  binary: BinaryBlock;
  per_class?: Record<string, { precision: number; recall: number; support: number }>;
  novelty_detector?: { model: string; roc_auc: number; threshold: number };
}
export interface ModelsStatus {
  ready: boolean; error: string | null; stats: { flows_scored: number; flows_flagged: number; urls_scored: number; urls_flagged: number; links_checked: number };
  metrics: { trained_at: string; sources: Record<string, string>; models: { nsl: ModelMetrics; unsw: ModelMetrics; urls: ModelMetrics } } | null;
  pools: Record<string, Record<string, number>>;
}
export interface LinkCheck { url: string; host: string; p_phish: number; threshold: number; verdict: string; basis: string; reasons: string[]; caveat: string }
export interface Asset { id: number; name: string; kind: string; criticality: number; data_class: number; owner: string; note: string; created: number }
export interface AssetsResponse { assets: Asset[]; kinds: Record<string, string>; pressure: Record<string, number> }
export interface DemoStatus { sim: { running: boolean; paused: boolean }; simulated_events: number; simulated_alerts: number; real_events: number; dropped: number; backend?: "sqlite" | "postgresql" }
export interface NotifySettings {
  webhook_url: string; min_severity: number; smtp_host: string; smtp_port: number; smtp_user: string; smtp_from: string; smtp_to: string; smtp_tls: boolean; smtp_password_set: boolean;
}
export interface Comment { id: number; ts: number; author: string; body: string }
export interface LegalScenario { id: string; title: string; summary: string; facts: string[] }
export interface LegalContentMeta { version: string; last_reviewed: string; reviewed_by: string; scope: string; commencement_note: string }
export interface Obligation {
  id: string; who: string; action: string; detail: string; kind: "mandatory" | "recommended"; law: string; ref: string; verify: boolean;
  due_at: number | null; due_label: string; asap: boolean; overdue: boolean; note: string; draft: string | null;
}
export interface LegalAdvice {
  scenario: { id: string; title: string; summary: string }; discovered_at: number; now: number; headline: string; obligations: Obligation[];
  exposure: { item: string; ref: string; penalty: string; verify: boolean }[]; notify: string[]; evidence: string[]; avoid: string[];
  drafts: { id: string; title: string; body: string }[]; disclaimer: string;
}
export interface FaqAnswer { question: string; answer: string; source: string; score: number }

export interface FwItem { id: string | number; name: string; controls: string[]; maturity: number | null }
export interface Frameworks {
  iso: { key: string; name: string; total: number; referenced: number; refs: string[]; controls: string[]; maturity: number | null }[];
  csf: { key: string; name: string; categories: FwItem[]; maturity: number | null; covered: number; total: number }[];
  cis: FwItem[]; controls_mapped: number; note: string; titles: Record<string, string>;
}
export interface Task {
  id: number; title: string; detail: string; status: "todo" | "doing" | "blocked" | "done"; priority: number; owner: string; due: number | null;
  source_kind: string; source_id: string; created: number; done_at: number | null; overdue: boolean;
}
export interface Vendor {
  id: number; name: string; service: string; data_shared: string; criticality: number; personal_data: boolean; breach_clause: boolean; certs: string;
  last_review: number | null; next_review: number | null; owner: string; note: string; overdue: boolean; score: number; tier: "high" | "medium" | "low"; reasons: string[];
}
export interface Software { id: number; vendor: string; product: string; version: string; label: string; asset_id: number | null; asset_name: string | null; criticality: number | null; scanned: number | null; cve_count: number | null }
export interface Finding {
  id: string; score: number | null; severity: string; vector: string; published: string; summary: string; cwe: string[]; refs: string[];
  software_id: number; software: string; asset: string | null; criticality: number; priority: number; status: "open" | "accepted" | "fixed" | "false_positive"; note: string;
}
export interface FindingsResponse { findings: Finding[]; summary: { total: number; open: number; critical: number; high: number; medium: number; low: number } }
export interface Ropa {
  id: number; name: string; purpose: string; categories: string; principals: string; basis: string; system: string; processors: string; retention: string;
  cross_border: boolean; children: boolean; owner: string; gaps: string[];
}
export interface Dsr { id: number; kind: string; requester: string; received: number; due: number; status: "open" | "verifying" | "fulfilled" | "rejected"; note: string; closed: number | null; handler: string; open: boolean; days_left: number | null; overdue: boolean }
export interface PrivacySummary { ropa: number; children: number; cross_border: number; requests_open: number; requests_overdue: number; requests_closed: number; mean_days_to_close: number | null; sla_days: number }
export interface PolicyRow { key: string; title: string; version: number; status: "draft" | "approved"; owner: string; approved_at: number | null; review_by: number | null; updated: number; acks: number; users: number; acked_by_me: boolean; controls: string[]; basis: string; review_due: boolean }
export interface NetNode { id: string; label: string; kind: string; zone: string; x: number; y: number }
export interface NetEdge { id: string; src: string; dst: string; proto: string; port: number }
export interface NetFinding { points?: number; severity: "critical" | "high" | "medium" | "low"; title: string; why: string; fix: string; controls: string[]; nodes: string[]; risks: string[] }
export interface NetworkState {
  nodes: NetNode[]; edges: NetEdge[]; sample: boolean; patched?: string[]; zones: Record<string, string>; kinds: Record<string, string>;
  analysis: { score: number; unfloored?: number; method?: string; penalty?: Record<string, number>; findings: NetFinding[]; counts: Record<string, number>; recommended: { zones: Record<string, string>; rules: { from: string; to: string; allow: string; why: string }[]; sensors: string[] } };
}
export interface Snapshot { ts: number; posture: number; residual: number; live: number; assessed: number; risks_critical: number; risks_high: number; open_alerts: number; open_incidents: number; legal_met: number; legal_total: number }
export interface MetricsResponse { snapshots: Snapshot[]; kpis: { mean_hours_to_close: number | null; closed_incidents: number; open_incident_ages_h: number[]; alerts_per_day: { date: string; alerts: number; high: number }[]; certin_reports: { due: number; on_time: number; late_or_missing: number } } }

export interface Treatment { risk_id: string; decision: "mitigate" | "accept" | "transfer" | "avoid"; owner: string; rationale: string; expires: number | null; approved_by: string; updated: number }
export interface TreatRow { id: string; title: string; domain: string; band: string; live: number; treatment: Treatment | null; outside_appetite: boolean; expired: boolean; pending_approval: boolean; needs_decision: boolean }
export interface TreatmentsResponse { appetite: "low" | "medium" | "high"; risks: TreatRow[]; summary: { needs_decision: number; accepted: number; pending_approval: number; expired: number } }
export interface Exc { id: number; title: string; policy: string; justification: string; compensating: string; owner: string; expires: number; status: string; approved_by: string; created: number; expired: boolean }
export interface Bcp { id: number; system: string; rto_h: number; rpo_h: number; strategy: string; backup_last: number | null; last_test: number | null; test_result: "untested" | "passed" | "partial" | "failed"; owner: string; note: string; test_overdue: boolean; backup_gap: boolean }
export interface BcpResponse { systems: Bcp[]; strategies: string[]; note: string; summary: { total: number; untested: number; backup_gaps: number; failed: number } }
export interface Campaign { id: number; kind: "phish_sim" | "training"; name: string; held: number; audience: number; clicked: number; reported: number; completed: number; note: string; click_rate: number | null; report_rate: number | null; completion_rate: number | null }
export interface AwarenessResponse { campaigns: Campaign[]; trend: { date: string; click: number | null; report: number | null }[]; summary: { latest_click_rate: number | null; latest_report_rate: number | null; latest_completion: number | null; campaigns: number } }
export interface CheckItem { key: string; title: string; guide: string; control: string; control_title: string; status: "yes" | "partial" | "no" | "na" | null; note: string; updated: number | null }
export interface CheckSet { title: string; sub: string; items: CheckItem[]; answered: number; score: number | null }
export type Checklists = Record<"cloud" | "pci" | "audit", CheckSet>;
export interface EmailResult { domain: string; score: number; grade: string; spf: { found: boolean; record: string | null }; dmarc: { found: boolean; record: string | null; policy: string | null }; dkim: { found: boolean; selectors: string[]; note: string }; mta_sts: boolean; findings: { level: "high" | "medium" | "low"; title: string; fix: string }[] }
export interface CustomRule { id: number; name: string; source: string; kind: string; contains: string; threshold: number; window: number; group_by: "ip" | "actor"; severity: number; tactic: string; technique: string; enabled: number }
export interface RulesResponse { rules: CustomRule[]; known_kinds: string[]; builtin: { id: string; title: string; tactic: string; technique: string; severity: number }[] }
export interface AttackResponse { tactics: { tactic: string; techniques: { technique: string; rules: string[]; alerts: number }[] }[]; techniques_covered: number; note: string }
export interface InboxItem { kind: string; title: string; detail: string; level: "crit" | "high" | "med" | "low"; link: string; due: number | null }
export interface InboxResponse { items: InboxItem[]; counts: Record<"crit" | "high" | "med" | "low", number> }
export interface SearchResult { kind: string; title: string; sub: string; link: string }
export interface Evidence { id: number; control_id: string; title: string; url: string; note: string; added: number; by: string; file_id: number | null; file_name: string | null; file_size: number | null; file_sha256: string | null; file_scanned: string | null }
export interface UploadStatus { max_mb: number; types: string[]; scanner: "clamav" | "none" }
export interface Summary {
  org: Org; generated: number; posture: number; maturity: { label?: string; name?: string }; residual_index: number; risk_counts: Record<string, number>; compliance: Record<string, number>; compliance_total: number;
  assessed: number; controls_total: number; top_risks: { id: string; title: string; band: string; live: number }[]; roadmap: { title: string; phase: string }[]; posture_change: number | null;
  operations: Record<string, number>; treatment: { needs_decision: number; accepted: number; pending_approval: number; expired: number };
  checklists: Record<string, { title: string; score: number | null; answered: number; total: number }>; kpis: MetricsResponse["kpis"]; caveat: string;
}
export interface Schedule { id: number; name: string; cadence: "daily" | "weekly" | "monthly"; weekday: number; dom: number; hour: number; recipients: string[]; enabled: number; next_run: number; last_run: number | null; last_status: string }
export interface SchedulesResponse { schedules: Schedule[]; log: { id: number; schedule_id: number; ts: number; status: string; detail: string }[]; smtp_configured: boolean; timezone: string; server_time: number }
export interface AiStatus { enabled: boolean; model: string; guard: boolean; configured: boolean; models: string[]; provider: string }
export interface AiSource { id: string; title: string; text: string; source: string; verify: boolean; score?: number }
export interface AiAnswer { mode: "grounded" | "fallback" | "ungrounded" | "blocked" | "not_covered" | "no_match"; covered: boolean; answer: string; citations: string[]; sources: AiSource[]; redactions: number; notice: string; verify?: boolean; model: string }

export interface CaseSummary { id: number; kind: string; title: string; status: "open" | "closed"; incident_id: number | null; created: number; by: string; incident_status: string | null; severity: number | null; objectives_done: number }
export interface TimelineItem { ts: number; kind: string; text: string; source?: string; sh?: string; by?: string }
export interface BlockedUpload { id: number; name: string; size: number; sha256: string; signature: string; ts: number; by: string }
export interface CaseIncident {
  id: number; title: string; severity: number; status: "open" | "contained" | "closed"; ts_open: number; certin_deadline: number | null; dpdp_deadline: number | null;
  certin_reported: number | null; dpdp_reported: number | null; personal_data: number; assignee: string; rev: number;
  alerts: { id: number; ts: number; rule: string; title: string; severity: number; tactic: string; technique: string; summary: string }[]; files: IncidentFile[];
}
export interface CaseWorkspace {
  id: number; kind: string; title: string; status: "open" | "closed"; host: string; created: number; by: string; notes: string;
  lab: Record<string, unknown> | null; objectives: Record<string, { ts: number; label: string }>; incident: CaseIncident | null; blocked: BlockedUpload[]; timeline: TimelineItem[];
}
export interface HashLookup {
  configured: boolean; hash: string; link: string; found?: boolean; cached?: boolean; fetched?: number; detections?: number; engines?: number; label?: string | null; names?: string[];
  type?: string | null; size?: number | null; first_seen?: number | null; last_analysis?: number | null; tags?: string[]; vendors?: { engine: string; result: string }[]; vendors_total?: number; sha256?: string | null;
}
export interface IntelStatus { configured: boolean; from_environment: boolean; provider: string; per_minute: number; per_day: number }

export interface Service {
  id: string; name: string; summary: string; provides: string[]; used_in: string[]; limits: string; get_key_url: string; env: string;
  configured: boolean; source: "stored" | "environment" | null; also_in_environment: boolean; key_hint: string | null; health: "working" | "failing" | "untested" | "not_set";
  usage: { minute_used: number; minute_limit: number; day_used: number; day_limit: number | null; day_left: number | null };
  provider_quota: { limit: number; used: number; left: number; period: string; from: string } | null; facts: string[]; reported_at: number | null;
  last: { ts: number; ok: number; ms: number; kind: string; detail: string } | null; last_test: { ts: number; ok: number; detail: string } | null;
}
export interface OtherSources {
  abusech?: { configured: boolean; error?: string; found?: boolean; signature?: string | null; file_type?: string | null; file_name?: string | null; first_seen?: string | null; delivery?: string | null; tags?: string[]; link?: string; cached?: boolean };
  otx?: { configured: boolean; error?: string; found?: boolean; pulses?: number; pulse_names?: string[]; tags?: string[]; link?: string; cached?: boolean };
}
export interface IpRep { configured: boolean; found?: boolean; ip?: string; score?: number; reports?: number; country?: string | null; isp?: string | null; usage?: string | null; tor?: boolean; last_reported?: string | null; link?: string; cached?: boolean }
