// Response contracts of the FastAPI backend (see backend/src/threat_intelligence/api/schemas.py).

export type User = {
  id: string;
  email: string;
  created_at: string;
};

export type CheckStatus = "ok" | "unavailable" | "pending_migrations";
export type WorkerStatus = "ok" | "stale" | "unknown";

export type SystemStatus = {
  version: string;
  environment: string;
  checks: { database: CheckStatus; redis: CheckStatus };
  worker: { status: WorkerStatus; last_heartbeat_at: string | null };
};

export type SessionInfo = {
  id: string;
  created_at: string;
  expires_at: string;
  current: boolean;
};

// --- Vulnerability catalog (backend: api/intelligence_schemas.py) -----------------------

export type Severity = "critical" | "high" | "medium" | "low" | "none";
export type CvssVersion = "2.0" | "3.0" | "3.1" | "4.0";
export type AssessorType = "primary" | "secondary";

/** The CVSS assessment chosen to represent a vulnerability, with provenance. */
export type SeveritySummary = {
  rating: Severity;
  score: number;
  cvss_version: CvssVersion;
  vector: string | null;
  assessor: string | null;
  source: string;
};

export type ProductRef = { vendor: string; product: string };

/** CISA KEV listing: confirmed exploitation in the wild. */
export type KevSummary = {
  vulnerability_name: string;
  date_added: string;
  due_date: string | null;
  /** true: CISA lists known ransomware campaign use; null: unknown (never "no"). */
  known_ransomware_use: boolean | null;
};

/** FIRST EPSS: probability of exploitation in the next 30 days. A prediction, not a severity. */
export type EpssSummary = { probability: number; percentile: number; score_date: string };

export type KevDetail = KevSummary & {
  vendor_project: string;
  product: string;
  short_description: string;
  required_action: string;
  notes: string | null;
  reference_urls: string[];
  cwes: string[];
  catalog_version: string | null;
  first_seen_at: string;
  last_changed_at: string;
  removed_at: string | null;
  attribution: string;
};

export type EpssDetail = EpssSummary & { last_changed_at: string; attribution: string };

export type VulnerabilitySummary = {
  canonical_id: string;
  cve_id: string | null;
  title: string | null;
  description: string | null;
  published_at: string | null;
  last_modified_at: string | null;
  rejected: boolean;
  severity: SeveritySummary | null;
  sources: string[];
  products: ProductRef[];
  products_total: number;
  kev: KevSummary | null;
  epss: EpssSummary | null;
  /** Matches at least one of the signed-in user's watchlist entries. */
  watchlist_match: boolean;
  first_seen_at: string;
  updated_at: string;
};

export type VulnerabilityPage = {
  items: VulnerabilitySummary[];
  page: number;
  page_size: number;
  total: number;
};

export type CvssMetric = {
  source: string;
  assessor: string | null;
  assessor_type: AssessorType | null;
  cvss_version: CvssVersion;
  vector: string;
  base_score: number;
  base_severity: Severity | null;
  exploitability_score: number | null;
  impact_score: number | null;
};

export type Weakness = {
  source: string;
  cwe_id: string;
  assessor: string | null;
  assessor_type: AssessorType | null;
};

export type Reference = { source: string; url: string; assessor: string | null; tags: string[] };

export type AffectedProduct = {
  source: string;
  configuration_index: number;
  configuration_operator: "AND" | "OR" | null;
  node_index: number;
  node_operator: "AND" | "OR" | null;
  node_negate: boolean;
  vulnerable: boolean;
  cpe: string;
  part: string | null;
  vendor: string | null;
  product: string | null;
  version: string | null;
  version_start_including: string | null;
  version_start_excluding: string | null;
  version_end_including: string | null;
  version_end_excluding: string | null;
};

export type SourceRecord = {
  source: string;
  source_record_id: string;
  source_url: string | null;
  status: string | null;
  assigner: string | null;
  published_at: string | null;
  last_modified_at: string | null;
  rejected: boolean;
  first_seen_at: string;
  last_fetched_at: string;
  last_changed_at: string;
  attribution: string | null;
};

export type VulnerabilityDetail = VulnerabilitySummary & {
  cvss_metrics: CvssMetric[];
  weaknesses: Weakness[];
  references: Reference[];
  affected_products: AffectedProduct[];
  affected_products_total: number;
  affected_products_truncated: boolean;
  source_records: SourceRecord[];
  kev_entry: KevDetail | null;
  epss_score: EpssDetail | null;
  watchlist_matches: WatchlistMatch[];
  related_intelligence: FeedItem[];
};

// --- Intelligence sources (backend: ingestion/status.py) --------------------------------

export type SyncStatus =
  | "never_run"
  | "running"
  | "succeeded"
  | "partially_succeeded"
  | "failed"
  | "interrupted";
export type Freshness = "fresh" | "stale" | "unknown";

export type IngestionRun = {
  id: string;
  trigger: string;
  status: string;
  started_at: string;
  finished_at: string | null;
  duration_ms: number | null;
  window_start: string | null;
  window_end: string | null;
  pages_fetched: number;
  records_processed: number;
  records_created: number;
  records_updated: number;
  records_unchanged: number;
  records_failed: number;
  more_work_remaining: boolean;
  error_code: string | null;
  error_message: string | null;
  failure_samples: { record_id: string; reason: string }[];
};

export type SourceKind = "vulnerabilities" | "enrichment" | "feed";

export type SourceStatus = {
  source: string;
  display_name: string;
  kind: SourceKind;
  description: string;
  enable_variable: string;
  enabled: boolean;
  status: SyncStatus;
  freshness: Freshness;
  synced_through: string | null;
  sync_interval_seconds: number;
  stale_after_seconds: number;
  last_attempt_at: string | null;
  last_success_at: string | null;
  last_failure_at: string | null;
  consecutive_failures: number;
  record_count: number;
  last_run: IngestionRun | null;
  attribution: string;
  terms_url: string;
};

export type SourceDetail = SourceStatus & { recent_runs: IngestionRun[] };

// --- Technology watchlist (backend: api/watchlist_schemas.py) ----------------------------

export type WatchKind = "vendor" | "product" | "ecosystem" | "keyword";
/** identifier: exact CPE name match; text: potential match in descriptions. */
export type MatchType = "identifier" | "text";

export type WatchTarget = {
  kind: WatchKind;
  vendor: string | null;
  product: string | null;
  ecosystem: string | null;
  keyword: string | null;
};

export type WatchlistEntry = WatchTarget & {
  id: string;
  match_type: MatchType;
  created_at: string;
  matching_vulnerabilities: number;
  new_last_7_days: number;
};

export type Watchlist = { entries: WatchlistEntry[]; limit: number };

export type Technology = WatchTarget & { vulnerability_count: number };

export type WatchlistMatch = WatchTarget & {
  entry_id: string;
  match_type: MatchType;
  evidence: string;
};

// --- Intelligence feed (backend: api/feed_schemas.py) ------------------------------------

export type FeedCategory = "advisory" | "vendor" | "threat" | "incident" | "news";

export type FeedReport = {
  source: string;
  source_name: string;
  url: string;
  published_at: string | null;
  attribution: string | null;
};

export type FeedItem = {
  id: string;
  title: string;
  url: string;
  /** Plain-text excerpt, only where the feed's terms permit it. */
  summary: string | null;
  category: FeedCategory;
  published_at: string | null;
  first_seen_at: string;
  source: string;
  source_name: string;
  attribution: string | null;
  cve_ids: string[];
  also_reported_by: FeedReport[];
  watchlist_relevance: MatchType | null;
};

export type FeedPage = { items: FeedItem[]; page: number; page_size: number; total: number };

// --- Overview dashboard (backend: api/dashboard_schemas.py) ------------------------------

export type DashboardRange = "24h" | "7d" | "30d" | "90d";
export type MetricStatus = "ok" | "partial" | "unavailable";

export type DashboardMetric = {
  key: string;
  label: string;
  definition: string;
  /** null when the metric cannot be computed; never 0 in that case. */
  value: number | null;
  status: MetricStatus;
  reason: string | null;
};

export type TrendBucket = {
  start: string;
  /** null for buckets before the collected NVD history (unknown, not zero). */
  total: number | null;
  by_severity: Record<string, number>;
};

export type Dashboard = {
  generated_at: string;
  range: DashboardRange;
  start: string;
  coverage: {
    catalog_since: string | null;
    nvd_synced_through: string | null;
    kev_synced_through: string | null;
    epss_synced_through: string | null;
  };
  metrics: DashboardMetric[];
  trend: { bucket: "hour" | "day"; buckets: TrendBucket[] };
  severity_distribution: Record<string, number> | null;
  recent_published: VulnerabilitySummary[];
  recent_updated: VulnerabilitySummary[];
  recently_exploited: VulnerabilitySummary[];
  watchlist_matches: VulnerabilitySummary[] | null;
  intelligence: FeedItem[];
  sources: SourceStatus[];
};
