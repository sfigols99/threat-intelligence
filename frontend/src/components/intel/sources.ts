// Short display names for source identifiers. Unknown identifiers are shown as-is.
const SOURCE_LABELS: Record<string, string> = {
  nvd: "NVD",
  cisa_kev: "CISA KEV",
  epss: "FIRST EPSS",
  nodejs_security: "Node.js",
  cisa_advisories: "CISA advisories",
  cisa_ics_advisories: "CISA ICS advisories",
  cisa_news: "CISA news",
  ncsc_uk_reports: "UK NCSC",
};

export function sourceLabel(source: string): string {
  return SOURCE_LABELS[source] ?? source;
}
