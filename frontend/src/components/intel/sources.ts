// Short display names for source identifiers. Unknown identifiers are shown as-is.
const SOURCE_LABELS: Record<string, string> = {
  nvd: "NVD",
  cisa_kev: "CISA KEV",
  epss: "FIRST EPSS",
};

export function sourceLabel(source: string): string {
  return SOURCE_LABELS[source] ?? source;
}
