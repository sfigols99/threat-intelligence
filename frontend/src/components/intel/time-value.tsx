import { UnknownValue } from "@/components/states/unknown-value";
import { formatDate, formatDateTime, formatRelative } from "@/lib/format";

/** A timestamp shown as relative time or a UTC date, with the exact UTC time on hover. */
export function TimeValue({
  value,
  now,
  mode = "relative",
  unknownReason,
}: {
  value: string | null | undefined;
  now: Date;
  mode?: "relative" | "date" | "datetime";
  unknownReason?: string;
}) {
  const exact = formatDateTime(value);
  if (!value || !exact) {
    return <UnknownValue reason={unknownReason} />;
  }
  const text =
    mode === "relative" ? formatRelative(value, now) : mode === "date" ? formatDate(value) : exact;
  return (
    <time dateTime={value} title={exact} className="whitespace-nowrap tabular-nums">
      {text}
    </time>
  );
}
