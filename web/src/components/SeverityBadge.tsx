import { severityColor } from "../lib/utils";

export default function SeverityBadge({ severity }: { severity: string }) {
  return (
    <span
      className={`inline-block px-2 py-0.5 rounded text-xs font-semibold ${severityColor(severity)}`}
    >
      {(severity || "UNKNOWN").toUpperCase()}
    </span>
  );
}
