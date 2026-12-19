import { severityHex, severityTextHex } from "../lib/severityColors";

export default function SeverityBadge({ severity }: { severity: string }) {
  return (
    <span
      className="inline-block px-2 py-0.5 rounded text-xs font-semibold"
      style={{
        backgroundColor: severityHex(severity),
        color: severityTextHex(severity),
      }}
    >
      {(severity || "UNKNOWN").toUpperCase()}
    </span>
  );
}
