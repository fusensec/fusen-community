/**
 * Severity colours shared with the PDF reports.
 *
 * Keep in sync with SEV_COLORS / SEV_TEXT in sast/reporting/pdf_report.py
 * and shared/reporting/charts.py so the dashboard and exported reports
 * use identical colours for vulnerabilities.
 */
export const SEVERITY_HEX: Record<string, string> = {
  CRITICAL: "#7A0B1F",
  HIGH: "#C0392B",
  MEDIUM: "#E67E22",
  LOW: "#B7950B",
  INFO: "#3498DB",
  UNKNOWN: "#7F8C8D",
};

export const SEVERITY_TEXT_HEX: Record<string, string> = {
  CRITICAL: "#FFFFFF",
  HIGH: "#FFFFFF",
  MEDIUM: "#FFFFFF",
  LOW: "#000000",
  INFO: "#FFFFFF",
  UNKNOWN: "#FFFFFF",
};

export function severityHex(sev: string): string {
  return SEVERITY_HEX[(sev || "").toUpperCase()] || SEVERITY_HEX.UNKNOWN;
}

export function severityTextHex(sev: string): string {
  return SEVERITY_TEXT_HEX[(sev || "").toUpperCase()] || SEVERITY_TEXT_HEX.UNKNOWN;
}
