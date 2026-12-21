import { SEVERITY_HEX } from "../lib/severityColors";
import { scanSource } from "../lib/scanDisplay";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, useParams, useNavigate } from "react-router-dom";
import { useState } from "react";
import {
  cancelScan,
  deleteScan,
  getScan,
  API_BASE,
  extractError,
} from "../lib/api";
import { fmtDate, fmtDuration } from "../lib/utils";
import StatusBadge from "../components/StatusBadge";
import SeverityBadge from "../components/SeverityBadge";
import { SkeletonCard, SkeletonKpis } from "../components/Skeleton";
import { useToast } from "../components/Toast";
import CorrelationsView from "../components/CorrelationsView";
import ScanFeedback from "../components/ScanFeedback";

type Tab = "findings" | "correlations";
type ReportFmt =
  | "pdf"
  | "json"
  | "sarif"
  | "sbom"
  | "combined-pdf"
  | "combined-json"
  | "sbom"
  | "correlated-pdf"
  | "sast-pdf"
  | "dast-pdf"
  | "sast-json"
  | "dast-json";

// Local augmentation: the shared API types intentionally stay generic.
// The detail endpoint additionally exposes SARIF availability and the
// per-finding PoC evidence flag/URL.
type DetailFinding = Awaited<ReturnType<typeof getScan>>["findings"][number] & {
  has_evidence?: boolean;
  evidence_url?: string | null;
};

type DetailScan = Awaited<ReturnType<typeof getScan>> & {
  has_sarif?: boolean;
  has_combined_pdf?: boolean;
  has_combined_json?: boolean;
  has_sbom?: boolean;
  findings: DetailFinding[];
};

export default function ScanDetail() {
  const { id = "" } = useParams();
  const nav = useNavigate();
  const qc = useQueryClient();
  const toast = useToast();
  const [err, setErr] = useState("");
  const [tab, setTab] = useState<Tab>("findings");

  const { data: scan, isLoading, error } = useQuery({
    queryKey: ["scan", id],
    queryFn: async () => (await getScan(id)) as DetailScan,
    refetchInterval: (q) => {
      if (q.state.error) return false;
      const data = q.state.data;
      if (!data) return 3000;
      return data.status === "queued" || data.status === "running"
        ? 3000
        : false;
    },
  });

  const cancelMut = useMutation({
    mutationFn: () => cancelScan(id),
    onSuccess: () => {
      toast.info("Scan cancelled.");
      qc.invalidateQueries({ queryKey: ["scan", id] });
    },
    onError: (e) => {
      const m = extractError(e);
      setErr(m);
      toast.error(m);
    },
  });

  const deleteMut = useMutation({
    mutationFn: () => deleteScan(id),
    onSuccess: () => {
      toast.success("Scan deleted.");
      nav("/scans");
    },
    onError: (e) => {
      const m = extractError(e);
      setErr(m);
      toast.error(m);
    },
  });

  if (error) {
    return (
      <div className="card text-center py-16 space-y-3">
        <p className="text-slate-300">
          Cannot open this scan: {extractError(error)}.
        </p>
        <p className="text-slate-500 text-xs">
          Your session may have expired. Sign in again and retry.
        </p>
        <Link to="/login" className="btn-primary text-xs">Sign in</Link>
      </div>
    );
  }

  if (isLoading || !scan) {
    return (
      <div className="space-y-6">
        <SkeletonKpis count={5} />
        <SkeletonCard rows={4} />
      </div>
    );
  }

  const summary = scan.summary || {};
  const sev = (summary.severity_counts as Record<string, number>) || {};
  const corrCount = scan.correlations?.length ?? 0;

  // Optimistic pattern: show a report button unless the backend
  // explicitly said the file is missing. Older backends don't send
  // the has_* flags at all, so undefined means "assume present";
  // an explicit false from a new backend hides the button.
  const hasPdf = Boolean(scan.has_pdf || scan.has_sast_pdf ||
    scan.has_dast_pdf || scan.has_combined_pdf);
  const hasJson = Boolean(scan.has_json || scan.has_sast_json ||
    scan.has_dast_json || scan.has_combined_json);
  const hasSarif = Boolean(scan.has_sarif);
  const hasSbom = Boolean((scan as any).has_sbom) || ["sast","sca","image","combined"].includes(String(scan.type).toLowerCase());
  const hasCorrPdf = Boolean(scan.has_correlated_pdf);
  const hasSastPdf = Boolean(scan.has_sast_pdf);
  const hasDastPdf = Boolean(scan.has_dast_pdf);
  const hasSastJson = Boolean(scan.has_sast_json);
  const hasDastJson = Boolean(scan.has_dast_json);
  const isCombined = String(scan.type).toLowerCase() === "combined";
  const hasCombinedPdf = isCombined && (scan.has_combined_pdf ?? hasPdf);
  const hasCombinedJson = isCombined && (scan.has_combined_json ?? hasJson);

  // True when the backend delivered at least one per-engine report.
  // That's the case for every scan run after the split-report
  // feature shipped; older scans fall back to the legacy "main
  // report" layout below.
  const hasSplitReports =
    hasSastPdf || hasSastJson || hasDastPdf || hasDastJson;

  const hasAnyReport =
    hasSplitReports || hasPdf || hasJson || hasSarif || hasCorrPdf || hasSbom;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <Link
            to="/scans"
            className="text-xs text-slate-400 hover:text-slate-200"
          >
            ← All scans
          </Link>
          <h1 className="text-2xl font-bold text-white mt-1 flex items-center gap-3">
            <span className="uppercase">{scan.type}</span>
            <StatusBadge status={scan.status} />
            {(scan.summary?.new_findings !== undefined ||
              scan.summary?.fixed_findings !== undefined) && (
              <span className="text-xs text-slate-300">
                New: <b className="text-red-400">{scan.summary?.new_findings ?? 0}</b>
                {" · "}Fixed: <b className="text-emerald-400">{scan.summary?.fixed_findings ?? 0}</b>
              </span>
            )}
            {corrCount > 0 && (
              <span className="text-xs font-semibold uppercase tracking-wide bg-accent-500 text-white px-2 py-1 rounded">
                {corrCount} confirmed
              </span>
            )}
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            {scanSource(scan)}
          </p>
        </div>

        <div className="flex gap-2">
          {(scan.status === "queued" || scan.status === "running") && (
            <button
              onClick={() => cancelMut.mutate()}
              disabled={cancelMut.isPending}
              className="btn-secondary"
            >
              Cancel
            </button>
          )}
          {(scan.status === "completed" ||
            scan.status === "failed" ||
            scan.status === "cancelled") && (
            <button
              onClick={() => {
                if (confirm("Delete this scan?")) deleteMut.mutate();
              }}
              className="btn-danger"
            >
              Delete
            </button>
          )}
        </div>
      </div>

      {err && (
        <div className="bg-red-950 border border-red-800 text-red-200 text-sm rounded-md p-3">
          {err}
        </div>
      )}

      {(scan.status === "queued" || scan.status === "running") && (
        <div className="card">
          <div className="flex justify-between text-sm text-slate-400 mb-2">
            <span>{scan.progress?.stage || "Starting"}</span>
            <span>{scan.progress?.current ?? 0}%</span>
          </div>
          <div className="h-2 bg-slate-800 rounded overflow-hidden">
            <div
              className="h-full bg-accent-500 transition-all"
              style={{ width: `${scan.progress?.current ?? 0}%` }}
            />
          </div>
          {scan.queue_position != null && (
            <p className="text-xs text-slate-500 mt-2">
              Queue position: {scan.queue_position}
            </p>
          )}
          {scan.progress?.message && (
            <p className="text-xs text-slate-400 mt-2">
              {scan.progress.message}
            </p>
          )}
        </div>
      )}

      <div className="grid md:grid-cols-5 gap-4">
        <Kpi
          label="Total findings"
          value={String(summary.total_findings ?? 0)}
        />
        <Kpi
          label="Critical"
          value={String(sev.CRITICAL ?? 0)}
          color={SEVERITY_HEX.CRITICAL}
        />
        <Kpi
          label="High"
          value={String(sev.HIGH ?? 0)}
          color={SEVERITY_HEX.HIGH}
        />
        <Kpi
          label="Confirmed"
          value={String(corrCount)}
          className="text-accent-400"
        />
        <Kpi label="Duration" value={fmtDuration(scan.duration_seconds)} />
      </div>

      <div className="card">
        <h2 className="text-lg font-semibold text-white mb-3">Details</h2>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
          <Meta label="Created" value={fmtDate(scan.created_at)} />
          <Meta label="Started" value={fmtDate(scan.started_at)} />
          <Meta label="Finished" value={fmtDate(scan.finished_at)} />
          <Meta
            label="Threshold hit"
            value={scan.threshold_hit ? "Yes" : "No"}
          />
        </div>
        {scan.warnings.length > 0 && (
          <div className="mt-4 bg-yellow-950/40 border border-yellow-800 rounded-md p-3">
            <p className="text-xs font-semibold text-yellow-400 mb-1">
              Warnings
            </p>
            <ul className="text-xs text-yellow-200 space-y-1">
              {scan.warnings.map((w, i) => (
                <li key={i}>· {w}</li>
              ))}
            </ul>
          </div>
        )}
        {scan.error_message && (
          <div className="mt-4 bg-red-950/60 border border-red-800 rounded-md p-3">
            <p className="text-xs font-semibold text-red-400 mb-1">
              Error
            </p>
            <p className="text-xs text-red-200">{scan.error_message}</p>
          </div>
        )}
      </div>

      {/* Reports */}
      {scan.status === "completed" && hasAnyReport && (
        <div className="card">
          <h2 className="text-lg font-semibold text-white mb-4">
            Reports
          </h2>

          {(hasCombinedPdf || hasCombinedJson) && (
            <div className="mb-5">
              <p className="text-xs uppercase tracking-wide text-slate-500 mb-2">
                Combined report (SAST + DAST + correlations)
              </p>
              <div className="flex flex-wrap gap-3">
                {hasCombinedPdf && (
                  <button onClick={() =>
                    downloadReport(scan.id, "combined-pdf", toast)}
                    className="btn-primary">
                    Download Combined PDF
                  </button>
                )}
                {hasCombinedJson && (
                  <button onClick={() =>
                    downloadReport(scan.id, "combined-json", toast)}
                    className="btn-secondary">
                    Download Combined JSON
                  </button>
                )}
              </div>
            </div>
          )}

          {hasSplitReports ? (
            <div className="space-y-5">
              {(hasSastPdf || hasSastJson ||
                (String(scan.type).toLowerCase() === "sast" &&
                  (hasPdf || hasJson))) && (
                <div>
                  <p className="text-xs uppercase tracking-wide text-slate-500 mb-2">
                    SAST report
                  </p>
                  <div className="flex flex-wrap gap-3">
                    {(hasSastPdf || (String(scan.type).toLowerCase() === "sast" && hasPdf)) && (
                      <button
                        onClick={() =>
                          downloadReport(scan.id, "sast-pdf", toast)
                        }
                        className="btn-primary"
                      >
                        Download PDF
                      </button>
                    )}
                    {(hasSastJson || (String(scan.type).toLowerCase() === "sast" && hasJson)) && (
                      <button
                        onClick={() =>
                          downloadReport(scan.id, "sast-json", toast)
                        }
                        className="btn-secondary"
                      >
                        Download JSON
                      </button>
                    )}
                  </div>
                </div>
              )}

              {(hasDastPdf || hasDastJson ||
                (String(scan.type).toLowerCase() === "dast" &&
                  (hasPdf || hasJson))) && (
                <div>
                  <p className="text-xs uppercase tracking-wide text-slate-500 mb-2">
                    DAST report
                  </p>
                  <div className="flex flex-wrap gap-3">
                    {(hasDastPdf || (String(scan.type).toLowerCase() === "dast" && hasPdf)) && (
                      <button
                        onClick={() =>
                          downloadReport(scan.id, "dast-pdf", toast)
                        }
                        className="btn-primary"
                      >
                        Download PDF
                      </button>
                    )}
                    {(hasDastJson || (String(scan.type).toLowerCase() === "dast" && hasJson)) && (
                      <button
                        onClick={() =>
                          downloadReport(scan.id, "dast-json", toast)
                        }
                        className="btn-secondary"
                      >
                        Download JSON
                      </button>
                    )}
                  </div>
                </div>
              )}

              {hasCorrPdf && (
                <div>
                  <p className="text-xs uppercase tracking-wide text-slate-500 mb-2">
                    Correlations
                  </p>
                  <button
                    onClick={() =>
                      downloadReport(scan.id, "correlated-pdf", toast)
                    }
                    className="btn-secondary"
                  >
                    Download PDF
                  </button>
                </div>
              )}
            </div>
          ) : (
            // Fallback for scans whose reports were uploaded before
            // the split-key feature shipped. Those only have
            // report_pdf_key / report_json_key pointing at a single
            // combined file. Keep the buttons working rather than
            // hiding them entirely.
            <div className="flex flex-wrap gap-3">
              {hasPdf && !isCombined && (
                <button
                  onClick={() => downloadReport(scan.id, "pdf", toast)}
                  className="btn-primary"
                >
                  Download report (PDF)
                </button>
              )}
              {hasJson && !isCombined && (
                <button
                  onClick={() => downloadReport(scan.id, "json", toast)}
                  className="btn-secondary"
                >
                  Download JSON
                </button>
              )}
              {hasCorrPdf && (
                <button
                  onClick={() =>
                    downloadReport(scan.id, "correlated-pdf", toast)
                  }
                  className="btn-secondary"
                >
                  Download Correlations PDF
                </button>
              )}
            </div>
          )}

          {hasSbom && (
            <div className="border-t border-slate-800 pt-4">
              <p className="text-xs uppercase tracking-wide text-slate-500 mb-2">
                Software bill of materials
              </p>
              <button
                onClick={() => downloadReport(scan.id, "sbom", toast)}
                className="btn-secondary"
              >
                Download SBOM (CycloneDX)
              </button>
            </div>
          )}

          {(hasSarif || hasSbom) && (
            <div className="border-t border-slate-800 pt-4">
              <p className="text-xs uppercase tracking-wide text-slate-500 mb-2">
                Machine-readable
              </p>
              <button
                onClick={() => downloadReport(scan.id, "sarif", toast)}
                className="btn-secondary"
              >
                Download SARIF
              </button>
            </div>
          )}
        </div>
      )}

      {scan.status === "completed" &&
        !hasAnyReport &&
        scan.has_pdf === false &&
        scan.has_json === false &&
        !hasSarif &&
        !scan.has_correlated_pdf &&
        !scan.has_sast_pdf &&
        !scan.has_dast_pdf &&
        !scan.has_sast_json &&
        !scan.has_dast_json && (
          <div className="card">
            <h2 className="text-lg font-semibold text-white mb-3">
              Reports
            </h2>
            <p className="text-sm text-slate-400">
              No reports are available for this scan. The scan
              completed but the report upload step did not produce
              any files. Check the worker logs, or re-run the scan.
            </p>
          </div>
        )}

      {scan.status === "completed" && <ScanFeedback scanId={scan.id} />}

      {/* Tabs */}
      <div className="card">
        <div className="flex border-b border-slate-800 mb-4">
          <TabBtn
            active={tab === "findings"}
            onClick={() => setTab("findings")}
          >
            Findings ({scan.findings.length})
          </TabBtn>
          <TabBtn
            active={tab === "correlations"}
            onClick={() => setTab("correlations")}
          >
            Correlations ({corrCount})
          </TabBtn>
        </div>

        {tab === "findings" &&
          (scan.findings.length === 0 ? (
            <p className="text-slate-400 text-sm py-8 text-center">
              {scan.status === "completed"
                ? "No findings."
                : "Findings will appear as the scan progresses."}
            </p>
          ) : (
            <div className="space-y-3">
              {scan.findings.map((f) => (
                <FindingRow key={f.id} finding={f} />
              ))}
            </div>
          ))}

        {tab === "correlations" && (
          <CorrelationsView
            correlations={scan.correlations || []}
            findings={scan.findings}
          />
        )}
      </div>
    </div>
  );
}

function TabBtn({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      onClick={onClick}
      className={`px-4 py-2 text-sm font-medium border-b-2 transition-colors ${
        active
          ? "border-accent-500 text-white"
          : "border-transparent text-slate-400 hover:text-slate-200"
      }`}
    >
      {children}
    </button>
  );
}

function Kpi({
  label,
  value,
  className,
  color,
}: {
  label: string;
  value: string;
  className?: string;
  color?: string;
}) {
  return (
    <div className="card">
      <p className="text-xs uppercase tracking-wide text-slate-500 mb-1">
        {label}
      </p>
      <p
        className={`text-2xl font-bold ${className || (color ? "" : "text-white")}`}
        style={color ? { color } : undefined}
      >
        {value}
      </p>
    </div>
  );
}

function Meta({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="text-xs text-slate-500">{label}</p>
      <p className="text-slate-200">{value}</p>
    </div>
  );
}

function FindingRow({ finding }: { finding: DetailFinding }) {
  const [open, setOpen] = useState(false);
  const [showEvidence, setShowEvidence] = useState(false);
  const [imgError, setImgError] = useState(false);
  const loc = finding.file_path
    ? `${finding.file_path}${
        finding.start_line ? `:${finding.start_line}` : ""
      }`
    : finding.url || "-";

  return (
    <div
      className={`border rounded-md ${
        finding.correlated
          ? "border-accent-500/40 bg-accent-500/5"
          : "border-slate-800"
      }`}
    >
      <button
        onClick={() => setOpen(!open)}
        className="w-full text-left p-4 hover:bg-slate-800/50 transition-colors"
      >
        <div className="flex items-center gap-3 mb-1">
          <SeverityBadge severity={finding.severity} />
          {finding.correlated && (
            <span className="text-[10px] font-semibold uppercase bg-accent-500 text-white px-1.5 py-0.5 rounded">
              Confirmed
            </span>
          )}
          <span className="text-xs text-slate-500 uppercase">
            {finding.source}
          </span>
          <span className="font-mono text-xs text-slate-400 truncate flex-1">
            {finding.rule_id}
          </span>
          <span className="text-slate-500 text-xs">
            {open ? "▴" : "▾"}
          </span>
        </div>
        <p className="text-sm text-slate-300 line-clamp-2">
          {finding.description}
        </p>
        <p className="text-xs text-slate-500 mt-1">{loc}</p>
      </button>

      {open && (
        <div className="border-t border-slate-800 p-4 space-y-3 text-sm">
          {finding.cwe?.length > 0 && (
            <p className="text-xs text-slate-400">
              <span className="text-slate-500">CWE:</span>{" "}
              {finding.cwe.join(", ")}
            </p>
          )}
          {finding.owasp?.length > 0 && (
            <p className="text-xs text-slate-400">
              <span className="text-slate-500">OWASP:</span>{" "}
              {finding.owasp.join(", ")}
            </p>
          )}
          <div>
            <p className="text-xs text-slate-500 mb-1">Verdict</p>
            <p className="text-sm text-slate-200">
              {finding.verdict} · confidence {finding.confidence}
            </p>
          </div>
          {finding.has_evidence && finding.evidence_url && (
            <div className="rounded-md border border-slate-800 bg-slate-900/40 p-3">
              <button
                type="button"
                onClick={() => setShowEvidence(!showEvidence)}
                className="text-xs font-semibold text-sky-400 hover:text-sky-300"
              >
                {showEvidence ? "Hide PoC screenshot" : "View PoC screenshot"}
              </button>
              <p className="mt-1 text-[11px] text-slate-500">
                Captured by the scanner at the moment of detection.
              </p>
              {showEvidence && (
                imgError ? (
                  <p className="mt-3 text-xs text-amber-400">
                    Screenshot could not be loaded. It may have expired
                    with the scan's retention policy.
                  </p>
                ) : (
                  <img
                    src={`${API_BASE}${finding.evidence_url}`}
                    alt="Proof-of-concept screenshot"
                    onError={() => setImgError(true)}
                    className="mt-3 max-h-96 w-full rounded border border-slate-700 bg-black object-contain"
                  />
                )
              )}
            </div>
          )}
          {finding.mitigation && (
            <div className="bg-green-950/30 border border-green-900 rounded-md p-3">
              <p className="text-xs font-semibold text-green-400 mb-1">
                Mitigation
              </p>
              <p className="text-xs text-green-100 whitespace-pre-wrap">
                {finding.mitigation}
              </p>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

async function downloadReport(
  scanId: string,
  fmt: ReportFmt,
  toast: ReturnType<typeof useToast>,
) {
  try {
    const res = await fetch(
      `${API_BASE}/scans/${scanId}/report?format=${fmt}`,
      { credentials: "include" },
    );
    if (!res.ok) {
      const text = await res.text();
      toast.error(
        `Download failed (${res.status}): ${text.slice(0, 200)}`,
      );
      return;
    }

    const disposition = res.headers.get("Content-Disposition") || "";
    const headerMatch = disposition.match(/filename="?([^"]+)"?/i);
    const ext = fmt === "sbom" ? "cdx.json" : fmt === "sarif"
      ? "sarif"
      : fmt.endsWith("json") ? "json" : "pdf";
    const fallbackSuffix =
      fmt.startsWith("combined") ? "-combined"
      : fmt === "correlated-pdf" ? "-correlations"
      : fmt === "sast-pdf" ? "-sast"
      : fmt === "dast-pdf" ? "-dast"
      : fmt === "sast-json" ? "-sast"
      : fmt === "dast-json" ? "-dast"
      : "";
    const fallbackName = `scan-${scanId}${fallbackSuffix}.${ext}`;
    const filename = headerMatch?.[1] || fallbackName;

    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast.success("Download started.");
  } catch (e) {
    toast.error("Download failed: " + (e as Error).message);
  }
}
