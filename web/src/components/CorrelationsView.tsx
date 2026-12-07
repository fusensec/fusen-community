import { useState } from "react";
import type { Correlation, Finding } from "../lib/api";
import SeverityBadge from "./SeverityBadge";

export default function CorrelationsView({
  correlations,
  findings,
}: {
  correlations: Correlation[];
  findings: Finding[];
}) {
  if (correlations.length === 0) {
    return (
      <div className="text-center py-12">
        <p className="text-slate-400 text-sm">
          No correlations for this scan.
        </p>
        <p className="text-slate-500 text-xs mt-2 max-w-md mx-auto">
          Correlations appear when a SAST finding and a DAST finding
          describe the same vulnerability — same CWE, matching route,
          or overlapping parameter names.
        </p>
      </div>
    );
  }

  const findingsById: Record<string, Finding> = {};
  for (const f of findings) {
    findingsById[f.id] = f;
  }

  return (
    <div className="space-y-4">
      <p className="text-xs text-slate-400">
        These {correlations.length} pairs describe the same vulnerability
        from both static and dynamic analysis.
      </p>
      {correlations.map((c) => (
        <CorrelationCard
          key={c.id}
          correlation={c}
          findingsById={findingsById}
        />
      ))}
    </div>
  );
}

function CorrelationCard({
  correlation,
  findingsById,
}: {
  correlation: Correlation;
  findingsById: Record<string, Finding>;
}) {
  const [open, setOpen] = useState(false);
  const primary = findingsById[correlation.primary_finding_id];
  const secondary = findingsById[correlation.secondary_finding_id];

  const signals = correlation.match_signals || {};
  const chips: string[] = [];
  if (Array.isArray(signals.cwe_exact)) {
    chips.push("CWE: " + (signals.cwe_exact as string[]).join(", "));
  }
  if (Array.isArray(signals.cwe_family)) {
    chips.push("Family: " + (signals.cwe_family as string[]).join(", "));
  }
  if (Array.isArray(signals.route_matches)) {
    chips.push("Route: " + (signals.route_matches as string[]).slice(0, 2).join(", "));
  }
  if (typeof signals.field_in_code === "string") {
    chips.push("Field: " + signals.field_in_code);
  }
  if (typeof signals.llm_verdict === "string") {
    chips.push("LLM: " + signals.llm_verdict);
  }

  return (
    <div className="border border-accent-500/30 rounded-lg bg-accent-500/5 overflow-hidden">
      <div className="p-5">
        <div className="flex items-start gap-3 mb-3">
          <span className="inline-flex items-center gap-1 text-xs font-semibold uppercase tracking-wide bg-accent-500 text-white px-2 py-1 rounded">
            Confirmed
          </span>
          <SeverityBadge severity={correlation.combined_severity} />
          <span className="text-xs text-slate-400">
            {correlation.confidence_score}/100 confidence
          </span>
        </div>

        <h3 className="text-lg font-bold text-white mb-2">
          {correlation.combined_title}
        </h3>

        {chips.length > 0 && (
          <div className="flex flex-wrap gap-2 mb-3">
            {chips.map((c, i) => (
              <span
                key={i}
                className="text-xs bg-slate-800 text-slate-300 px-2 py-0.5 rounded font-mono"
              >
                {c}
              </span>
            ))}
          </div>
        )}

        <div className="grid md:grid-cols-2 gap-3 mb-4">
          <SourceFinding label="Static (SAST)" finding={primary} />
          <SourceFinding label="Dynamic (DAST)" finding={secondary} />
        </div>

        {correlation.combined_description && (
          <div className="text-sm text-slate-300 space-y-2 mb-3 whitespace-pre-wrap">
            {correlation.combined_description}
          </div>
        )}

        {correlation.combined_mitigation && (
          <div className="bg-green-950/30 border border-green-900 rounded-md p-3 mb-3">
            <p className="text-xs font-semibold text-green-400 mb-1">
              Remediation
            </p>
            <p className="text-xs text-green-100 whitespace-pre-wrap">
              {correlation.combined_mitigation}
            </p>
          </div>
        )}

        <button
          onClick={() => setOpen(!open)}
          className="text-xs text-accent-400 hover:text-accent-300"
        >
          {open ? "Hide full details ▴" : "Show full details ▾"}
        </button>
      </div>

      {open && (
        <div className="border-t border-accent-500/20 p-5 bg-slate-900/50 space-y-3 text-xs">
          {primary && (
            <div>
              <p className="font-semibold text-slate-400 mb-1">
                Static evidence
              </p>
              <p className="text-slate-300 font-mono">
                {primary.file_path}
                {primary.start_line ? `:${primary.start_line}` : ""}
              </p>
              <pre className="mt-1 text-slate-300 bg-slate-950 rounded p-2 overflow-auto text-[10px] leading-tight">
                {primary.code_snippet || primary.description}
              </pre>
            </div>
          )}
          {secondary && (
            <div>
              <p className="font-semibold text-slate-400 mb-1">
                Dynamic evidence
              </p>
              <p className="text-slate-300 font-mono break-all">
                {secondary.url}
                {secondary.field_name ? ` · field: ${secondary.field_name}` : ""}
              </p>
              <p className="mt-1 text-slate-300">
                {secondary.description}
              </p>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function SourceFinding({
  label,
  finding,
}: {
  label: string;
  finding: Finding | undefined;
}) {
  if (!finding) {
    return (
      <div className="border border-slate-800 rounded p-3">
        <p className="text-xs text-slate-500 mb-1">{label}</p>
        <p className="text-xs text-slate-500 italic">(missing)</p>
      </div>
    );
  }
  const loc = finding.file_path
    ? `${finding.file_path}${finding.start_line ? `:${finding.start_line}` : ""}`
    : finding.url || "—";

  return (
    <div className="border border-slate-800 rounded p-3 bg-slate-900/40">
      <p className="text-xs text-slate-500 mb-1">{label}</p>
      <p className="text-xs font-mono text-slate-400 truncate">
        {finding.rule_id}
      </p>
      <p className="text-xs text-slate-400 mt-1 truncate">{loc}</p>
      {finding.field_name && (
        <p className="text-xs text-slate-500 mt-0.5">
          field: {finding.field_name}
        </p>
      )}
    </div>
  );
}
