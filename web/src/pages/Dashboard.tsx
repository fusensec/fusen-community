import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { extractError, dashboardSummary, listOrganizations, listScans, queueStatus } from "../lib/api";
import { fmtDate, fmtDuration } from "../lib/utils";
import { scanSource, truncateSource } from "../lib/scanDisplay";
import StatusBadge from "../components/StatusBadge";
import { Bars, DonutChart, RiskGauge, StackedBar, countBy, toSlices } from "../components/Charts";
import { SkeletonKpis, SkeletonTable } from "../components/Skeleton";
import { useAuth } from "../lib/auth";

export default function Dashboard() {
  const { user } = useAuth();
  const { data: scans, isLoading: scansLoading } = useQuery({
    queryKey: ["scans", "recent"],
    queryFn: () => listScans(5, 0),
    refetchInterval: 10_000,
  });
  const { data: queue } = useQuery({
    queryKey: ["queue"],
    queryFn: queueStatus,
    refetchInterval: 5_000,
  });

  const { data: summary, error: summaryError } = useQuery({
    queryKey: ["dashboard-summary"],
    queryFn: () => dashboardSummary(),
    refetchInterval: 15_000,
  });

  const { data: orgs } = useQuery({
    queryKey: ["organizations"],
    queryFn: listOrganizations,
    refetchInterval: 30_000,
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">
          Welcome back{user?.full_name ? `, ${user.full_name}` : ""}
        </h1>
        <p className="text-slate-400 text-sm mt-1">
          Overview of your scans and queue.
        </p>
      </div>

      <div className="grid md:grid-cols-6 gap-4">
        <Kpi label="Risk score" value={summary ? `${summary.risk_score}/100` : "-"} />
        <Kpi label="Open findings" value={summary ? String(summary.open_findings) : "-"} />
        <Kpi label="Critical" value={summary ? String(summary.by_severity?.CRITICAL ?? 0) : "-"} />
        <Kpi
          label="Queue"
          value={queue ? `${queue.queue_length} waiting` : "-"}
        />
        <Kpi
          label="Workers"
          value={queue ? String(queue.workers_alive ?? "-") : "-"}
        />
      </div>


      <div className="grid md:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="card">
          <h2 className="text-lg font-semibold text-white mb-3">Risk score</h2>
          <RiskGauge value={summary?.risk_score ?? 0} />
        </div>
        <div className="card">
          <h2 className="text-lg font-semibold text-white mb-3">Findings by severity</h2>
          <DonutChart
            data={toSlices(summary?.by_severity, {
              CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium",
              LOW: "Low", INFO: "Info", UNKNOWN: "Unknown",
            })}
            centerLabel="findings"
          />
          <div className="mt-4">
            <StackedBar data={toSlices(summary?.by_severity, {
              CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium",
              LOW: "Low", INFO: "Info", UNKNOWN: "Unknown",
            })} />
          </div>
        </div>
        <div className="card">
          <h2 className="text-lg font-semibold text-white mb-3">Findings by source</h2>
          <Bars data={toSlices(summary?.by_source)} />
        </div>
        <div className="card">
          <h2 className="text-lg font-semibold text-white mb-3">Resolution status</h2>
          <DonutChart
            data={toSlices(summary?.by_status, {
              OPEN: "Open", RESOLVED: "Resolved", FALSE_POSITIVE: "False positive",
            })}
            centerLabel="findings"
          />
        </div>
      </div>

      <div className="grid md:grid-cols-2 gap-4">
        <div className="card">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-lg font-semibold text-white">Risk by organisation</h2>
            <Link to="/repositories" className="text-sky-400 text-xs hover:underline">Repositories</Link>
          </div>
          <Bars data={(summary?.organizations || []).map((o) => ({
            label: o.name,
            value: o.risk_score,
            color: o.risk_score >= 60 ? "#ef4444" : o.risk_score >= 30 ? "#f59e0b" : "#22c55e",
          }))} />
          <div className="mt-3 text-xs">
            <Link to="/findings" className="text-sky-400 hover:underline">
              Open vulnerabilities dashboard &rarr;
            </Link>
          </div>
        </div>
        <div className="card">
          <h2 className="text-lg font-semibold text-white mb-3">Recent scans by type</h2>
          <Bars data={toSlices(countBy(scans?.items || []))} />
          <p className="mt-3 text-xs text-slate-500">
            Scan counts from the 5 most recent scans shown below.
          </p>
        </div>
      </div>


      {/* Community: one default organisation, read-only */}
      <div className="card">
        <h2 className="text-lg font-semibold text-white mb-3">Organisation</h2>
        <p className="text-sm text-slate-300">
          {orgs && orgs.length > 0
            ? orgs[0].name
            : "Created from your email domain on first use."}
        </p>
        <p className="text-xs text-slate-500 mt-1">
          Community uses one default organisation. Adding or deleting
          organisations requires Enterprise or Trial.
        </p>
      </div>

      <div className="card">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-semibold text-white">Recent scans</h2>
          <Link to="/scans/new" className="btn-primary text-xs">
            New scan
          </Link>
        </div>
        {scansLoading ? (
          <SkeletonTable rows={3} />
        ) : !scans || scans.items.length === 0 ? (
          <div className="text-center py-12">
            <p className="text-slate-400 text-sm mb-3">No scans yet.</p>
            <Link to="/scans/new" className="btn-primary text-xs">
              Start your first scan
            </Link>
          </div>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Type</th>
                <th>Source</th>
                <th>Status</th>
                <th>Findings</th>
                <th>Duration</th>
                <th>Started</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {scans.items.map((s) => (
                <tr key={s.id}>
                  <td className="uppercase text-xs font-semibold">{s.type}</td>
                  <td className="text-xs text-slate-400 max-w-xs">
                    <span title={scanSource(s)}>
                      {truncateSource(scanSource(s))}
                    </span>
                  </td>
                  <td>
                    <StatusBadge status={s.status} />
                  </td>
                  <td>{s.summary?.total_findings ?? "-"}</td>
                  <td>{fmtDuration(s.duration_seconds)}</td>
                  <td className="text-xs text-slate-400">
                    {fmtDate(s.created_at)}
                  </td>
                  <td className="text-right">
                    <Link
                      to={`/scans/${s.id}`}
                      className="text-accent-400 text-xs hover:underline"
                    >
                      View
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function Kpi({ label, value }: { label: string; value: string }) {
  return (
    <div className="card">
      <p className="text-xs uppercase tracking-wide text-slate-500 mb-1">
        {label}
      </p>
      <p className="text-2xl font-bold text-white">{value}</p>
    </div>
  );
}
