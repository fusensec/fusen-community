import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { getTrial, listScans, queueStatus } from "../lib/api";
import { fmtDate, fmtDuration } from "../lib/utils";
import { scanSource, truncateSource } from "../lib/scanDisplay";
import StatusBadge from "../components/StatusBadge";
import { SkeletonKpis, SkeletonTable } from "../components/Skeleton";
import { useAuth } from "../lib/auth";

export default function Dashboard() {
  const { user } = useAuth();
  const { data: trial, isLoading: trialLoading } = useQuery({
    queryKey: ["trial"],
    queryFn: getTrial,
    refetchInterval: 15_000,
  });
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

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">
          Welcome back{user?.full_name ? `, ${user.full_name}` : ""}
        </h1>
        <p className="text-slate-400 text-sm mt-1">
          Overview of your trial and recent scans.
        </p>
      </div>

      {trialLoading ? (
        <SkeletonKpis count={4} />
      ) : trial ? (
        <div className="grid md:grid-cols-4 gap-4">
          <Kpi label="Days remaining" value={String(trial.days_remaining)} />
          <Kpi
            label="SAST used"
            value={`${trial.sast_scans_used} / ${trial.limits.max_sast_scans}`}
          />
          <Kpi
            label="DAST used"
            value={`${trial.dast_scans_used} / ${trial.limits.max_dast_scans}`}
          />
          <Kpi
            label="Queue"
            value={queue ? `${queue.queue_length} waiting` : "-"}
          />
        </div>
      ) : null}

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
