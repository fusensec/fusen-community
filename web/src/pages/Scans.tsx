import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { useState } from "react";
import { listScans } from "../lib/api";
import { fmtDate, fmtDuration } from "../lib/utils";
import { scanSource, truncateSource } from "../lib/scanDisplay";
import StatusBadge from "../components/StatusBadge";
import { SkeletonTable } from "../components/Skeleton";

const PAGE_SIZE = 20;

export default function Scans() {
  const [page, setPage] = useState(0);
  const offset = page * PAGE_SIZE;

  const { data, isLoading, isFetching } = useQuery({
    queryKey: ["scans", page],
    queryFn: () => listScans(PAGE_SIZE, offset),
    refetchInterval: 8_000,
    placeholderData: (prev) => prev,
  });

  const total = data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const canPrev = page > 0;
  const canNext = page < totalPages - 1;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Scans</h1>
          {total > 0 && (
            <p className="text-sm text-slate-400 mt-1">
              {total} total
              {isFetching ? " · updating..." : ""}
            </p>
          )}
        </div>
        <Link to="/scans/new" className="btn-primary">
          New scan
        </Link>
      </div>

      {isLoading ? (
        <SkeletonTable rows={6} />
      ) : !data || data.items.length === 0 ? (
        <div className="card text-center py-16">
          <p className="text-slate-400 mb-4">No scans yet.</p>
          <Link to="/scans/new" className="btn-primary">
            Start your first scan
          </Link>
        </div>
      ) : (
        <div className="card">
          <table className="table">
            <thead>
              <tr>
                <th>Type</th>
                <th>Source</th>
                <th>Status</th>
                <th>Findings</th>
                <th>Duration</th>
                <th>Created</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((s) => (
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

          {totalPages > 1 && (
            <div className="flex items-center justify-between mt-4 pt-4 border-t border-slate-800">
              <p className="text-xs text-slate-400">
                Page {page + 1} of {totalPages}
              </p>
              <div className="flex gap-2">
                <button
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                  disabled={!canPrev}
                  className="btn-secondary text-xs disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  Previous
                </button>
                <button
                  onClick={() => setPage((p) => p + 1)}
                  disabled={!canNext}
                  className="btn-secondary text-xs disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
