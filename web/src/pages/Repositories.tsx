import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { extractError, listRepositories } from "../lib/api";
import { fmtDate } from "../lib/utils";

export default function Repositories() {
  const { data, isLoading, error: reposError } = useQuery({
    queryKey: ["repositories"],
    queryFn: () => listRepositories(),
    refetchInterval: 15_000,
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Repositories and targets</h1>
        <p className="text-slate-400 text-sm mt-1">
          Scans grouped by repository name or target URL, ranked by risk score.
        </p>
      </div>
      <div className="card overflow-x-auto">
        {isLoading ? (
          <p className="text-slate-400 text-sm py-8 text-center">Loading repositories...</p>
        ) : reposError ? (
          <p className="text-red-400 text-sm py-12 text-center">API error: {extractError(reposError)}</p>
        ) : !data || data.length === 0 ? (
          <p className="text-slate-400 text-sm py-12 text-center">No scans yet.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Repository / URL</th><th>Risk score</th><th>Open findings</th>
                <th>Scans</th><th>Last scan</th><th></th>
              </tr>
            </thead>
            <tbody>
              {data.map((r) => (
                <tr key={r.name}>
                  <td className="text-sm text-white max-w-md truncate" title={r.name}>{r.name}</td>
                  <td>
                    <span className={`font-bold ${r.risk_score >= 30 ? "text-red-400" : r.risk_score >= 10 ? "text-amber-400" : "text-emerald-400"}`}>
                      {r.risk_score}/100
                    </span>
                  </td>
                  <td>{r.open_findings}</td>
                  <td>{r.scan_count}</td>
                  <td className="text-xs text-slate-400">{fmtDate(r.last_scan_at)}</td>
                  <td className="text-right">
                    <Link className="text-sky-400 text-xs hover:underline"
                      to={`/findings?repo=${encodeURIComponent(r.name)}`}>
                      View findings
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
