import SeverityBadge from "../components/SeverityBadge";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { useState } from "react";
import {
  extractError,
  listFindings,
  setFindingStatus,
  type FindingItem,
} from "../lib/api";
import { fmtDate } from "../lib/utils";
import { useToast } from "../components/Toast";

const PAGE = 50;
const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const STATUSES = ["OPEN", "RESOLVED", "FALSE_POSITIVE"];

export default function Findings() {
  const qc = useQueryClient();
  const toast = useToast();
  const [params] = useSearchParams();
  const [severity, setSeverity] = useState(params.get("severity") || "");
  const [status, setStatus] = useState(params.get("status") || "");
  const [source, setSource] = useState("");
  const [repo, setRepo] = useState(params.get("repo") || "");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(0);
  const [noteFor, setNoteFor] = useState<string | null>(null);
  const [note, setNote] = useState("");

  const filters = {
    severity: severity || undefined,
    status: status || undefined,
    source: source || undefined,
    repo: repo || undefined,
    search: search || undefined,
    limit: PAGE,
    offset: page * PAGE,
  };
  const { data, isLoading, error: findingsError } = useQuery({
    queryKey: ["findings", filters],
    queryFn: () => listFindings(filters),
    refetchInterval: 15_000,
    placeholderData: (prev) => prev,
  });

  const mutation = useMutation({
    mutationFn: ({ id, next, note }: { id: string; next: FindingItem["status"]; note: string }) =>
      setFindingStatus(id, next as "OPEN" | "RESOLVED" | "FALSE_POSITIVE", note),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["dashboard-summary"] });
      qc.invalidateQueries({ queryKey: ["repositories"] });
      setNoteFor(null);
      setNote("");
      toast.success("Finding status updated.");
    },
    onError: (e) => toast.error(extractError(e)),
  });

  const total = data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE));

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Vulnerabilities</h1>
          <p className="text-slate-400 text-sm mt-1">
            All findings across scans, repositories and organisations
            {total > 0 ? ` - ${total} total` : ""}.
          </p>
        </div>
        <Link to="/repositories" className="btn-ghost text-xs">
          Repositories
        </Link>
      </div>

      <div className="card grid gap-3 md:grid-cols-5">
        <select className="input" value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(0); }}>
          <option value="">All severities</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <select className="input" value={status} onChange={(e) => { setStatus(e.target.value); setPage(0); }}>
          <option value="">All statuses</option>
          {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <input className="input" placeholder="Source (SAST/DAST/SCA...)" value={source}
          onChange={(e) => { setSource(e.target.value); setPage(0); }} />
        <input className="input" placeholder="Repository / URL" value={repo}
          onChange={(e) => { setRepo(e.target.value); setPage(0); }} />
        <input className="input" placeholder="Search rule / text" value={search}
          onChange={(e) => { setSearch(e.target.value); setPage(0); }} />
      </div>

      <div className="card overflow-x-auto">
        {isLoading ? (
          <p className="text-slate-400 text-sm py-8 text-center">Loading findings...</p>
        ) : findingsError ? (
          <p className="text-red-400 text-sm py-12 text-center">API error: {extractError(findingsError)}</p>
        ) : !data || data.items.length === 0 ? (
          <p className="text-slate-400 text-sm py-12 text-center">No findings match these filters.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Severity</th><th>Status</th><th>Rule</th><th>Repository</th>
                <th>Source</th><th>Location</th><th>Found</th><th>Action</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((f) => (
                <tr key={f.id}>
                  <td><SeverityBadge severity={f.severity} /></td>
                  <td className="text-xs text-slate-300">{f.status}</td>
                  <td className="text-xs max-w-xs truncate" title={f.rule_id}>{f.rule_id}</td>
                  <td className="text-xs text-slate-400 max-w-xs truncate">{f.repo_name || "-"}</td>
                  <td className="text-xs uppercase">{f.source}</td>
                  <td className="text-xs text-slate-400 max-w-xs truncate">
                    {f.url || f.file_path || "-"}
                  </td>
                  <td className="text-xs text-slate-400">{fmtDate(f.created_at)}</td>
                  <td className="text-right whitespace-nowrap">
                    {noteFor === f.id ? (
                      <span className="inline-flex gap-1">
                        <input className="input !w-40" placeholder="Resolution note" value={note}
                          onChange={(e) => setNote(e.target.value)} />
                        <button className="btn-primary text-xs" disabled={mutation.isPending}
                          onClick={() => mutation.mutate({ id: f.id, next: "RESOLVED", note })}>
                          Save
                        </button>
                        <button className="btn-ghost text-xs" onClick={() => setNoteFor(null)}>Cancel</button>
                      </span>
                    ) : (
                      <span className="inline-flex gap-2">
                        {f.status !== "OPEN" && (
                          <button className="text-sky-400 text-xs hover:underline"
                            onClick={() => mutation.mutate({ id: f.id, next: "OPEN", note: "" })}>
                            Reopen
                          </button>
                        )}
                        {f.status === "OPEN" && (
                          <>
                            <button className="text-emerald-400 text-xs hover:underline"
                              onClick={() => mutation.mutate({ id: f.id, next: "RESOLVED", note: "" })}>
                              Resolve
                            </button>
                            <button className="text-slate-400 text-xs hover:underline"
                              onClick={() => { setNoteFor(f.id); setNote(f.resolution_note || ""); }}>
                              Note
                            </button>
                          </>
                        )}
                        <Link className="text-sky-400 text-xs hover:underline" to={`/scans/${f.scan_id}`}>
                          Scan
                        </Link>
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="flex items-center justify-between mt-4 text-xs text-slate-400">
          <span>Page {page + 1} of {pages}</span>
          <span className="space-x-2">
            <button className="btn-ghost text-xs" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button>
            <button className="btn-ghost text-xs" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Next</button>
          </span>
        </div>
      </div>
    </div>
  );
}
