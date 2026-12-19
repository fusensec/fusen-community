import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import {
  adminListFeedback,
  adminListScans,
  adminListSupportTickets,
  adminPatchSupportTicket,
  adminReplyToTicket,
  extractError,
  queueStatus,
  setWorkerConcurrency,
} from "../lib/api";
import { fmtDate } from "../lib/utils";
import { useToast } from "../components/Toast";

const ADMIN_EDITION: string = "Community";

const QUEUE_INFO: Record<string, string> = {
  scanner: "Legacy / general scan queue",
  sast: "Source code SAST scans",
  dast: "URL / DAST scans",
  sca: "Dependency (SCA) scans",
  secrets: "Secret scanning",
  combined: "Combined code + URL scans",
  image: "Container image scans",
  iac: "Infrastructure-as-code scans",
};

function Stat({
  label, value, hint,
}: { label: string; value: string | number; hint?: string }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
      <p className="text-xs uppercase tracking-wide text-slate-500 mb-1">{label}</p>
      <p className="text-2xl font-bold text-white">{value}</p>
      {hint && <p className="mt-1 text-[11px] text-slate-500">{hint}</p>}
    </div>
  );
}

export default function Admin() {
  const qc = useQueryClient();
  const toast = useToast();
  const [scanFilter, setScanFilter] = useState<string>("");
  const [concurrencyBy, setConcurrencyBy] = useState<Record<string, number>>({});

  const { data: queue } = useQuery({
    queryKey: ["admin", "queue"],
    queryFn: queueStatus,
    refetchInterval: 5_000,
  });

  useEffect(() => {
    if (queue?.worker_concurrency_by_queue) {
      setConcurrencyBy(queue.worker_concurrency_by_queue);
    }
  }, [queue?.worker_concurrency_by_queue]);

  const concurrencyMutation = useMutation({
    mutationFn: ({ q, n }: { q: string; n: number }) =>
      setWorkerConcurrency(n, q),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "queue"] });
      toast.success("Worker concurrency updated.");
    },
    onError: (e) => toast.error(extractError(e)),
  });
  const { data: tickets } = useQuery({
    queryKey: ["admin", "support"],
    queryFn: () => adminListSupportTickets(),
    refetchInterval: 30_000,
  });
  const { data: scans } = useQuery({
    queryKey: ["admin", "scans", scanFilter],
    queryFn: () =>
      adminListScans({
        status: scanFilter || undefined,
        limit: 50,
      }),
    refetchInterval: 10_000,
  });
  const { data: feedback } = useQuery({
    queryKey: ["admin", "feedback"],
    queryFn: adminListFeedback,
    refetchInterval: 30_000,
  });
  // Scroll to a ticket when arriving via /admin#ticket-N from the
  // support notification email. Runs on mount and whenever the
  // URL fragment changes while the page is open.
  useEffect(() => {
    function scrollToHash() {
      const hash = window.location.hash;
      if (!hash.startsWith("#ticket-")) return;
      const el = document.querySelector(hash);
      if (el) {
        el.scrollIntoView({ behavior: "smooth", block: "start" });
        (el as HTMLElement).style.outline = "2px solid #0ea5e9";
        (el as HTMLElement).style.outlineOffset = "4px";
        setTimeout(() => {
          (el as HTMLElement).style.outline = "";
          (el as HTMLElement).style.outlineOffset = "";
        }, 2500);
      }
    }
    scrollToHash();
    window.addEventListener("hashchange", scrollToHash);
    return () => window.removeEventListener("hashchange", scrollToHash);
  }, [tickets]);

  const ticketMut = useMutation({
    mutationFn: ({
      id,
      patch,
    }: {
      id: number;
      patch: { status?: string; priority?: string; admin_notes?: string };
    }) => adminPatchSupportTicket(id, patch),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "support"] });
      toast.success("Ticket updated.");
    },
    onError: (e) => toast.error(extractError(e)),
  });

  const replyMut = useMutation({
    mutationFn: ({ id, message }: { id: number; message: string }) =>
      adminReplyToTicket(id, message),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "support"] });
      toast.success("Reply sent.");
    },
    onError: (e) => toast.error(extractError(e)),
  });

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-white">Admin console</h1>

      {/* Worker pool */}
      <div className="card">
        <div className="flex flex-wrap items-start justify-between gap-3 mb-4">
          <div>
            <h2 className="text-lg font-semibold text-white">Worker pool</h2>
            <p className="mt-1 text-xs text-slate-400">
              Each queue has its own workers. The application starts and stops
              worker processes automatically to match the counts you set.
            </p>
          </div>
          <span className="rounded bg-sky-500/15 px-2 py-1 text-xs text-sky-300">
            {queue ? `${queue.workers_alive ?? 0} worker processes running` : "Loading..."}
          </span>
        </div>

        <div className="grid gap-4 md:grid-cols-3 text-sm">
          <Stat
            label="Startup default per queue"
            value={queue?.worker_concurrency ?? "-"}
            hint="From SCANNER_WORKER_CONCURRENCY. Applied to each queue on restart."
          />
          <Stat
            label="Total desired workers"
            value={Object.values(concurrencyBy).reduce((a, b) => a + Number(b || 0), 0)}
            hint="Sum of all per-queue counts below."
          />
          <Stat
            label="Pending jobs"
            value={Object.values(queue?.queue_depth_by_queue || {}).reduce(
              (a, b) => a + Number(b || 0), 0,
            )}
            hint="Scans waiting across all queues."
          />
        </div>

        <div className="mt-5 overflow-x-auto">
          <table className="table">
            <thead>
              <tr>
                <th>Queue</th>
                <th>Handles</th>
                <th>Pending</th>
                <th>Desired workers (1-16)</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(concurrencyBy).map(([q, n]) => (
                <tr key={q}>
                  <td className="font-mono text-xs text-white">{q}</td>
                  <td className="text-xs text-slate-400">
                    {QUEUE_INFO[q] || "Custom queue"}
                  </td>
                  <td className="text-xs text-slate-300">
                    {queue?.queue_depth_by_queue?.[q] ?? 0}
                  </td>
                  <td>
                    {ADMIN_EDITION === "Enterprise" ? (
                      <input
                        type="number"
                        min={1}
                        max={16}
                        value={n}
                        onChange={(e) =>
                          setConcurrencyBy((prev) => ({
                            ...prev, [q]: Number(e.target.value),
                          }))
                        }
                        className="input max-w-[5rem]"
                      />
                    ) : (
                      <span className="text-sm font-semibold text-white">{n}</span>
                    )}
                  </td>
                  <td>
                    {ADMIN_EDITION === "Enterprise" ? (
                      <button
                        type="button"
                        className="btn-primary text-xs"
                        disabled={concurrencyMutation.isPending}
                        onClick={() => concurrencyMutation.mutate({ q, n })}
                      >
                        Apply
                      </button>
                    ) : (
                      <span className="text-[11px] text-slate-500">Locked</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="mt-4 rounded-lg border border-sky-900/60 bg-sky-950/30 p-3 text-xs leading-relaxed text-slate-300">
          {ADMIN_EDITION !== "Enterprise" && (
            <span className="mb-2 block rounded bg-slate-800/70 px-2 py-1 text-[11px] text-slate-300">
              This edition ships with the default pool (1 worker per queue = 8 workers). Changing it requires Enterprise.
            </span>
          )}
          <b>How to read this:</b> setting every queue to <b>1</b> means one
          worker per queue — with eight queues that is eight worker processes,
          not one. Total parallel scans = sum of the desired counts. Changes
          apply within about 15 seconds without a container restart. Use the
          startup default only as a starting point; change live values here.
        </div>
      </div>

      {/* All scans (cross-tenant) */}
      <div className="card">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-semibold text-white">
            Recent scans (all users)
          </h2>
          <select
            value={scanFilter}
            onChange={(e) => setScanFilter(e.target.value)}
            className="input text-xs py-1 px-2 w-auto"
          >
            <option value="">All statuses</option>
            <option value="queued">Queued</option>
            <option value="running">Running</option>
            <option value="completed">Completed</option>
            <option value="failed">Failed</option>
            <option value="cancelled">Cancelled</option>
            <option value="timeout">Timeout</option>
          </select>
        </div>

        {!scans || scans.items.length === 0 ? (
          <p className="text-slate-400 text-sm py-4 text-center">
            No scans.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="table text-xs">
              <thead>
                <tr>
                  <th>User</th>
                  <th>Type</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th>Duration</th>
                  <th>Created</th>
                  <th>Error</th>
                </tr>
              </thead>
              <tbody>
                {scans.items.map((s) => (
                  <tr key={s.id}>
                    <td className="text-slate-300 truncate max-w-[180px]">
                      {s.user.email}
                    </td>
                    <td className="uppercase text-slate-400">
                      {s.type}
                    </td>
                    <td>
                      <span
                        className={`inline-block px-2 py-0.5 rounded text-[10px] font-semibold uppercase ${
                          s.status === "completed"
                            ? "bg-green-900 text-green-200"
                            : s.status === "failed"
                            ? "bg-red-900 text-red-200"
                            : s.status === "running"
                            ? "bg-sky-900 text-sky-200"
                            : "bg-slate-800 text-slate-300"
                        }`}
                      >
                        {s.status}
                      </span>
                    </td>
                    <td>{s.total_findings}</td>
                    <td>
                      {s.duration_seconds != null
                        ? `${s.duration_seconds.toFixed(0)}s`
                        : "—"}
                    </td>
                    <td className="text-slate-500">
                      {new Date(s.created_at).toLocaleString()}
                    </td>
                    <td className="text-red-400 truncate max-w-[200px]">
                      {s.error_message || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Scan feedback */}
      <div className="card">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-semibold text-white">
            Scan feedback
          </h2>
          <span className="text-xs text-slate-500">
            {feedback?.items.length ?? 0} responses
          </span>
        </div>

        {!feedback || feedback.items.length === 0 ? (
          <p className="text-slate-400 text-sm py-4 text-center">
            No feedback yet.
          </p>
        ) : (
          <div className="space-y-3">
            {feedback.items.map((f) => (
              <div
                key={f.id}
                className="rounded-lg border border-slate-800 bg-slate-950/60 p-4"
              >
                <div className="flex items-center gap-2 mb-2">
                  {[1, 2, 3, 4, 5].map((n) => (
                    <span
                      key={n}
                      className={
                        n <= f.rating
                          ? "text-yellow-400"
                          : "text-slate-700"
                      }
                    >
                      ★
                    </span>
                  ))}
                  <span className="text-xs text-slate-500 ml-2">
                    {f.user_email} · {f.scan_type.toUpperCase()} ·{" "}
                    {new Date(f.created_at).toLocaleString()}
                  </span>
                </div>
                {f.comment && (
                  <p className="text-xs text-slate-300 whitespace-pre-wrap">
                    {f.comment}
                  </p>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

    </div>
  );
}

// ---------------------------------------------------------------------
// Ticket card
//
// Each ticket has two independent text areas:
//   - Reply to customer: sends an email to the ticket's address.
//     Cleared on success.
//   - Internal notes: saved on blur, never sent anywhere.
// Keeping them separate prevents the "I typed a reply into the
// notes box" mistake that a single shared textarea would invite.
// ---------------------------------------------------------------------
function TicketCard({
  ticket,
  onPatch,
  onReply,
  replyPending,
}: {
  ticket: any;
  onPatch: (patch: {
    status?: string;
    priority?: string;
    admin_notes?: string;
  }) => void;
  onReply: (message: string) => void;
  replyPending: boolean;
}) {
  const [replyText, setReplyText] = useState("");
  const [replyOpen, setReplyOpen] = useState(false);
  const [notes, setNotes] = useState(ticket.admin_notes || "");

  function send() {
    const text = replyText.trim();
    if (!text) return;
    onReply(text);
    setReplyText("");
    setReplyOpen(false);
  }

  return (
    <div
      id={`ticket-${ticket.id}`}
      className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 transition-shadow scroll-mt-24"
    >
      <div className="flex items-start justify-between gap-4 mb-2">
        <div className="min-w-0 flex-1">
          <p className="text-sm font-semibold text-white truncate">
            #{ticket.id} · {ticket.subject}
          </p>
          <p className="text-xs text-slate-400 truncate mt-0.5">
            {ticket.email}
            {ticket.company ? ` · ${ticket.company}` : ""}
            {" · "}
            <span className="uppercase text-slate-500">
              {ticket.category}
            </span>
            {" · "}
            <span className="text-slate-500">{ticket.source}</span>
          </p>
        </div>
        <select
          value={ticket.status}
          onChange={(e) => onPatch({ status: e.target.value })}
          className="input text-xs py-1 px-2 w-auto"
        >
          <option value="open">Open</option>
          <option value="in_progress">In progress</option>
          <option value="resolved">Resolved</option>
          <option value="closed">Closed</option>
        </select>
      </div>

      <p className="text-xs text-slate-300 whitespace-pre-wrap mb-3">
        {ticket.message}
      </p>

      {/* Reply to customer */}
      {replyOpen ? (
        <div className="rounded-md border border-sky-800/60 bg-sky-950/20 p-3 mb-3">
          <div className="flex items-center justify-between mb-2">
            <span className="text-[10px] font-semibold uppercase tracking-wide text-sky-400">
              Reply to {ticket.email}
            </span>
            <button
              type="button"
              onClick={() => {
                setReplyOpen(false);
                setReplyText("");
              }}
              className="text-xs text-slate-500 hover:text-slate-300"
            >
              Cancel
            </button>
          </div>
          <textarea
            autoFocus
            value={replyText}
            onChange={(e) => setReplyText(e.target.value)}
            placeholder="Write your reply. It will be sent to the customer with the support inbox as Reply-To."
            rows={4}
            className="input text-xs resize-none mb-2"
          />
          <div className="flex justify-end">
            <button
              type="button"
              onClick={send}
              disabled={replyPending || !replyText.trim()}
              className="btn-primary text-xs disabled:opacity-50"
            >
              {replyPending ? "Sending..." : "Send reply"}
            </button>
          </div>
        </div>
      ) : (
        <button
          type="button"
          onClick={() => setReplyOpen(true)}
          className="btn-secondary text-xs mb-3"
        >
          Reply to customer
        </button>
      )}

      {/* Internal notes */}
      <textarea
        value={notes}
        placeholder="Internal notes (not visible to the user)"
        rows={2}
        className="input text-xs resize-none"
        onChange={(e) => setNotes(e.target.value)}
        onBlur={() => {
          if (notes !== (ticket.admin_notes || "")) {
            onPatch({ admin_notes: notes });
          }
        }}
      />

      <p className="text-[10px] text-slate-500 mt-2">
        {new Date(ticket.created_at).toLocaleString()}
        {ticket.resolved_at
          ? ` · resolved ${new Date(
              ticket.resolved_at,
            ).toLocaleString()}`
          : ""}
      </p>
    </div>
  );
}
