import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import {
  adminGetConfig,
  adminListFeedback,
  adminListScans,
  adminListSupportTickets,
  adminListSurveys,
  adminListTrials,
  adminPatchSupportTicket,
  adminReplyToTicket,
  adminUpdateConfig,
  extractError,
  queueStatus,
  type GlobalConfig,
} from "../lib/api";
import { fmtDate } from "../lib/utils";
import { useToast } from "../components/Toast";

export default function Admin() {
  const qc = useQueryClient();
  const toast = useToast();
  const [cfg, setCfg] = useState<GlobalConfig | null>(null);
  const [err, setErr] = useState("");
  const [ok, setOk] = useState("");
  const [scanFilter, setScanFilter] = useState<string>("");

  const { data: config } = useQuery({
    queryKey: ["admin", "config"],
    queryFn: adminGetConfig,
  });
  const { data: trials } = useQuery({
    queryKey: ["admin", "trials"],
    queryFn: () => adminListTrials(),
    refetchInterval: 15_000,
  });
  const { data: queue } = useQuery({
    queryKey: ["admin", "queue"],
    queryFn: queueStatus,
    refetchInterval: 5_000,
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
  const { data: surveys } = useQuery({
    queryKey: ["admin", "surveys"],
    queryFn: () => adminListSurveys(false),
    refetchInterval: 60_000,
  });

  useEffect(() => {
    if (config) setCfg(config);
  }, [config]);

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

  const updateMut = useMutation({
    mutationFn: (patch: Partial<GlobalConfig>) => adminUpdateConfig(patch),
    onSuccess: () => {
      setOk("Configuration saved.");
      setErr("");
      qc.invalidateQueries({ queryKey: ["admin", "config"] });
      toast.success("Configuration saved.");
      setTimeout(() => setOk(""), 4000);
    },
    onError: (e) => {
      const m = extractError(e);
      setErr(m);
      setOk("");
      toast.error(m);
    },
  });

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

  if (!cfg) {
    return <p className="text-slate-400 text-center py-20">Loading...</p>;
  }

  function num(k: keyof GlobalConfig) {
    return (
      <input
        type="number"
        value={cfg![k] as number}
        onChange={(e) =>
          setCfg({ ...cfg!, [k]: parseInt(e.target.value) || 0 })
        }
        className="input"
      />
    );
  }

  function bool(k: keyof GlobalConfig) {
    return (
      <input
        type="checkbox"
        checked={cfg![k] as boolean}
        onChange={(e) => setCfg({ ...cfg!, [k]: e.target.checked })}
        className="w-4 h-4 accent-sky-500"
      />
    );
  }

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-white">Admin console</h1>

      {err && (
        <div className="bg-red-950 border border-red-800 text-red-200 text-sm rounded-md p-3">
          {err}
        </div>
      )}
      {ok && (
        <div className="bg-green-950 border border-green-800 text-green-200 text-sm rounded-md p-3">
          {ok}
        </div>
      )}

      {/* Worker pool */}
      <div className="card">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-semibold text-white">Worker pool</h2>
          <span className="text-xs text-slate-500">
            {queue ? `${queue.workers_alive} workers alive` : "-"}
          </span>
        </div>

        <div className="grid md:grid-cols-3 gap-4 mb-5 text-sm">
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <p className="text-xs uppercase tracking-wide text-slate-500 mb-1">
              Configured
            </p>
            <p className="text-2xl font-bold text-white">
              {cfg.worker_concurrency}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <p className="text-xs uppercase tracking-wide text-slate-500 mb-1">
              Alive
            </p>
            <p className="text-2xl font-bold text-sky-400">
              {queue?.workers_alive ?? "?"}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <p className="text-xs uppercase tracking-wide text-slate-500 mb-1">
              Queue depth
            </p>
            <p className="text-2xl font-bold text-white">
              {queue?.queue_length ?? "?"}
            </p>
          </div>
        </div>

        <div>
          <label className="label">Concurrent scans</label>
          <input
            type="number"
            min={1}
            max={16}
            value={cfg.worker_concurrency}
            onChange={(e) =>
              setCfg({
                ...cfg,
                worker_concurrency: Math.max(
                  1,
                  Math.min(16, parseInt(e.target.value) || 1),
                ),
              })
            }
            className="input max-w-xs"
          />
          <p className="text-xs text-slate-500 mt-2 leading-relaxed">
            How many scans the platform runs in parallel. The
            supervisor spawns this many worker processes and adjusts
            them within ~15 seconds — no container restart needed.
            <br />
            <span className="text-slate-400">Sizing:</span> 2 GB RAM
            and 1 vCPU per slot. A 4 vCPU / 8 GB VPS supports 2.
            A 6 vCPU / 16 GB VPS supports 3–4.
          </p>
        </div>

        <button
          onClick={() =>
            updateMut.mutate({
              worker_concurrency: cfg.worker_concurrency,
            })
          }
          disabled={updateMut.isPending}
          className="btn-primary mt-5"
        >
          {updateMut.isPending ? "Applying..." : "Apply worker pool size"}
        </button>
      </div>

      {/* Global trial configuration */}
      <div className="card">
        <h2 className="text-lg font-semibold text-white mb-4">
          Global trial configuration
        </h2>
        <p className="text-xs text-slate-500 mb-4">
          Applied to all new signups. Existing trials keep their original snapshot.
        </p>

        <div className="grid md:grid-cols-3 gap-4">
          <Field label="Trial duration (days)">{num("trial_duration_days")}</Field>
          <Field label="Max SAST scans">{num("max_sast_scans")}</Field>
          <Field label="Max DAST scans">{num("max_dast_scans")}</Field>
          <Field label="Max combined scans">{num("max_combined_scans")}</Field>
          <Field label="Max upload size (MB)">{num("max_source_upload_mb")}</Field>
          <Field label="Max crawl pages">{num("max_dast_crawl_pages")}</Field>
          <Field label="Max DAST targets">{num("max_dast_targets_per_scan")}</Field>
          <Field label="SAST timeout (min)">{num("max_scan_duration_min_sast")}</Field>
          <Field label="DAST timeout (min)">{num("max_scan_duration_min_dast")}</Field>
          <Field label="Data retention (days)">{num("data_retention_days_after_expiry")}</Field>
        </div>

        <div className="grid md:grid-cols-3 gap-4 mt-4">
          <div>
            <label className="label">LLM enrichment</label>
            {bool("enable_llm_enrichment")}
          </div>
          <div>
            <label className="label">Correlation</label>
            {bool("enable_correlation")}
          </div>
          <div>
            <label className="label">PDF reports</label>
            {bool("enable_pdf_reports")}
          </div>
        </div>

        <button
          onClick={() => updateMut.mutate(cfg)}
          disabled={updateMut.isPending}
          className="btn-primary mt-6"
        >
          {updateMut.isPending ? "Saving..." : "Save configuration"}
        </button>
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

      {/* Trial surveys */}
      <div className="card">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-semibold text-white">
            Trial surveys
          </h2>
          <span className="text-xs text-slate-500">
            {surveys
              ? `${surveys.items.filter((s) => s.submitted_at).length} submitted / ${surveys.items.length} sent`
              : "-"}
          </span>
        </div>

        {!surveys || surveys.items.length === 0 ? (
          <p className="text-slate-400 text-sm py-4 text-center">
            No surveys sent yet.
          </p>
        ) : (
          <div className="space-y-3">
            {surveys.items.map((s) => (
              <div
                key={s.id}
                className="rounded-lg border border-slate-800 bg-slate-950/60 p-4"
              >
                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center gap-2">
                    {s.submitted_at ? (
                      [1, 2, 3, 4, 5].map((n) => (
                        <span
                          key={n}
                          className={
                            s.rating && n <= s.rating
                              ? "text-yellow-400"
                              : "text-slate-700"
                          }
                        >
                          ★
                        </span>
                      ))
                    ) : (
                      <span className="text-xs text-slate-500 italic">
                        Email sent, no response yet
                      </span>
                    )}
                    {s.nps != null && (
                      <span className="text-xs text-slate-400 ml-2">
                        NPS {s.nps}/10
                      </span>
                    )}
                  </div>
                  <span className="text-xs text-slate-500">
                    {s.user_email} · {fmtDate(s.created_at)}
                  </span>
                </div>
                {s.reason && (
                  <p className="text-xs text-sky-400 mb-1">
                    {s.reason}
                  </p>
                )}
                {s.comment && (
                  <p className="text-xs text-slate-300 whitespace-pre-wrap">
                    {s.comment}
                  </p>
                )}
                {s.would_recommend && (
                  <p className="text-[10px] text-green-400 mt-2">
                    Would recommend
                  </p>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Support tickets */}
      <div className="card">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-semibold text-white">
            Support tickets
          </h2>
          <span className="text-xs text-slate-500">
            {tickets?.total ?? 0} total
          </span>
        </div>

        {!tickets || tickets.items.length === 0 ? (
          <p className="text-slate-400 text-sm py-4 text-center">
            No tickets yet.
          </p>
        ) : (
          <div className="space-y-3">
            {tickets.items.map((t) => (
              <TicketCard
                key={t.id}
                ticket={t}
                onPatch={(patch) =>
                  ticketMut.mutate({ id: t.id, patch })
                }
                onReply={(message) =>
                  replyMut.mutate({ id: t.id, message })
                }
                replyPending={replyMut.isPending}
              />
            ))}
          </div>
        )}
      </div>

      {/* Trials */}
      <div className="card">
        <h2 className="text-lg font-semibold text-white mb-4">
          Trials ({trials?.total ?? 0})
        </h2>
        {!trials || trials.items.length === 0 ? (
          <p className="text-slate-400 text-sm py-4 text-center">
            No trials yet.
          </p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Email</th>
                <th>Company</th>
                <th>Status</th>
                <th>SAST</th>
                <th>DAST</th>
                <th>Expires</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {trials.items.map((t) => (
                <tr key={t.id}>
                  <td className="text-xs">{t.user.email}</td>
                  <td className="text-xs text-slate-400">
                    {t.user.company || "-"}
                  </td>
                  <td className="text-xs uppercase">{t.status}</td>
                  <td className="text-xs">
                    {t.sast_scans_used} / {t.max_sast_scans}
                  </td>
                  <td className="text-xs">
                    {t.dast_scans_used} / {t.max_dast_scans}
                  </td>
                  <td className="text-xs text-slate-400">
                    {fmtDate(t.expires_at)}
                  </td>
                  <td className="text-xs text-slate-400">
                    {fmtDate(t.started_at)}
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

function Field({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  return (
    <div>
      <label className="label">{label}</label>
      {children}
    </div>
  );
}