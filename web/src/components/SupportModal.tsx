import { FormEvent, useState } from "react";
import { createSupportTicket, extractError } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useToast } from "./Toast";

type Props = {
  open: boolean;
  onClose: () => void;
};

const CATEGORIES = [
  { value: "question", label: "Ask a question" },
  { value: "bug", label: "Report a bug" },
  { value: "feedback", label: "Send feedback" },
  { value: "billing", label: "Billing" },
  { value: "other", label: "Other" },
];

export default function SupportModal({ open, onClose }: Props) {
  const { user } = useAuth();
  const toast = useToast();

  const [subject, setSubject] = useState("");
  const [category, setCategory] = useState("question");
  const [message, setMessage] = useState("");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [company, setCompany] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  if (!open) return null;

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setErr("");
    setBusy(true);
    try {
      await createSupportTicket({
        subject,
        category,
        message,
        email: user ? undefined : email,
        full_name: user ? undefined : fullName,
        company: user ? undefined : company,
      });
      toast.success("Message sent. We'll get back to you by email.");
      setSubject("");
      setCategory("question");
      setMessage("");
      setEmail("");
      setFullName("");
      setCompany("");
      onClose();
    } catch (e) {
      const m = extractError(e);
      setErr(m);
      toast.error(m);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-xl border border-slate-800 bg-slate-900 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <h2 className="text-lg font-semibold text-white">Contact support</h2>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-white text-lg leading-none"
            aria-label="Close"
          >
            ✕
          </button>
        </div>

        <form onSubmit={onSubmit} className="p-5 space-y-4">
          {err && (
            <div className="rounded-md border border-red-800 bg-red-950 p-3 text-sm text-red-200">
              {err}
            </div>
          )}

          {!user && (
            <>
              <div>
                <label className="label">Email *</label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="input"
                />
              </div>
              <div className="grid md:grid-cols-2 gap-4">
                <div>
                  <label className="label">Name</label>
                  <input
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    className="input"
                  />
                </div>
                <div>
                  <label className="label">Company</label>
                  <input
                    value={company}
                    onChange={(e) => setCompany(e.target.value)}
                    className="input"
                  />
                </div>
              </div>
            </>
          )}

          <div>
            <label className="label">What is this about? *</label>
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="input"
            >
              {CATEGORIES.map((c) => (
                <option key={c.value} value={c.value}>
                  {c.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="label">Subject *</label>
            <input
              required
              maxLength={300}
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              placeholder="Short summary of your question"
              className="input"
            />
          </div>

          <div>
            <label className="label">Message *</label>
            <textarea
              required
              minLength={10}
              maxLength={5000}
              rows={6}
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              placeholder="Give us as much detail as you can. If this is about a scan, include the scan ID."
              className="input resize-none"
            />
            <p className="text-xs text-slate-500 mt-1">
              {message.length} / 5000
            </p>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="btn-secondary"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy}
              className="btn-primary"
            >
              {busy ? "Sending..." : "Send message"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}