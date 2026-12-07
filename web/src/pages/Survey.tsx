import { FormEvent, useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { api, extractError } from "../lib/api";
import { IconCheck } from "../components/Icons";

const REASONS = [
  { value: "pricing", label: "Too expensive" },
  { value: "features", label: "Missing features we needed" },
  { value: "usability", label: "Hard to use" },
  { value: "setup", label: "Setup was too complex" },
  { value: "no_time", label: "Ran out of time to evaluate" },
  { value: "bought_other", label: "Chose a different vendor" },
  { value: "will_buy", label: "Planning to buy" },
  { value: "other", label: "Other" },
];

export default function Survey() {
  const { token = "" } = useParams();

  const [loaded, setLoaded] = useState(false);
  const [notFound, setNotFound] = useState(false);
  const [alreadySubmitted, setAlreadySubmitted] = useState(false);
  const [fullName, setFullName] = useState("");
  const [rating, setRating] = useState(0);
  const [nps, setNps] = useState<number | null>(null);
  const [reason, setReason] = useState("");
  const [comment, setComment] = useState("");
  const [wouldRecommend, setWouldRecommend] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [done, setDone] = useState(false);

  useEffect(() => {
    (async () => {
      try {
        const r = await api.get(`/survey/${token}`);
        setFullName(r.data.full_name || "");
        if (r.data.submitted_at) setAlreadySubmitted(true);
      } catch {
        setNotFound(true);
      } finally {
        setLoaded(true);
      }
    })();
  }, [token]);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setErr("");
    if (rating < 1) {
      setErr("Please rate your experience.");
      return;
    }
    if (nps === null) {
      setErr("Please answer the recommendation question.");
      return;
    }
    setBusy(true);
    try {
      await api.post(`/survey/${token}`, {
        rating,
        nps,
        reason,
        comment,
        would_recommend: wouldRecommend,
      });
      setDone(true);
    } catch (e) {
      setErr(extractError(e));
    } finally {
      setBusy(false);
    }
  }

  if (!loaded) return null;

  if (notFound) {
    return (
      <div className="min-h-screen flex items-center justify-center px-4">
        <div className="card max-w-md text-center">
          <h1 className="text-xl font-bold text-white mb-3">
            Survey not found
          </h1>
          <p className="text-slate-400 text-sm">
            This link may have expired or already been used.
          </p>
        </div>
      </div>
    );
  }

  if (alreadySubmitted || done) {
    return (
      <div className="min-h-screen flex items-center justify-center px-4">
        <div className="card max-w-md text-center">
          <div className="w-14 h-14 rounded-full bg-sky-500/20 border border-sky-500/40 flex items-center justify-center mx-auto mb-5">
            <IconCheck className="w-7 h-7 text-sky-400" />
          </div>
          <h1 className="text-2xl font-bold text-white mb-3">
            Thank you
          </h1>
          <p className="text-slate-400 text-sm leading-relaxed">
            {done
              ? "We read every response. Your feedback shapes what we build next."
              : "You've already responded to this survey. Thank you."}
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex items-center justify-center px-4 py-12">
      <div className="w-full max-w-lg">
        <div className="text-center mb-8">
          <h1 className="text-3xl font-bold text-white mb-2">
            How was your trial?
          </h1>
          <p className="text-slate-400 text-sm">
            {fullName ? `Thanks, ${fullName}. ` : ""}
            Two minutes of your time helps us a lot.
          </p>
        </div>

        <form onSubmit={onSubmit} className="card space-y-6">
          {err && (
            <div className="rounded-md border border-red-800 bg-red-950 p-3 text-sm text-red-200">
              {err}
            </div>
          )}

          <div>
            <label className="label">
              Overall, how would you rate Fusen?
            </label>
            <div className="flex gap-1 mt-2">
              {[1, 2, 3, 4, 5].map((n) => (
                <button
                  key={n}
                  type="button"
                  onClick={() => setRating(n)}
                  className="text-3xl leading-none"
                  aria-label={`${n} out of 5`}
                >
                  <span
                    className={
                      n <= rating ? "text-yellow-400" : "text-slate-700"
                    }
                  >
                    ★
                  </span>
                </button>
              ))}
            </div>
          </div>

          <div>
            <label className="label">
              How likely are you to recommend Fusen to a colleague?
              (0 = not at all, 10 = extremely likely)
            </label>
            <div className="flex flex-wrap gap-1 mt-2">
              {Array.from({ length: 11 }, (_, i) => i).map((n) => (
                <button
                  key={n}
                  type="button"
                  onClick={() => setNps(n)}
                  className={`w-9 h-9 rounded border text-sm font-medium transition-colors ${
                    nps === n
                      ? "bg-sky-500 border-sky-500 text-white"
                      : "border-slate-700 text-slate-300 hover:border-slate-500"
                  }`}
                >
                  {n}
                </button>
              ))}
            </div>
          </div>

          <div>
            <label className="label">
              What best describes your outcome?
            </label>
            <select
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              className="input"
            >
              <option value="">Choose one…</option>
              {REASONS.map((r) => (
                <option key={r.value} value={r.value}>
                  {r.label}
                </option>
              ))}
            </select>
          </div>

          <label className="flex items-center gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={wouldRecommend}
              onChange={(e) => setWouldRecommend(e.target.checked)}
              className="w-4 h-4 accent-sky-500"
            />
            <span className="text-sm text-slate-300">
              I'd recommend Fusen to someone evaluating scanners
            </span>
          </label>

          <div>
            <label className="label">
              Anything else you'd like to share?
            </label>
            <textarea
              rows={4}
              maxLength={5000}
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              placeholder="Optional, but the more detail the better."
              className="input resize-none"
            />
          </div>

          <button
            type="submit"
            disabled={busy}
            className="btn-primary w-full"
          >
            {busy ? "Submitting..." : "Submit feedback"}
          </button>
        </form>
      </div>
    </div>
  );
}