import { FormEvent, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  extractError,
  getScanFeedback,
  submitScanFeedback,
} from "../lib/api";
import { useToast } from "./Toast";

export default function ScanFeedback({ scanId }: { scanId: string }) {
  const qc = useQueryClient();
  const toast = useToast();

  const { data: existing, isLoading } = useQuery({
    queryKey: ["scan-feedback", scanId],
    queryFn: () => getScanFeedback(scanId),
  });

  const [rating, setRating] = useState(0);
  const [hover, setHover] = useState(0);
  const [comment, setComment] = useState("");
  const [err, setErr] = useState("");

  const submitMut = useMutation({
    mutationFn: () => submitScanFeedback(scanId, rating, comment),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["scan-feedback", scanId] });
      toast.success("Thank you for your feedback.");
    },
    onError: (e) => {
      const m = extractError(e);
      setErr(m);
      toast.error(m);
    },
  });

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    setErr("");
    if (rating < 1) {
      setErr("Please choose a rating.");
      return;
    }
    submitMut.mutate();
  }

  if (isLoading) return null;

  if (existing) {
    return (
      <div className="card">
        <h2 className="text-lg font-semibold text-white mb-3">
          Your feedback
        </h2>
        <div className="flex items-center gap-1 mb-2">
          {[1, 2, 3, 4, 5].map((n) => (
            <span
              key={n}
              className={
                n <= existing.rating ? "text-yellow-400" : "text-slate-700"
              }
            >
              ★
            </span>
          ))}
          <span className="text-xs text-slate-500 ml-2">
            {new Date(existing.created_at).toLocaleDateString()}
          </span>
        </div>
        {existing.comment && (
          <p className="text-sm text-slate-300 whitespace-pre-wrap">
            {existing.comment}
          </p>
        )}
      </div>
    );
  }

  return (
    <div className="card">
      <h2 className="text-lg font-semibold text-white mb-1">
        How was this scan?
      </h2>
      <p className="text-xs text-slate-500 mb-4">
        Your feedback helps us improve the platform.
      </p>

      <form onSubmit={onSubmit} className="space-y-4">
        {err && (
          <div className="rounded-md border border-red-800 bg-red-950 p-2 text-xs text-red-200">
            {err}
          </div>
        )}

        <div className="flex items-center gap-1">
          {[1, 2, 3, 4, 5].map((n) => (
            <button
              key={n}
              type="button"
              onClick={() => setRating(n)}
              onMouseEnter={() => setHover(n)}
              onMouseLeave={() => setHover(0)}
              className="text-2xl leading-none transition-colors"
              aria-label={`Rate ${n} out of 5`}
            >
              <span
                className={
                  n <= (hover || rating)
                    ? "text-yellow-400"
                    : "text-slate-700 hover:text-slate-500"
                }
              >
                ★
              </span>
            </button>
          ))}
          {rating > 0 && (
            <span className="text-xs text-slate-500 ml-2">
              {rating} / 5
            </span>
          )}
        </div>

        <textarea
          rows={3}
          maxLength={5000}
          value={comment}
          onChange={(e) => setComment(e.target.value)}
          placeholder="Anything you'd like to add? (optional)"
          className="input resize-none"
        />

        <button
          type="submit"
          disabled={submitMut.isPending || rating === 0}
          className="btn-primary text-sm disabled:opacity-50"
        >
          {submitMut.isPending ? "Sending..." : "Submit feedback"}
        </button>
      </form>
    </div>
  );
}