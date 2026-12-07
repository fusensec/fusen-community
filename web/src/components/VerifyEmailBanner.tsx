import { useState } from "react";
import { extractError, resendVerification } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useToast } from "./Toast";

export default function VerifyEmailBanner() {
  const { user } = useAuth();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState(false);
  const [dismissed, setDismissed] = useState(false);

  if (!user || user.email_verified || dismissed) return null;

  async function resend() {
    if (!user) return;
    setBusy(true);
    try {
      await resendVerification(user.email);
      setSent(true);
      toast.success("Verification email sent. Check your inbox.");
    } catch (e) {
      toast.error(extractError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="border-b border-yellow-800/60 bg-yellow-950/40">
      <div className="max-w-7xl mx-auto px-4 py-3 flex items-center gap-4">
        <div className="flex-1 min-w-0">
          <p className="text-sm text-yellow-200 leading-relaxed">
            <span className="font-semibold">Verify your email.</span>{" "}
            We sent a link to{" "}
            <span className="font-mono text-yellow-100">
              {user.email}
            </span>
            . Until you verify, you cannot submit scans.
          </p>
        </div>
        <button
          onClick={resend}
          disabled={busy || sent}
          className="text-xs font-medium px-3 py-1.5 rounded border border-yellow-700 text-yellow-100 hover:bg-yellow-900/40 disabled:opacity-50 whitespace-nowrap transition-colors"
        >
          {sent ? "Sent" : busy ? "Sending..." : "Resend email"}
        </button>
        <button
          onClick={() => setDismissed(true)}
          className="text-yellow-500 hover:text-yellow-200 text-lg leading-none"
          aria-label="Dismiss"
        >
          ✕
        </button>
      </div>
    </div>
  );
}