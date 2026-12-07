import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

const STORAGE_KEY = "fusen.cookie.notice.v1";

export default function CookieConsent() {
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    try {
      const seen = localStorage.getItem(STORAGE_KEY);
      if (!seen) {
        // Small delay so the banner doesn't flash during page load.
        const t = setTimeout(() => setVisible(true), 800);
        return () => clearTimeout(t);
      }
    } catch {
      // localStorage unavailable (private mode, etc.) — show anyway.
      setVisible(true);
    }
  }, []);

  function dismiss() {
    try {
      localStorage.setItem(STORAGE_KEY, "1");
    } catch {
      // Ignore — banner will show again next visit.
    }
    setVisible(false);
  }

  if (!visible) return null;

  return (
    <div
      role="region"
      aria-label="Cookie notice"
      className="fixed bottom-4 left-4 right-4 md:left-auto md:right-4 md:bottom-4 md:max-w-sm z-50"
    >
      <div className="rounded-lg border border-slate-800 bg-slate-900 shadow-2xl p-4">
        <p className="text-xs text-slate-300 leading-relaxed">
          We use one essential cookie to keep you signed in. No
          tracking, no analytics, no advertising.
        </p>
        <div className="flex items-center gap-3 mt-3">
          <button
            onClick={dismiss}
            className="text-xs font-medium px-3 py-1.5 rounded bg-sky-500 text-white hover:bg-sky-400 transition-colors"
          >
            Got it
          </button>
          <Link
            to="/privacy"
            className="text-xs text-slate-400 hover:text-slate-200 underline"
          >
            Privacy Policy
          </Link>
        </div>
      </div>
    </div>
  );
}