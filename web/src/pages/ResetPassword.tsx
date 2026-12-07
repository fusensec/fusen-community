import { FormEvent, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { extractError, resetPassword } from "../lib/api";

export default function ResetPassword() {
  const [params] = useSearchParams();
  const token = params.get("token") || "";
  const [pw, setPw] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const nav = useNavigate();

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setErr(""); setBusy(true);
    try {
      await resetPassword(token, pw);
      nav("/login");
    } catch (e) {
      setErr(extractError(e));
    } finally {
      setBusy(false);
    }
  }

  if (!token) {
    return (
      <div className="min-h-screen flex items-center justify-center px-4">
        <div className="card max-w-md text-center">
          <p className="text-red-400 mb-4">Missing reset token.</p>
          <Link to="/forgot-password" className="btn-secondary">Request new link</Link>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex items-center justify-center px-4">
      <div className="w-full max-w-md">
        <h1 className="text-2xl font-bold text-white text-center mb-6">
          Choose a new password
        </h1>
        <form onSubmit={onSubmit} className="card space-y-4">
          {err && <div className="bg-red-950 border border-red-800 text-red-200 text-sm rounded-md p-3">{err}</div>}
          <div>
            <label className="label">New password (min 10 chars)</label>
            <input type="password" required minLength={10} value={pw}
              onChange={(e) => setPw(e.target.value)} className="input" />
          </div>
          <button type="submit" disabled={busy} className="btn-primary w-full">
            {busy ? "Resetting..." : "Reset password"}
          </button>
        </form>
      </div>
    </div>
  );
}
