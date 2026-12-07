import { FormEvent, useState } from "react";
import { Link } from "react-router-dom";
import { extractError, forgotPassword } from "../lib/api";

export default function ForgotPassword() {
  const [email, setEmail] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setErr(""); setMsg(""); setBusy(true);
    try {
      const r = await forgotPassword(email);
      setMsg(r.detail || "Check your email.");
    } catch (e) {
      setErr(extractError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center px-4">
      <div className="w-full max-w-md">
        <h1 className="text-2xl font-bold text-white text-center mb-6">
          Reset your password
        </h1>
        <form onSubmit={onSubmit} className="card space-y-4">
          {err && <div className="bg-red-950 border border-red-800 text-red-200 text-sm rounded-md p-3">{err}</div>}
          {msg && <div className="bg-green-950 border border-green-800 text-green-200 text-sm rounded-md p-3">{msg}</div>}
          <div>
            <label className="label">Email</label>
            <input type="email" required value={email}
              onChange={(e) => setEmail(e.target.value)} className="input" />
          </div>
          <button type="submit" disabled={busy} className="btn-primary w-full">
            {busy ? "Sending..." : "Send reset link"}
          </button>
          <p className="text-center text-sm text-slate-400">
            <Link to="/login" className="text-accent-400 hover:underline">
              Back to sign in
            </Link>
          </p>
        </form>
      </div>
    </div>
  );
}
