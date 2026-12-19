import { FormEvent, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  extractError,
  login,
  verifyMFA,
  type User,
} from "../lib/api";
import { useAuth } from "../lib/auth";
import { LogoFull } from "../components/Logo";

export default function Login() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");

  const nav = useNavigate();
  const [searchParams] = useSearchParams();
  const expired = searchParams.get("reason") === "expired";
  const nextPath = searchParams.get("next");
  const { setUser } = useAuth();

  async function onLogin(e: FormEvent) {
    e.preventDefault();
    setErr("");
    setBusy(true);
    try {
      const data = await login({ email, password });
      if (data.mfa_required && data.mfa_token) {
        setMfaToken(data.mfa_token);
        return;
      }
      setUser(data.user as User);
      nav(nextPath ? decodeURIComponent(nextPath) : "/dashboard");
    } catch (e) {
      setErr(extractError(e));
    } finally {
      setBusy(false);
    }
  }

  async function onVerify(e: FormEvent) {
    e.preventDefault();
    if (!mfaToken) return;
    setErr("");
    setBusy(true);
    try {
      const data = await verifyMFA(mfaToken, mfaCode);
      setUser(data.user as User);
      nav(nextPath ? decodeURIComponent(nextPath) : "/dashboard");
    } catch (e) {
      setErr(extractError(e));
    } finally {
      setBusy(false);
    }
  }

  // --- MFA step --------------------------------------------------
  if (mfaToken) {
    return (
      <div className="min-h-screen flex items-center justify-center px-4">
        <div className="w-full max-w-md">
          <div className="text-center mb-8">
            <Link to="/" className="inline-flex mb-4">
              <LogoFull size={40} />
            </Link>
            <h1 className="text-2xl font-bold text-white">
              Two-factor authentication
            </h1>
            <p className="text-sm text-slate-400 mt-2">
              Enter the 6-digit code from your authenticator app, or
              use one of your backup codes.
            </p>
          </div>

          <form onSubmit={onVerify} className="card space-y-4">
            {err && (
              <div className="bg-red-950 border border-red-800 text-red-200 text-sm rounded-md p-3">
                {err}
              </div>
            )}

            <div>
              <label className="label">Code</label>
              <input
                type="text"
                required
                autoFocus
                autoComplete="one-time-code"
                inputMode="text"
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                className="input font-mono tracking-widest text-center text-lg"
                placeholder="000000"
              />
              <p className="text-xs text-slate-500 mt-2">
                Codes refresh every 30 seconds. Backup codes look
                like <span className="font-mono">XXXXX-XXXXX</span>.
              </p>
            </div>

            <button
              type="submit"
              disabled={busy || mfaCode.length < 6}
              className="btn-primary w-full"
            >
              {busy ? "Verifying..." : "Verify"}
            </button>

            <button
              type="button"
              onClick={() => {
                setMfaToken(null);
                setMfaCode("");
                setErr("");
              }}
              className="btn-ghost w-full text-xs"
            >
              Back to sign in
            </button>
          </form>
        </div>
      </div>
    );
  }

  // --- Password step --------------------------------------------
  return (
    <div className="min-h-screen flex items-center justify-center px-4">
      <div className="w-full max-w-md">
        {expired && (
          <div className="mb-5 rounded border border-amber-800/60 bg-amber-950/40 px-4 py-3 text-sm text-amber-200">
            Your session expired. Please sign in again.
          </div>
        )}
        <div className="text-center mb-8">
          <Link to="/" className="inline-flex mb-4">
            <LogoFull size={40} />
          </Link>
          <h1 className="text-2xl font-bold text-white">Sign in</h1>
        </div>

        <form onSubmit={onLogin} className="card space-y-4">
          {err && (
            <div className="bg-red-950 border border-red-800 text-red-200 text-sm rounded-md p-3">
              {err}
            </div>
          )}

          <div>
            <label className="label">Email</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="input"
              autoComplete="email"
            />
          </div>

          <div>
            <label className="label">Password</label>
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="input"
              autoComplete="current-password"
            />
          </div>

          <button
            type="submit"
            disabled={busy}
            className="btn-primary w-full"
          >
            {busy ? "Signing in..." : "Sign in"}
          </button>

          <div className="flex justify-between text-sm text-slate-400">
            <Link
              to="/forgot-password"
              className="hover:text-slate-200"
            >
              Forgot password?
            </Link>
            <Link
              to="/signup"
              className="text-accent-400 hover:underline"
            >
              Create account
            </Link>
          </div>
        </form>
      </div>
    </div>
  );
}