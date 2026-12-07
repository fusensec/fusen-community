import { FormEvent, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  extractError,
  resendVerification,
  signup,
  type Trial,
  type User,
} from "../lib/api";
import { useAuth } from "../lib/auth";
import { IconCheck } from "../components/Icons";
import { LogoFull } from "../components/Logo";

const FREE_EMAIL_DOMAINS = new Set([
  "gmail.com", "googlemail.com",
  "yahoo.com", "yahoo.co.uk", "yahoo.fr", "yahoo.de",
  "yahoo.ca", "yahoo.com.au", "yahoo.co.in", "ymail.com",
  "rocketmail.com",
  "hotmail.com", "hotmail.co.uk", "hotmail.fr", "hotmail.de",
  "outlook.com", "outlook.co.uk", "outlook.fr", "outlook.de",
  "live.com", "live.co.uk", "live.fr", "live.de", "live.ca",
  "msn.com",
  "icloud.com", "me.com", "mac.com",
  "aol.com", "aol.co.uk",
  "protonmail.com", "proton.me", "pm.me",
  "gmx.com", "gmx.net", "gmx.de",
  "mail.com", "email.com",
  "yandex.com", "yandex.ru", "ya.ru",
  "mail.ru",
  "tutanota.com", "tuta.io",
  "fastmail.com",
  "zoho.com",
  "163.com", "126.com", "qq.com",
]);

function isFreeEmail(email: string): boolean {
  if (!email || !email.includes("@")) return false;
  const domain = email.split("@")[1]?.toLowerCase() || "";
  return FREE_EMAIL_DOMAINS.has(domain);
}

export default function Signup() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [company, setCompany] = useState("");
  const [acceptTerms, setAcceptTerms] = useState(false);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [createdEmail, setCreatedEmail] = useState("");
  const [resendBusy, setResendBusy] = useState(false);
  const [resendSent, setResendSent] = useState(false);
  const nav = useNavigate();
  const { setUser } = useAuth();

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setErr("");

    if (isFreeEmail(email)) {
      setErr(
        "Please sign up with your business email. Free email " +
        "providers such as Gmail, Yahoo, and Outlook are not " +
        "accepted for trial accounts.",
      );
      return;
    }

    if (!acceptTerms) {
      setErr(
        "You must accept the Terms of Service and Privacy Policy " +
        "to create an account.",
      );
      return;
    }

    setBusy(true);
    try {
      const data = await signup({
        email,
        password,
        full_name: fullName,
        company,
        accept_terms: acceptTerms,
      });
      setUser(data.user as User, data.trial as Trial);
      setCreatedEmail(data.user.email);
    } catch (e) {
      setErr(extractError(e));
    } finally {
      setBusy(false);
    }
  }

  async function resend() {
    setResendBusy(true);
    try {
      await resendVerification(createdEmail);
      setResendSent(true);
    } catch {
      // Silent — resend endpoint is opaque by design.
      setResendSent(true);
    } finally {
      setResendBusy(false);
    }
  }

  // --- Post-signup confirmation screen ---------------------------
  if (createdEmail) {
    return (
      <div className="min-h-screen flex items-center justify-center px-4">
        <div className="w-full max-w-md card text-center">
          <div className="w-14 h-14 rounded-full bg-sky-500/20 border border-sky-500/40 flex items-center justify-center mx-auto mb-5">
            <IconCheck className="w-7 h-7 text-sky-400" />
          </div>
          <h1 className="text-2xl font-bold text-white mb-3">
            Check your inbox
          </h1>
          <p className="text-slate-400 mb-2 leading-relaxed">
            We sent a verification link to
          </p>
          <p className="font-mono text-sky-300 text-sm mb-6 break-all">
            {createdEmail}
          </p>
          <p className="text-sm text-slate-500 mb-6 leading-relaxed">
            Click the link to activate your trial. Until you do, you
            cannot submit scans. Check your spam folder if you don't
            see it within a minute.
          </p>
          <div className="space-y-3">
            <button
              onClick={() => nav("/dashboard")}
              className="btn-primary w-full"
            >
              Continue to dashboard
            </button>
            <button
              onClick={resend}
              disabled={resendBusy || resendSent}
              className="btn-secondary w-full"
            >
              {resendSent
                ? "Email sent"
                : resendBusy
                ? "Sending..."
                : "Resend verification email"}
            </button>
          </div>
        </div>
      </div>
    );
  }

  // --- Signup form -----------------------------------------------
  return (
    <div className="min-h-screen flex items-center justify-center px-4 py-12">
      <div className="w-full max-w-md">
        <div className="text-center mb-8">
          <Link to="/" className="inline-flex mb-4">
            <LogoFull size={40} />
          </Link>
          <h1 className="text-2xl font-bold text-white">
            Start your free trial
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            No credit card. 30 days, 16 scans included.
          </p>
        </div>

        <form onSubmit={onSubmit} className="card space-y-4">
          {err && (
            <div className="bg-red-950 border border-red-800 text-red-200 text-sm rounded-md p-3">
              {err}
            </div>
          )}

          <div>
            <label className="label">Work email</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="input"
              autoComplete="email"
              placeholder="you@yourcompany.com"
            />
            <p className="text-xs text-slate-500 mt-1">
              Business email required. Free providers are not accepted.
            </p>
          </div>

          <div>
            <label className="label">Password (min 10 chars)</label>
            <input
              type="password"
              required
              minLength={10}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="input"
              autoComplete="new-password"
            />
            <p className="text-xs text-slate-500 mt-1">
              Checked against known data breaches. Common passwords
              are rejected.
            </p>
          </div>

          <div>
            <label className="label">Full name</label>
            <input
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="input"
            />
          </div>

          <div>
            <label className="label">Company</label>
            <input
              type="text"
              value={company}
              onChange={(e) => setCompany(e.target.value)}
              className="input"
              placeholder="Your organization"
            />
          </div>

          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={acceptTerms}
              onChange={(e) => setAcceptTerms(e.target.checked)}
              className="w-4 h-4 accent-sky-500 mt-0.5"
              required
            />
            <span className="text-xs text-slate-400 leading-relaxed">
              I agree to the{" "}
              <Link
                to="/terms"
                target="_blank"
                rel="noopener noreferrer"
                className="text-sky-400 hover:underline"
              >
                Terms of Service
              </Link>{" "}
              and{" "}
              <Link
                to="/privacy"
                target="_blank"
                rel="noopener noreferrer"
                className="text-sky-400 hover:underline"
              >
                Privacy Policy
              </Link>
              . I confirm I am at least 16 years old.
            </span>
          </label>

          <button
            type="submit"
            disabled={busy}
            className="btn-primary w-full"
          >
            {busy ? "Creating account..." : "Create account"}
          </button>

          <p className="text-center text-sm text-slate-400">
            Already have an account?{" "}
            <Link to="/login" className="text-accent-400 hover:underline">
              Sign in
            </Link>
          </p>
        </form>
      </div>
    </div>
  );
}