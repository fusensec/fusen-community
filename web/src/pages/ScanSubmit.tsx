import { FormEvent, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  combinedScan, extractError, getTrial, resendVerification,
  uploadScan, urlScan,
} from "../lib/api";
import { useAuth } from "../lib/auth";
import { useToast } from "../components/Toast";
import ScanOptions, { ScanConfig } from "../components/ScanOptions";

type Mode = "upload" | "url" | "combined";

// SCA and secrets scans are standalone upload-based scan types. The
// backend still counts them with their own quota fields.
const SCAN_TYPE_LABELS: Record<string, string> = {
  sast: "SAST — source code",
  dast: "DAST — live URL",
  sca: "SCA — dependencies",
  secrets: "Secrets — credentials in source",
  combined: "Combined — code + URL",
};

export default function ScanSubmit() {
  const { user } = useAuth();
  const [mode, setMode] = useState<Mode>("upload");
  const [scanType, setScanType] = useState("sast");
  const [file, setFile] = useState<File | null>(null);
  const [url, setUrl] = useState("https://");
  const [scanConfig, setScanConfig] = useState<ScanConfig>({
    profile: "normal",
  });
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [resendBusy, setResendBusy] = useState(false);
  const [resendSent, setResendSent] = useState(false);
  const nav = useNavigate();
  const toast = useToast();

  const { data: trial } = useQuery({
    queryKey: ["trial"],
    queryFn: getTrial,
  });

  // --- Verification gate -----------------------------------------
  if (user && !user.email_verified) {
    return (
      <div className="max-w-xl mx-auto">
        <div className="card text-center py-12">
          <div className="w-14 h-14 rounded-full bg-yellow-500/20 border border-yellow-500/40 flex items-center justify-center mx-auto mb-5">
            <svg
              className="w-7 h-7 text-yellow-400"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <rect x="3" y="11" width="18" height="11" rx="2" />
              <path d="M7 11V7a5 5 0 0 1 10 0v4" />
            </svg>
          </div>
          <h1 className="text-xl font-bold text-white mb-3">
            Verify your email to run scans
          </h1>
          <p className="text-slate-400 mb-2 leading-relaxed">
            We sent a verification link to
          </p>
          <p className="font-mono text-sky-300 text-sm mb-6 break-all">
            {user.email}
          </p>
          <p className="text-sm text-slate-500 mb-6 leading-relaxed max-w-md mx-auto">
            Click the link to activate your account. Once verified,
            you'll be able to submit scans. Check your spam folder if
            you don't see the email within a minute.
          </p>
          <button
            onClick={async () => {
              setResendBusy(true);
              try {
                await resendVerification(user.email);
                setResendSent(true);
                toast.success("Verification email sent.");
              } catch (e) {
                toast.error(extractError(e));
              } finally {
                setResendBusy(false);
              }
            }}
            disabled={resendBusy || resendSent}
            className="btn-secondary"
          >
            {resendSent
              ? "Email sent"
              : resendBusy
              ? "Sending..."
              : "Resend verification email"}
          </button>
        </div>
      </div>
    );
  }

  // --- Normal scan form ------------------------------------------
  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setErr("");
    const maxMb = trial?.limits?.max_source_upload_mb ?? 100;
    if (file && mode !== "url" && file.size > maxMb * 1024 * 1024) {
      const msg =
        `Archive is ${(file.size / 1024 / 1024).toFixed(0)} MB. ` +
        `The limit is ${maxMb} MB — remove build output, ` +
        `node_modules, .git and virtualenvs, then try again.`;
      setErr(msg);
      toast.error(msg);
      return;
    }
    setBusy(true);
    try {
      let scan;
      if (mode === "combined") {
        if (!file) throw new Error("Please choose an archive.");
        if (!url || url === "https://") {
          throw new Error("Please enter a URL.");
        }
        scan = await combinedScan(file, url, scanConfig);
      } else if (mode === "upload") {
        if (!file) throw new Error("Please choose an archive.");
        scan = await uploadScan(file, scanType, scanConfig);
      } else {
        scan = await urlScan(url, scanType, scanConfig);
      }
      toast.success("Scan queued. Redirecting...");
      nav(`/scans/${scan.id}`);
    } catch (e) {
      const msg = extractError(e);
      setErr(msg);
      toast.error(msg);
    } finally {
      setBusy(false);
    }
  }

  const allowed = (trial?.limits.allowed_scan_types || [
    "sast",
    "dast",
    "sca",
    "secrets",
    "combined",
  ]).filter((t: string) =>
    ["sast", "dast", "sca", "secrets", "combined"].includes(t),
  );

  const ModeBtn = ({ m, label }: { m: Mode; label: string }) => (
    <button
      type="button"
      onClick={() => {
        setMode(m);
        if (m === "url") setScanType("dast");
        if (m === "upload") setScanType("sast");
      }}
      className={mode === m ? "btn-primary" : "btn-secondary"}
    >
      {label}
    </button>
  );

  return (
    <div className="max-w-2xl mx-auto space-y-6">
      <h1 className="text-2xl font-bold text-white">New scan</h1>

      <div className="flex flex-wrap gap-2">
        <ModeBtn m="upload" label="Upload archive" />
        <ModeBtn m="url" label="Scan URL" />
        <ModeBtn m="combined" label="Combined (code + URL)" />
      </div>

      {mode === "combined" && (
        <div className="card bg-accent-500/10 border-accent-500/30">
          <p className="text-sm text-slate-200">
            Runs static analysis on the uploaded source and dynamic
            testing against the URL in one pass. Findings that
            describe the same issue are merged into a{" "}
            <span className="font-semibold text-white">
              Confirmed vulnerability
            </span>
            .
          </p>
        </div>
      )}

      <form onSubmit={onSubmit} className="card space-y-5">
        {err && (
          <div className="bg-red-950 border border-red-800 text-red-200 text-sm rounded-md p-3">
            {err}
          </div>
        )}

        {mode !== "combined" && (
          <div>
            <label className="label">Scan type</label>
            <select
              value={scanType}
              onChange={(e) => setScanType(e.target.value)}
              className="input"
            >
              {allowed
                .filter((t: string) =>
                  mode === "url"
                    ? t === "dast"
                    : t !== "dast" && t !== "combined",
                )
                .map((t: string) => (
                  <option key={t} value={t}>
                    {SCAN_TYPE_LABELS[t] || t.toUpperCase()}
                  </option>
                ))}
            </select>
          </div>
        )}

        {mode !== "url" && (
          <div>
            <label className="label">
              Archive (.zip, .tar, .tar.gz, .tgz)
            </label>
            <input
              type="file"
              accept=".zip,.tar,.tar.gz,.tgz,.tar.bz2"
              onChange={(e) =>
                setFile(e.target.files?.[0] || null)
              }
              className="input file:mr-3 file:rounded file:border-0 file:bg-slate-700 file:px-3 file:py-1 file:text-slate-100"
            />
            <p className="text-xs text-slate-500 mt-1">
              Max size: {trial?.limits?.max_source_upload_mb ?? 100} MB.
              Exclude node_modules, .git, venv and build output.
              {file && file.size > (trial?.limits?.max_source_upload_mb ?? 100) * 1024 * 1024 && (
                <span className="block text-red-400 mt-1">
                  This file is too large — it will be rejected before upload.
                </span>
              )}
            </p>
          </div>
        )}

        {mode !== "upload" && (
          <div>
            <label className="label">Target URL</label>
            <input
              type="url"
              required
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              className="input"
              placeholder="https://example.com"
            />
            <p className="text-xs text-slate-500 mt-1">
              Only scan targets you own or have permission to test.
            </p>
          </div>
        )}

        {mode !== "upload" && (
          <div className="border-t border-slate-800 pt-5">
            <h2 className="text-lg font-semibold text-white mb-4">
              Scan options
            </h2>
            <ScanOptions value={scanConfig} onChange={setScanConfig} />
          </div>
        )}

        <button
          type="submit"
          disabled={busy}
          className="btn-primary w-full"
        >
          {busy ? "Submitting..." : "Start scan"}
        </button>
      </form>

      {trial && (
        <div className="card">
          <h3 className="text-sm font-semibold text-white mb-3">
            Quota
          </h3>
          <div className="grid grid-cols-3 gap-4 text-xs">
            <Quota
              label="SAST"
              used={trial.sast_scans_used}
              max={trial.limits.max_sast_scans}
            />
            <Quota
              label="DAST"
              used={trial.dast_scans_used}
              max={trial.limits.max_dast_scans}
            />
            <Quota
              label="SCA"
              used={trial.sca_scans_used}
              max={trial.limits.max_sca_scans}
            />
            <Quota
              label="Secrets"
              used={trial.secrets_scans_used}
              max={trial.limits.max_secrets_scans}
            />
            <Quota
              label="Combined"
              used={trial.combined_scans_used}
              max={trial.limits.max_combined_scans}
            />
          </div>
          <p className="text-xs text-slate-500 mt-3 leading-relaxed">
            SAST and combined scans include dependency and secret checks
            in one pass. SCA and secrets are also available as standalone
            upload scans, each with its own quota.
          </p>
        </div>
      )}
    </div>
  );
}

function Quota({
  label,
  used,
  max,
}: {
  label: string;
  used: number;
  max: number;
}) {
  const pct = max > 0 ? Math.min(100, (used / max) * 100) : 0;
  const full = used >= max;
  return (
    <div>
      <div className="flex justify-between text-slate-400 mb-1">
        <span>{label}</span>
        <span className={full ? "text-red-400 font-semibold" : ""}>
          {used} / {max}
        </span>
      </div>
      <div className="h-1.5 bg-slate-800 rounded overflow-hidden">
        <div
          className={`h-full ${full ? "bg-red-500" : "bg-accent-500"}`}
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
}