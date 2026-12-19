import { FormEvent, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  combinedScan, extractError, imageScan, resendVerification,
  uploadScan, urlScan,
} from "../lib/api";
import { useAuth } from "../lib/auth";
import { useToast } from "../components/Toast";
import ScanOptions, { ScanConfig } from "../components/ScanOptions";

type Mode = "upload" | "url" | "combined" | "image";

// SCA and secrets scans are standalone upload-based scan types.
const SCAN_TYPE_LABELS: Record<string, string> = {
  sast: "SAST — source code",
  dast: "DAST — live URL",
  sca: "SCA — dependencies",
  secrets: "Secrets — credentials in source",
  combined: "Combined — code + URL",
  iac: "IaC — Terraform / Kubernetes / CloudFormation",
};

export default function ScanSubmit() {
  const { user } = useAuth();
  const [mode, setMode] = useState<Mode>("upload");
  const [scanType, setScanType] = useState("sast");
  const [repoName, setRepoName] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [url, setUrl] = useState("");
  const [scanConfig, setScanConfig] = useState<ScanConfig>({
    profile: "normal",
  });
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [resendBusy, setResendBusy] = useState(false);
  const [resendSent, setResendSent] = useState(false);
  const nav = useNavigate();
  const toast = useToast();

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

  function deriveRepoName(): string {
    if (mode === "url" || mode === "combined") {
      try { return new URL(url).host || "dast-target"; }
      catch { return url || "dast-target"; }
    }
    if (mode === "image") {
      return (url.split("/").pop() || "image-target").split(":")[0];
    }
    if (file) return file.name.replace(/\.[^.]+$/, "") || mode;
    return mode;
  }

  // --- Normal scan form ------------------------------------------
  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setErr("");
    if (scanConfig.auth_error) {
      setErr(scanConfig.auth_error);
      toast.error(scanConfig.auth_error);
      return;
    }
    const isSastUpload = mode === "upload" && scanType === "sast";
    if (isSastUpload && !repoName.trim()) {
      const msg = "Repository name is required for SAST scans.";
      setErr(msg);
      toast.error(msg);
      return;
    }
    const finalName = repoName.trim() || deriveRepoName();
    setBusy(true);
    try {
      let scan;
      if (mode === "combined") {
        if (!file) throw new Error("Please choose an archive.");
        if (!url || url === "https://") {
          throw new Error("Please enter a URL.");
        }
        scan = await combinedScan(file, url, scanConfig, finalName);
      } else if (mode === "upload") {
        if (!file) throw new Error("Please choose an archive.");
        scan = await uploadScan(file, scanType, scanConfig, finalName);
      } else if (mode === "image") {
        if (!url || url === "https://") {
          throw new Error("Please enter an image reference.");
        }
        scan = await imageScan(url, scanConfig, finalName);
      } else {
        scan = await urlScan(url, scanType, scanConfig, finalName);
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

  const allowed = ["sast", "dast", "sca", "secrets", "combined", "iac"];

  const ModeBtn = ({ m, label }: { m: Mode; label: string }) => (
    <button
      type="button"
      onClick={() => {
        setMode(m);
        if (m === "url" || m === "combined") {
          setScanType("dast");
          setUrl((v) => v || "https://");
        }
        if (m === "upload") setScanType("sast");
        if (m === "image") {
          setScanType("image");
          setUrl("");
        }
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
        <ModeBtn m="image" label="Container image" />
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
        <div>
          <label className="label">Repository / target name (required for SAST)</label>
          <input
            className="input"
            required={mode === "upload" && scanType === "sast"}
            value={repoName}
            onChange={(e) => setRepoName(e.target.value)}
            placeholder="e.g. my-api-repo, acme-web, or mail.example.com"
          />
          <p className="text-xs text-slate-500 mt-1">
            Required for SAST. Other scan types derive it from the target
            if left empty.
          </p>
        </div>

        {err && (
          <div className="bg-red-950 border border-red-800 text-red-200 text-sm rounded-md p-3">
            {err}
          </div>
        )}

        {mode === "upload" && (
          <div>
            <label className="label">Scan type</label>
            <select
              value={scanType}
              onChange={(e) => setScanType(e.target.value)}
              className="input"
            >
              {allowed
                .filter((t: string) => t !== "dast" && t !== "combined")
                .map((t: string) => (
                  <option key={t} value={t}>
                    {SCAN_TYPE_LABELS[t] || t.toUpperCase()}
                  </option>
                ))}
            </select>
          </div>
        )}

        {(mode === "upload" || mode === "combined") && (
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
              No size limit. Exclude node_modules, .git, venv and build
              output for faster scans.
            </p>
          </div>
        )}

        {mode !== "upload" && (
          <div>
            <label className="label">
              {mode === "image" ? "Image source (reference, URL or tar path)" : "Target URL"}
            </label>
            <input
              type={mode === "image" ? "text" : "url"}
              required
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              className="input"
              placeholder={mode === "image" ? "redis:7-alpine or ghcr.io/org/image:tag" : "https://example.com"}
            />
            <p className="text-xs text-slate-500 mt-1">
              {mode === "image"
              ? "Registry URLs are accepted, e.g. https://ghcr.io/org/image:tag or a Docker Hub repository link. Plain references and mounted .tar paths work too."
              : "Only scan targets you own or have permission to test."}
            </p>
          </div>
        )}

        {(mode === "url" || mode === "combined") && (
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

    </div>
  );
}
