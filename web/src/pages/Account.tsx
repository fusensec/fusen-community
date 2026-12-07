import { FormEvent, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "../lib/auth";
import {
  API_BASE,
  disableMFA,
  enableMFA,
  extractError,
  getMFAStatus,
  setupMFA,
  type MFASetup,
  createApiKey,
  listApiKeys,
  revokeApiKey,
  type ApiKeyCreated,
} from "../lib/api";
import { useToast } from "../components/Toast";
import { IconCheck } from "../components/Icons";

export default function Account() {
  const { user, logout } = useAuth();
  const toast = useToast();
  const qc = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [deleteConfirm, setDeleteConfirm] = useState("");

  const { data: mfaStatus, isLoading: mfaLoading } = useQuery({
    queryKey: ["mfa-status"],
    queryFn: getMFAStatus,
    enabled: !!user,
  });

  const { data: mfaRequired } = useQuery({
    queryKey: ["mfa-required"],
    queryFn: async () => {
      const r = await fetch("/api/v1/auth/mfa/required", {
        credentials: "include",
      });
      if (!r.ok) return { required: false };
      return (await r.json()) as { required: boolean };
    },
    enabled: !!user,
  });

  if (!user) return null;
  const currentUser = user;

  async function onExport() {
    try {
      const res = await fetch(`${API_BASE}/user/export`, {
        credentials: "include",
      });
      if (!res.ok) throw new Error(`Export failed (${res.status})`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `fusen-export-${currentUser.id}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast.success("Export downloaded.");
    } catch (e) {
      toast.error(extractError(e));
    }
  }

  async function onDelete() {
    if (deleteConfirm !== currentUser.email) {
      toast.error("Type your email to confirm deletion.");
      return;
    }
    setBusy(true);
    try {
      const res = await fetch(`${API_BASE}/user/me`, {
        method: "DELETE",
        credentials: "include",
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.detail || `Delete failed (${res.status})`);
      }
      toast.success("Account deleted.");
      await logout();
      window.location.href = "/";
    } catch (e) {
      toast.error(extractError(e));
    } finally {
      setBusy(false);
    }
  }

  const needsMFA = mfaRequired?.required && !mfaStatus?.enabled;

  return (
    <div className="max-w-2xl mx-auto space-y-6">
      <h1 className="text-2xl font-bold text-white">Account</h1>

      {needsMFA && (
        <div className="rounded-lg border border-yellow-800 bg-yellow-950/40 p-4">
          <p className="text-sm font-semibold text-yellow-300 mb-1">
            Two-factor authentication is required
          </p>
          <p className="text-xs text-yellow-200 leading-relaxed">
            This deployment requires MFA for all accounts. You must
            enable it before you can access the dashboard or run
            scans.
          </p>
        </div>
      )}

      <div className="card">
        <h2 className="text-lg font-semibold text-white mb-4">
          Profile
        </h2>
        <dl className="space-y-3 text-sm">
          <div className="flex justify-between">
            <dt className="text-slate-500">Email</dt>
            <dd className="text-slate-200">{currentUser.email}</dd>
          </div>
          <div className="flex justify-between">
            <dt className="text-slate-500">Name</dt>
            <dd className="text-slate-200">
              {currentUser.full_name || "—"}
            </dd>
          </div>
          <div className="flex justify-between">
            <dt className="text-slate-500">Company</dt>
            <dd className="text-slate-200">
              {currentUser.company || "—"}
            </dd>
          </div>
          <div className="flex justify-between">
            <dt className="text-slate-500">Email verified</dt>
            <dd className="text-slate-200">
              {currentUser.email_verified ? "Yes" : "No"}
            </dd>
          </div>
        </dl>
      </div>

      <div className="card">
        <div className="flex items-start justify-between mb-4">
          <div>
            <h2 className="text-lg font-semibold text-white">
              Two-factor authentication
            </h2>
            <p className="text-sm text-slate-400 mt-1">
              Adds a second step at sign-in using an authenticator
              app. Strongly recommended for accounts with access to
              source code.
            </p>
          </div>
          {mfaStatus?.enabled && (
            <span className="inline-flex items-center gap-1 text-xs font-semibold uppercase bg-green-900/40 border border-green-800 text-green-300 px-2 py-1 rounded shrink-0">
              <IconCheck className="w-3 h-3" />
              Enabled
            </span>
          )}
        </div>

        {mfaLoading ? (
          <p className="text-sm text-slate-500">Loading...</p>
        ) : mfaStatus?.enabled ? (
          <MFADisabledPanel
            backupCodesRemaining={mfaStatus.backup_codes_remaining}
            onDisabled={() => {
              qc.invalidateQueries({ queryKey: ["mfa-status"] });
              qc.invalidateQueries({ queryKey: ["mfa-required"] });
              toast.success("Two-factor authentication disabled.");
            }}
          />
        ) : (
          <MFAEnabledPanel
            onEnabled={() => {
              qc.invalidateQueries({ queryKey: ["mfa-status"] });
              qc.invalidateQueries({ queryKey: ["mfa-required"] });
              toast.success("Two-factor authentication enabled.");
            }}
          />
        )}
      </div>

      <ApiKeysPanel isAdmin={currentUser.is_admin} />

      <div className="card">
        <h2 className="text-lg font-semibold text-white mb-2">
          Export your data
        </h2>
        <p className="text-sm text-slate-400 mb-4 leading-relaxed">
          Download everything we hold about you as a JSON file.
        </p>
        <button onClick={onExport} className="btn-secondary">
          Download export
        </button>
      </div>

      <div className="card border-red-900/60">
        <h2 className="text-lg font-semibold text-red-400 mb-2">
          Delete account
        </h2>
        <p className="text-sm text-slate-400 mb-4 leading-relaxed">
          Permanently delete your account and every scan, finding,
          and report associated with it. This action cannot be
          undone.
        </p>
        <div className="space-y-3">
          <label className="label">
            Type your email ({currentUser.email}) to confirm
          </label>
          <input
            type="text"
            value={deleteConfirm}
            onChange={(e) => setDeleteConfirm(e.target.value)}
            placeholder={currentUser.email}
            className="input"
          />
          <button
            onClick={onDelete}
            disabled={busy || deleteConfirm !== currentUser.email}
            className="btn-danger disabled:opacity-40"
          >
            {busy ? "Deleting..." : "Delete my account"}
          </button>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------
// MFA — not enabled: show "Enable" flow
// ---------------------------------------------------------------------
function MFAEnabledPanel({ onEnabled }: { onEnabled: () => void }) {
  const [setup, setSetup] = useState<MFASetup | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  async function startSetup() {
    setBusy(true);
    setErr("");
    try {
      const s = await setupMFA();
      setSetup(s);
    } catch (e) {
      setErr(extractError(e));
    } finally {
      setBusy(false);
    }
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr("");
    try {
      await enableMFA(code);
      setSetup(null);
      setCode("");
      onEnabled();
    } catch (e) {
      setErr(extractError(e));
    } finally {
      setBusy(false);
    }
  }

  if (!setup) {
    return (
      <div>
        {err && (
          <div className="rounded-md border border-red-800 bg-red-950 p-3 text-sm text-red-200 mb-3">
            {err}
          </div>
        )}
        <button
          onClick={startSetup}
          disabled={busy}
          className="btn-primary"
        >
          {busy
            ? "Starting..."
            : "Enable two-factor authentication"}
        </button>
      </div>
    );
  }

  return (
    <form onSubmit={onSubmit} className="space-y-4">
      {err && (
        <div className="rounded-md border border-red-800 bg-red-950 p-3 text-sm text-red-200">
          {err}
        </div>
      )}

      <div className="grid md:grid-cols-[auto_1fr] gap-6 items-start">
        <div className="bg-white rounded-lg p-3 shrink-0">
          <img
            src={setup.qr_data_url}
            alt="MFA QR code"
            className="w-40 h-40 block"
          />
        </div>

        <div className="space-y-3">
          <p className="text-sm text-slate-300 leading-relaxed">
            1. Scan the QR code with your authenticator app
            (Google Authenticator, Authy, 1Password).
          </p>
          <p className="text-sm text-slate-300 leading-relaxed">
            2. Or enter this code manually:
          </p>
          <div className="rounded-md border border-slate-800 bg-slate-950 p-3">
            <code className="text-xs font-mono text-sky-300 break-all">
              {setup.secret}
            </code>
          </div>
          <p className="text-sm text-slate-300 leading-relaxed">
            3. Enter the 6-digit code your app shows to confirm.
          </p>
        </div>
      </div>

      <div className="rounded-lg border border-yellow-800 bg-yellow-950/40 p-4">
        <p className="text-xs font-semibold text-yellow-400 mb-2">
          Save your backup codes
        </p>
        <p className="text-xs text-yellow-200 mb-3">
          These are shown only once. If you lose your phone they are
          the only way to sign in.
        </p>
        <div className="grid grid-cols-2 gap-1 mb-3">
          {setup.backup_codes.map((c) => (
            <code
              key={c}
              className="text-xs font-mono text-yellow-100 bg-yellow-950/60 px-2 py-1 rounded"
            >
              {c}
            </code>
          ))}
        </div>
        <button
          type="button"
          onClick={() => {
            const text = setup.backup_codes.join("\n");
            navigator.clipboard.writeText(text);
          }}
          className="text-xs text-yellow-300 hover:text-yellow-100 underline"
        >
          Copy all codes
        </button>
      </div>

      <div>
        <label className="label">Confirmation code</label>
        <input
          type="text"
          required
          inputMode="numeric"
          autoComplete="one-time-code"
          value={code}
          onChange={(e) => setCode(e.target.value)}
          className="input font-mono tracking-widest text-center"
          placeholder="000000"
        />
      </div>

      <div className="flex gap-2">
        <button
          type="submit"
          disabled={busy || code.length < 6}
          className="btn-primary"
        >
          {busy ? "Enabling..." : "Enable MFA"}
        </button>
        <button
          type="button"
          onClick={() => {
            setSetup(null);
            setCode("");
            setErr("");
          }}
          className="btn-secondary"
        >
          Cancel
        </button>
      </div>
    </form>
  );
}

// ---------------------------------------------------------------------
// MFA — enabled: show "Disable" flow
// ---------------------------------------------------------------------
function MFADisabledPanel({
  backupCodesRemaining,
  onDisabled,
}: {
  backupCodesRemaining: number;
  onDisabled: () => void;
}) {
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [confirming, setConfirming] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr("");
    try {
      await disableMFA(password);
      setPassword("");
      setConfirming(false);
      onDisabled();
    } catch (e) {
      setErr(extractError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-3">
      <p className="text-sm text-slate-400">
        Backup codes remaining:{" "}
        <span className="text-slate-200 font-medium">
          {backupCodesRemaining}
        </span>
      </p>

      {!confirming ? (
        <button
          onClick={() => setConfirming(true)}
          className="btn-secondary"
        >
          Disable two-factor authentication
        </button>
      ) : (
        <form onSubmit={onSubmit} className="space-y-3">
          {err && (
            <div className="rounded-md border border-red-800 bg-red-950 p-3 text-sm text-red-200">
              {err}
            </div>
          )}
          <p className="text-sm text-slate-400">
            Enter your password to disable MFA.
          </p>
          <input
            type="password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="input"
            autoComplete="current-password"
          />
          <div className="flex gap-2">
            <button
              type="submit"
              disabled={busy}
              className="btn-danger"
            >
              {busy ? "Disabling..." : "Confirm"}
            </button>
            <button
              type="button"
              onClick={() => {
                setConfirming(false);
                setPassword("");
                setErr("");
              }}
              className="btn-secondary"
            >
              Cancel
            </button>
          </div>
        </form>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------
// API keys panel
//
// Lists the caller's keys, allows creating new ones, and allows
// revoking existing ones. The plaintext is shown exactly once, in
// CreatedKeyModal. If the user loses it, they must create a new
// key. There is no recovery path — that is the security model.
//
// ``isAdmin`` controls whether the "admin" scope option is
// rendered in the CreateKeyModal dropdown. The backend rejects
// admin-scope keys from non-admin accounts regardless; hiding
// the option avoids a guaranteed-to-fail UX.
// ---------------------------------------------------------------------
function ApiKeysPanel({ isAdmin }: { isAdmin: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [creating, setCreating] = useState(false);
  const [newKey, setNewKey] = useState<ApiKeyCreated | null>(null);

  const { data: keys, isLoading } = useQuery({
    queryKey: ["api-keys"],
    queryFn: listApiKeys,
  });

  async function onRevoke(id: string, name: string) {
    if (
      !confirm(
        `Revoke API key "${name}"? Any application using it will ` +
          `stop working immediately.`,
      )
    ) {
      return;
    }
    try {
      await revokeApiKey(id);
      qc.invalidateQueries({ queryKey: ["api-keys"] });
      toast.success("API key revoked.");
    } catch (e) {
      toast.error(extractError(e));
    }
  }

  return (
    <div className="card">
      <div className="flex items-start justify-between mb-4 gap-4">
        <div>
          <h2 className="text-lg font-semibold text-white">
            API keys
          </h2>
          <p className="text-sm text-slate-400 mt-1 leading-relaxed">
            Long-lived tokens for CI/CD and IDE integrations. Each
            key is scoped and can be revoked at any time.
          </p>
        </div>
        <button
          onClick={() => setCreating(true)}
          className="btn-primary text-xs shrink-0"
        >
          Create API key
        </button>
      </div>

      {isLoading ? (
        <p className="text-sm text-slate-500">Loading...</p>
      ) : !keys || keys.length === 0 ? (
        <p className="text-sm text-slate-500 py-3 leading-relaxed">
          No API keys yet. Create one to use Fusen from CI or
          your editor.
        </p>
      ) : (
        <div className="space-y-2">
          {keys.map((k) => (
            <div
              key={k.id}
              className={`rounded-md border border-slate-800 bg-slate-950/40 p-3 ${
                k.revoked_at ? "opacity-60" : ""
              }`}
            >
              <div className="flex items-center gap-3">
                <div className="flex-1 min-w-0">
                  <p className="text-sm text-white font-medium truncate">
                    {k.name}
                  </p>
                  <p className="text-xs text-slate-500 font-mono truncate">
                    fusen_…{k.last_four} · {k.scope}
                    {k.revoked_at && " · revoked"}
                    {k.expires_at &&
                      ` · expires ${new Date(
                        k.expires_at,
                      ).toLocaleDateString()}`}
                  </p>
                </div>
                <span className="text-xs text-slate-500 hidden md:inline whitespace-nowrap">
                  {k.last_used_at
                    ? `used ${new Date(
                        k.last_used_at,
                      ).toLocaleDateString()}`
                    : "never used"}
                </span>
                {!k.revoked_at && (
                  <button
                    onClick={() => onRevoke(k.id, k.name)}
                    className="text-xs text-red-400 hover:text-red-300 px-2 shrink-0"
                  >
                    Revoke
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {creating && (
        <CreateKeyModal
          isAdmin={isAdmin}
          onClose={() => setCreating(false)}
          onCreated={(created) => {
            setCreating(false);
            setNewKey(created);
            qc.invalidateQueries({ queryKey: ["api-keys"] });
          }}
        />
      )}

      {newKey && (
        <CreatedKeyModal
          created={newKey}
          onClose={() => setNewKey(null)}
        />
      )}
    </div>
  );
}

function CreateKeyModal({
  isAdmin,
  onClose,
  onCreated,
}: {
  isAdmin: boolean;
  onClose: () => void;
  onCreated: (created: ApiKeyCreated) => void;
}) {
  const [name, setName] = useState("");
  const [scope, setScope] = useState<"read" | "scan" | "admin">(
    "scan",
  );
  const [expiresAt, setExpiresAt] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr("");
    try {
      const created = await createApiKey({
        name: name.trim(),
        scope,
        expires_at: expiresAt ? `${expiresAt}T23:59:59Z` : null,
      });
      onCreated(created);
    } catch (e) {
      setErr(extractError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4"
      onClick={onClose}
    >
      <form
        onClick={(e) => e.stopPropagation()}
        onSubmit={onSubmit}
        className="w-full max-w-md rounded-xl border border-slate-800 bg-slate-900 shadow-2xl p-6 space-y-4"
      >
        <div className="flex items-center justify-between">
          <h3 className="text-lg font-semibold text-white">
            Create API key
          </h3>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-white text-lg leading-none"
            aria-label="Close"
          >
            ✕
          </button>
        </div>

        {err && (
          <div className="rounded-md border border-red-800 bg-red-950 p-2 text-xs text-red-200">
            {err}
          </div>
        )}

        <div>
          <label className="label">Name *</label>
          <input
            required
            maxLength={200}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. GitHub Actions, VS Code laptop"
            className="input"
          />
          <p className="text-xs text-slate-500 mt-1">
            A label so you can tell keys apart later.
          </p>
        </div>

        <div>
          <label className="label">Scope</label>
          <select
            value={scope}
            onChange={(e) =>
              setScope(
                e.target.value as "read" | "scan" | "admin",
              )
            }
            className="input"
          >
            <option value="read">
              read — view scans and reports only
            </option>
            <option value="scan">
              scan — read + create scans
            </option>
            {isAdmin && (
              <option value="admin">
                admin — full access (admin accounts only)
              </option>
            )}
          </select>
        </div>

        <div>
          <label className="label">Expires (optional)</label>
          <input
            type="date"
            value={expiresAt}
            onChange={(e) => setExpiresAt(e.target.value)}
            className="input"
          />
          <p className="text-xs text-slate-500 mt-1">
            Leave blank for a key that does not expire. Best
            practice for CI: rotate every 90 days.
          </p>
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="btn-secondary"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={busy || !name.trim()}
            className="btn-primary disabled:opacity-50"
          >
            {busy ? "Creating..." : "Create key"}
          </button>
        </div>
      </form>
    </div>
  );
}

function CreatedKeyModal({
  created,
  onClose,
}: {
  created: ApiKeyCreated;
  onClose: () => void;
}) {
  const toast = useToast();
  const [copied, setCopied] = useState(false);
  const [acknowledged, setAcknowledged] = useState(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(created.key);
      setCopied(true);
      toast.success("Copied to clipboard.");
    } catch {
      toast.error("Could not copy. Select the text manually.");
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="w-full max-w-lg rounded-xl border border-yellow-800 bg-slate-900 shadow-2xl p-6 space-y-4">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-full bg-yellow-500/20 border border-yellow-500/40 flex items-center justify-center flex-shrink-0">
            <span className="text-yellow-400 font-bold">!</span>
          </div>
          <div>
            <h3 className="text-lg font-semibold text-white">
              Your API key has been created
            </h3>
            <p className="text-sm text-yellow-200 mt-1 leading-relaxed">
              Copy this key now. It will <b>not</b> be shown again.
              If you lose it, you must create a new one.
            </p>
          </div>
        </div>

        <div className="rounded-md border border-slate-800 bg-slate-950 p-3">
          <code className="text-xs font-mono text-sky-300 break-all select-all">
            {created.key}
          </code>
        </div>

        <p className="text-xs text-slate-500">
          Name: {created.name} · Scope: {created.scope} · Ending{" "}
          {created.last_four}
        </p>

        <label className="flex items-start gap-3 cursor-pointer text-sm text-slate-300">
          <input
            type="checkbox"
            checked={acknowledged}
            onChange={(e) => setAcknowledged(e.target.checked)}
            className="w-4 h-4 accent-sky-500 mt-0.5"
          />
          <span>
            I have saved this key somewhere safe. I understand it
            cannot be recovered.
          </span>
        </label>

        <div className="flex justify-end gap-2 pt-2">
          <button onClick={copy} className="btn-secondary">
            {copied ? "Copied ✓" : "Copy key"}
          </button>
          <button
            onClick={onClose}
            disabled={!acknowledged}
            className="btn-primary disabled:opacity-50"
            title={
              acknowledged
                ? undefined
                : "Confirm you have saved the key before continuing"
            }
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}