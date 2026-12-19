import { useState } from "react";

export type ScanConfig = {
  profile?: string;
  enabled_checks?: string[];
  disabled_checks?: string[];
  auth?: Record<string, unknown>;
  auth_error?: string;
};

export const PROFILES = [
  {
    id: "quick",
    name: "Quick",
    tagline: "A fast first look",
    detail: "15 pages, depth 5, 8 requests/s. Non-destructive checks only; no client-side library scan. Finishes in minutes.",
  },
  {
    id: "normal",
    name: "Normal",
    tagline: "Balanced everyday scan",
    detail: "100 pages, depth 10, 5 requests/s. In-band checks: XSS, SQLi, CSRF, DOM XSS, headers, cookies, TLS, dangerous methods. In-band checks only.",
  },
];

type Check = { name: string; label: string; note?: string };
type Group = { label: string; description?: string; checks: Check[] };

// Every registered check from dast/attack_taxonomy.py, grouped so a user
// can tick a whole category or pick individual sub-checks. `note` marks
// checks that are slow or state-changing.
export const CHECK_GROUPS: Group[] = [
  {
    label: "API & network",
    description: "API schemas, captured traffic, routes and network-level flaws.",
    checks: [
      { name: "api-scan", label: "OpenAPI / GraphQL schema walkers" },
      { name: "xhr-scan", label: "Captured request replay", note: "Replays XHR/fetch calls the browser made while crawling — not an XSS check." },
      { name: "api-version-downgrade", label: "API version downgrade" },
      { name: "http-methods", label: "Dangerous HTTP methods" },
      { name: "idor", label: "IDOR / object-level access candidates" },
      { name: "graphql", label: "GraphQL introspection / queries" },
      { name: "websocket-cswsh", label: "WebSocket cross-site hijacking" },
      { name: "host-header", label: "Host header injection" },
      { name: "cache-poisoning", label: "Cache poisoning" },
    ],
  },
  {
    label: "Injection & XSS",
    description: "Per-field payloads and browser-level script execution.",
    checks: [
      { name: "injector-stage", label: "Per-field payload injection (SQLi, XSS, SSRF, …)", note: "The main injection engine" },
      { name: "login-sqli", label: "Login SQLi / auth bypass" },
      { name: "blind-sqli-inband", label: "Blind SQLi via timing (in-band)" },
      { name: "dom-xss", label: "DOM XSS" },
      { name: "stored-xss", label: "Stored XSS" },
      { name: "csv-injection", label: "CSV / formula injection" },
      { name: "deserialization", label: "Insecure deserialization" },
      { name: "mass-assignment", label: "Mass assignment" },
      { name: "prototype-pollution", label: "Prototype pollution" },
      { name: "jwt", label: "JWT weaknesses" },
      { name: "jwt-alg-confusion", label: "JWT algorithm confusion" },
      { name: "open-redirect", label: "Open redirect" },
    ],
  },
  {
    label: "Heavy checks",
    description: "Slow or state-changing checks.",
    checks: [
      { name: "file-upload", label: "Unrestricted file upload", note: "state-changing" },
      { name: "request-smuggling", label: "CL/TE request smuggling" },
      { name: "race-condition", label: "Race condition", note: "state-changing" },
    ],
  },
  {
    label: "Authentication & session",
    description: "Login, session and access-control weaknesses.",
    checks: [
      { name: "session-fixation", label: "Session fixation" },
      { name: "weak-session", label: "Weak session cookies" },
      { name: "captcha-bypass", label: "CAPTCHA bypass" },
      { name: "rate-limit", label: "Missing rate limiting" },
      { name: "password-reset-poisoning", label: "Password reset poisoning" },
      { name: "bruteforce-params", label: "Parameter brute force", note: "very noisy" },
      { name: "client-validation", label: "Client-side-only validation" },
      { name: "csrf", label: "Missing CSRF tokens" },
      { name: "default-credentials", label: "Default / weak credentials", note: "max 2 tries per username; stops on lockout" },
      { name: "oauth-misconfig", label: "OAuth misconfiguration" },
    ],
  },
  {
    label: "Exposure & client-side",
    description: "Information leaks, headers, cookies and browser-facing issues.",
    checks: [
      { name: "header", label: "Missing security headers" },
      { name: "cookie", label: "Cookie flags" },
      { name: "cleartext", label: "Cleartext credentials" },
      { name: "dir-listing", label: "Directory listing" },
      { name: "info-disclosure", label: "Information disclosure" },
      { name: "backup-files", label: "Exposed backup files" },
      { name: "default-pages", label: "Default / admin pages" },
      { name: "clickjacking", label: "Confirmed frameability" },
      { name: "response-data", label: "Secrets in response bodies" },
      { name: "cors", label: "CORS misconfiguration" },
      { name: "path-bypass", label: "Path normalization bypass" },
      { name: "client-library-check", label: "Outdated client-side libraries" },
      { name: "csp-bypass", label: "CSP weaknesses" },
    ],
  },
  {
    label: "Crypto",
    description: "Transport security (TLS version / cipher / certificate).",
    checks: [
      { name: "tls-config", label: "Weak TLS version / cipher / certificate" },
    ],
  },
];

const AUTH_TYPES = ["form", "recorded", "cookie", "bearer", "basic", "header"];

function parseRecordedSteps(raw: string | undefined): Record<string, unknown>[] | undefined {
  if (!raw || !raw.trim()) return undefined;
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

function expectUrlFromSteps(raw: string | undefined): string {
  const steps = parseRecordedSteps(raw);
  if (!steps) return "";
  for (let i = steps.length - 1; i >= 0; i--) {
    if (steps[i].type === "expect_url" && typeof steps[i].url === "string") {
      return steps[i].url as string;
    }
  }
  return "";
}

function authValidationError(
  a: Record<string, string>, enabled: boolean,
): string {
  if (!enabled) return "";
  if (a.type === "form" && !a.success_url?.trim()) {
    return "Success URL contains is required for form auth — a failed login must never look authenticated.";
  }
  if (a.type === "recorded") {
    const steps = parseRecordedSteps(a.recorded_steps);
    if (!steps || steps.length === 0) {
      return "Recorded steps are required for recorded auth.";
    }
    if (!a.password) {
      return "Password is required for recorded auth.";
    }
    if (!a.success_url?.trim() && !expectUrlFromSteps(a.recorded_steps)) {
      return "Success URL contains is required for recorded auth.";
    }
  }
  return "";
}

export default function ScanOptions({ value, onChange }: {
  value: ScanConfig;
  onChange: (next: ScanConfig) => void;
}) {
  const [rawChecks, setRawChecks] = useState("");
  const [authEnabled, setAuthEnabled] = useState(false);
  const [showRecorder, setShowRecorder] = useState(false);
  const [recorderError, setRecorderError] = useState("");
  const [auth, setAuth] = useState<Record<string, string>>({
    type: "form",
    url: "",
    username_field: "username",
    password_field: "password",
    username: "",
    password: "",
    success_url: "",
    cookie_name: "",
    cookie_value: "",
    cookie_domain: "",
    token: "",
    header_name: "Authorization",
    header_value: "",
    recorded_steps: "",
  });

  const buildAuth = (
    a: Record<string, string> = auth,
    enabled: boolean = authEnabled,
  ): Record<string, unknown> | undefined => {
    if (!enabled) return undefined;
    const type = a.type;
    if (type === "form") {
      return {
        type: "form",
        login: {
          url: a.url,
          fields: {
            username: a.username,
            password: a.password,
          },
          success: { url_contains: a.success_url || "" },
          steps: parseRecordedSteps(a.recorded_steps) || [],
        },
      };
    }
    if (type === "recorded") {
      return {
        type: "recorded",
        login: {
          steps: parseRecordedSteps(a.recorded_steps) || [],
          success: {
            url_contains: a.success_url?.trim() ||
              expectUrlFromSteps(a.recorded_steps),
          },
          password: a.password,
        },
      };
    }
    if (type === "cookie") {
      return {
        type: "cookie",
        cookies: [{
          name: a.cookie_name,
          value: a.cookie_value,
          domain: a.cookie_domain,
        }],
      };
    }
    if (type === "bearer") {
      return { type: "bearer", bearer_token: a.token };
    }
    if (type === "basic") {
      return {
        type: "basic",
        basic_auth: { username: a.username, password: a.password },
      };
    }
    return {
      type: "header",
      headers: { [a.header_name || "Authorization"]: a.header_value },
    };
  };

  const update = (
    patch: Partial<ScanConfig>,
    a: Record<string, string> = auth,
    enabled: boolean = authEnabled,
  ) => onChange({ ...value, ...patch, auth: buildAuth(a, enabled), auth_error: authValidationError(a, enabled) || undefined });

  const setAuthField = (key: string, v: string) => {
    const next = { ...auth, [key]: v };
    if (key === "recorded_steps" && !next.success_url?.trim()) {
      const expected = expectUrlFromSteps(v);
      if (expected) next.success_url = expected;
    }
    setAuth(next);
    update({}, next);
  };

  const setChecks = (names: string[]) =>
    update({ enabled_checks: names });

  const toggleCheck = (name: string) => {
    const current = value.enabled_checks || [];
    setChecks(current.includes(name)
      ? current.filter((c) => c !== name)
      : [...current, name]);
  };

  const toggleGroup = (group: Group) => {
    const names = group.checks.map((c) => c.name);
    const current = value.enabled_checks || [];
    const all = names.every((n) => current.includes(n));
    setChecks(all
      ? current.filter((c) => !names.includes(c))
      : Array.from(new Set([...current, ...names])));
  };

  const addRaw = () => {
    const names = rawChecks.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
    if (!names.length) return;
    setChecks(Array.from(new Set([...(value.enabled_checks || []), ...names])));
    setRawChecks("");
  };

  const selectedProfile = PROFILES.find((p) => p.id === value.profile);

  return (
    <div className="space-y-5">
      {/* --- Profile --- */}
      <div>
        <label className="label">Scan profile</label>
        <select
          className="input"
          value={value.profile || "normal"}
          onChange={(e) => {
            const profile = e.target.value;
            update({ profile, enabled_checks: [] });
          }}
        >
          {PROFILES.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name} — {p.tagline}
            </option>
          ))}
        </select>
        {selectedProfile && (
          <p className="mt-2 text-sm text-slate-400 leading-relaxed">
            {selectedProfile.detail}
          </p>
        )}
      </div>

      {/* --- Auth --- */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-5 space-y-4">
        <label className="flex items-center gap-3 cursor-pointer">
          <input
            type="checkbox"
            className="accent-sky-500"
            checked={authEnabled}
            onChange={(e) => {
              setAuthEnabled(e.target.checked);
              update({}, auth, e.target.checked);
            }}
          />
          <span>
            <span className="block text-base font-semibold text-white">
              Authenticated scan
            </span>
            <span className="block text-sm text-slate-400">
              Log in before crawling. Credentials are encrypted and never
              written to reports or logs.
            </span>
          </span>
        </label>
        {authEnabled && (
          <div className="space-y-3 pt-2">
            <div>
              <label className="label">Auth type</label>
              <select
                className="input"
                value={auth.type}
                onChange={(e) => setAuthField("type", e.target.value)}
              >
                {AUTH_TYPES.map((t) => (
                  <option key={t} value={t}>{t}</option>
                ))}
              </select>
            </div>
            {auth.type === "form" && (
              <>
                <input className="input" placeholder="Login URL"
                  value={auth.url}
                  onChange={(e) => setAuthField("url", e.target.value)} />
                <div className="grid gap-3 sm:grid-cols-2">
                  <input className="input" placeholder="Username (value)"
                    value={auth.username}
                    onChange={(e) => setAuthField("username", e.target.value)} />
                  <input className="input" type="password" placeholder="Password (value)"
                    value={auth.password}
                    onChange={(e) => setAuthField("password", e.target.value)} />
                </div>
                <p className="text-[11px] text-slate-500">
                  Fusen detects the real HTML id/name for username and password
                  automatically (txtUser, pass, email, etc.). Only the values
                  are entered here.
                </p>
                <label className="label mt-2">Success URL contains *</label>
                <input className="input" required placeholder="Success URL contains (required, e.g. /dashboard)"
                  value={auth.success_url}
                  onChange={(e) => setAuthField("success_url", e.target.value)} />
                <div className="mt-2 flex flex-wrap gap-2">
                  <button
                    type="button"
                    className="btn-ghost text-xs"
                    onClick={() => setShowRecorder((v) => !v)}
                  >
                    Record with browser
                  </button>
                  <button
                    type="button"
                    className="btn-ghost text-xs"
                    onClick={async () => {
                      try {
                        const text = await navigator.clipboard.readText();
                        if (text) setAuthField("recorded_steps", text);
                      } catch {
                        setRecorderError("Clipboard read failed — paste manually.");
                      }
                    }}
                  >
                    Paste from clipboard
                  </button>
                </div>
                {showRecorder && (
                  <div className="mt-2 rounded border border-sky-900/60 bg-sky-950/30 p-3 text-[11px] leading-relaxed text-slate-300">
                    <b>Automatic recording:</b> install the Fusen Login Recorder
                    browser extension from <code>extensions/chrome-login-recorder/</code>
                    (Developer mode → Load unpacked). Start recording, log in,
                    stop, then click <b>Copy steps JSON</b> and paste here.
                    Passwords are never recorded.
                  </div>
                )}
                {recorderError && (
                  <p className="mt-1 text-[11px] text-red-400">{recorderError}</p>
                )}
                <label className="label mt-2">Recorded steps (JSON, optional)</label>
                <textarea
                  className="input min-h-[110px] font-mono text-xs"
                  placeholder='[{"type":"wait_for","selector":"input[name=otp]"},{"type":"fill","selector":"input[name=otp]","value":"123456"}]'
                  value={auth.recorded_steps || ""}
                  onChange={(e) => setAuthField("recorded_steps", e.target.value)}
                />
                <p className="mt-1 text-[11px] text-slate-500">
                  Replayed after login. Types: fill, click, select, check, press,
                  navigate, wait, wait_for, expect_url. Env vars such as
                  {'${SCANNER_TEST_OTP}'} are expanded by the backend.
                </p>
                {!!auth.recorded_steps?.trim() && !parseRecordedSteps(auth.recorded_steps) && (
                  <p className="mt-1 text-[11px] text-red-400">
                    Invalid JSON — steps will be ignored.
                  </p>
                )}

              </>
            )}

            {auth.type === "recorded" && (
              <>
                <p className="text-[11px] text-slate-500">
                  Recorded steps are the login itself (navigate, fill,
                  click). No login URL or username needed — the steps
                  carry them. Passwords are never recorded; fill the
                  password below and Fusen substitutes it for the
                  {'${env:FUSEN_PASS}'} placeholder.
                </p>
                <div className="mt-2 flex flex-wrap gap-2">
                  <button type="button" className="btn-ghost text-xs"
                    onClick={() => setShowRecorder((v) => !v)}>
                    Record with browser
                  </button>
                  <button type="button" className="btn-ghost text-xs"
                    onClick={async () => {
                      try {
                        const text = await navigator.clipboard.readText();
                        if (text) setAuthField("recorded_steps", text);
                      } catch {
                        setRecorderError("Clipboard read failed — paste manually.");
                      }
                    }}>
                    Paste from clipboard
                  </button>
                </div>
                {showRecorder && (
                  <div className="mt-2 rounded border border-sky-900/60 bg-sky-950/30 p-3 text-[11px] leading-relaxed text-slate-300">
                    Install the Fusen Login Recorder extension, start
                    recording on the login page, log in, stop, then
                    <b> Copy steps JSON</b> and paste here. The start URL
                    and success URL are recorded automatically.
                  </div>
                )}
                {recorderError && (
                  <p className="mt-1 text-[11px] text-red-400">{recorderError}</p>
                )}
                <label className="label mt-2">Recorded steps (JSON) *</label>
                <textarea
                  className="input min-h-[110px] font-mono text-xs"
                  placeholder='[{"type":"navigate","url":"https://app.example.com/login"},...]'
                  value={auth.recorded_steps || ""}
                  onChange={(e) => setAuthField("recorded_steps", e.target.value)}
                />
                {!!auth.recorded_steps?.trim() && !parseRecordedSteps(auth.recorded_steps) && (
                  <p className="mt-1 text-[11px] text-red-400">Invalid JSON steps.</p>
                )}
                <label className="label mt-2">Password *</label>
                <input className="input" type="password" required
                  placeholder="Password (required — substituted into recorded steps)"
                  value={auth.password}
                  onChange={(e) => setAuthField("password", e.target.value)} />
                <label className="label mt-2">Success URL contains *</label>
                <input className="input" required
                  placeholder="Success URL contains (required, e.g. /dashboard)"
                  value={auth.success_url}
                  onChange={(e) => setAuthField("success_url", e.target.value)} />
                <p className="text-[11px] text-slate-500">
                  Auto-filled from the recording's expect_url step when
                  pasted. Mandatory: a failed login must never look
                  authenticated.
                </p>
              </>
            )}
            {auth.type === "cookie" && (
              <div className="grid gap-3 sm:grid-cols-3">
                <input className="input" placeholder="Cookie name"
                  value={auth.cookie_name}
                  onChange={(e) => setAuthField("cookie_name", e.target.value)} />
                <input className="input" type="password" placeholder="Cookie value"
                  value={auth.cookie_value}
                  onChange={(e) => setAuthField("cookie_value", e.target.value)} />
                <input className="input" placeholder="Domain"
                  value={auth.cookie_domain}
                  onChange={(e) => setAuthField("cookie_domain", e.target.value)} />
              </div>
            )}
            {(auth.type === "bearer" || auth.type === "basic") && (
              <input className="input" type="password"
                placeholder={auth.type === "bearer" ? "Bearer token" : "Password"}
                value={auth.type === "bearer" ? auth.token : auth.password}
                onChange={(e) => setAuthField(
                  auth.type === "bearer" ? "token" : "password",
                  e.target.value,
                )} />
            )}
            {auth.type === "basic" && (
              <input className="input" placeholder="Username"
                value={auth.username}
                onChange={(e) => setAuthField("username", e.target.value)} />
            )}
            {!!authValidationError(auth, authEnabled) && (
              <p className="mt-1 text-[12px] text-red-400">
                {authValidationError(auth, authEnabled)}
              </p>
            )}
            {auth.type === "header" && (
              <div className="grid gap-3 sm:grid-cols-2">
                <input className="input" placeholder="Header name"
                  value={auth.header_name}
                  onChange={(e) => setAuthField("header_name", e.target.value)} />
                <input className="input" type="password" placeholder="Header value"
                  value={auth.header_value}
                  onChange={(e) => setAuthField("header_value", e.target.value)} />
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
