import { useState } from "react";

export type ScanConfig = {
  profile?: string;
  enabled_checks?: string[];
  disabled_checks?: string[];
  auth?: Record<string, unknown>;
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
    detail: "100 pages, depth 10, 5 requests/s. In-band checks: XSS, SQLi, CSRF, DOM XSS, headers, cookies, TLS, dangerous methods. No out-of-band probes.",
  },
];

type Check = { name: string; label: string; note?: string };
type Group = { label: string; description?: string; checks: Check[] };

// Every registered check from dast/attack_taxonomy.py, grouped so a user
// can tick a whole category or pick individual sub-checks. `note` marks
// checks that are slow, state-changing or need out-of-band infrastructure.
export const CHECK_GROUPS: Group[] = [
  {
    label: "AI / LLM",
    description: "7 implemented OWASP LLM Top 10 probes on detected AI endpoints (LLM01/02/05/06/07/08/10).",
    checks: [
      {
        name: "llm-security",
        label: "7 implemented probes: LLM01/02/05/06/07/08/10",
        note: "Other LLM Top 10 categories are not implemented yet",
      },
    ],
  },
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
      { name: "websocket-cswsh", label: "WebSocket cross-site hijacking", note: "comprehensive" },
      { name: "host-header", label: "Host header injection" },
      { name: "cache-poisoning", label: "Cache poisoning" },
      { name: "exploit-db-scan", label: "Nuclei template confirmation" },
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
      { name: "jwt-alg-confusion", label: "JWT algorithm confusion", note: "comprehensive" },
      { name: "open-redirect", label: "Open redirect" },
    ],
  },
  {
    label: "Blind / OOB & heavy",
    description: "Slow or state-changing. Need OOB infrastructure and the comprehensive tier.",
    checks: [
      { name: "blind-xxe", label: "Blind XXE", note: "OOB" },
      { name: "blind-ssrf", label: "Blind SSRF", note: "OOB" },
      { name: "blind-rce", label: "Blind RCE", note: "OOB" },
      { name: "blind-sqli", label: "Blind SQLi (OOB)", note: "OOB" },
      { name: "log4shell", label: "Log4Shell callback", note: "OOB" },
      { name: "file-upload", label: "Unrestricted file upload", note: "state-changing" },
      { name: "request-smuggling", label: "CL/TE request smuggling", note: "comprehensive" },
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
      { name: "oauth-misconfig", label: "OAuth misconfiguration", note: "comprehensive" },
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
    description: "Transport and post-quantum readiness (INFO-level inventory).",
    checks: [
      { name: "tls-config", label: "Weak TLS version / cipher / certificate" },
      { name: "pqc-tls", label: "Post-quantum TLS inventory", note: "INFO" },
    ],
  },
];

const AUTH_TYPES = ["form", "cookie", "bearer", "basic", "header"];

export default function ScanOptions({ value, onChange }: {
  value: ScanConfig;
  onChange: (next: ScanConfig) => void;
}) {
  const [rawChecks, setRawChecks] = useState("");
  const [authEnabled, setAuthEnabled] = useState(false);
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
            [a.username_field || "username"]: a.username,
            [a.password_field || "password"]: a.password,
          },
          success: { url_contains: a.success_url || "" },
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
  ) => onChange({ ...value, ...patch, auth: buildAuth(a, enabled) });

  const setAuthField = (key: string, v: string) => {
    const next = { ...auth, [key]: v };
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
                  <input className="input" placeholder="Username field name"
                    value={auth.username_field}
                    onChange={(e) => setAuthField("username_field", e.target.value)} />
                  <input className="input" placeholder="Password field name"
                    value={auth.password_field}
                    onChange={(e) => setAuthField("password_field", e.target.value)} />
                  <input className="input" placeholder="Username"
                    value={auth.username}
                    onChange={(e) => setAuthField("username", e.target.value)} />
                  <input className="input" type="password" placeholder="Password"
                    value={auth.password}
                    onChange={(e) => setAuthField("password", e.target.value)} />
                </div>
                <input className="input" placeholder="Success URL contains (e.g. /dashboard)"
                  value={auth.success_url}
                  onChange={(e) => setAuthField("success_url", e.target.value)} />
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
