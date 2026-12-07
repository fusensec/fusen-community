import {
  IconShield, IconCode, IconGlobe, IconLock, IconSpark,
  IconKey, IconPackage, IconLink,
} from "../Icons";

const profiles = [
  {
    name: "Quick",
    detail: "15 pages, depth 5 — a fast first pass over the main surface.",
  },
  {
    name: "Normal",
    detail: "100 pages, depth 10 — balanced in-band checks for everyday use.",
  },
  {
    name: "Comprehensive",
    detail: "Unlimited pages, depth 20 — blind/OOB, upload and state-changing checks.",
  },
  {
    name: "Custom",
    detail: "Strict allow-list — run only the tests you pick, e.g. AI/LLM or API only.",
  },
];

// Coverage that actually exists in the engine. Keep this factual —
// no tool names, no claims about features that are not shipped.
const sast = [
  { Icon: IconCode, label: "Static analysis (SAST)", detail: "Injection, authentication flaws, unsafe deserialization, crypto misuse and more across 30+ languages, with language-specific analyzers." },
  { Icon: IconPackage, label: "Dependency scanning (SCA)", detail: "Known-vulnerable package versions with the CVE and the fix version, so you know what to upgrade." },
  { Icon: IconKey, label: "Secrets detection", detail: "API keys, tokens, JWTs and private keys — reviewed so fixtures and example values do not become noise." },
  { Icon: IconLink, label: "Code + URL correlation", detail: "A source-level flaw is joined to the request that exploits it, producing one confirmed vulnerability." },
];

const dast = [
  { Icon: IconSpark, label: "WAF-aware testing", detail: "Detects a WAF and adapts: payloads are transformed per vulnerability class with case/encoding changes, comment injection, homoglyphs and WAF-specific bypass sets. Evasion is enabled only when a WAF is detected, so normal scans stay fast." },
  { Icon: IconSpark, label: "Exploit confirmation", detail: "A template-driven confirmation stage runs only the checks relevant to the detected stack — matching technologies, APIs, cloud posture and AI endpoints — then feeds the result back into the finding evidence." },
  { Icon: IconSpark, label: "AI / LLM security", detail: "OWASP LLM Top 10 probes: prompt injection, system-prompt leakage, excessive agency, output handling, cross-tenant retrieval and unbounded consumption." },
  { Icon: IconGlobe, label: "Injection & XSS", detail: "SQLi (including blind and login bypass), reflected/stored/DOM XSS, SSRF, XXE, RCE, command injection, CSV and deserialization." },
  { Icon: IconGlobe, label: "API testing", detail: "OpenAPI and GraphQL walkers, IDOR candidates, dangerous methods, JWT flaws, CORS and browser request replay." },
  { Icon: IconLock, label: "Authentication & sessions", detail: "Session fixation, weak cookies, CSRF, CAPTCHA bypass, rate limiting, password-reset poisoning and client-side-only validation." },
  { Icon: IconShield, label: "Exposure & headers", detail: "Backup files, default pages, directory listings, info disclosure, secrets in responses, clickjacking, CSP and security headers." },
  { Icon: IconShield, label: "Blind / out-of-band", detail: "Blind SSRF, XXE, SQLi and RCE plus Log4Shell callbacks — confirmed through callbacks when a collaborator is configured." },
  { Icon: IconCode, label: "Client-side & crypto", detail: "Outdated JavaScript libraries, TLS version/cipher/certificate checks and post-quantum TLS inventory." },
  { Icon: IconLock, label: "Authenticated scans", detail: "Form, cookie, bearer, basic or header auth. Credentials are encrypted and never written to reports or logs." },
];

function Tile({ Icon, label, detail }: {
  Icon: (p: { className?: string }) => JSX.Element;
  label: string;
  detail: string;
}) {
  return (
    <div className="flex gap-4 rounded-2xl border border-slate-800 bg-slate-900/40 p-6">
      <Icon className="h-6 w-6 text-sky-400 shrink-0" />
      <div>
        <h3 className="text-base font-semibold text-white mb-1">{label}</h3>
        <p className="text-sm text-slate-400 leading-relaxed">{detail}</p>
      </div>
    </div>
  );
}

export default function ScanControl() {
  return (
    <section className="py-24 border-t border-slate-800/60">
      <div className="max-w-6xl mx-auto px-6">
        <div className="max-w-2xl mb-14">
          <p className="text-sm font-semibold text-sky-400 uppercase tracking-wider mb-3">
            Full control
          </p>
          <h2 className="text-4xl md:text-5xl font-bold text-white tracking-tight mb-5">
            Pick the depth. Pick the tests. Bring your own login.
          </h2>
          <p className="text-lg text-slate-400 leading-relaxed">
            Source and live testing in one platform. Four profiles cover the
            usual cases; Custom lets you choose exactly which check families
            run — AI security, API coverage, crypto inventory, or a single
            narrow test.
          </p>
        </div>

        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4 mb-10">
          {profiles.map((p) => (
            <div
              key={p.name}
              className="rounded-2xl border border-slate-800 bg-slate-900/40 p-6"
            >
              <h3 className="text-lg font-semibold text-white mb-2">{p.name}</h3>
              <p className="text-sm text-slate-400 leading-relaxed">{p.detail}</p>
            </div>
          ))}
        </div>

        <div className="mb-8">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-sky-400 mb-4">
            Source analysis
          </h3>
          <div className="grid gap-4 md:grid-cols-2">
            {sast.map((item) => <Tile key={item.label} {...item} />)}
          </div>
        </div>

        <div className="mb-8">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-sky-400 mb-4">
            Live application testing
          </h3>
          <div className="grid gap-4 md:grid-cols-2">
            {dast.map((item) => <Tile key={item.label} {...item} />)}
          </div>
        </div>

        <p className="mt-8 text-sm text-slate-500 flex items-start gap-2">
          <IconShield className="h-5 w-5 text-sky-500 shrink-0" />
          Targets are validated before every scan: private and link-local
          addresses are rejected, so the scanner cannot be used to probe
          internal networks.
        </p>
      </div>
    </section>
  );
}
