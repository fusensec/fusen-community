import {
  IconCode, IconGlobe, IconPackage, IconKey, IconLink, IconSpark,
} from "../Icons";

const FEATURES = [
  {
    Icon: IconCode,
    title: "Static Analysis (SAST)",
    body: "Injection, authentication flaws, unsafe deserialization and crypto mistakes in source code — with language-specific analyzers for Python, Go and Ruby. Severity is reconciled with context, not just a rule name.",
    accent: "from-sky-500/20 to-transparent",
    iconColor: "text-sky-400",
  },
  {
    Icon: IconGlobe,
    title: "Dynamic Testing (DAST)",
    body: "A browser-driven crawler that confirms findings with proof: SQL injection, XSS, RCE, file upload, CSRF, open redirect, DOM XSS, clickjacking, dangerous methods and more.",
    accent: "from-cyan-500/20 to-transparent",
    iconColor: "text-cyan-400",
  },
  {
    Icon: IconSpark,
    title: "AI / LLM Security",
    body: "Black-box probes for the OWASP LLM Top 10: prompt injection, system-prompt leakage, sensitive disclosure, output handling, excessive agency, cross-tenant retrieval and unbounded consumption.",
    accent: "from-violet-500/20 to-transparent",
    iconColor: "text-violet-400",
  },
  {
    Icon: IconPackage,
    title: "Dependencies & Secrets",
    body: "Known-vulnerable packages with fix versions, plus API keys, tokens, JWTs and private keys — reviewed so fixtures and example values do not become noise.",
    accent: "from-blue-500/20 to-transparent",
    iconColor: "text-blue-400",
  },
  {
    Icon: IconLink,
    title: "Cross-Engine Correlation",
    body: "Links a source-level flaw to the request that exploits it. Instead of two separate entries you get one confirmed vulnerability with one fix.",
    accent: "from-sky-500/25 to-transparent",
    iconColor: "text-sky-300",
  },
  {
    Icon: IconKey,
    title: "Honest AI Triage",
    body: "Medium and high findings are reviewed by an LLM that reduces false positives and writes specific mitigations. The evidence stays attached, so you can always verify the claim yourself.",
    accent: "from-cyan-500/25 to-transparent",
    iconColor: "text-cyan-300",
  },
];

// Second row of strengths added from beta feedback.
const MORE = [
  {
    Icon: IconGlobe,
    title: "WAF-Aware Payloads",
    body: "The scanner detects a WAF and adapts its payloads — per-class encoding, comment tricks, homoglyphs and WAF-specific bypass sets. No WAF, no overhead.",
    accent: "from-emerald-500/20 to-transparent",
    iconColor: "text-emerald-400",
  },
  {
    Icon: IconCode,
    title: "Exploit Confirmation",
    body: "A curated template stage confirms findings using the detected technology stack, API surface, cloud posture and AI endpoints — then attaches the result as evidence.",
    accent: "from-amber-500/20 to-transparent",
    iconColor: "text-amber-400",
  },
];

export default function FeaturesGrid() {
  return (
    <section id="features" className="py-24">
      <div className="max-w-6xl mx-auto px-6">
        <div className="max-w-2xl mb-16">
          <p className="text-sm font-semibold text-sky-400 uppercase tracking-wider mb-3">
            Features
          </p>
          <h2 className="text-4xl md:text-5xl font-bold text-white tracking-tight mb-4">
            One platform. Every angle.
          </h2>
          <p className="text-lg text-slate-400 leading-relaxed">
            Six security engines, one unified interface, one report.
            No more stitching tools together or reconciling findings
            across vendors.
          </p>
        </div>

        <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-5">
          {[...FEATURES, ...MORE].map((f) => (
            <div
              key={f.title}
              className="group relative rounded-2xl border border-slate-800 bg-slate-900/40 p-6 hover:border-slate-700 hover:bg-slate-900/70 transition-all"
            >
              <div className={`absolute inset-0 rounded-2xl bg-gradient-to-br ${f.accent} opacity-0 group-hover:opacity-100 transition-opacity pointer-events-none`} />
              <div className="relative">
                <div className="w-11 h-11 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-center mb-4">
                  <f.Icon className={`w-5 h-5 ${f.iconColor}`} />
                </div>
                <h3 className="text-base font-semibold text-white mb-2">
                  {f.title}
                </h3>
                <p className="text-sm text-slate-400 leading-relaxed">
                  {f.body}
                </p>
              </div>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
