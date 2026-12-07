import { Link } from "react-router-dom";
import MarketingNav from "../components/marketing/MarketingNav";
import MarketingFooter from "../components/marketing/MarketingFooter";
import {
  IconCheck, IconArrow, IconLock, IconCode, IconGlobe,
} from "../components/Icons";

const INCLUDED = [
  {
    Icon: IconCode,
    title: "Source analysis",
    body: "Static checks for injection, authentication flaws, unsafe deserialization and cryptographic mistakes.",
  },
  {
    Icon: IconGlobe,
    title: "Live application testing",
    body: "A browser-driven crawler with SQLi, XSS, RCE, upload, CSRF, redirect, DOM XSS, clickjacking and header/cookie checks.",
  },
  {
    Icon: IconLock,
    title: "Modern attack surfaces",
    body: "OWASP LLM Top 10 probes for AI endpoints, post-quantum TLS inventory, API walkers and out-of-band blind checks in the deepest profile.",
  },
];

const CONTROLS = [
  "Four scan profiles: quick, normal, comprehensive and custom",
  "Custom profile runs only the check families you select",
  "Authenticated scans: form, cookie, bearer, basic or header auth",
  "Credentials encrypted before they are stored; never written to reports",
  "Target validation blocks private and link-local addresses",
  "PDF, JSON and SARIF reports with proof screenshots",
];

export default function SelfHosted() {
  return (
    <div className="min-h-screen bg-slate-950">
      <MarketingNav />
      <main>
        <section className="relative overflow-hidden border-b border-slate-800/60">
          <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,transparent_0%,#020617_70%)]" />
          <div className="relative max-w-6xl mx-auto px-6 py-24 text-center">
            <p className="text-sm font-semibold text-sky-400 uppercase tracking-wider mb-4">
              Self-hosted
            </p>
            <h1 className="text-4xl md:text-5xl font-bold text-white tracking-tight mb-6">
              Run the same scanner in your own environment
            </h1>
            <p className="text-lg text-slate-400 leading-relaxed max-w-2xl mx-auto mb-9">
              The hosted trial and the self-hosted stack share the same
              engine and the same checks. Deploy with Docker Compose,
              point it at your targets and keep the results where you
              want them.
            </p>
            <div className="flex flex-col sm:flex-row gap-3 justify-center">
              <Link
                to="/signup"
                className="group inline-flex items-center justify-center gap-2 px-6 py-3 rounded-lg bg-gradient-to-b from-sky-400 to-sky-600 text-white font-medium shadow-lg shadow-sky-500/25 hover:from-sky-300 hover:to-sky-500 transition-all"
              >
                Start free trial
                <IconArrow className="w-4 h-4 group-hover:translate-x-0.5 transition-transform" />
              </Link>
              <a
                href="#quickstart"
                className="inline-flex items-center justify-center px-6 py-3 rounded-lg border border-slate-700 bg-slate-900/50 text-slate-200 font-medium hover:bg-slate-900 hover:border-slate-600 transition-all"
              >
                See quickstart
              </a>
            </div>
          </div>
        </section>

        <section className="py-24 border-b border-slate-800/60">
          <div className="max-w-6xl mx-auto px-6">
            <h2 className="text-3xl font-bold text-white tracking-tight mb-10">
              What runs in your environment
            </h2>
            <div className="grid gap-6 md:grid-cols-3">
              {INCLUDED.map(({ Icon, title, body }) => (
                <div
                  key={title}
                  className="rounded-2xl border border-slate-800 bg-slate-900/40 p-6"
                >
                  <Icon className="w-7 h-7 text-sky-400 mb-4" />
                  <h3 className="text-lg font-semibold text-white mb-2">
                    {title}
                  </h3>
                  <p className="text-sm text-slate-400 leading-relaxed">
                    {body}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section className="py-24 border-b border-slate-800/60">
          <div className="max-w-6xl mx-auto px-6 grid gap-12 md:grid-cols-2 items-start">
            <div>
              <h2 className="text-3xl font-bold text-white tracking-tight mb-5">
                You stay in control
              </h2>
              <ul className="space-y-3">
                {CONTROLS.map((item) => (
                  <li key={item} className="flex items-start gap-3">
                    <div className="w-5 h-5 rounded-full bg-sky-500/20 border border-sky-500/40 flex items-center justify-center flex-shrink-0 mt-0.5">
                      <IconCheck className="w-3 h-3 text-sky-400" />
                    </div>
                    <span className="text-sm text-slate-300">
                      {item}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
            <div id="quickstart" className="rounded-2xl border border-slate-800 bg-slate-900/40 p-7">
              <h3 className="text-lg font-semibold text-white mb-4">
                Docker Compose quickstart
              </h3>
              <pre className="overflow-x-auto rounded-lg bg-slate-950 border border-slate-800 p-4 text-xs text-slate-300 leading-relaxed">
{`git clone <your-fusen-repo>
cd fusen/cloud/deploy/cloud
cp .env.example .env
# edit .env, then:
docker compose up -d --build`}
              </pre>
              <p className="mt-4 text-xs text-slate-500 leading-relaxed">
                Open the public URL from your .env, sign up, and start
                a scan. The first signup address becomes the admin.
              </p>
            </div>
          </div>
        </section>

        <section className="py-24">
          <div className="max-w-4xl mx-auto px-6 text-center">
            <h2 className="text-3xl md:text-4xl font-bold text-white tracking-tight mb-5">
              Not ready to deploy yet?
            </h2>
            <p className="text-lg text-slate-400 mb-9 leading-relaxed">
              Try the hosted version first. Same engine, same checks,
              no setup.
            </p>
            <Link
              to="/signup"
              className="inline-flex items-center justify-center px-7 py-3.5 rounded-lg bg-gradient-to-b from-sky-400 to-sky-600 text-white font-medium shadow-lg shadow-sky-500/25 hover:from-sky-300 hover:to-sky-500 transition-all"
            >
              Start free trial
            </Link>
          </div>
        </section>
      </main>
      <MarketingFooter />
    </div>
  );
}
