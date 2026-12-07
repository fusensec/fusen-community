import { Link } from "react-router-dom";
import MarketingNav from "../components/marketing/MarketingNav";
import MarketingFooter from "../components/marketing/MarketingFooter";
import { IconShield, IconSpark, IconCloud } from "../components/Icons";

export default function About() {
  return (
    <div className="min-h-screen bg-slate-950">
      <MarketingNav />
      <main className="max-w-4xl mx-auto px-6 py-20">
        <p className="text-sm font-semibold text-sky-400 uppercase tracking-wider mb-3">
          About
        </p>
        <h1 className="text-5xl font-bold text-white tracking-tight mb-6">
          Application security testing that shows its work
        </h1>
        <p className="text-lg text-slate-400 leading-relaxed mb-12">
          Fusen combines source analysis, live application testing,
          dependency checks and secret detection in one platform.
          Findings come with evidence you can inspect — proof
          screenshots, response excerpts and concrete mitigations —
          so you never have to take a scanner's word for it.
        </p>

        <div className="space-y-8">
          {[
            {
              Icon: IconShield,
              title: "Unified by design",
              body: "Every engine writes findings into one model, so reports and triage are consistent. Correlation joins a source-level flaw to the request that exploits it, producing one confirmed vulnerability instead of two noisy entries.",
            },
            {
              Icon: IconSpark,
              title: "AI where it helps",
              body: "Medium and high findings are reviewed by a language model that reduces false positives and writes specific mitigations. The original evidence stays attached, so a human can always verify the claim.",
            },
            {
              Icon: IconCloud,
              title: "Your choice of deployment",
              body: "Use the hosted trial for a quick evaluation, or run the same Docker Compose stack in your own environment. Your scan targets and results stay under your control.",
            },
          ].map((s) => (
            <div key={s.title} className="flex gap-5">
              <div className="w-12 h-12 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-center flex-shrink-0">
                <s.Icon className="w-6 h-6 text-sky-400" />
              </div>
              <div>
                <h3 className="text-lg font-semibold text-white mb-2">
                  {s.title}
                </h3>
                <p className="text-slate-400 leading-relaxed">{s.body}</p>
              </div>
            </div>
          ))}
        </div>

        <div className="mt-16 rounded-2xl border border-slate-800 bg-slate-900/40 p-8">
          <h2 className="text-2xl font-bold text-white mb-4">
            Tell us what you think
          </h2>
          <p className="text-slate-400 mb-6">
            This product is still in beta. Questions, false positives,
            or a check you wish existed — we read every message.
          </p>
          <div className="flex flex-wrap gap-3">
            <Link
              to="/signup"
              className="inline-flex items-center justify-center px-5 py-2.5 rounded-lg bg-gradient-to-b from-sky-400 to-sky-600 text-white font-medium hover:from-sky-300 hover:to-sky-500 transition-all"
            >
              Start free trial
            </Link>
            <a
              href="mailto:hello@fusensec.dev"
              className="inline-flex items-center justify-center px-5 py-2.5 rounded-lg border border-slate-700 text-slate-200 hover:bg-slate-900"
            >
              hello@fusensec.dev
            </a>
          </div>
        </div>
      </main>
      <MarketingFooter />
    </div>
  );
}
