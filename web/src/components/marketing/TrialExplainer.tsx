import { Link } from "react-router-dom";
import { IconCheck, IconArrow } from "../Icons";

export default function TrialExplainer() {
  const included = [
    "10 SAST scans (source, dependencies and secrets)",
    "3 DAST scans — all four profiles, including Custom",
    "3 combined scans with correlation",
    "All 55 check families, including LLM Top 10 and PQC TLS",
    "Proof screenshots and AI triage on medium/high findings",
    "PDF, JSON and SARIF reports · 30 days of access",
  ];

  return (
    <section className="py-24 border-t border-slate-800/60">
      <div className="max-w-6xl mx-auto px-6">
        <div className="rounded-3xl border border-slate-800 bg-gradient-to-br from-slate-900 to-slate-950 p-10 md:p-16 relative overflow-hidden">
          <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top_right,rgba(14,165,233,0.15),transparent_60%)]" />
          <div className="relative grid md:grid-cols-2 gap-12 items-center">
            <div>
              <p className="text-sm font-semibold text-sky-400 uppercase tracking-wider mb-3">
                Free trial
              </p>
              <h2 className="text-4xl md:text-5xl font-bold text-white tracking-tight mb-4">
                Try everything,
                <br />
                free for 30 days
              </h2>
              <p className="text-lg text-slate-400 leading-relaxed mb-8">
                No credit card. No sales call. Sign up, upload your
                code, and see what real correlation looks like in
                under 5 minutes.
              </p>

              <div className="flex flex-col sm:flex-row gap-3">
                <Link
                  to="/signup"
                  className="group inline-flex items-center justify-center gap-2 px-6 py-3 rounded-lg bg-gradient-to-b from-sky-400 to-sky-600 text-white font-medium shadow-lg shadow-sky-500/25 hover:from-sky-300 hover:to-sky-500 transition-all"
                >
                  Start free trial
                  <IconArrow className="w-4 h-4 group-hover:translate-x-0.5 transition-transform" />
                </Link>
              </div>
            </div>

            <div className="rounded-2xl border border-slate-800 bg-slate-950/60 p-6">
              <div className="text-xs uppercase tracking-wider text-slate-500 font-semibold mb-4">
                Included in your trial
              </div>
              <ul className="space-y-3">
                {included.map((item) => (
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

              <div className="mt-6 pt-5 border-t border-slate-800 text-xs text-slate-500 leading-relaxed">
                Every SAST scan includes source analysis, dependency
                checking, and secret detection — one scan, three
                engines. If you need more during the trial, reply to
                any email from us.
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}