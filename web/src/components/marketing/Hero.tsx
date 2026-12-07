import { Link } from "react-router-dom";
import { IconArrow, IconCheck } from "../Icons";
import DashboardMockup from "./DashboardMockup";

export default function Hero() {
  return (
    <section className="relative overflow-hidden">
      <div
        className="absolute inset-0 opacity-[0.03]"
        style={{
          backgroundImage:
            "linear-gradient(to right, white 1px, transparent 1px), linear-gradient(to bottom, white 1px, transparent 1px)",
          backgroundSize: "48px 48px",
        }}
      />
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,transparent_0%,#020617_70%)]" />

      <div className="relative max-w-6xl mx-auto px-6 pt-20 pb-28 grid lg:grid-cols-2 gap-16 items-center">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-sky-500/30 bg-sky-500/10 px-3 py-1 text-xs font-medium text-sky-300 mb-6">
            <span className="w-1.5 h-1.5 rounded-full bg-sky-400 animate-pulse" />
            New — OWASP LLM Top 10 + post-quantum TLS inventory
          </div>

          <h1 className="text-5xl md:text-6xl font-bold tracking-tight text-white leading-[1.05] mb-6">
            Findings you can{" "}
            <span className="bg-gradient-to-r from-sky-400 to-cyan-300 bg-clip-text text-transparent">
              actually verify.
            </span>
          </h1>

          <p className="text-lg text-slate-400 mb-8 leading-relaxed max-w-lg">
            Source and live scanning in one platform — with proof screenshots,
            evidence-backed severity and static/dynamic findings correlated
            into one confirmed vulnerability. No black box, no inflated counts.
          </p>

          <div className="flex flex-col sm:flex-row gap-3 mb-6">
            <Link
              to="/signup"
              className="group inline-flex items-center justify-center gap-2 px-6 py-3 rounded-lg bg-gradient-to-b from-sky-400 to-sky-600 text-white font-medium shadow-lg shadow-sky-500/25 hover:from-sky-300 hover:to-sky-500 transition-all"
            >
              Start free trial
              <IconArrow className="w-4 h-4 group-hover:translate-x-0.5 transition-transform" />
            </Link>
            <a
              href="#features"
              className="inline-flex items-center justify-center gap-2 px-6 py-3 rounded-lg border border-slate-700 bg-slate-900/50 text-slate-200 font-medium hover:bg-slate-900 hover:border-slate-600 transition-all"
            >
              Explore the checks
            </a>
          </div>

          <div className="flex flex-wrap gap-x-6 gap-y-2 text-xs text-slate-500">
            <span className="inline-flex items-center gap-1.5">
              <IconCheck className="w-3.5 h-3.5 text-sky-400" />
              PoC screenshots on confirmed findings
            </span>
            <span className="inline-flex items-center gap-1.5">
              <IconCheck className="w-3.5 h-3.5 text-sky-400" />
              No inflated severity
            </span>
            <span className="inline-flex items-center gap-1.5">
              <IconCheck className="w-3.5 h-3.5 text-sky-400" />
              No credit card
            </span>
          </div>
        </div>

        <DashboardMockup />
      </div>
    </section>
  );
}
