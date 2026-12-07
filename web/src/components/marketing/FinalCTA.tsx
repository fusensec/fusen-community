import { Link } from "react-router-dom";
import { IconArrow, IconCheck } from "../Icons";

export default function FinalCTA() {
  return (
    <section className="py-24 border-t border-slate-800/60">
      <div className="max-w-4xl mx-auto px-6 text-center">
        <h2 className="text-4xl md:text-6xl font-bold text-white tracking-tight mb-6 leading-tight">
          Stop guessing which findings are real
        </h2>
        <p className="text-lg text-slate-400 mb-8 max-w-2xl mx-auto leading-relaxed">
          Scan your own app and see the screenshots, response excerpts and
          severity reasoning for yourself. No credit card, no sales call —
          just evidence.
        </p>
        <div className="flex flex-col sm:flex-row gap-4 justify-center">
          <Link
            to="/signup"
            className="group inline-flex items-center justify-center gap-2 px-7 py-3.5 rounded-lg bg-gradient-to-b from-sky-400 to-sky-600 text-white font-medium shadow-lg shadow-sky-500/25 hover:from-sky-300 hover:to-sky-500 transition-all text-base"
          >
            Start free trial
            <IconArrow className="w-4 h-4 group-hover:translate-x-0.5 transition-transform" />
          </Link>
        </div>
        <div className="mt-6 flex flex-wrap justify-center gap-x-6 gap-y-2 text-xs text-slate-500">
          <span className="inline-flex items-center gap-1.5">
            <IconCheck className="w-3.5 h-3.5 text-sky-400" />
            Proof screenshots
          </span>
          <span className="inline-flex items-center gap-1.5">
            <IconCheck className="w-3.5 h-3.5 text-sky-400" />
            PDF / JSON / SARIF
          </span>
          <span className="inline-flex items-center gap-1.5">
            <IconCheck className="w-3.5 h-3.5 text-sky-400" />
            Authenticated scans
          </span>
        </div>
      </div>
    </section>
  );
}
