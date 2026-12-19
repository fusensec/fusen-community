export default function DashboardMockup() {
  return (
    <div className="relative">
      {/* Glow */}
      <div className="absolute -inset-8 bg-gradient-to-tr from-sky-500/20 via-cyan-500/10 to-transparent blur-3xl rounded-full" />

      {/* Browser chrome */}
      <div className="relative rounded-xl border border-slate-800 bg-slate-900/80 backdrop-blur shadow-2xl overflow-hidden">
        <div className="flex items-center gap-2 px-4 py-3 border-b border-slate-800 bg-slate-950/50">
          <div className="flex gap-1.5">
            <span className="w-3 h-3 rounded-full bg-red-500/70" />
            <span className="w-3 h-3 rounded-full bg-yellow-500/70" />
            <span className="w-3 h-3 rounded-full bg-green-500/70" />
          </div>
          <div className="flex-1 flex justify-center">
            <div className="text-xs text-slate-500 bg-slate-900 px-3 py-1 rounded border border-slate-800 font-mono">
              fusensec.dev/dashboard
            </div>
          </div>
        </div>

        {/* Content */}
        <div className="p-5 space-y-4">
          {/* Top KPI row */}
          <div className="grid grid-cols-4 gap-3">
            {[
              { l: "Findings", v: "47", c: "text-white" },
              { l: "Critical", v: "3", c: "text-red-400" },
              { l: "High", v: "12", c: "text-orange-400" },
              { l: "Confirmed", v: "8", c: "text-sky-400" },
            ].map((k) => (
              <div key={k.l} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <div className="text-[10px] uppercase tracking-wide text-slate-500">
                  {k.l}
                </div>
                <div className={`text-xl font-bold ${k.c} mt-0.5`}>{k.v}</div>
              </div>
            ))}
          </div>

          {/* Correlation card — the hero of the mockup */}
          <div className="rounded-lg border border-sky-500/40 bg-gradient-to-br from-sky-500/10 to-transparent p-3">
            <div className="flex items-center gap-2 mb-2">
              <span className="text-[10px] font-semibold uppercase bg-sky-500 text-white px-1.5 py-0.5 rounded">
                Confirmed
              </span>
              <span className="text-[10px] font-semibold uppercase bg-orange-600 text-white px-1.5 py-0.5 rounded">
                High
              </span>
              <span className="text-[10px] text-slate-400 ml-auto">
                score 85/100
              </span>
            </div>
            <div className="text-sm font-semibold text-white mb-1.5">
              SQL Injection — login flow
            </div>
            <div className="grid grid-cols-2 gap-2 text-[10px]">
              <div className="rounded bg-slate-950/60 p-2 border border-slate-800">
                <div className="text-slate-500 mb-0.5">Static</div>
                <div className="font-mono text-slate-300 truncate">
                  UserDAO.java:42
                </div>
              </div>
              <div className="rounded bg-slate-950/60 p-2 border border-slate-800">
                <div className="text-slate-500 mb-0.5">Dynamic</div>
                <div className="font-mono text-slate-300 truncate">
                  POST /login · username
                </div>
              </div>
            </div>
          </div>

          {/* Findings list */}
          <div className="space-y-1.5">
            {[
              { r: "formatted-sql-string", s: "HIGH", c: "bg-[#C0392B]" },
              { r: "hardcoded-credential", s: "CRITICAL", c: "bg-[#7A0B1F]" },
              { r: "missing-integrity", s: "MEDIUM", c: "bg-[#E67E22]" },
            ].map((f) => (
              <div
                key={f.r}
                className="flex items-center gap-2 px-3 py-2 rounded border border-slate-800 bg-slate-950/40"
              >
                <span className={`text-[9px] font-bold ${f.c} text-white px-1.5 py-0.5 rounded uppercase`}>
                  {f.s}
                </span>
                <span className="text-[11px] font-mono text-slate-400 truncate flex-1">
                  {f.r}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Floating badge 1 */}
      <div className="hidden lg:block absolute -left-6 top-1/3 rounded-lg border border-slate-800 bg-slate-900 shadow-xl p-3 max-w-[160px]">
        <div className="flex items-center gap-2 mb-1">
          <div className="w-6 h-6 rounded bg-gradient-to-br from-sky-400 to-sky-600 flex items-center justify-center">
            <svg className="w-3.5 h-3.5 text-white" viewBox="0 0 24 24"
              fill="none" stroke="currentColor" strokeWidth="2.5"
              strokeLinecap="round" strokeLinejoin="round">
              <polyline points="20 6 9 17 4 12" />
            </svg>
          </div>
          <div className="text-[10px] font-semibold text-white">
            SAST + DAST
          </div>
        </div>
        <div className="text-[9px] text-slate-400 leading-tight">
          Correlated in one scan
        </div>
      </div>

      {/* Floating badge 2 */}
      <div className="hidden lg:block absolute -right-6 bottom-1/4 rounded-lg border border-slate-800 bg-slate-900 shadow-xl p-3 max-w-[160px]">
        <div className="text-[10px] text-slate-500 mb-0.5">
          AI Triage
        </div>
        <div className="text-[11px] font-semibold text-white leading-tight">
          Local LLM · no data leaves your network
        </div>
      </div>
    </div>
  );
}
