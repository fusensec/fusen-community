import { IconArrow } from "../Icons";

export default function CorrelationShowcase() {
  return (
    <section
      id="correlation"
      className="py-24 relative overflow-hidden border-t border-slate-800/60"
    >
      <div className="absolute inset-0 bg-gradient-to-b from-sky-500/[0.03] to-transparent" />
      <div className="relative max-w-6xl mx-auto px-6">
        <div className="max-w-2xl mb-16">
          <p className="text-sm font-semibold text-sky-400 uppercase tracking-wider mb-3">
            Fewer, better findings
          </p>
          <h2 className="text-4xl md:text-5xl font-bold text-white tracking-tight mb-4">
            Confirmed vulnerabilities,
            <br />
            not a wall of findings
          </h2>
          <p className="text-lg text-slate-400 leading-relaxed">
            Traditional tools report the same bug twice — once in
            your code, once in a live scan. We match them, verify
            the pair, and give you one finding with both sources of
            evidence.
          </p>
        </div>

        <div className="grid lg:grid-cols-[1fr_auto_1fr] gap-6 items-center">
          {/* SAST side */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-6">
            <div className="flex items-center gap-2 mb-4">
              <span className="text-xs font-bold uppercase tracking-wide text-sky-400">
                Static Analysis
              </span>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 mb-3">
              <div className="text-xs font-mono text-slate-400 mb-1">
                UserDAO.java:42
              </div>
              <div className="text-sm font-semibold text-white mb-1">
                SQL injection via string concat
              </div>
              <div className="text-xs text-slate-500">
                CWE-89 · formatted-sql-string
              </div>
            </div>
            <div className="rounded bg-slate-950/80 p-3 font-mono text-[11px] text-slate-300 leading-tight border border-slate-800">
              <span className="text-slate-500">String</span> sql ={" "}
              <span className="text-green-400">"SELECT * FROM users"</span>{" "}
              <span className="text-slate-500">+</span>{" "}
              <span className="text-red-400">username</span>;
            </div>
          </div>

          {/* Merge indicator */}
          <div className="flex flex-col items-center gap-3 py-6 lg:py-0">
            <div className="w-12 h-12 rounded-full border-2 border-sky-500/40 bg-sky-500/10 flex items-center justify-center">
              <IconArrow className="w-5 h-5 text-sky-400" />
            </div>
            <div className="text-xs font-semibold uppercase tracking-wider text-sky-400">
              Match
            </div>
          </div>

          {/* DAST side */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-6">
            <div className="flex items-center gap-2 mb-4">
              <span className="text-xs font-bold uppercase tracking-wide text-cyan-400">
                Dynamic Analysis
              </span>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 mb-3">
              <div className="text-xs font-mono text-slate-400 mb-1">
                POST /login
              </div>
              <div className="text-sm font-semibold text-white mb-1">
                Login bypass confirmed
              </div>
              <div className="text-xs text-slate-500">
                CWE-89 · field: username
              </div>
            </div>
            <div className="rounded bg-slate-950/80 p-3 font-mono text-[11px] text-slate-300 leading-tight border border-slate-800">
              <span className="text-slate-500">Payload:</span>{" "}
              <span className="text-red-400">admin' OR '1'='1'--</span>
              <br />
              <span className="text-green-400">✓ Access granted</span>
            </div>
          </div>
        </div>

        {/* Merged result */}
        <div className="mt-10 max-w-3xl mx-auto">
          <div className="rounded-2xl border-2 border-sky-500/40 bg-gradient-to-br from-sky-500/10 via-slate-900/50 to-transparent p-6 shadow-2xl shadow-sky-500/10">
            <div className="flex items-center gap-3 mb-4">
              <span className="text-xs font-bold uppercase bg-sky-500 text-white px-2 py-0.5 rounded">
                Confirmed
              </span>
              <span className="text-xs font-bold uppercase bg-orange-600 text-white px-2 py-0.5 rounded">
                High
              </span>
              <span className="text-xs text-slate-400 ml-auto">
                confidence 85/100
              </span>
            </div>
            <h3 className="text-xl font-bold text-white mb-3">
              SQL Injection in login flow
            </h3>
            <p className="text-sm text-slate-300 leading-relaxed mb-4">
              Root cause at{" "}
              <span className="font-mono text-sky-300">
                UserDAO.findUser line 42
              </span>
              . Confirmed exploitable against{" "}
              <span className="font-mono text-cyan-300">POST /login</span>{" "}
              via the username field. One fix resolves both.
            </p>
            <div className="flex flex-wrap gap-2">
              {["CWE-89", "OWASP A03:2021", "Reachable", "Exploitable"].map(
                (t) => (
                  <span
                    key={t}
                    className="text-xs bg-slate-800 text-slate-300 px-2 py-1 rounded font-mono"
                  >
                    {t}
                  </span>
                )
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
