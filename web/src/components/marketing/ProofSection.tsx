import { IconCheck, IconShield } from "../Icons";

const evidence = [
  {
    label: "Screenshot attached",
    detail: "XSS findings carry a recreation of the alert box with the exact unique marker the target executed.",
  },
  {
    label: "Response excerpt",
    detail: "LLM and API findings show the raw model reply or HTTP response that triggered the rule.",
  },
  {
    label: "Concrete mitigation",
    detail: "Every finding explains how to fix it — not just a CWE number and a link.",
  },
];

export default function ProofSection() {
  return (
    <section className="py-24 border-t border-slate-800/60">
      <div className="max-w-6xl mx-auto px-6 grid gap-12 lg:grid-cols-2 items-center">
        <div>
          <p className="text-sm font-semibold text-sky-400 uppercase tracking-wider mb-3">
            Evidence, not assertions
          </p>
          <h2 className="text-4xl md:text-5xl font-bold text-white tracking-tight mb-5">
            Every finding shows its work
          </h2>
          <p className="text-lg text-slate-400 leading-relaxed mb-8">
            A scanner that just says &ldquo;XSS found&rdquo; makes you trust it
            blindly. We attach the proof: the exact payload, the response,
            and a screenshot of what actually happened on the page. If the
            evidence does not support the claim, the finding does not ship.
          </p>
          <ul className="space-y-4">
            {evidence.map((item) => (
              <li key={item.label} className="flex items-start gap-3">
                <div className="w-6 h-6 rounded-full bg-sky-500/20 border border-sky-500/40 flex items-center justify-center flex-shrink-0 mt-0.5">
                  <IconCheck className="w-3.5 h-3.5 text-sky-400" />
                </div>
                <div>
                  <div className="text-sm font-semibold text-white">
                    {item.label}
                  </div>
                  <div className="text-sm text-slate-400 leading-relaxed">
                    {item.detail}
                  </div>
                </div>
              </li>
            ))}
          </ul>
        </div>

        {/* PoC mockup */}
        <div className="rounded-2xl border border-slate-800 bg-slate-900/40 p-5">
          <div className="rounded-lg border border-slate-800 bg-slate-950 p-4 mb-4">
            <div className="flex items-center gap-2 mb-3">
              <span className="text-[10px] font-bold uppercase bg-red-600 text-white px-2 py-0.5 rounded">
                Critical
              </span>
              <span className="text-xs font-mono text-sky-300">
                DAST:XSS-CONFIRMED
              </span>
            </div>
            <div className="text-sm font-semibold text-white mb-1">
              Reflected XSS in search parameter
            </div>
            <div className="text-xs font-mono text-slate-500 mb-4 break-all">
              search.jsp?query=&lt;script&gt;alert(...)&lt;/script&gt;
            </div>
            {/* fake browser viewport with alert overlay */}
            <div className="relative rounded border border-slate-700 bg-[#0b1220] h-48 overflow-hidden">
              <div className="absolute inset-0 bg-slate-700/20" />
              <div className="absolute top-3 left-3 right-3 h-2 rounded bg-slate-700/60" />
              <div className="absolute top-8 left-3 w-1/3 h-2 rounded bg-slate-700/40" />
              <div className="absolute inset-0 flex items-center justify-center">
                <div className="w-52 rounded-md border-2 border-slate-500 bg-[#f1f1f1] text-[#111] shadow-2xl">
                  <div className="px-3 pt-2 text-xs font-bold">alert</div>
                  <div className="px-3 py-3 text-xs font-mono">
                    XSS_28eff170aa9d
                  </div>
                  <div className="flex justify-end px-3 pb-2">
                    <span className="rounded border border-slate-400 bg-slate-200 px-3 py-0.5 text-[10px]">
                      OK
                    </span>
                  </div>
                </div>
              </div>
            </div>
            <p className="mt-3 text-[11px] text-slate-500">
              Screenshot: alert box recreated with the exact marker the
              target executed.
            </p>
          </div>
          <div className="flex items-start gap-2 text-xs text-slate-500">
            <IconShield className="h-4 w-4 text-sky-500 shrink-0" />
            AI triage reviews the evidence before assigning severity — it
            cannot silently invent a finding or inflate a rating.
          </div>
        </div>
      </div>
    </section>
  );
}
