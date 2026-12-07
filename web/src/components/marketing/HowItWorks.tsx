const STEPS = [
  {
    n: "01",
    title: "Pick your target and depth",
    body: "Upload source, scan a live URL, or both. Choose a profile or build a custom set of checks. Add a login if the app needs one.",
  },
  {
    n: "02",
    title: "We verify, not just detect",
    body: "Payloads are re-sent with unique markers, dialogs and framed pages are captured, and responses are checked before a claim is published.",
  },
  {
    n: "03",
    title: "Triage with the evidence attached",
    body: "AI review reduces false positives, correlation merges the same bug seen in code and traffic, and every finding ships with proof and a concrete fix.",
  },
];

export default function HowItWorks() {
  return (
    <section id="how" className="py-24 border-t border-slate-800/60">
      <div className="max-w-6xl mx-auto px-6">
        <div className="max-w-2xl mb-16">
          <p className="text-sm font-semibold text-sky-400 uppercase tracking-wider mb-3">
            How it works
          </p>
          <h2 className="text-4xl md:text-5xl font-bold text-white tracking-tight mb-4">
            From source to fix in three steps
          </h2>
        </div>

        <div className="grid md:grid-cols-3 gap-8 lg:gap-12">
          {STEPS.map((s, i) => (
            <div key={s.n} className="relative">
              {/* Gradient badge for the number */}
              <div className="flex items-center gap-4 mb-6">
                <div className="relative">
                  <div className="absolute inset-0 bg-gradient-to-br from-sky-500 to-cyan-500 blur-md opacity-40" />
                  <div className="relative w-14 h-14 rounded-xl bg-gradient-to-br from-sky-400 to-sky-600 flex items-center justify-center shadow-lg shadow-sky-500/25">
                    <span className="text-lg font-bold text-white font-mono tracking-tight">
                      {s.n}
                    </span>
                  </div>
                </div>
                {i < STEPS.length - 1 && (
                  <div className="hidden md:block flex-1 h-px bg-gradient-to-r from-sky-500/40 to-transparent" />
                )}
              </div>

              <h3 className="text-lg font-semibold text-white mb-2">
                {s.title}
              </h3>
              <p className="text-sm text-slate-400 leading-relaxed">
                {s.body}
              </p>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
