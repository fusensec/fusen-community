const strengths = [
  "Proof screenshots",
  "Honest severity",
  "55 check families",
  "OWASP LLM Top 10",
  "PQC TLS inventory",
  "PDF / JSON / SARIF",
];

export default function TrustBar() {
  return (
    <section className="border-y border-slate-800/60 bg-slate-950/50">
      <div className="max-w-6xl mx-auto px-6 py-10">
        <p className="text-center text-xs uppercase tracking-widest text-slate-500 font-semibold mb-6">
          What makes Fusen different
        </p>
        <div className="flex flex-wrap items-center justify-center gap-x-10 gap-y-4">
          {strengths.map((name) => (
            <span
              key={name}
              className="text-sm font-medium text-slate-400 hover:text-slate-200 transition-colors"
            >
              {name}
            </span>
          ))}
        </div>
      </div>
    </section>
  );
}
