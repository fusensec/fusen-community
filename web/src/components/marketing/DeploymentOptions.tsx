import { IconCloud, IconLock } from "../Icons";

export default function DeploymentOptions() {
  const options = [
    {
      Icon: IconCloud,
      title: "Cloud Trial",
      body: "Start in the browser. Upload code, run scans, see results. Best for evaluating whether we fit your workflow.",
      highlight: false,
    },
    {
      Icon: IconLock,
      title: "Run it yourself",
      body: "Deploy with Docker Compose in your own environment. The same engine, the same checks, your data.",
      highlight: true,
    },
  ];

  return (
    <section className="py-24 border-t border-slate-800/60">
      <div className="max-w-6xl mx-auto px-6">
        <div className="max-w-2xl mb-16">
          <p className="text-sm font-semibold text-sky-400 uppercase tracking-wider mb-3">
            Deployment
          </p>
          <h2 className="text-4xl md:text-5xl font-bold text-white tracking-tight mb-5">
            Try it in the cloud. Run it where you want.
          </h2>
          <p className="text-lg text-slate-400 leading-relaxed">
            The hosted trial gets you scanning in minutes. When you
            are ready, the same stack runs on your own machine with
            Docker Compose.
          </p>
        </div>

        <div className="grid gap-6 md:grid-cols-2">
          {options.map(({ Icon, title, body, highlight }) => (
            <div
              key={title}
              className={`rounded-2xl border p-8 ${
                highlight
                  ? "border-sky-500/40 bg-sky-500/5"
                  : "border-slate-800 bg-slate-900/40"
              }`}
            >
              <Icon className="w-8 h-8 text-sky-400 mb-5" />
              <h3 className="text-xl font-semibold text-white mb-3">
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
  );
}
