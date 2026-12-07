export function SkeletonLine({
  width = "100%",
  height = "1rem",
}: {
  width?: string;
  height?: string;
}) {
  return (
    <div
      className="bg-slate-800 rounded animate-pulse"
      style={{ width, height }}
    />
  );
}

export function SkeletonCard({ rows = 3 }: { rows?: number }) {
  return (
    <div className="card space-y-3">
      <SkeletonLine width="40%" height="1.5rem" />
      {Array.from({ length: rows }).map((_, i) => (
        <SkeletonLine key={i} width={`${100 - i * 10}%`} />
      ))}
    </div>
  );
}

export function SkeletonTable({ rows = 5 }: { rows?: number }) {
  return (
    <div className="card">
      <div className="space-y-3">
        <SkeletonLine width="30%" height="1.5rem" />
        <div className="border-t border-slate-800 pt-3 space-y-3">
          {Array.from({ length: rows }).map((_, i) => (
            <div key={i} className="flex gap-4">
              <SkeletonLine width="15%" />
              <SkeletonLine width="40%" />
              <SkeletonLine width="15%" />
              <SkeletonLine width="20%" />
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export function SkeletonKpis({ count = 4 }: { count?: number }) {
  return (
    <div className="grid md:grid-cols-4 gap-4">
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className="card">
          <SkeletonLine width="60%" height="0.75rem" />
          <div className="mt-3">
            <SkeletonLine width="40%" height="1.75rem" />
          </div>
        </div>
      ))}
    </div>
  );
}
