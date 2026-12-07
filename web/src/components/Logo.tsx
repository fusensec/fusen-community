export function LogoMark({ size = 36 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 48 48"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      <defs>
        {/* Ring gradient — subtle, wraps the F */}
        <linearGradient
          id="fusen-ring"
          x1="5"
          y1="24"
          x2="43"
          y2="24"
          gradientUnits="userSpaceOnUse"
        >
          <stop stopColor="#0ea5e9" />
          <stop offset="0.5" stopColor="#7dd3fc" />
          <stop offset="1" stopColor="#0ea5e9" />
        </linearGradient>

        {/* F gradient — bold, dominant */}
        <linearGradient
          id="fusen-f"
          x1="17"
          y1="14"
          x2="31"
          y2="34"
          gradientUnits="userSpaceOnUse"
        >
          <stop stopColor="#38bdf8" />
          <stop offset="1" stopColor="#0369a1" />
        </linearGradient>

        {/* Fusion nodes */}
        <radialGradient id="fusen-node">
          <stop offset="0" stopColor="#ffffff" />
          <stop offset="1" stopColor="#7dd3fc" />
        </radialGradient>
      </defs>

      {/* Top arc of ring — SAST */}
      <path
        d="M 6.15 17.50 A 19 19 0 0 1 41.85 17.50"
        stroke="url(#fusen-ring)"
        strokeWidth="3"
        strokeLinecap="round"
        fill="none"
      />

      {/* Bottom arc of ring — DAST */}
      <path
        d="M 41.85 30.50 A 19 19 0 0 1 6.15 30.50"
        stroke="url(#fusen-ring)"
        strokeWidth="3"
        strokeLinecap="round"
        fill="none"
      />

      {/* Fusion nodes where the arcs meet */}
      <circle cx="5" cy="24" r="3" fill="url(#fusen-node)" />
      <circle cx="43" cy="24" r="3" fill="url(#fusen-node)" />

      {/* The F — drawn inside the ring */}
      <rect x="17.5" y="14" width="4" height="20" rx="1.2" fill="url(#fusen-f)" />
      <rect x="17.5" y="14" width="13.5" height="4" rx="1.2" fill="url(#fusen-f)" />
      <rect x="17.5" y="22" width="10.5" height="4" rx="1.2" fill="url(#fusen-f)" />
    </svg>
  );
}

export function LogoFull({
  size = 36,
  showText = true,
}: {
  size?: number;
  showText?: boolean;
}) {
  return (
    <div className="flex items-center" style={{ gap: 0 }}>
      <LogoMark size={size} />
      {showText && (
        <span
          className="text-white"
          style={{
            fontSize: size * 0.66,
            fontWeight: 600,
            letterSpacing: "-0.035em",
            lineHeight: 1,
            marginLeft: -size * 0.15,
          }}
        >
          usen
        </span>
      )}
    </div>
  );
}

export function LogoMarkMono({
  size = 36,
  color = "#0B2545",
}: {
  size?: number;
  color?: string;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 48 48"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      <path
        d="M 6.15 17.50 A 19 19 0 0 1 41.85 17.50"
        stroke={color}
        strokeWidth="3"
        strokeLinecap="round"
        fill="none"
      />
      <path
        d="M 41.85 30.50 A 19 19 0 0 1 6.15 30.50"
        stroke={color}
        strokeWidth="3"
        strokeLinecap="round"
        fill="none"
      />
      <circle cx="5" cy="24" r="3" fill={color} />
      <circle cx="43" cy="24" r="3" fill={color} />
      <rect x="17.5" y="14" width="4" height="20" rx="1.2" fill={color} />
      <rect x="17.5" y="14" width="13.5" height="4" rx="1.2" fill={color} />
      <rect x="17.5" y="22" width="10.5" height="4" rx="1.2" fill={color} />
    </svg>
  );
}