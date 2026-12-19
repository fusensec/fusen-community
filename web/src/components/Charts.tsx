import React from "react";
import { SEVERITY_HEX } from "../lib/severityColors";

export type Slice = { label: string; value: number; color: string };

// Severity slices use the report palette; generic slices fall back to it too.
const PALETTE = [
  "#7A0B1F", "#C0392B", "#E67E22", "#B7950B", "#3498DB", "#7F8C8D", "#0B2545",
];

function total(data: Slice[]): number {
  return data.reduce((sum, d) => sum + Math.max(0, d.value), 0);
}

export function DonutChart({
  data, size = 180, thickness = 22, centerLabel,
}: {
  data: Slice[];
  size?: number;
  thickness?: number;
  centerLabel?: string;
}) {
  const sum = total(data);
  const radius = (size - thickness) / 2;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;

  return (
    <div className="flex flex-wrap items-center gap-5">
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <circle
          cx={size / 2} cy={size / 2} r={radius}
          fill="none" stroke="#1e293b" strokeWidth={thickness}
        />
        {sum > 0 && data.filter((d) => d.value > 0).map((d, i) => {
          const fraction = d.value / sum;
          const length = fraction * circumference;
          const el = (
            <circle
              key={d.label}
              cx={size / 2} cy={size / 2} r={radius}
              fill="none" stroke={d.color || PALETTE[i % PALETTE.length]}
              strokeWidth={thickness}
              strokeDasharray={`${length} ${circumference - length}`}
              strokeDashoffset={-offset}
              transform={`rotate(-90 ${size / 2} ${size / 2})`}
            />
          );
          offset += length;
          return el;
        })}
        <text
          x={size / 2} y={size / 2 - 4}
          textAnchor="middle" fill="#f8fafc" fontSize="22" fontWeight="bold"
        >
          {sum}
        </text>
        <text
          x={size / 2} y={size / 2 + 16}
          textAnchor="middle" fill="#94a3b8" fontSize="11"
        >
          {centerLabel || "total"}
        </text>
      </svg>
      <div className="space-y-1 text-xs">
        {data.map((d, i) => (
          <div key={d.label} className="flex items-center gap-2">
            <span
              className="inline-block h-2.5 w-2.5 rounded-sm"
              style={{ background: d.color || PALETTE[i % PALETTE.length] }}
            />
            <span className="w-24 text-slate-400">{d.label}</span>
            <span className="font-semibold text-white">{d.value}</span>
            <span className="text-slate-500">
              {sum ? Math.round((d.value / sum) * 100) : 0}%
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function Bars({ data, max = 100 }: { data: Slice[]; max?: number }) {
  const ceiling = Math.max(max, ...data.map((d) => d.value), 1);
  return (
    <div className="space-y-2">
      {data.length === 0 && <p className="text-xs text-slate-500">No data.</p>}
      {data.map((d, i) => (
        <div key={d.label} className="space-y-1">
          <div className="flex justify-between text-xs">
            <span className="text-slate-300 truncate" title={d.label}>{d.label}</span>
            <span className="font-semibold text-white">{d.value}</span>
          </div>
          <div className="h-2 w-full rounded bg-slate-800">
            <div
              className="h-2 rounded"
              style={{
                width: `${Math.min(100, (d.value / ceiling) * 100)}%`,
                background: d.color || PALETTE[i % PALETTE.length],
              }}
            />
          </div>
        </div>
      ))}
    </div>
  );
}

export function StackedBar({ data }: { data: Slice[] }) {
  const sum = total(data);
  return (
    <div className="space-y-2">
      <div className="flex h-4 w-full overflow-hidden rounded bg-slate-800">
        {sum > 0 && data.filter((d) => d.value > 0).map((d, i) => (
          <div
            key={d.label}
            title={`${d.label}: ${d.value}`}
            style={{
              width: `${(d.value / sum) * 100}%`,
              background: d.color || PALETTE[i % PALETTE.length],
            }}
          />
        ))}
      </div>
      <div className="flex flex-wrap gap-3 text-xs text-slate-400">
        {data.map((d, i) => (
          <span key={d.label} className="inline-flex items-center gap-1">
            <span
              className="inline-block h-2 w-2 rounded-sm"
              style={{ background: d.color || PALETTE[i % PALETTE.length] }}
            />
            {d.label} ({d.value})
          </span>
        ))}
      </div>
    </div>
  );
}

export function RiskGauge({ value }: { value: number }) {
  const pct = Math.max(0, Math.min(100, value));
  const radius = 68;
  const circumference = Math.PI * radius;
  const filled = (pct / 100) * circumference;
  const color = pct >= 60 ? "#ef4444" : pct >= 30 ? "#f59e0b" : "#22c55e";

  return (
    <div className="flex items-center gap-4">
      <svg width="170" height="100" viewBox="0 0 170 100">
        <path
          d="M 17 85 A 68 68 0 0 1 153 85"
          fill="none" stroke="#1e293b" strokeWidth="16" strokeLinecap="round"
        />
        <path
          d="M 17 85 A 68 68 0 0 1 153 85"
          fill="none" stroke={color} strokeWidth="16" strokeLinecap="round"
          strokeDasharray={`${filled} ${circumference}`}
        />
        <text x="85" y="72" textAnchor="middle" fill="#f8fafc" fontSize="24" fontWeight="bold">
          {pct}
        </text>
        <text x="85" y="90" textAnchor="middle" fill="#94a3b8" fontSize="10">
          risk / 100
        </text>
      </svg>
      <div className="text-xs text-slate-400">
        <p>Weighted from open findings:</p>
        <p>CRITICAL 10 · HIGH 7 · MEDIUM 4 · LOW 1</p>
        <p className="mt-1">Capped at 100.</p>
      </div>
    </div>
  );
}

export function countBy(list: Array<{ type?: string }>): Record<string, number> {
  const out: Record<string, number> = {};
  for (const item of list || []) {
    const key = String(item.type || "unknown").toUpperCase();
    out[key] = (out[key] || 0) + 1;
  }
  return out;
}

export function toSlices(
  record: Record<string, number> | undefined,
  labels?: Record<string, string>,
): Slice[] {
  return Object.entries(record || {})
    .map(([key, value], i) => {
      const sev = String(key || "").toUpperCase();
      return {
        label: labels?.[key] || key.charAt(0) + key.slice(1).toLowerCase(),
        value: Number(value) || 0,
        color: sev in SEVERITY_HEX
          ? SEVERITY_HEX[sev]
          : PALETTE[i % PALETTE.length],
      };
    })
    .sort((a, b) => b.value - a.value);
}

