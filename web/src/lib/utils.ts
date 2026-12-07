import clsx, { type ClassValue } from "clsx";

export function cn(...inputs: ClassValue[]) {
  return clsx(inputs);
}

export function fmtDate(iso: string | null | undefined): string {
  if (!iso) return "-";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function fmtDuration(seconds: number | null | undefined): string {
  if (seconds == null) return "-";
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  return `${m}m ${s}s`;
}

export function severityColor(sev: string): string {
  switch ((sev || "").toUpperCase()) {
    case "CRITICAL": return "bg-red-700 text-white";
    case "HIGH": return "bg-orange-600 text-white";
    case "MEDIUM": return "bg-yellow-600 text-black";
    case "LOW": return "bg-green-600 text-black";
    case "INFO": return "bg-sky-600 text-white";
    default: return "bg-slate-600 text-white";
  }
}

export function statusColor(status: string): string {
  switch ((status || "").toLowerCase()) {
    case "queued": return "bg-slate-600 text-slate-100";
    case "running": return "bg-sky-600 text-white animate-pulse";
    case "completed": return "bg-green-700 text-white";
    case "failed": return "bg-red-700 text-white";
    case "cancelled": return "bg-slate-700 text-slate-300";
    case "timeout": return "bg-orange-700 text-white";
    default: return "bg-slate-700 text-slate-300";
  }
}
