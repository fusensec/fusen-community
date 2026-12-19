import type { Scan } from "./api";

/**
 * Human-readable "source" for a scan.
 *
 * - Upload scans (SAST / SCA / SECRETS / COMBINED): the uploaded filename
 * - URL scans (DAST): the target URL
 * - Image scans: the image reference / registry URL
 * - Fallbacks: the raw source_ref, then "-"
 */
export function scanSource(scan: Scan): string {
  const meta = (scan.source_meta || {}) as Record<string, unknown>;

  // Image scans store the reference/URL in source_meta.image_ref. Some
  // records have an empty source_ref, so prefer this for every source type.
  const imageRef = meta.image_ref;
  if (typeof imageRef === "string" && imageRef.trim()) return imageRef.trim();

  if (scan.source_type === "upload") {
    const name = meta.filename;
    if (typeof name === "string" && name) return name;
    if (scan.source_ref) return scan.source_ref;
    return "-";
  }

  if (scan.source_type === "url") {
    // Prefer the URL list, then source_ref
    const urls = meta.urls;
    if (Array.isArray(urls) && urls.length > 0) {
      const first = String(urls[0]);
      return first;
    }
    if (scan.source_ref) return scan.source_ref;
    return "-";
  }

  return scan.source_ref || "-";
}


export function truncateSource(value: string, max = 42): string {
  if (!value) return "-";
  return value.length <= max ? value : value.slice(0, max - 3) + "...";
}
