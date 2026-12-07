import axios, { AxiosError } from "axios";

export const API_BASE =
  (import.meta.env.VITE_API_BASE as string) || "/api/v1";

export const api = axios.create({
  baseURL: API_BASE,
  withCredentials: true,
  timeout: 30_000,
});

export function extractError(err: unknown, fallback = "Request failed"): string {
  const e = err as AxiosError<any>;
  const detail = e?.response?.data?.detail;

  // --- 1. Plain string detail (HTTPException) ---------------------
  if (typeof detail === "string" && detail.trim()) {
    return detail;
  }

  // --- 2. FastAPI 422: detail is an array of validation errors ----
  if (Array.isArray(detail) && detail.length > 0) {
    const first = detail[0] as {
      loc?: (string | number)[];
      msg?: string;
      type?: string;
    };
    const raw = String(first?.msg ?? "").trim();
    const field = String(first?.loc?.slice(-1)[0] ?? "");
    const lower = raw.toLowerCase();

    // Email validation. Pydantic's wording ("The part after the
    // @-sign is not valid. It should have a period.") leaks its
    // internal validator name and is too technical for end users.
    if (field === "email" || lower.includes("email address")) {
      return "Please enter a valid email address.";
    }

    // Password min length. Pydantic: "String should have at least
    // 8 characters". Reshape into a sentence that names the rule.
    if (field === "password" || field === "new_password") {
      const m = raw.match(/at least\s+(\d+)\s+character/i);
      if (m) return `Password must be at least ${m[1]} characters.`;
    }

    // Generic fallback: strip the "Value error, " prefix Pydantic
    // prepends, capitalize the first letter. Result is still
    // readable even for fields we didn't special-case.
    const cleaned = raw.replace(/^value error,\s*/i, "").trim();
    if (cleaned) {
      return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
    }
  }

  // --- 3. Axios / network -----------------------------------------
  if (e?.message) return e.message;
  return fallback;
}

export type User = {
  id: string;
  email: string;
  full_name: string;
  company: string | null;
  email_verified: boolean;
  is_admin: boolean;
  status: string;
  created_at: string;
  last_login_at: string | null;
};

export type Trial = {
  id: string;
  status: string;
  started_at: string;
  expires_at: string;
  converted_at: string | null;
  sast_scans_used: number;
  dast_scans_used: number;
  combined_scans_used: number;
  sca_scans_used: number;
  secrets_scans_used: number;
  max_sast_scans?: number;
  max_dast_scans?: number;
  max_combined_scans?: number;
  max_sca_scans?: number;
  max_secrets_scans?: number;
  override_limits?: Record<string, unknown> | null;
  notes?: string;
};

export type GlobalConfig = {
  trial_duration_days: number;
  max_sast_scans: number;
  max_dast_scans: number;
  max_combined_scans: number;
  max_sca_scans: number;
  max_secrets_scans: number;
  allowed_scan_types: string[];
  max_source_upload_mb: number;
  max_dast_targets_per_scan: number;
  max_dast_crawl_pages: number;
  max_scan_duration_min_sast: number;
  max_scan_duration_min_dast: number;
  max_scan_duration_min_combined: number;
  max_queued_scans_per_user: number;
  worker_concurrency: number;
  enable_llm_enrichment: boolean;
  enable_correlation: boolean;
  enable_pdf_reports: boolean;
  enable_json_reports: boolean;
  data_retention_days_after_expiry: number;
};

export type TrialStatus = Trial & {
  days_remaining: number;
  limits: GlobalConfig;
};

export type Finding = {
  id: string;
  source: string;
  rule_id: string;
  category: string;
  severity: string;
  confidence: string;
  verdict: string;
  file_path: string | null;
  start_line: number | null;
  url: string | null;
  field_name: string | null;
  cwe: string[];
  owasp: string[];
  description: string;
  mitigation: string;
  code_snippet?: string | null;
  correlated: boolean;
  correlation_id: string | null;
};

export type Correlation = {
  id: string;
  primary_finding_id: string;
  secondary_finding_id: string;
  combined_title: string;
  combined_severity: string;
  combined_description: string;
  combined_mitigation: string;
  confidence_score: number;
  match_signals: Record<string, unknown>;
};

export type Scan = {
  id: string;
  type: string;
  status: string;
  source_type: string;
  source_ref: string;
  source_meta: Record<string, any>;
  scan_config: Record<string, any>;
  queued_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  duration_seconds: number | null;
  summary: Record<string, any>;
  threshold_hit: boolean;
  warnings: string[];
  error_message: string;
  created_at: string;
  // --- Report availability -----------------------------------------
  // Set by the backend from the report S3 keys. Older backends that
  // don't send these fall back to undefined, which the frontend
  // treats optimistically (show the button). An explicit false from
  // a new backend hides the button for that specific report.
  has_pdf?: boolean;
  has_json?: boolean;
  has_correlated_pdf?: boolean;
  has_sast_pdf?: boolean;
  has_dast_pdf?: boolean;
  has_sast_json?: boolean;
  has_dast_json?: boolean;
};

export type ScanDetail = Scan & {
  queue_position: number | null;
  progress: {
    stage: string;
    current: number;
    total: number;
    message: string;
    findings_so_far: number;
    updated_at: string;
  } | null;
  findings: Finding[];
  correlations: Correlation[];
};

export type QueueStatus = {
  queue_length: number;
  running: { job_id: string; scan_id: string; started_at: string | null } | null;
  eta_seconds: number | null;
  your_position: number | null;
  worker_concurrency?: number;
  workers_alive?: number;
};

// ---------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------
export async function signup(data: {
  email: string;
  password: string;
  full_name?: string;
  company?: string;
  accept_terms?: boolean;
}) {
  const r = await api.post("/auth/signup", data);
  return r.data;
}
export async function login(data: { email: string; password: string }) {
  const r = await api.post("/auth/login", data);
  return r.data as {
    mfa_required: boolean;
    mfa_token?: string | null;
    user?: any;
    trial?: any;
  };
}
export async function logout() { await api.post("/auth/logout"); }
export async function me() {
  const r = await api.get("/auth/me");
  return r.data as { user: User; trial: Trial };
}
export async function verifyEmail(token: string) {
  const r = await api.post("/auth/verify-email", { token }); return r.data;
}
export async function resendVerification(email: string) {
  const r = await api.post("/auth/resend-verification", { email }); return r.data;
}
export async function forgotPassword(email: string) {
  const r = await api.post("/auth/forgot-password", { email }); return r.data;
}
export async function resetPassword(token: string, new_password: string) {
  const r = await api.post("/auth/reset-password", { token, new_password }); return r.data;
}

// ---------------------------------------------------------------------
// Trial / queue
// ---------------------------------------------------------------------
export async function getTrial() {
  const r = await api.get("/trial");
  return r.data as TrialStatus;
}
export async function queueStatus() {
  const r = await api.get("/queue/status");
  return r.data as QueueStatus;
}

// ---------------------------------------------------------------------
// Scans
// ---------------------------------------------------------------------
export async function listScans(limit = 50, offset = 0) {
  const r = await api.get("/scans", { params: { limit, offset } });
  return r.data as { items: Scan[]; total: number; limit: number; offset: number };
}
export async function getScan(id: string) {
  const r = await api.get(`/scans/${id}`);
  return r.data as ScanDetail;
}
export type ScanConfigPayload = Record<string, unknown>;

export async function uploadScan(
  file: File, scanType: string, scanConfig?: ScanConfigPayload,
) {
  const fd = new FormData();
  fd.append("file", file);
  fd.append("scan_type", scanType);
  fd.append("scan_config", JSON.stringify(scanConfig || {}));
  const r = await api.post("/scans/upload", fd, {
    headers: { "Content-Type": "multipart/form-data" }, timeout: 300_000,
  });
  return r.data as Scan;
}
export async function urlScan(
  url: string, scanType = "dast", scanConfig?: ScanConfigPayload,
) {
  const r = await api.post("/scans/url", {
    url, scan_type: scanType, scan_config: scanConfig || {},
  });
  return r.data as Scan;
}
export async function combinedScan(
  file: File, url: string, scanConfig?: ScanConfigPayload,
) {
  const fd = new FormData();
  fd.append("file", file);
  fd.append("url", url);
  fd.append("scan_config", JSON.stringify(scanConfig || {}));
  const r = await api.post("/scans/combined", fd, {
    headers: { "Content-Type": "multipart/form-data" }, timeout: 300_000,
  });
  return r.data as Scan;
}
export async function cancelScan(id: string) {
  const r = await api.post(`/scans/${id}/cancel`); return r.data as Scan;
}
export async function deleteScan(id: string) { await api.delete(`/scans/${id}`); }

// ---------------------------------------------------------------------
// Scan feedback
// ---------------------------------------------------------------------
export type ScanFeedback = {
  id: number;
  scan_id: string;
  rating: number;
  comment: string;
  created_at: string;
};

export async function submitScanFeedback(
  scanId: string,
  rating: number,
  comment: string,
) {
  const r = await api.post(`/scans/${scanId}/feedback`, {
    rating,
    comment,
  });
  return r.data as ScanFeedback;
}

export async function getScanFeedback(scanId: string) {
  const r = await api.get(`/scans/${scanId}/feedback`);
  return r.data as ScanFeedback | null;
}

// ---------------------------------------------------------------------
// Admin
// ---------------------------------------------------------------------
export async function adminGetConfig() {
  const r = await api.get("/admin/config");
  return r.data as GlobalConfig;
}
export async function adminUpdateConfig(patch: Partial<GlobalConfig>) {
  const r = await api.put("/admin/config", patch);
  return r.data as GlobalConfig;
}
export async function adminListTrials(status?: string) {
  const r = await api.get("/admin/trials", { params: status ? { status } : {} });
  return r.data as { items: Array<Trial & { user: User }>; total: number; };
}
export async function adminPatchTrial(id: string, patch: Record<string, any>) {
  const r = await api.patch(`/admin/trials/${id}`, patch); return r.data;
}

export type AdminScanItem = {
  id: string;
  type: string;
  status: string;
  source_type: string;
  source_ref: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  duration_seconds: number | null;
  error_message: string;
  total_findings: number;
  user: {
    id: string;
    email: string;
    company: string | null;
  };
};

export async function adminListScans(params?: {
  status?: string;
  type?: string;
  email?: string;
  limit?: number;
  offset?: number;
}) {
  const r = await api.get("/admin/scans", { params });
  return r.data as {
    items: AdminScanItem[];
    total: number;
    limit: number;
    offset: number;
  };
}

export type AdminFeedbackItem = {
  id: number;
  rating: number;
  comment: string;
  created_at: string;
  scan_id: string;
  scan_type: string;
  user_email: string;
  user_company: string | null;
};

export async function adminListFeedback() {
  const r = await api.get("/admin/feedback");
  return r.data as { items: AdminFeedbackItem[] };
}

export type AdminSurveyItem = {
  id: number;
  rating: number | null;
  nps: number | null;
  reason: string;
  comment: string;
  would_recommend: boolean | null;
  submitted_at: string | null;
  created_at: string;
  user_email: string;
  user_company: string | null;
};

export async function adminListSurveys(onlySubmitted = false) {
  const r = await api.get("/admin/surveys", {
    params: onlySubmitted ? { only_submitted: true } : {},
  });
  return r.data as { items: AdminSurveyItem[] };
}

// ---------------------------------------------------------------------
// Support tickets
// ---------------------------------------------------------------------
export type SupportTicket = {
  id: number;
  subject: string;
  category: string;
  message: string;
  status: string;
  priority: string;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
};

export type SupportTicketAdmin = SupportTicket & {
  email: string;
  full_name: string;
  company: string;
  source: string;
  actor_ip: string;
  admin_notes: string;
};

export async function createSupportTicket(data: {
  subject: string;
  category: string;
  message: string;
  email?: string;
  full_name?: string;
  company?: string;
}) {
  const r = await api.post("/support", data);
  return r.data as SupportTicket;
}

export async function listMySupportTickets() {
  const r = await api.get("/support/mine");
  return r.data as SupportTicket[];
}

export async function adminListSupportTickets(status?: string) {
  const r = await api.get("/admin/support", {
    params: status ? { status } : {},
  });
  return r.data as { items: SupportTicketAdmin[]; total: number };
}

export async function adminPatchSupportTicket(
  id: number,
  patch: { status?: string; priority?: string; admin_notes?: string },
) {
  const r = await api.patch(`/admin/support/${id}`, patch);
  return r.data as SupportTicketAdmin;
}

export async function adminReplyToTicket(id: number, message: string) {
  const r = await api.post(`/admin/support/${id}/reply`, { message });
  return r.data as SupportTicketAdmin;
}

export type MFAStatus = {
  enabled: boolean;
  verified_at: string | null;
  backup_codes_remaining: number;
};

export type MFASetup = {
  secret: string;
  otpauth_url: string;
  qr_data_url: string;
  backup_codes: string[];
};

export async function getMFAStatus() {
  const r = await api.get("/auth/mfa/status");
  return r.data as MFAStatus;
}

export async function setupMFA() {
  const r = await api.post("/auth/mfa/setup");
  return r.data as MFASetup;
}

export async function enableMFA(code: string) {
  const r = await api.post("/auth/mfa/enable", { code });
  return r.data as MFAStatus;
}

export async function disableMFA(password: string) {
  const r = await api.post("/auth/mfa/disable", { password });
  return r.data as MFAStatus;
}

export async function verifyMFA(mfa_token: string, code: string) {
  const r = await api.post("/auth/mfa/verify", { mfa_token, code });
  return r.data as {
    mfa_required: boolean;
    mfa_token?: string | null;
    user?: any;
    trial?: any;
  };
}
// ---------------------------------------------------------------------
// API keys
// ---------------------------------------------------------------------
export type ApiKey = {
  id: string;
  name: string;
  last_four: string;
  scope: "read" | "scan" | "admin" | string;
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
};

export type ApiKeyCreated = ApiKey & {
  // Returned exactly once. Not recoverable.
  key: string;
};

export async function listApiKeys() {
  const r = await api.get("/auth/api-keys");
  return r.data as ApiKey[];
}

export async function createApiKey(data: {
  name: string;
  scope: "read" | "scan" | "admin";
  expires_at?: string | null;
}) {
  const r = await api.post("/auth/api-keys", data);
  return r.data as ApiKeyCreated;
}

export async function revokeApiKey(id: string) {
  await api.delete(`/auth/api-keys/${id}`);
}
