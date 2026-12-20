import axios, { AxiosError } from "axios";

export const API_BASE =
  (import.meta.env.VITE_API_BASE as string) || "/api/v1";

export const api = axios.create({
  baseURL: API_BASE,
  withCredentials: true,
  timeout: 30_000,
});

// A 401 on any application API call means the session expired. Force a
// clean redirect to the login page instead of rendering empty data.
api.interceptors.response.use(
  (response) => response,
  (error) => {
    const status = error?.response?.status;
    const url = String(error?.config?.url || "");
    if (status === 401 && !url.includes("/auth/")) {
      const target = window.location.pathname + window.location.search;
      const next = encodeURIComponent(target);
      window.location.assign(`/login?reason=expired&next=${next}`);
    }
    return Promise.reject(error);
  },
);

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
  if (e?.code === "ECONNABORTED" || /timeout/i.test(e?.message || "")) {
    return "The server took too long to respond. The scan may still " +
      "have been queued — check the scans list before retrying.";
  }
  if (!e?.response) {
    return "Cannot reach the server. Check your connection and try again.";
  }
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
  worker_concurrency_by_queue?: Record<string, number>;
  queue_depth_by_queue?: Record<string, number>;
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
  // Login can be slow when the API/DB or the network is loaded.
  const r = await api.post("/auth/login", data, { timeout: 120_000 });
  return r.data as {
    mfa_required: boolean;
    mfa_token?: string | null;
    user?: any;
  };
}
export async function logout() { await api.post("/auth/logout"); }
export async function me() {
  const r = await api.get("/auth/me");
  return r.data as { user: User };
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
// Queue
// ---------------------------------------------------------------------
export async function queueStatus() {
  const r = await api.get("/queue/status");
  return r.data as QueueStatus;
}

// ---------------------------------------------------------------------
// Scans
// ---------------------------------------------------------------------
export async function listScans(limit = 50, offset = 0, orgId?: string) {
  const r = await api.get("/scans", {
    params: { limit, offset, org_id: orgId || undefined },
  });
  return r.data as { items: Scan[]; total: number; limit: number; offset: number };
}
export async function getScan(id: string) {
  const r = await api.get(`/scans/${id}`);
  return r.data as ScanDetail;
}
export type ScanConfigPayload = Record<string, unknown>;

export async function uploadScan(
  file: File, scanType: string, scanConfig?: ScanConfigPayload,
  repoName?: string, orgId?: string,
) {
  const fd = new FormData();
  fd.append("file", file);
  fd.append("scan_type", scanType);
  fd.append("repo_name", repoName || "");
  if (orgId) fd.append("org_id", orgId);
  fd.append("scan_config", JSON.stringify(scanConfig || {}));
  const r = await api.post("/scans/upload", fd, {
    headers: { "Content-Type": "multipart/form-data" }, timeout: 300_000,
  });
  return r.data as Scan;
}
const _imageIdempotency = new Map<string, string>();
export async function imageScan(
  imageRef: string, scanConfig?: ScanConfigPayload, repoName?: string,
  orgId?: string,
) {
  // Submit only queues the scan (pull + Trivy run in the worker);
  // 60s covers a slow queue, not the scan itself. The idempotency
  // key survives a timeout+retry so the backend returns the same
  // scan instead of creating a duplicate; cleared on success so an
  // intentional re-scan gets a fresh key.
  const cacheKey = `${imageRef}|${repoName || ""}`;
  if (!_imageIdempotency.has(cacheKey)) {
    _imageIdempotency.set(
      cacheKey,
      globalThis.crypto?.randomUUID?.() ||
        `${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
  }
  const r = await api.post("/scans/image", {
    image_ref: imageRef, repo_name: repoName || imageRef,
    org_id: orgId || undefined,
    scan_config: scanConfig || {},
    idempotency_key: _imageIdempotency.get(cacheKey),
  }, { timeout: 60_000 });
  _imageIdempotency.delete(cacheKey);
  return r.data as Scan;
}

export async function urlScan(
  url: string, scanType = "dast", scanConfig?: ScanConfigPayload,
  repoName?: string, orgId?: string,
) {
  const r = await api.post("/scans/url", {
    url, scan_type: scanType, repo_name: repoName || url,
    org_id: orgId || undefined,
    scan_config: scanConfig || {},
  });
  return r.data as Scan;
}
export async function combinedScan(
  file: File, url: string, scanConfig?: ScanConfigPayload,
  repoName?: string, orgId?: string,
) {
  const fd = new FormData();
  fd.append("file", file);
  fd.append("url", url);
  fd.append("repo_name", repoName || "");
  if (orgId) fd.append("org_id", orgId);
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

export async function setWorkerConcurrency(concurrency: number, queue = "scanner") {
  const r = await api.put("/admin/worker-concurrency", { concurrency, queue });
  return r.data as {
    queue: string;
    worker_concurrency: number;
    all: Record<string, number>;
  };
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

// ---------------------------------------------------------------------
// Dashboard / vulnerabilities / organisations
// ---------------------------------------------------------------------
export type DashboardSummary = {
  total_scans: number;
  total_findings: number;
  open_findings: number;
  risk_score: number;
  by_severity: Record<string, number>;
  by_status: Record<string, number>;
  by_source: Record<string, number>;
  organizations: Array<{
    org_id: string; name: string; slug: string;
    risk_score: number; open_findings: number; total_findings: number;
  }>;
  recent_scans: Array<{
    id: string; type: string; status: string;
    repo_name: string | null; created_at: string | null;
  }>;
};

export type FindingItem = {
  id: string;
  scan_id: string;
  repo_name: string | null;
  org_id: string | null;
  scan_type: string;
  rule_id: string;
  source: string;
  severity: string;
  status: string;
  file_path: string | null;
  url: string | null;
  description: string;
  mitigation: string;
  cwe: string[];
  created_at: string | null;
  resolution_note: string;
};

export type RepositoryStat = {
  name: string;
  scan_count: number;
  last_scan_at: string | null;
  open_findings: number;
  risk_score: number;
};

export type OrgItem = {
  id: string; name: string; slug: string; is_active: boolean;
};

export async function dashboardSummary(orgId?: string): Promise<DashboardSummary> {
  const r = await api.get("/dashboard/summary", {
    params: { org_id: orgId || undefined },
  });
  return r.data;
}

export async function listFindings(params: {
  severity?: string; status?: string; source?: string;
  repo?: string; org_id?: string; search?: string;
  limit?: number; offset?: number;
} = {}): Promise<{ items: FindingItem[]; total: number }> {
  const r = await api.get("/dashboard/findings", { params });
  return r.data;
}

export async function setFindingStatus(
  id: string, status: "OPEN" | "RESOLVED" | "FALSE_POSITIVE", note = "",
) {
  const r = await api.patch(`/dashboard/findings/${id}/status`, { status, note });
  return r.data as { id: string; status: string };
}

export async function listRepositories(orgId?: string): Promise<RepositoryStat[]> {
  const r = await api.get("/dashboard/repositories", {
    params: { org_id: orgId || undefined },
  });
  return r.data;
}

export async function listOrganizations(): Promise<OrgItem[]> {
  const r = await api.get("/dashboard/organizations");
  return r.data;
}

export async function deleteOrganization(id: string): Promise<void> {
  await api.delete(`/dashboard/organizations/${id}`);
}

export async function createOrganization(name: string, slug: string) {
  const r = await api.post("/dashboard/organizations", { name, slug });
  return r.data as OrgItem;
}
