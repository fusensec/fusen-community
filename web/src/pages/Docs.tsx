import { Link } from "react-router-dom";


const DOCS_CSS = `
.docs-shell { color: #cbd5e1; line-height: 1.7; }
.docs-shell h1 { color: #f1f5f9; letter-spacing: -0.01em; }
.docs-shell h2 { color: #e2e8f0; }
.docs-shell a { color: #7dd3fc; }
.docs-card {
  background: linear-gradient(180deg, #0f172a 0%, #0b1220 100%);
  border: 1px solid #1e293b;
  border-radius: 12px;
  padding: 20px 22px;
}
.docs-toc a {
  display: block;
  padding: 6px 10px;
  border-radius: 8px;
  color: #cbd5e1;
  background: rgba(30, 41, 59, 0.45);
  transition: background .15s ease, color .15s ease;
}
.docs-toc a:hover { background: rgba(14, 165, 233, 0.16); color: #e0f2fe; }
.docs-code {
  position: relative;
  background: #0a1020;
  border: 1px solid #1e293b;
  border-radius: 10px;
  padding: 18px;
  color: #cbd5e1;
  font-size: 12px;
  line-height: 1.6;
}
.docs-code::before {
  content: "";
  position: absolute;
  top: 8px; left: 10px;
  width: 8px; height: 8px; border-radius: 50%;
  background: #ef4444;
  box-shadow: 14px 0 0 #f59e0b, 28px 0 0 #22c55e;
}
.docs-callout {
  border-left: 4px solid #38bdf8;
  background: rgba(14, 165, 233, 0.08);
  border-radius: 8px;
  padding: 12px 16px;
  color: #cbd5e1;
}
.docs-img {
  width: 100%;
  border: 1px solid #243044;
  border-radius: 10px;
  background: #020617;
}
`;

function DocsStyles() { return <style>{DOCS_CSS}</style>; }

const EDITION = "Community";

function Code({ children }: { children: string }) {
  return (
    <pre className="docs-code overflow-x-auto">
      <code>{children}</code>
    </pre>
  );
}

function slug(title: string): string {
  return title
    .replace(/^\d+\.\s*/, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "");
}

function Section({
  title, children, edition,
}: {
  title: string;
  children: React.ReactNode;
  edition?: "all" | "enterprise";
}) {
  const lower = title.toLowerCase();
  const border = /troubleshoot|error/i.test(lower)
    ? "border-l-red-500"
    : /ci\/cd|api|integration|token/i.test(lower)
    ? "border-l-violet-500"
    : /config|sast|dast|environment|llm|https/i.test(lower)
    ? "border-l-amber-500"
    : /gui|step-by-step|quick/i.test(lower)
    ? "border-l-emerald-500"
    : "border-l-sky-500";
  return (
    <section id={slug(title)} className={`docs-card space-y-3 border-l-4 ${border}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-lg font-semibold text-white">{title}</h2>
        {edition === "enterprise" && (
          <span className="rounded bg-amber-500/20 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-amber-300">
            Enterprise
          </span>
        )}
        {edition === "all" && (
          <span className="rounded bg-emerald-500/20 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-emerald-300">
            All editions
          </span>
        )}
        <a
          href="#docs-top"
          className="ml-auto text-[11px] text-slate-400 hover:text-sky-300"
        >
          Back to top ↑
        </a>
      </div>
     {children}
    </section>
  );
}

function P({ children }: { children: React.ReactNode }) {
  return <p className="text-sm leading-relaxed text-slate-300">{children}</p>;
}

export default function Docs() {
  return (
    <>
    <DocsStyles />
    <div id="docs-top" className="mx-auto max-w-5xl docs-shell space-y-6">
      <div className="card border-sky-800/60">
        <h1 className="text-2xl font-bold text-white">Fusen documentation</h1>
        <p className="mt-2 text-sm text-slate-300">
          You are viewing the <span className="font-semibold text-sky-400">{EDITION}</span> guide.
          The table compares the two main editions: Community (open source) and
          Enterprise. Capabilities marked Enterprise only are not in Community.
        </p>
      </div>

       <div className="card docs-toc">
        <h2 className="mb-3 text-lg font-semibold text-white">On this page</h2>
        <p className="mb-3 text-xs text-slate-400">Normal reading order: start → configure → run → integrate → troubleshoot.</p>
        <div className="grid gap-1 sm:grid-cols-2 lg:grid-cols-3">
          <a href="#screenshots-and-example" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">★ Screenshots & example</a>
          <a href="#quick-start" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">1. Quick start</a>
          <a href="#step-by-step-first-scan-and-triage" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">2. First scan & triage</a>
          <a href="#web-gui-and-cloud-service" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">3. Web GUI & cloud service</a>
          <a href="#cli-commands-in-detail" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">4. CLI commands</a>
          <a href="#cli-api-mode-vs-local-mode" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">5. CLI API mode</a>
          <a href="#feature-availability-community-vs-enterprise" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">6. Feature availability</a>
          <a href="#system-requirements-and-deployment-options" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">7. System requirements</a>
          <a href="#required-resources-and-scaling" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">8. Resources & scaling</a>
          <a href="#configuration-reference" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">9. Configuration</a>
          <a href="#sast-configuration-in-detail-config-sastconfig-yaml" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">10. SAST config</a>
          <a href="#dast-configuration-in-detail-config-dastconfig-yaml-dastconfig-quick-yaml" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">11. DAST config</a>
          <a href="#environment-env-reference" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">12. Environment (.env)</a>
          <a href="#llm-settings-in-detail" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">13. LLM settings</a>
          <a href="#https-tls-setup" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">14. HTTPS / TLS</a>
          <a href="#private-registry-images" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">15. Private registry</a>
          <a href="#advanced-capabilities" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">16. Advanced capabilities</a>
          <a href="#extending-the-tool-rules-profiles-and-plugins" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">17. Extending the tool</a>
          <a href="#ci-cd-integration" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">18. CI/CD</a>
          <a href="#tokens-accounts-and-access-control" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">19. Tokens & access</a>
          <a href="#rest-api-reference" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">20. REST API</a>
          <a href="#integrations-and-extending-the-platform" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">21. Integrations</a>
          <a href="#diagrams-and-screenshots" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">22. Diagrams & screenshots</a>
          <a href="#oob--interactsh-server-enterprise" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">OOB server (Enterprise)</a>
          <a href="#troubleshooting" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">23. Troubleshooting</a>
          <a href="#more-help" className="block rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 hover:text-white">24. More help</a>
        </div>
      </div>

      <Section title="Screenshots & Example" edition="all">
        <P>
          A quick visual tour of Fusen: a real CLI scan flow and a dashboard view with proof-backed findings.
        </P>
        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-sky-300">CLI scan (colored output example)</p>
            <img src="/images/cli-scan.svg" alt="Fusen CLI scan example" className="docs-img" />
          </div>
          <div>
            <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-sky-300">Dashboard (findings + proof)</p>
            <img src="/images/dashboard.svg" alt="Fusen dashboard example" className="docs-img" />
          </div>
        </div>
        <div className="docs-callout text-sm">
          <strong className="text-sky-300">Quick example:</strong> run a safe first scan, review confirmed evidence, then export a report.
        </div>
        <Code>{`# 1) Quick first scan (DAST)
fusen dast https://demo.example.com --profile quick

# 2) Scan local source code (SAST)
fusen sast /path/to/your/project

# 3) Full scan + report (SAST + DAST)
fusen combine /path/to/your/project https://demo.example.com --profile normal -o report.pdf`}</Code>
        <Code>{`[HIGH] SQL Injection (confirmed)  |  CWE-89  |  POST /api/login
Evidence: payload returned a valid authenticated response
Proof: screenshot + request/response attached to the report
Fix: use parameterized queries and server-side validation`}</Code>
      </Section>

















        <P>
          <b>Container image references:</b> use an OCI reference such as
          <code className="text-sky-300">redis:7-alpine</code>,
          <code className="text-sky-300">docker.io/library/nginx:latest</code>,
          <code className="text-sky-300">ghcr.io/org/image:tag</code>, or a
          mounted tar path ending in <code className="text-sky-300">.tar</code>.
          Registry URLs are also accepted (for example
          <code className="text-sky-300">https://ghcr.io/org/image:tag</code>
          or a Docker Hub repository link) and are normalised to an OCI
          reference before scanning.
        </P>

























































        <P>
          <b>SCANNER_WORKER_CONCURRENCY</b> is honoured only in Enterprise,
          where it is the startup value applied to <i>each</i> queue, not a global total. The queues are
          <code>scanner</code>, <code>sast</code>, <code>dast</code>,
          <code>sca</code>, <code>secrets</code>, <code>combined</code>,
          <code>image</code> and <code>iac</code>. With the default
          <code>1</code>, the supervisor starts 8 worker processes. Total
          parallel scans = sum of per-queue counts. Runtime changes are made in
          Admin → Worker pool in Enterprise only; Community keeps the
          fixed default.
        </P>

      <Section title="Complete feature index">
        <P>
          <b>Scanning:</b> SAST (Semgrep-only in Community), DAST, SCA,
          secrets, container image, API fuzzing and
          cross-engine correlation.
        </P>
        <P>
          <b>Dashboard:</b> findings, repositories, risk score, charts,
          resolve/reopen/accept with expiry and scheduled scans
          (<code>/api/v1/dashboard/*</code>, <code>/api/v1/schedules</code>).
        </P>
        <P>
          <b>Login automation:</b> auto-detected username/password fields,
          recorded steps JSON, CLI recorder
          (<code>fusen record-login</code>), Chrome/Edge and Firefox recorder
          extensions (<code>extensions/</code>).
        </P>
        <P>
          <b>CI/CD:</b> CLI and API-driven pipelines, scoped API keys, REST
          examples in curl/Python/JavaScript/PowerShell.
        </P>
        <P>
          <b>Workers:</b> per-queue concurrency with app-managed balancing;
          fixed 8 workers in Community, changeable in Enterprise only.
        </P>
        <P>
          <b>Deployment:</b> source stack, source-free <code>docker-only/</code>
          images, HTTPS (own/LE/self-signed), air-gap, unlimited uploads and
          extraction. Guides: <code>docs/HTTPS.md</code>,
          <code>docs/AIRGAP.md</code>.
        </P>
        <P>
          <b>Enterprise only:</b> orgs/RBAC/SSO, licensing, compliance,
          ticketing integrations, IDE plugins, OOB server and runtime worker
          scaling. <b>Future:</b> distributed CLI agents in
          <code>docs/REMOTE_AGENTS.md</code>.
        </P>
        <P>
          Env: <code>SCANNER_MODE</code> (edition, enforced),
          <code>SCANNER_RESULT_POLICY=honest|conservative</code>,
          <code>SEMGREP_APP_TOKEN</code> (Pro),
          <code>SCANNER_MAX_SOURCE_UPLOAD_MB=0</code> and extract limits,
          <code>SCANNER_AIRGAP=true</code>,
          <code>SCANNER_PLAYWRIGHT_AUTO_INSTALL=false</code> (air-gap),
          <code>SCANNER_DAST_LLM_BUDGET_SECONDS=180</code> (AI triage cap),
          <code>FUSEN_*_IMAGE</code> (docker-only). Dependencies come only
          from <code>pyproject.toml</code>.
        </P>
      </Section>

      <Section title="Session expiry">
        <P>
          A <code>401</code> from any application API call now forces a clean
          redirect to the login page with a "Your session expired" message.
          After signing in, you return to the page you were viewing instead of
          seeing screens with empty data.
        </P>
      </Section>

      <Section title="1. Feature availability: Community vs Enterprise">
        <table className="w-full text-left text-xs text-slate-300">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400">
              <th className="py-2 pr-3">Capability</th>
              <th className="py-2 pr-3">Community</th>
              <th className="py-2 pr-3">Enterprise</th>
            </tr>
          </thead>
          <tbody>
            {[
              ["CLI: sast / dast / all / image, SCA, secrets", "Yes", "Yes"],
              ["Web GUI, scan history, PDF/JSON/SARIF reports", "Yes", "Yes"],
              ["API keys (read/scan/admin) for CI and automation", "Yes", "Yes"],
              ["LLM report analysis (Ollama / OpenAI-compatible)", "Yes", "Yes"],
              ["Semgrep Pro engine (token) with OSS fallback", "Yes", "Yes"],
              ["Signup policy, MFA, email verification", "Yes", "Yes"],
              ["Worker concurrency control (Admin console)", "Yes", "Yes"],
              ["Single default organisation (dashboard grouping)", "Yes", "Yes"],
              ["Multi-org RBAC, invites, SSO/OIDC", "No", "Yes"],
              ["Licence enforcement, service accounts", "No", "Yes"],
              ["Compliance reports (SOC 2, ISO 27001, PCI DSS, ...)", "No", "Yes"],
              ["OOB / Nuclei / exploit-db, PQC, Postman scans", "No", "Yes"],
              ["DAST profiles quick / normal", "Yes", "Yes"],
              ["Advanced profiles (comprehensive / custom)", "No", "Yes"],
              ["Integrations page (Jira, ServiceNow, Linear, GitHub Issues, GitLab Issues, Azure Boards, chat, SIEM)", "No", "Yes"],
              ["IDE plugins (VS Code, JetBrains, Neovim)", "No", "Yes"],
            ].map(([name, c, e]) => (
              <tr key={name} className="border-b border-slate-900">
                <td className="py-2 pr-3">{name}</td>
                <td className="py-2 pr-3">{c}</td>
                <td className="py-2 pr-3 text-sky-300">{e}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <P>
          Community focuses on the core scanner: CLI, web UI, API keys and
          Semgrep-only SAST, with SCA/secrets/image as separate scan types.
          Enterprise adds organisations, advanced engines, the integration
          catalog and IDE plugins.
        </P>
      </Section>

      <Section title="2. System requirements and deployment options">
        <table className="w-full text-left text-xs text-slate-300">
          <thead><tr className="border-b border-slate-800 text-slate-400">
            <th className="py-2 pr-3">Deployment</th><th className="py-2 pr-3">CPU</th>
            <th className="py-2 pr-3">RAM</th><th className="py-2 pr-3">Disk</th><th>Software</th>
          </tr></thead>
          <tbody>
            <tr className="border-b border-slate-900"><td className="py-2 pr-3">CLI scanner</td><td>4 vCPU</td><td>8 GB (16 GB for large DAST)</td><td>20 GB</td><td>Python 3.10-3.13, Playwright Chromium</td></tr>
            <tr className="border-b border-slate-900"><td className="py-2 pr-3">Docker / self-hosted</td><td>4 vCPU</td><td>8 GB</td><td>30 GB</td><td>Docker Engine 24+, Compose v2</td></tr>
            <tr><td className="py-2 pr-3">Enterprise additions</td><td>+2 vCPU</td><td>+2 GB</td><td>+10 GB</td><td>SSO, SMTP and ticketing credentials if used</td></tr>
          </tbody>
        </table>
        <P>
          LLM/Ollama is not included in the specs above. Those are the base
          Fusen requirements; scans work without an LLM, with evidence-only
          findings. If Ollama runs on the same host, add the model RAM/VRAM
          on top (about 5 GB for an 8B model, 10-12 GB for 16B Q4). A small
          GPU (for example 2 GB VRAM) will make LLM triage slow; a separate
          Ollama host is recommended for normal or comprehensive DAST.
        </P>
        <P>
          Outbound HTTPS is needed for the Trivy database, Semgrep registry packs,
          SMTP and any LLM endpoint. Air-gapped deployments use
          <code className="text-sky-300">SCANNER_AIRGAP=true</code> and pre-loaded
          databases. Only port 3000 (web) should be public; API 8000, Postgres
          5432, Redis 6379 and MinIO 9000 stay internal.
        </P>
        <Code>{`# Install PyPI Alpha (exact pin, no --pre)
pip install "fusen-community==0.1.0a4"
playwright install chromium
fusen --version

# Self-host with Docker (public GHCR images: ghcr.io/fusensec/fusen-community-{api,web,worker}:latest / alpha / v0.1.0-alpha.3; or build from source)
git clone https://github.com/fusensec/fusen-community.git
cd fusen-community/cloud/deploy/cloud
cp .env.example .env  # edit secrets first
docker compose up -d --build`}</Code>
        <p className="text-xs text-slate-400">
          External docs:
          <a className="text-sky-400 hover:underline" href="https://semgrep.dev/docs" target="_blank" rel="noreferrer"> Semgrep</a>,
          <a className="text-sky-400 hover:underline" href="https://trivy.dev/docs" target="_blank" rel="noreferrer"> Trivy</a>,
          <a className="text-sky-400 hover:underline" href="https://playwright.dev/docs/intro" target="_blank" rel="noreferrer"> Playwright</a>,
          <a className="text-sky-400 hover:underline" href="https://docs.docker.com/compose/" target="_blank" rel="noreferrer"> Docker Compose</a>.
        </p>
      </Section>

        <P>
          <b>External tools:</b> <code className="text-sky-300">pip install -e .</code>
          installs Python dependencies only. Run
          <code className="text-sky-300">fusen setup</code> once to auto-install
          Semgrep (pip), pinned Trivy 0.71.2 / Gitleaks 8.21.2 binaries
          (SHA-256 verified, into ~/.local/bin) and Playwright Chromium;
          <code className="text-sky-300">fusen doctor</code> verifies them.
          Bandit, gosec, Brakeman and Checkov/IaC are Enterprise-only.
          <code className="text-sky-300">requirements-cloud.txt</code> is
          cloud-stack only, not needed for CLI.
          <code className="text-sky-300">pyproject.toml</code> is the
          authoritative CLI dependency file;
          Installation is driven solely by
          <code className="text-sky-300">pyproject.toml</code>.
        </P>
      <Section title="Automatic login recorder">
        <P>
          The GUI accepts recorded steps as JSON. To generate them
          automatically, run the CLI locally:
          <code className="text-sky-300">fusen record-login https://app.example.com/login -o auth.yaml</code>.
          A browser opens; log in and press Enter in the terminal. Clicks,
          fills, selects and Enter presses are recorded (passwords are skipped).
          Paste the printed steps JSON into the GUI field, or pass the YAML
          auth config via <code>--auth-config</code>.
        </P>
        <P>
          <b>Browser extension:</b> install
          <code>extensions/chrome-login-recorder/</code> in Chrome/Edge
          (Developer mode → Load unpacked) or the Firefox add-on in
          <code>extensions/firefox-login-recorder/</code>, start recording,
          log in, stop, copy the steps JSON, then use <b>Record with browser</b> /
          <b>Paste from clipboard</b> in this form to load it.
        </P>
        <P>
          <b>Credential safety:</b> passwords are never recorded, but other
          typed values (username, codes in text fields) are stored in
          plaintext in extension storage/clipboard until cleared. Recording
          is global across tabs while on — stop and Clear immediately after
          login. Use a dedicated least-privilege test account, reference
          secrets as <code>${"${env:VAR}"}</code>, never commit auth files.
          Auth types: form, recorded, cookie, bearer, basic, header. Success URL is mandatory for form and recorded auth; the extension records it automatically as a trailing expect_url step. Recorded auth: paste steps, fill the required Password field (substituted for the ${"${env:FUSEN_PASS}"} placeholder). GUI-submitted
          auth is encrypted at rest. Full guide:
          <code>docs/auth-and-recording.md</code>.
        </P>
      </Section>

      <Section title="3. Quick start">
        <P>
          Two ways to use the scanner: the CLI (local, no database, writes report
          files) and the web service (Docker, stores scans in Postgres/MinIO and
          is accessible from the GUI and API).
        </P>
        <Code>{`# CLI (source checkout)
python -m pip install -e .
playwright install chromium         # optional — auto-installs on first DAST run
python main.py --version            # fusen <version>
python main.py sast ./src -o report.pdf --format pdf,sarif
python main.py dast https://example.com --profile quick

# Web service (Docker)
cd cloud/deploy/cloud
cp .env.example .env                # then edit secrets, SMTP, domain
docker compose up -d
# open http://<server>:3000, sign up, verify your email`}</Code>
      </Section>

      <Section title="4. Step-by-step: first scan and triage">
        <Code>{`1) Sign up at http://localhost:3000/signup and verify your email
   (link is printed in API logs when SCANNER_SMTP_HOST is empty).

2) New Scan -> choose mode:
   - Upload archive: SAST / SCA / secrets / combined
   - Scan URL: DAST
   - Container image: image ref (ghcr.io/...) or a .tar path
   - Enter a REQUIRED Repository / target name (used for grouping).

3) Open the scan detail page; watch progress (queued -> running -> completed).
   Download PDF, JSON or SARIF from the report buttons.

4) Vulnerabilities page: filter by severity, status, source, repository,
   search text. Click Resolve and add a note; reopen later if needed.

5) Repositories page: risk-ranked groups by repo/URL; click through to findings.

6) Admin -> Worker pool: adjust concurrency (1-16) while the stack runs.`}</Code>
        <P>
          CLI equivalent for the same source scan:
        </P>
        <Code>{`fusen sast ./src --format pdf,sarif -o sast.pdf --fail-on high
fusen sast ./src --baseline old.json --write-baseline new.json
fusen dast https://staging.example.com --profile normal -o dast.pdf
fusen image redis:7-alpine -o image.json --format json`}</Code>
      </Section>

      <Section title="5. Web GUI and cloud service">
        <P>
          The Docker stack runs an API, worker, scheduler, web UI, Postgres,
          Redis and MinIO. Scans are persisted and available in the GUI with
          history and reports. Endpoints are under /api/v1.
        </P>
        <Code>{`# Submit a source scan (upload)
POST /api/v1/scans/upload    multipart: file, scan_type=sast|sca|secrets|combined

# Submit a URL scan
POST /api/v1/scans/url       json: { url, scan_type: "dast"|"combined" }

# Submit an image scan
POST /api/v1/scans/image     json: { image_ref }

# Track and download
GET  /api/v1/scans?limit=20&offset=0
GET  /api/v1/scans/{scan_id}
GET  /api/v1/scans/{scan_id}/report?format=pdf|json|sarif
GET  /api/v1/queue/status`}</Code>
        <P>
          In the GUI: sign up, verify your email via the link printed in the API
          logs (or sent by SMTP), then use New Scan to upload an archive, submit
          a URL, or scan an image. Scan Detail shows findings and report downloads.
          Admins can see all scans, feedback, support tickets and the worker pool.
        </P>
      </Section>

      <Section title="6. CLI commands in detail">
        <P>
          The CLI is local: it does not connect to the cloud database. All output
          is written to the paths you pass with -o / --format. This makes it the
          simplest option for CI/CD gating.
        </P>
        <Code>{`fusen --version
fusen sast <path>        [options]   # source code: Semgrep + Trivy + Gitleaks
fusen dast <url>         [options]   # live URL: DAST checks
fusen combine <path> <url> [options] # SAST + DAST, single combined report
fusen dast bulk <targets.txt>       # bulk DAST (local-only, no --server)
fusen image <image-ref>  [options]   # container image with Trivy

# Most-used options
-o, --output PATH            PDF output path (mode specific)
--format pdf,json,html,sarif  report formats (comma separated)
--profile quick|normal        select DAST profile config
-cd, --dast-config PATH       explicit DAST YAML (wins over --profile)
-cs, --sast-config PATH       explicit SAST YAML
--no-sast / --no-sca / --no-secrets    skip individual SAST engines
--baseline PATH               compare against a previous run
--write-baseline PATH         save current results as a baseline
--suppressions PATH              YAML/JSON suppressions file
--fail-on LEVEL               exit non-zero at/above this severity
--auth-config PATH            per-target DAST authentication config
fusen dast bulk <file>        many DAST targets (local-only)
--headed                      show browser (headless default)`}</Code>
        <P>
          Examples:
        </P>
        <Code>{`# Full SAST with all report formats and a CI failure threshold
fusen sast ./app -o sast.pdf --format pdf,sarif --fail-on high

# Baseline mode: only report newly introduced issues
fusen sast ./app --baseline baseline.json --write-baseline new.json

# DAST with custom profile and auth
fusen dast https://staging.example.com -cd config/dastconfig.yaml \\
  --auth-config config/auth/target.yaml --format pdf,json,html -o dast.pdf

# Image scan (Trivy); Semgrep SAST config is still loaded for report metadata
fusen image redis:7-alpine -o image.pdf --format json`}</Code>
        <P>
          Exit codes: 0 = clean/accepted, non-zero = threshold reached or scan
          error. Omit --fail-on if you only want artifacts. SAST always writes a
          PDF and JSON; --format sarif adds machine-readable SARIF for CI upload.
        </P>
      </Section>

      <P>
          Combine mode writes ONE combined report per requested format (default reports/combined_report.pdf) containing SAST findings, DAST findings and correlations with proof linking the code flaw to the exploiting request. In the GUI, correlations are on the Scan Detail Correlations tab. Bulk DAST is local-only and does not support --server/--api-key.
        </P>

      <Section title="7. CLI API mode vs local mode">
        <P>
          <code className="text-sky-300">--repo-name</code> (or the environment
          variable <code className="text-sky-300">FUSEN_REPO_NAME</code>) is
          <b>required only for SAST</b>, matching the GUI. Other scan types
          derive it from the target if omitted.
        </P>
        <Code>{`# Local: results are written to files only
fusen sast ./src --repo-name my-api --format pdf,sarif -o sast.pdf

# API: scan stored in the DB and visible in the GUI
fusen sast ./src --repo-name my-api \\
  --server http://localhost:3000 --api-key fusen_... --format pdf,sarif -o sast.pdf

# Enterprise: scope the scan to an organisation
fusen dast https://staging.example.com --repo-name staging \\
  --server http://localhost:3000 --api-key fusen_... \\
  --org-id <org-uuid> --profile normal -o dast.pdf

fusen image redis:7-alpine --repo-name infra-images \\
  --server http://localhost:3000 --api-key fusen_... -o image.json`}</Code>
        <P>
          With no <code className="text-sky-300">--server</code> /
          <code className="text-sky-300">--api-key</code>, the CLI prints a notice
          that results are local-only and not saved in the cloud database.
          Passing both enables API mode: the CLI authenticates with the key,
          uploads the source (or submits the URL/image), polls the scan, and
          downloads PDF/JSON/SARIF reports. Keys are generated in the GUI under
          Account &gt; API keys.
        </P>
      </Section>

      <Section title="8. Configuration reference">
        <Code>{`# .env (cloud/deploy/cloud/.env)
SCANNER_MODE=community
SCANNER_RESULT_POLICY=honest
SCANNER_WORKER_CONCURRENCY=1
SCANNER_MAX_SOURCE_UPLOAD_MB=0  # 0 = unlimited
SCANNER_SMTP_HOST=            # empty = console fallback (links in API logs)
SCANNER_SMTP_PORT=587         # 587 STARTTLS, 465 implicit TLS
SCANNER_SMTP_USER=
SCANNER_SMTP_PASSWORD=
SCANNER_SMTP_FROM=
SCANNER_EMAIL_CONSOLE_FALLBACK=true
SCANNER_DNS_RESOLVER=1.1.1.1

# LLM (optional)
SCANNER_LLM_ENABLED=false
SCANNER_LLM_PROVIDER=ollama
SCANNER_OLLAMA_HOST=http://host.docker.internal:11434
SCANNER_LLM_MODEL=            # empty -> model from config file
SCANNER_LLM_TIMEOUT_MS=600000 # large local models need more than 120s on first load

# Semgrep: Pro is the main engine; OSS is the fallback
SEMGREP_APP_TOKEN=            # paste token to enable Pro
SKIP_SEMGREP_PRO=1            # build-time only; 0 = pre-bake Pro into image`}</Code>
        <P>
          Model names come from config/sastconfig.yaml (SAST) and
          config/dastconfig.yaml (DAST) by default; SCANNER_LLM_MODEL* variables
          in .env are optional overrides. Semgrep Pro/OSS is controlled at
          runtime by semgrep.use_pro in config/sastconfig.yaml. With no token,
          scans automatically use OSS. Email delivery needs a reachable SMTP
          host: an external relay works for corporate and personal recipients;
          localhost inside a container is the container itself.
        </P>
      </Section>

      <Section title="9. SAST configuration in detail (config/sastconfig.yaml)">
        <Code>{`# Semgrep engine
semgrep:
  use_pro: false             # OSS engine (Community default); true = Semgrep Pro with your token
  auto_login: true
  install_pro: true
  fallback_to_oss: true      # retry with OSS if Pro fails (missing token/login)
  timeout: 300               # per-rule timeout
  scan_timeout: 3600
  max_target_bytes: 5000000
  jobs: 0                    # 0 = auto
  max_memory_mb: 0
  custom_rules_enabled: false
  language_packs_enabled: true
  configs: [ "p/default" ]   # registry packs

# SCA / secrets via Trivy and Gitleaks
sca:
  enabled: true
  scanners: [vuln, secret]
  severity: [CRITICAL, HIGH, MEDIUM, LOW]
  ignore_unfixed: false
  offline_scan: false
  db_repository: "ghcr.io/aquasecurity/trivy-db:2"
  java_db_repository: "ghcr.io/aquasecurity/trivy-java-db:1"
  scan_timeout: 1800
secrets:
  enabled: true              # Gitleaks; commit history can be scanned
  scan_git_history: false

# LLM report enrichment (models can also be set here)
llm:
  provider: "ollama"
  model: "deepseek-coder-v2:16b"
  model_triage: "deepseek-coder-v2:16b"
  model_patch: "qwen2.5-coder:14b"
  model_summary: "llama3.1:8b"
  min_severity_for_triage: "MEDIUM"

# Structural filters / suppression
baseline: ""                 # path to a previous run
suppressions: []             # rule ids or file paths to ignore`}</Code>
        <P>
          <span className="font-semibold text-white">Community SAST is Semgrep-only.</span>{" "}
          `edition.only_semgrep: true` in config/sastconfig.yaml means
          Semgrep is the only SAST engine (Bandit/gosec/Brakeman are
          Enterprise-only). A SAST run still executes all phases: Semgrep
          SAST + Trivy SCA + Gitleaks secrets; --no-sast/--no-sca/--no-secrets
          skip phases, and standalone sca / secrets modes exist.
        </P>
        <P>
          The cloud worker loads this file at runtime. Community defaults to
          use_pro: false (OSS). Set use_pro: true only with your own
          SEMGREP_APP_TOKEN to use Semgrep Pro. CLI runs accept -cs &lt;file&gt; to override the path.
          Baseline and suppression files let you adopt the scanner incrementally.
        </P>
      </Section>

      <Section title="10. DAST configuration in detail (config/dastconfig.yaml, dastconfig_quick.yaml)">
        <P>
          <b>Reliability:</b> JavaScript dialogs are handled safely so they
          cannot crash the Playwright driver mid-scan. AI triage is bounded by
          <code>SCANNER_DAST_LLM_BUDGET_SECONDS</code> (default 180s); findings
          that are not enriched in time are kept unchanged. The normal profile
          now uses faster defaults (<code>field_budget_ms: 20000</code>,
          <code>max_payloads_per_input: 15</code>,
          <code>inter_request_delay_ms: 250</code>,
          <code>requests_per_second: 8</code>).
        </P>
        <Code>{`profile: normal              # normal | quick; -cd overrides the file
target:
  url: ""
  max_depth: 6
  max_pages: 200
  follow_redirects: true
auth:
  mode: none                 # none | basic | form | bearer | cookie
  login_url: ""
  username: ""
  password: ""
  # Enterprise: per-target auth config via --auth-config / scan_config
checks:
  enabled: []                # empty = all enabled checks for the profile
  disabled: []
  sqli: true
  xss: true
  lfi: true
  headers: true
  csp: true
  tls: true
  bruteforce_params: false
  wappalyzer: true
oob:                          # Enterprise only
  enabled: false
  server: ""
  token: ""
llm:
  enable: true
  provider: "ollama"
  host: "http://localhost:11434"
  model: "qwen2.5:14b"
  model_dast: "qwen2.5:14b"
  min_severity_for_enrichment: "MEDIUM"
browser:
  headless: true
  timeout: 30000
  viewport: { width: 1280, height: 720 }`}</Code>
        <P>
          CLI: --profile quick|normal selects the matching YAML, while
          -cd &lt;file&gt; takes precedence. In the GUI choose the profile on the
          New Scan page. Deeper profiles, OOB/Nuclei/exploit-db checks, Postman
          collection scanning and custom check selection are Enterprise
          capabilities; Community keeps the in-band baseline only.
        </P>
      </Section>

      <Section title="Edition mode (SCANNER_MODE)">
        <P>
          <code className="text-sky-300">SCANNER_MODE</code> identifies the
          deployed edition: <code>community</code> or <code>enterprise</code>.
          Use the value matching the repo/image — do not
          copy env files between editions. Only <code>enterprise</code> allows
          runtime worker-concurrency changes; Community keeps the
          fixed pool of 1 worker per queue. Community uses open self-registration
          — restrict it before exposing an instance.
        </P>
        <Code>{`SCANNER_MODE=community        # or enterprise
SCANNER_RESULT_POLICY=honest  # reporting policy (not edition)
SCANNER_DAST_PROFILE=normal   # DAST preset
SCANNER_RETENTION_ENABLED=true`}</Code>
        <P>
          <b>Result policy:</b> <code>honest</code> (default) reports every
          finding at its real severity; <code>conservative</code> applies the
          legacy confidence caps. Unknown values fall back to
          <code>honest</code>.
        </P>
        <P>
          <b>Edition guard:</b> each build is bound to one edition. The API,
          CLI and worker supervisor refuse to start when
          <code>SCANNER_MODE</code> claims a different edition — a Community
          build cannot pretend to be Enterprise.
        </P>
      </Section>

      <Section title="11. Environment (.env) reference">
        <Code>{`# --- Core ---
SCANNER_MODE=community
SCANNER_ENVIRONMENT=prod
SCANNER_PUBLIC_URL=https://fusen.example.com
SCANNER_SECRET_KEY=<32+ random bytes>
SCANNER_CORS_ORIGINS=https://fusen.example.com

# --- Database / Redis / object storage ---
SCANNER_DATABASE_URL=postgresql+asyncpg://scanner:<password>@postgres:5432/scanner
SCANNER_REDIS_URL=redis://redis:6379/0
SCANNER_S3_ENDPOINT=http://minio:9000
SCANNER_S3_ACCESS_KEY=...
SCANNER_S3_SECRET_KEY=...
SCANNER_S3_BUCKET_UPLOADS=scanner-uploads
SCANNER_S3_BUCKET_REPORTS=scanner-reports

# --- Signup / security ---
SCANNER_DISPOSABLE_EMAIL_CHECK=true
SCANNER_BUSINESS_EMAIL_ONLY=false
SCANNER_REQUIRE_GDPR_CONSENT=true
SCANNER_REQUIRE_MFA=false
SCANNER_RESULT_POLICY=honest
SCANNER_PASSWORD_MIN_LENGTH=10

# --- Email ---
SCANNER_SMTP_HOST=
SCANNER_SMTP_PORT=587
SCANNER_SMTP_USER=
SCANNER_SMTP_PASSWORD=
SCANNER_SMTP_FROM=
SCANNER_SMTP_USE_TLS=true
SCANNER_EMAIL_CONSOLE_FALLBACK=true
SCANNER_DNS_RESOLVER=1.1.1.1

# --- Engine / pool ---
SEMGREP_APP_TOKEN=
SKIP_SEMGREP_PRO=1
SCANNER_WORKER_CONCURRENCY=1
SCANNER_MAX_SOURCE_UPLOAD_MB=0  # 0 = unlimited
SCANNER_RETENTION_ENABLED=true
SCANNER_RETENTION_HOUR_UTC=3

# --- LLM ---
SCANNER_LLM_ENABLED=false
SCANNER_LLM_PROVIDER=ollama
SCANNER_OLLAMA_HOST=http://host.docker.internal:11434
SCANNER_LLM_BASE_URL=
SCANNER_LLM_MODEL=
SCANNER_LLM_TIMEOUT_MS=600000
SCANNER_LLM_MIN_SEVERITY_FOR_TRIAGE=MEDIUM

# --- Enterprise only ---
SCANNER_LICENSE_ENFORCEMENT=false
SCANNER_SSO_ENABLED=false
SCANNER_OOB_CLASSES=...`}</Code>
        <P>
          Only the variables relevant to your build are read. Unknown keys are
          ignored. Secrets belong in .env (chmod 600) and never in Git; CI should
          inject API keys as secrets. The bundled .env.example files are
          annotated templates for the source-mounted cloud stack and the docker-only image deployment.
        </P>
      </Section>

      <Section title="12. LLM settings in detail">
        <P>
          Model names come from <code className="text-sky-300">config/sastconfig.yaml</code> (SAST/SCA/secrets)
          and <code className="text-sky-300">config/dastconfig.yaml</code> (DAST). Explicit
          <code className="text-sky-300">SCANNER_LLM_MODEL*</code> variables in .env override them.
          The health check probes the default model, so it must exist on the server.
        </P>
        <Code>{`SCANNER_LLM_ENABLED=true
SCANNER_LLM_PROVIDER=ollama              # or "openai" for OpenAI-compatible APIs
SCANNER_OLLAMA_HOST=http://localhost:11434
SCANNER_LLM_BASE_URL=                    # alias for Ollama host; for openai: https://openrouter.ai/api/v1
SCANNER_LLM_API_KEY=                     # only for OpenAI-compatible providers
SCANNER_LLM_MODEL=deepseek-coder-v2:16b
SCANNER_LLM_MODEL_TRIAGE=                # empty = config file / default
SCANNER_LLM_MODEL_PATCH=
SCANNER_LLM_MODEL_SUMMARY=
SCANNER_LLM_MODEL_DAST=
SCANNER_LLM_TIMEOUT_MS=600000            # large local models on CPU
SCANNER_LLM_MIN_SEVERITY_FOR_TRIAGE=MEDIUM
SCANNER_LLM_MAX_RETRIES=3`}</Code>
        <p className="text-xs text-slate-400">
          References:
          <a className="text-sky-400 hover:underline" href="https://ollama.com/docs" target="_blank" rel="noreferrer"> Ollama docs</a>,
          <a className="text-sky-400 hover:underline" href="https://openrouter.ai/docs" target="_blank" rel="noreferrer"> OpenRouter docs</a>.
          Pre-warm a model with <code>ollama pull deepseek-coder-v2:16b</code> on the host.
        </p>
      </Section>

      <Section title="13. HTTPS / TLS setup">
        <P>
          Fusen serves HTTP internally on port 80. Terminate TLS at a reverse
          proxy in front of the web container. Set
          <code className="text-sky-300">SCANNER_PUBLIC_URL=https://your-domain</code>
          in `.env` and bind the web container to localhost only
          (<code className="text-sky-300">127.0.0.1:3000:80</code>) so plain HTTP
          is not exposed. Full guide: <code className="text-sky-300">docs/HTTPS.md</code>.
        </P>
        <Code>{`# Caddy — automatic Let's Encrypt certificate
sudo apt install -y caddy
sudo tee /etc/caddy/Caddyfile >/dev/null <<'EOF'
fusen.example.com {
  encode gzip
  reverse_proxy 127.0.0.1:3000 {
    header_up X-Forwarded-Proto {scheme}
    header_up X-Forwarded-For {remote_host}
  }
  header {
    Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
  }
}
EOF
sudo systemctl reload caddy`}</Code>
        <P>
          <span className="font-semibold text-white">Your own certificate</span> — use
          commercial/CA-signed files (`fullchain.pem`, `privkey.pem`):
        </P>
        <Code>{`# Caddy
fusen.example.com {
  tls /etc/ssl/fusen/fullchain.pem /etc/ssl/fusen/privkey.pem
  reverse_proxy 127.0.0.1:3000
}

# nginx inside the web container: mount certs read-only and override config
services:
  web:
    ports: []
    volumes:
      - ./certs:/etc/nginx/certs:ro
      - ./nginx-https.conf:/etc/nginx/conf.d/scanner.conf:ro`}</Code>
        <P>
          <span className="font-semibold text-white">Self-signed (lab/internal):</span>
        </P>
        <Code>{`sudo mkdir -p /etc/ssl/fusen
sudo openssl req -x509 -nodes -newkey rsa:2048 -days 365 \\
  -keyout /etc/ssl/fusen/privkey.pem \\
  -out /etc/ssl/fusen/fullchain.pem \\
  -subj "/CN=fusen.internal" \\
  -addext "subjectAltName=DNS:fusen.internal,IP:10.0.0.50"
sudo chmod 600 /etc/ssl/fusen/privkey.pem`}</Code>
        <P>
          Verify with <code className="text-sky-300">openssl s_client -connect your-domain:443 -servername your-domain</code>
          and <code className="text-sky-300">curl -vk https://your-domain/healthz</code>.
          Caddy and certbot renew automatically; self-signed certificates need
          manual renewal. Import your CA/self-signed certificate into client trust
          stores to remove browser warnings. If Cloudflare proxies the domain, use
          SSL mode Full (strict) or an origin certificate.
        </P>
        <p className="text-xs text-slate-400">
          References:
          <a className="text-sky-400 hover:underline" href="https://caddyserver.com/docs/" target="_blank" rel="noreferrer"> Caddy</a>,
          <a className="text-sky-400 hover:underline" href="https://letsencrypt.org/docs/" target="_blank" rel="noreferrer"> Let's Encrypt</a>,
          <a className="text-sky-400 hover:underline" href="https://nginx.org/en/docs/http/configuring_https_servers.html" target="_blank" rel="noreferrer"> nginx TLS</a>,
          <a className="text-sky-400 hover:underline" href="https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/" target="_blank" rel="noreferrer"> Cloudflare SSL modes</a>.
        </p>
      </Section>

      <Section title="14. Private registry images">
        <P>
          Public image refs work without credentials. For a private GHCR image,
          either scan a saved tar from /app/data, or set TRIVY_USERNAME and
          TRIVY_PASSWORD in .env (GitHub username + PAT with read:packages),
          recreate the worker, then use ghcr.io/org/image:tag in the GUI.
        </P>
      </Section>

      <Section title="15. Advanced capabilities">
        <P>
          Scheduled scans, SBOM, license findings, acceptance expiry, IaC,
          optional API fuzzing and recorded login sequences are available in
          all editions.
        </P>
        <Code>{`# Recurring scans (simple cron: minute hour * * *)
curl -sS -X POST "$FUSEN_URL/api/v1/schedules" \\
  -H "Authorization: Bearer $FUSEN_API_KEY" -H 'Content-Type: application/json' \\
  -d '{"name":"nightly","scan_type":"dast","target":"https://example.com",
       "repo_name":"example-web","cron":"0 3 * * *","enabled":true}'

# CycloneDX SBOM
curl -sS "$FUSEN_URL/api/v1/scans/$SCAN_ID/report?format=sbom" \\
  -H "Authorization: Bearer $FUSEN_API_KEY" -o sbom.cdx.json

# Accept a finding for 30 days
curl -sS -X PATCH "$FUSEN_URL/api/v1/dashboard/findings/$FINDING_ID/status" \\
  -H "Authorization: Bearer $FUSEN_API_KEY" -H 'Content-Type: application/json' \\
  -d '{"status":"ACCEPTED","note":"Risk accepted by app team","accepted_until":"2027-01-14T00:00:00Z"}'

# IaC (Checkov) — Enterprise only; Community prints an Enterprise message
fusen iac ./infra --repo-name infra --format sarif -o iac.pdf  # Enterprise only
curl -sS -X POST "$FUSEN_URL/api/v1/scans/upload" \\
  -H "Authorization: Bearer $FUSEN_API_KEY" \\
  -F "file=@infra.zip" -F "scan_type=iac" -F "repo_name=infra"`}</Code>
        <P>
          Enable API fuzzing in <code className="text-sky-300">config/dastconfig.yaml</code>:
          <code className="text-sky-300">fuzz.enabled: true</code> and
          <code className="text-sky-300">fuzz.max_requests: 200</code>. Recorded
          logins use <code className="text-sky-300">auth.login.steps</code>; see
          <code className="text-sky-300">config/auth/recorded-login.example.yaml</code>.
        </P>
        <P>
          <b>Repeat scans:</b> when the same repo/URL is scanned again, findings
          that disappeared are automatically marked RESOLVED with a note naming
          the new scan, and the scan detail page shows New / Fixed counts.
          Matching uses rule ID + file path/line for static findings and rule ID
          + URL + parameter for DAST findings.
        </P>
      </Section>

      <Section title="16. Extending the tool (rules, profiles and plugins)">
        <P>
          Fusen does not load third-party plugins at runtime. Extensibility is
          explicit and reviewable: SAST rules live in sast/rules/ and can be
          enabled with semgrep.custom_rules_enabled in config/sastconfig.yaml;
          DAST behaviour is defined by config/dastconfig.yaml and
          config/dastconfig_quick.yaml (and their -openai variants), including
          enabled checks and authentication. Custom profiles (selecting exactly
          which checks run) and the full integration catalog are{" "}
          <span className="text-sky-300">Enterprise</span> capabilities and
          are not part of Community.
        </P>
        <Code>{`# Add a custom Semgrep rule
# 1) place a .yaml rule in sast/rules/
# 2) in config/sastconfig.yaml:
#    semgrep:
#      custom_rules_enabled: true
# 3) run: fusen sast ./app --format pdf,sarif

# DAST profiles
--profile quick        # config/dastconfig_quick.yaml
--profile normal       # config/dastconfig.yaml
-cd my-profile.yaml    # explicit config wins

# Enterprise extras: OOB collaborators (Interactsh), Nuclei templates,
# exploit-db, Postman collections, PQC checks, compliance exports and
# integrations (webhooks, ticketing, SIEM).`}</Code>
      </Section>

      <Section title="17. CI/CD integration">
        <P>
          There are two supported patterns. Pick the one that matches where you
          want results to live.
        </P>
        <P>
          <span className="font-semibold text-white">A. CLI in the pipeline (no cloud database):</span>{" "}
          install the CLI in the job, run a scan, upload SARIF as an artifact,
          gate on the exit code.
        </P>
        <Code>{`# GitHub Actions example
- uses: actions/checkout@v4
- uses: actions/setup-python@v5
  with: { python-version: "3.11" }
- run: pip install -e .
- run: fusen sast . --format pdf,sarif -o sast.pdf --fail-on high
- uses: actions/upload-artifact@v4
  if: always()
  with: { name: fusen-sast, path: sast.pdf }

# GitLab CI equivalent
scan:
  image: python:3.11
  script:
    - pip install -e .
    - fusen sast . --format pdf,sarif -o sast.pdf --fail-on high
  artifacts:
    when: always
    paths: [sast.pdf]`}</Code>
        <P>
          <span className="font-semibold text-white">B. GUI/API-driven (shared web service):</span>{" "}
          generate an API key in the GUI (Account &gt; API keys), pass it as a
          Bearer token, then create a scan and poll until it finishes.
        </P>
        <Code>{`# 1) Create a key in the GUI: Account &gt; API keys -> Create API key.
#    Scope: 'scan' for CI, 'read' for reporting, 'admin' for admin endpoints.

# 2) Use it from the pipeline
export FUSEN_URL=https://fusen.example.com
export FUSEN_API_KEY=fusen_...

curl -sS -X POST "$FUSEN_URL/api/v1/scans/upload" \\
  -H "Authorization: Bearer $FUSEN_API_KEY" \\
  -F "file=@source.zip" -F "scan_type=sast" | tee scan.json

SCAN_ID=$(python -c 'import json;print(json.load(open("scan.json"))["id"])')
until curl -sS "$FUSEN_URL/api/v1/scans/$SCAN_ID" \\
  -H "Authorization: Bearer $FUSEN_API_KEY" | grep -q '"status":"COMPLETED"'; do
  sleep 5
done
curl -sS -L "$FUSEN_URL/api/v1/scans/$SCAN_ID/report?format=sarif" \\
  -H "Authorization: Bearer $FUSEN_API_KEY" -o fusen.sarif`}</Code>
        <P>
          Worker concurrency is fixed in this edition: 1 worker per queue
          (8 total). SCANNER_WORKER_CONCURRENCY is not present in this edition's
          .env.example and is ignored; runtime changes require Enterprise.
        </P>
      </Section>

      <Section title="18. Tokens, accounts and access control">
        <Code>{`# API key scopes
read   - list scans, view details, download reports, queue status
scan   - everything in read + create/cancel scans  (recommended for CI)
admin  - admin endpoints; only admin accounts can create admin-scope keys

# Key format: fusen_<random>. The plaintext is shown ONCE at creation.
# Only its SHA-256 hash is stored; a lost key cannot be recovered - revoke and create a new one.
Authorization: Bearer fusen_...

# MFA
SCANNER_REQUIRE_MFA=true enforces TOTP setup; backup codes are shown once.
Users without MFA are redirected to Account until it is enabled.`}</Code>
        <P>
          Revoke a key any time in Account &gt; API keys. Audit actions are written
          to the admin audit log. Treat keys like passwords: store them as CI
          secrets, never in source control.
        </P>
      </Section>

      <Section title="19. REST API reference">
        <P>
          Base URL: <code className="text-sky-300">https://your-host/api/v1</code>.
          All endpoints except health, signup, login and password reset require
          <code className="text-sky-300">Authorization: Bearer &lt;session-token-or-api-key&gt;</code>.
          API keys use the <code className="text-sky-300">fusen_...</code> prefix and
          are generated in Account &gt; API keys with read, scan or admin scope.
          Errors are JSON: <code className="text-sky-300">&quot;detail&quot;: &quot;message&quot;</code>.
          List endpoints use <code className="text-sky-300">limit</code> and
          <code className="text-sky-300">offset</code>.
        </P>
        <Code>{`AUTH & ACCOUNT
POST   /auth/signup              {email,password,full_name?}
POST   /auth/login               {email,password} -> access token
GET    /auth/me                  current user
POST   /auth/logout
POST   /auth/verify-email        {token}
POST   /auth/resend-verification
POST   /auth/forgot-password     {email}
POST   /auth/reset-password      {token,password}
GET    /auth/mfa/status | GET /auth/mfa/required
POST   /auth/mfa/setup | /auth/mfa/enable | /auth/mfa/disable | /auth/mfa/verify
POST   /auth/api-keys            {name,scope,expires_at?} -> {key,...} (shown once)
GET    /auth/api-keys
DELETE /auth/api-keys/{key_id}

SCANS
POST   /scans/upload             multipart: file, scan_type=sast|sca|secrets|combined, scan_config
POST   /scans/url                {url,scan_type:"dast"|"combined",scan_config?}
POST   /scans/image              {image_ref,scan_config?}
POST   /scans/combined           multipart: file, url, scan_config?
GET    /scans?limit=20&offset=0
GET    /scans/{scan_id}
GET    /scans/{scan_id}/finding/{finding_id}/evidence
POST   /scans/{scan_id}/cancel
DELETE /scans/{scan_id}
GET    /scans/{scan_id}/report?format=pdf|json|sarif|html|sast-json|dast-json
POST   /scans/{scan_id}/feedback
GET    /scans/{scan_id}/feedback

DASHBOARD (new)
GET    /dashboard/summary        totals, severity/status/source breakdown, risk score, org rollup
GET    /dashboard/findings       ?severity&status&source&repo&org_id&search&limit&offset
PATCH  /dashboard/findings/{id}/status   {status:OPEN|RESOLVED|FALSE_POSITIVE,note?}
GET    /dashboard/repositories   grouped by repo name / URL with risk scores
GET    /dashboard/organizations
POST   /dashboard/organizations  {name,slug}

QUEUE & ADMIN
GET    /queue/status             queue length, running job, worker counts
GET    /admin/leads | PATCH /admin/leads/{id}
GET    /admin/scans              all users' scans
GET    /admin/feedback
PUT    /admin/worker-concurrency {concurrency: 1..16}
GET    /admin/support | PATCH /admin/support/{id} | POST /admin/support/{id}/reply

SUPPORT & USER
POST   /support                  create ticket
GET    /support/mine
GET    /user/export              JSON export of your data
DELETE /user/me

HEALTH
GET    /healthz | GET /readyz`}</Code>
        <P><span className="font-semibold text-white">Examples — curl (shell):</span></P>
        <Code>{`export FUSEN_URL=https://fusen.example.com/api/v1
export FUSEN_KEY=fusen_xxxxxxxxxxxxxxxx

# Create a scan and wait for it
curl -sS -X POST "$FUSEN_URL/scans/upload" \\
  -H "Authorization: Bearer $FUSEN_KEY" \\
  -F "file=@source.zip" -F "scan_type=sast" > scan.json
ID=$(python3 -c 'import json;print(json.load(open("scan.json"))["id"])')
curl -sS "$FUSEN_URL/scans/$ID" -H "Authorization: Bearer $FUSEN_KEY"

# Filter open critical findings and resolve one
curl -sS "$FUSEN_URL/dashboard/findings?severity=CRITICAL&status=OPEN" \\
  -H "Authorization: Bearer $FUSEN_KEY"
curl -sS -X PATCH "$FUSEN_URL/dashboard/findings/<finding-id>/status" \\
  -H "Authorization: Bearer $FUSEN_KEY" -H 'Content-Type: application/json' \\
  -d '{"status":"RESOLVED","note":"Upgraded dependency"}'`}</Code>
        <P><span className="font-semibold text-white">Examples — Python (httpx):</span></P>
        <Code>{`import httpx

BASE = "https://fusen.example.com/api/v1"
HEADERS = {"Authorization": "Bearer fusen_..."}

with httpx.Client(base_url=BASE, headers=HEADERS, timeout=60) as c:
    summary = c.get("/dashboard/summary").json()
    print("risk score:", summary["risk_score"])
    findings = c.get("/dashboard/findings", params={
        "severity": "CRITICAL", "status": "OPEN", "limit": 50,
    }).json()["items"]
    for f in findings:
        print(f["id"], f["repo_name"], f["rule_id"], f["severity"])

    with open("source.zip", "rb") as fh:
        scan = c.post("/scans/upload", files={"file": ("source.zip", fh)},
                      data={"scan_type": "sast"}).json()
    sarif = c.get(f"/scans/{scan['id']}/report", params={"format": "sarif"}).content
    open("fusen.sarif", "wb").write(sarif)`}</Code>
        <P><span className="font-semibold text-white">Examples — JavaScript / Node (fetch):</span></P>
        <Code>{`const BASE = "https://fusen.example.com/api/v1";
const KEY = "fusen_...";
const h = { Authorization: "Bearer " + KEY };

const summary = await fetch(BASE + "/dashboard/summary", { headers: h }).then(r => r.json());
console.log("risk score", summary.risk_score);

const form = new FormData();
form.append("file", new Blob([await Deno.readFile("source.zip")]), "source.zip");
form.append("scan_type", "sast");
const scan = await fetch(BASE + "/scans/upload", { method: "POST", headers: h, body: form }).then(r => r.json());
console.log("scan id", scan.id);`}</Code>
        <P><span className="font-semibold text-white">Examples — PowerShell:</span></P>
        <Code>{`$base = "https://fusen.example.com/api/v1"
$h = @{ Authorization = "Bearer fusen_..." }

$summary = Invoke-RestMethod -Uri "$base/dashboard/summary" -Headers $h
Write-Host "Risk score: $($summary.risk_score)"

$findings = Invoke-RestMethod -Uri "$base/dashboard/findings?severity=HIGH&status=OPEN" -Headers $h
$findings.items | Select-Object id, repo_name, rule_id, severity | Format-Table

$body = @{ status = "RESOLVED"; note = "Fixed in v2.1" } | ConvertTo-Json
Invoke-RestMethod -Method Patch -Uri "$base/dashboard/findings/<finding-id>/status" \`
  -Headers ($h + @{ "Content-Type" = "application/json" }) -Body $body`}</Code>
        <P>
          Interactive OpenAPI documentation is available at
          <code className="text-sky-300">/docs</code> (Swagger UI) and
          <code className="text-sky-300">/openapi.json</code> when
          <code className="text-sky-300">SCANNER_ENVIRONMENT</code> is not prod.
          The in-app Docs page you are reading lives at /docs in the web UI;
          the API docs live at the same path on the API host/port.
        </P>
      </Section>

      <Section title="20. Integrations and extending the platform">
        <P>
          <span className="font-semibold text-white">All editions:</span> REST API
          with scoped API keys, SARIF/JSON/PDF artifacts, webhook-style CI jobs
          that call the API, SMTP notifications and the admin audit log.
        </P>
        <P>
          <span className="font-semibold text-sky-300">Enterprise only:</span>{" "}
          the Integrations page (Admin &gt; Integrations) configures providers by
          category: ticketing (Jira, ServiceNow), IDE, CI/CD, SIEM/logging (e.g.
          Splunk HEC), chat (Slack) and a generic webhook. Each provider has a
          connection test and can be enabled/disabled; events such as scan
          completion and failures are dispatched to the configured targets.
          Organisations, invitations, RBAC, SSO/OIDC, licence enforcement,
          compliance exports (SOC 2, ISO 27001, PCI DSS, HIPAA, GDPR, NIST CSF,
          CIS) and the custom-profile product are also Enterprise only.
        </P>
        <P>
          To add capability yourself in Community, use the explicit extension
          points: custom Semgrep rules in sast/rules/ (enable in sastconfig.yaml),
          extra DAST YAML profiles, CI jobs that drive the CLI or API, and SMTP
          relays for notifications. There is no runtime plugin marketplace.
        </P>
      </Section>

      <Section title="21. Diagrams and screenshots">
        <P>
          Architecture of the self-hosted stack:
        </P>
        <img src="/docs/architecture.svg" alt="Fusen architecture diagram" className="docs-img" />
        <P>
          Dashboard layout (diagram; replace with real screenshots from your
          deployment when available):
        </P>
        <img src="/docs/dashboard-wireframe.svg" alt="Fusen dashboard wireframe" className="docs-img" />
        <p className="text-xs text-slate-400">
          Add real screenshots under web/public/docs/screenshots/ (dashboard.png,
          findings.png, scan-detail.png, new-scan.png) and reference them here.
        </p>
      </Section>

      <Section title="OOB / Interactsh server (Enterprise)" edition="enterprise">
        <P>
          Blind XXE/SSRF/RCE/SQLi and Log4Shell checks need a collaborator that
          receives callbacks. Enterprise ships a dedicated Interactsh-compatible
          bundle at <code className="text-sky-300">cloud/deploy/oob-server/</code>.
          Run it on a <b>separate VM</b> — it needs ports 53/tcp+udp, 80 and 443.
        </P>
        <Code>{`# DNS on Cloudflare / your DNS provider
oob.<domain>        A     <OOB-VM-PUBLIC-IP>
oob.<domain>        NS    ns1.oob.<domain>
ns1.oob.<domain>    A     <OOB-VM-PUBLIC-IP>

# Firewall on the OOB VM
sudo ufw allow 53/tcp && sudo ufw allow 53/udp
sudo ufw allow 80/tcp && sudo ufw allow 443/tcp
sudo ufw allow from <APP-VM-PUBLIC-IP> to any port 9443

# On the OOB VM: copy ONLY docker-compose.yml and .env.example
sudo mkdir -p /opt/oob && sudo chown "$USER" /opt/oob && cd /opt/oob
cp .env.example .env && nano .env
chmod 600 .env
docker compose up -d`}</Code>
        <P>
          In <code className="text-sky-300">.env</code> set
          <code className="text-sky-300">OAST_PUBLIC_IP</code> to the VM's public
          IP, <code className="text-sky-300">OAST_DOMAIN=oob.&lt;domain&gt;</code>
          and a long random <code className="text-sky-300">OAST_AUTH_TOKEN</code>.
          A private IP means callbacks never arrive. The 9443 API is HTTP and
          restricted to the app VM; put Caddy in front for production TLS.
        </P>
        <Code>{`# On the APP VM (cloud/deploy/cloud/.env or Docker-only .env)
SCANNER_OOB_ENABLED=true
SCANNER_OOB_SERVER_URL=http://<OOB-VPS-IP>:9443
SCANNER_OOB_AUTH_TOKEN=<same-OAST_AUTH_TOKEN>
SCANNER_OOB_DOMAIN=oob.<domain>
SCANNER_OOB_STORE_PATH=/app/data/oob_cache
SCANNER_NUCLEI_INTERACTSH_SERVER=http://<OOB-VPS-IP>:9443
SCANNER_NUCLEI_INTERACTSH_TOKEN=<same-OAST_AUTH_TOKEN>

docker compose restart worker scheduler`}</Code>
        <P>
          Verify with the shipped Nuclei self-check template (Phase 10b of
          <code className="text-sky-300">docs/ENTERPRISE_INSTALL_GUIDE.md</code>).
          Bundle docs: <code className="text-sky-300">cloud/deploy/oob-server/README.md</code>.
        </P>
        <P>
          <b>The default pool is 1 worker per queue</b> (8 queues = 8 worker
          processes). `SCANNER_WORKER_CONCURRENCY` is only the startup value for
          each queue. Only the Enterprise edition allows changing worker counts
          at runtime in Admin → Worker pool; Community show the fixed
          default read-only. The application balances processes within ~15
          seconds. Total parallel scans = sum of per-queue counts.
        </P>
        <P>
          Planned distributed CLI agents (Model 2) are documented in
          <code className="text-sky-300">docs/REMOTE_AGENTS.md</code> — not yet
          implemented.
        </P>
      </Section>



      <Section title="CLI modes, scheduling and data refresh (0.1.0 Alpha)">
        <p>
          Modes: <code>sast</code>, <code>sca</code> (Trivy only),{" "}
          <code>secrets</code> (Gitleaks only), <code>dast</code>,{" "}
          <code>all</code>, <code>image</code>, <code>iac</code>{" "}
          (Enterprise only), <code>record-login</code>, plus utilities{" "}
          <code>setup</code> (auto-install external tools), <code>doctor</code>{" "}
          (check required/optional tools), <code>init</code> (starter
          suppressions file) and <code>update-data</code> (refresh Trivy +
          Retire data). Full reference: <code>docs/cli.md</code> in the repo.
        </p>
        <Code>{`fusen sca . --fail-on high --format json,sarif --quiet
fusen secrets . --fail-on critical
export FUSEN_API_KEY=fusen_...   # preferred over --api-key
fusen sast . --server http://localhost:3000`}</Code>
        <p>
          injector vulnerability types; crawl, headers, cookies, CSRF, CORS,
          JWT, IDOR and library SCA still run. <code>--fail-on</code> is the
          unified CI gate (exit 1 on threshold, 2 on usage errors).
        </p>
        <p>
          <strong>Scheduling:</strong> due scans are checked every minute;
          schedules use real 5-field cron in <strong>UTC</strong> (for
          example <code>0 9 * * 1-5</code> = weekdays 09:00 UTC). The daily
          retention pass currently deletes nothing in Community, and
          disabling it does not stop scheduled scans.
        </p>
        <p>
          <strong>Data refresh:</strong> Trivy and Retire.js data refresh
          daily at 04:00 UTC and on startup when stale (&gt;26h), atomically;
          air-gapped installs (<code>SCANNER_AIRGAP=true</code>) skip
          downloads and use pre-loaded data.
        </p>
        <p>
          <strong>Zero-page DAST scans:</strong> if <code>pages_scanned</code>{" "}
          is 0 (error-page root, WAF block, off-scope redirect), per-page
          checks did not run and zero findings is not a clean result. Scan
          the real app/login path with the normal profile — the quick
          profile disables client-library SCA.
        </p>
      </Section>

      <Section title="22. Troubleshooting">
        <Code>{`# Email not arriving
SCANNER_SMTP_HOST= + SCANNER_EMAIL_CONSOLE_FALLBACK=true -> check: docker compose logs api
Host must be reachable from the container; 465 uses implicit TLS, 587 STARTTLS.

# DAST browser launch error "Executable doesn't exist at .../chromium_headless_shell"
Playwright pip version must match the base image. Cloud requirements pin
playwright>=1.61.0. The worker image installs Chromium from the resolved pip version at build time. Rebuild the worker after changes.

# SAST error "semgrep-core-proprietary"
Set SEMGREP_APP_TOKEN for Pro, or leave it empty for automatic OSS fallback.

# Report says "none (evidence-only)"
Either no findings at/above the triage threshold, or the LLM health check
failed. Check: docker compose logs worker | grep -i LLM

# Scan stays QUEUED
Check: docker compose logs --tail=50 worker ; docker compose ps
Worker concurrency: Admin &gt; Worker pool (or SCANNER_WORKER_CONCURRENCY).`}</Code>
      </Section>

      <Section title="23. More help">
        <P>
          Repository README and cloud/deploy/*/README.md contain installation,
          DNS, backup and hardening guides. Support is available from the Support
          button in the header; admins can reply to tickets in Admin &gt; Support.
          Back to <Link className="text-sky-400 hover:underline" to="/dashboard">Dashboard</Link>.
        </P>
      </Section>
    </div>
    </>
  );
}
