import MarketingNav from "../components/marketing/MarketingNav";
import MarketingFooter from "../components/marketing/MarketingFooter";

export default function Terms() {
  return (
    <div className="min-h-screen bg-slate-950">
      <MarketingNav />
      <main className="max-w-3xl mx-auto px-6 py-20">
        <p className="text-sm font-semibold text-sky-400 uppercase tracking-wider mb-3">
          Legal
        </p>
        <h1 className="text-4xl font-bold text-white tracking-tight mb-2">
          Terms of Service
        </h1>
        <p className="text-sm text-slate-500 mb-10">
          Last updated: October 6, 2026 · Version 1.0
        </p>

        <div className="prose prose-invert prose-slate max-w-none space-y-6 text-slate-300 leading-relaxed">
          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              1. Who we are
            </h2>
            <p>
              Fusen ("we", "us") provides a self-hosted and cloud
              application security platform. These Terms of Service
              govern your use of the Fusen trial, cloud, and
              self-hosted products.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              2. Trial accounts
            </h2>
            <p>
              Trial accounts are provided free of charge for evaluation
              purposes. Trial quotas are documented in your account
              dashboard and may be adjusted by us at any time. Data
              from expired trials is retained for the period specified
              in our Privacy Policy and then deleted.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              3. Acceptable use
            </h2>
            <p>
              You may only scan systems, code, and URLs you own or
              have explicit written permission to test. You are
              responsible for ensuring your use of the platform
              complies with all applicable laws in your jurisdiction.
            </p>
            <p>
              The following are prohibited:
            </p>
            <ul className="list-disc pl-6 space-y-1">
              <li>Scanning government, banking, or critical infrastructure systems</li>
              <li>Uploading malware, weaponised exploits, or content you don't own</li>
              <li>Attempting to bypass rate limits, quotas, or blocklists</li>
              <li>Reselling access without a commercial agreement</li>
              <li>Using the platform to harass, defame, or harm others</li>
            </ul>
            <p>
              We may suspend or terminate accounts that violate these
              terms without notice.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              4. Your content
            </h2>
            <p>
              You retain all ownership of code, URLs, and data you
              upload. You grant us a limited license to process your
              content solely to operate the service (running scans,
              generating reports, storing results).
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              5. No warranty
            </h2>
            <p>
              The platform is provided "as is" without warranty of
              any kind. Scan results are best-effort and may include
              false positives or miss vulnerabilities. You remain
              responsible for the security of your systems and code.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              6. Limitation of liability
            </h2>
            <p>
              To the maximum extent permitted by law, we are not
              liable for indirect, incidental, or consequential
              damages arising from your use of the platform.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              7. Termination
            </h2>
            <p>
              You may delete your account at any time from your
              Account settings page. We may terminate accounts that
              violate these terms.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              8. Contact
            </h2>
            <p>
              Questions: <a href="mailto:hello@fusensec.dev" className="text-sky-400 hover:underline">hello@fusensec.dev</a>
            </p>
          </section>
        </div>
      </main>
      <MarketingFooter />
    </div>
  );
}