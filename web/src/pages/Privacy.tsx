import MarketingNav from "../components/marketing/MarketingNav";
import MarketingFooter from "../components/marketing/MarketingFooter";

export default function Privacy() {
  return (
    <div className="min-h-screen bg-slate-950">
      <MarketingNav />
      <main className="max-w-3xl mx-auto px-6 py-20">
        <p className="text-sm font-semibold text-sky-400 uppercase tracking-wider mb-3">
          Legal
        </p>
        <h1 className="text-4xl font-bold text-white tracking-tight mb-2">
          Privacy Policy
        </h1>
        <p className="text-sm text-slate-500 mb-10">
          Last updated: October 6, 2026 · Version 1.0
        </p>

        <div className="prose prose-invert prose-slate max-w-none space-y-6 text-slate-300 leading-relaxed">
          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              1. What we collect
            </h2>
            <p>
              When you sign up and use Fusen, we collect:
            </p>
            <ul className="list-disc pl-6 space-y-1">
              <li><strong>Account information:</strong> your email, name, and company</li>
              <li><strong>Usage data:</strong> scans you create, findings generated, reports downloaded</li>
              <li><strong>Content you upload:</strong> source code archives, target URLs, feedback comments</li>
              <li><strong>Technical data:</strong> IP address and user agent for rate limiting and abuse prevention</li>
            </ul>
            <p>
              We do not use advertising trackers, third-party analytics,
              or fingerprinting scripts.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              2. Why we collect it
            </h2>
            <p>
              We process your data to:
            </p>
            <ul className="list-disc pl-6 space-y-1">
              <li>Operate your trial account and deliver scan results</li>
              <li>Send transactional emails (verification, password reset, trial survey)</li>
              <li>Enforce quotas and prevent abuse</li>
              <li>Improve the product based on aggregate usage patterns</li>
            </ul>
            <p>
              <strong>Legal basis (GDPR):</strong> contract performance
              (running your scans), legitimate interest (abuse
              prevention), and explicit consent (for the trial survey
              and marketing communication).
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              3. Who we share with
            </h2>
            <p>
              We use a small number of processors:
            </p>
            <ul className="list-disc pl-6 space-y-1">
              <li><strong>Email delivery:</strong> Brevo (transactional email)</li>
              <li><strong>AI triage:</strong> OpenRouter or your own LLM endpoint (only for findings that need enrichment; source code is not sent to the LLM in full)</li>
              <li><strong>Object storage:</strong> MinIO (bundled) or your own S3-compatible endpoint</li>
            </ul>
            <p>
              We do not sell or share your data with third parties for
              marketing.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              4. How long we keep it
            </h2>
            <p>
              Active trial data is kept for the duration of the trial.
              After the trial expires, data is retained for 30 days
              and then permanently deleted from both the database and
              object storage.
            </p>
            <p>
              You can delete your account at any time from Account
              settings, which removes all data immediately.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              5. Your rights
            </h2>
            <p>
              Under GDPR and similar laws you have the right to:
            </p>
            <ul className="list-disc pl-6 space-y-1">
              <li><strong>Access</strong> your data — use the export option in Account settings</li>
              <li><strong>Correct</strong> inaccurate data — edit it in Account settings</li>
              <li><strong>Delete</strong> your account and data — use the delete option in Account settings</li>
              <li><strong>Export</strong> your data in a portable format — the export produces a JSON file</li>
              <li><strong>Object</strong> to processing — contact us at the address below</li>
            </ul>
            <p>
              We respond to data rights requests within 30 days.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              6. Cookies
            </h2>
            <p>
              We use a single essential cookie for authentication
              (<code className="text-sky-300">access_token</code>).
              It's required to keep you signed in. We do not use
              tracking, advertising, or analytics cookies.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              7. Security
            </h2>
            <p>
              Passwords are hashed with bcrypt. All traffic uses
              HTTPS. We enforce business-email signup, breached-password
              checks against the Have I Been Pwned database, and
              rate limiting on authentication endpoints.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              8. Children
            </h2>
            <p>
              Fusen is not intended for users under 16. We do not
              knowingly collect data from children. If you believe a
              child has created an account, contact us and we will
              delete it.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              9. Changes
            </h2>
            <p>
              We may update this policy. When we make material
              changes, we'll bump the version number and require
              re-consent at next login.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-semibold text-white mb-3">
              10. Contact
            </h2>
            <p>
              Data protection inquiries: <a href="mailto:privacy@fusensec.dev" className="text-sky-400 hover:underline">privacy@fusensec.dev</a>
            </p>
          </section>
        </div>
      </main>
      <MarketingFooter />
    </div>
  );
}