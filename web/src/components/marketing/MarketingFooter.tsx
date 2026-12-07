import { Link } from "react-router-dom";
import { LogoFull } from "../Logo";

export default function MarketingFooter() {
  const year = new Date().getFullYear();

  return (
    <footer className="border-t border-slate-800/60 bg-slate-950">
      <div className="max-w-6xl mx-auto px-6 py-16">
        <div className="grid grid-cols-2 md:grid-cols-5 gap-8">
          <div className="col-span-2">
            <LogoFull />
            <p className="text-sm text-slate-400 mt-4 max-w-xs leading-relaxed">
              Application security testing that shows its work. SAST, DAST,
              SCA and secrets scanning with proof screenshots, honest
              severity and cross-engine correlation — with AI/LLM and
              post-quantum TLS coverage.
            </p>
          </div>

          <div>
            <h4 className="text-xs uppercase tracking-wider text-slate-500 font-semibold mb-4">
              Product
            </h4>
            <ul className="space-y-2 text-sm">
              <li>
                <a
                  href="/#features"
                  className="text-slate-400 hover:text-white"
                >
                  Features
                </a>
              </li>
              <li>
                <a
                  href="/#correlation"
                  className="text-slate-400 hover:text-white"
                >
                  Correlation
                </a>
              </li>
              <li>
                <Link
                  to="/deploy"
                  className="text-slate-400 hover:text-white"
                >
                  Deploy
                </Link>
              </li>
            </ul>
          </div>

          <div>
            <h4 className="text-xs uppercase tracking-wider text-slate-500 font-semibold mb-4">
              Learning
            </h4>
            <ul className="space-y-2 text-sm">
              <li>
                <a
                  href="/#how"
                  className="text-slate-400 hover:text-white"
                >
                  How it works
                </a>
              </li>
              <li>
                <Link
                  to="/about"
                  className="text-slate-400 hover:text-white"
                >
                  About
                </Link>
              </li>
            </ul>
          </div>

          <div>
            <h4 className="text-xs uppercase tracking-wider text-slate-500 font-semibold mb-4">
              Company
            </h4>
            <ul className="space-y-2 text-sm">
              <li>
                <Link
                  to="/about"
                  className="text-slate-400 hover:text-white"
                >
                  About
                </Link>
              </li>
              <li>
                <a
                  href="mailto:hello@fusensec.dev"
                  className="text-slate-400 hover:text-white"
                >
                  hello@fusensec.dev
                </a>
              </li>
            </ul>
          </div>
        </div>

        <div className="mt-12 pt-8 border-t border-slate-800/60 flex flex-col md:flex-row items-center justify-between gap-4">
          <p className="text-xs text-slate-500">
            © {year} Fusen. All rights reserved.
          </p>
          <div className="flex gap-6 text-xs text-slate-500">
            <Link to="/privacy" className="hover:text-slate-300">
              Privacy
            </Link>
            <Link to="/terms" className="hover:text-slate-300">
              Terms
            </Link>
          </div>
        </div>
      </div>
    </footer>
  );
}