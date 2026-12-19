import { Link } from "react-router-dom";
import { LogoFull } from "../Logo";

export default function MarketingNav() {
  return (
    <nav className="sticky top-0 z-40 backdrop-blur-lg bg-slate-950/80 border-b border-slate-800/60">
      <div className="max-w-6xl mx-auto px-6 h-16 flex items-center justify-between">
        <Link to="/" className="hover:opacity-90 transition-opacity">
          <LogoFull />
        </Link>

        <div className="hidden md:flex items-center gap-6">
          <a
            href="/#features"
            className="text-sm text-slate-300 hover:text-white transition-colors"
          >
            Features
          </a>
          <a
            href="/#correlation"
            className="text-sm text-slate-300 hover:text-white transition-colors"
          >
            Why Fusen
          </a>
          <Link
            to="/self-hosted"
            className="text-sm text-slate-300 hover:text-white transition-colors"
          >
            Self-Hosted
          </Link>
          <Link
            to="/about"
            className="text-sm text-slate-300 hover:text-white transition-colors"
          >
            About
          </Link>
        </div>

        <div className="flex items-center gap-3">
          <Link
            to="/login"
            className="text-sm text-slate-300 hover:text-white transition-colors px-3 py-2"
          >
            Sign in
          </Link>
          <Link
            to="/signup"
            className="text-sm font-medium px-4 py-2 rounded-lg bg-gradient-to-b from-sky-400 to-sky-600 text-white shadow-lg shadow-sky-500/20 hover:from-sky-300 hover:to-sky-500 transition-all"
          >
            Get started
          </Link>
        </div>
      </div>
    </nav>
  );
}