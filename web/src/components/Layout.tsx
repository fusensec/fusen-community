import { useState } from "react";
import { Link, NavLink, Outlet, useNavigate } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { LogoFull } from "./Logo";
import SupportModal from "./SupportModal";
import VerifyEmailBanner from "./VerifyEmailBanner";

export default function Layout() {
  const { user, trial, logout } = useAuth();
  const nav = useNavigate();
  const [supportOpen, setSupportOpen] = useState(false);

  async function handleLogout() {
    await logout();
    nav("/login");
  }

  const navClass = ({ isActive }: { isActive: boolean }) =>
    `px-3 py-2 rounded-md text-sm font-medium ${
      isActive
        ? "bg-slate-800 text-white"
        : "text-slate-300 hover:bg-slate-800"
    }`;

  return (
    <div className="min-h-screen flex flex-col bg-slate-950">
      <header className="border-b border-slate-800 bg-slate-900">
        <div className="max-w-7xl mx-auto px-4 h-14 flex items-center justify-between">
          <Link to="/dashboard" className="flex items-center">
            <LogoFull size={30} />
          </Link>

          <nav className="flex items-center gap-1">
            <NavLink to="/dashboard" className={navClass}>
              Dashboard
            </NavLink>
            <NavLink to="/scans" className={navClass}>
              Scans
            </NavLink>
            <NavLink to="/scans/new" className={navClass}>
              New Scan
            </NavLink>
            {user?.is_admin && (
              <NavLink to="/admin" className={navClass}>
                Admin
              </NavLink>
            )}
          </nav>

          <div className="flex items-center gap-3">
            {trial && (
              <span className="text-xs text-slate-400 hidden md:inline">
                {trial.status} ·{" "}
                {trial.sast_scans_used +
                  trial.dast_scans_used +
                  trial.sca_scans_used +
                  trial.secrets_scans_used}{" "}
                scans
              </span>
            )}

            <button
              onClick={() => setSupportOpen(true)}
              className="btn-ghost text-xs"
            >
              Support
            </button>

            <NavLink
              to="/account"
              className={({ isActive }) =>
                `text-xs px-2 py-1 rounded ${
                  isActive
                    ? "text-white"
                    : "text-slate-300 hover:text-white"
                }`
              }
              title={user?.email}
            >
              {user?.email}
            </NavLink>

            <button
              onClick={handleLogout}
              className="btn-ghost text-xs"
            >
              Logout
            </button>
          </div>
        </div>
      </header>

      <VerifyEmailBanner />

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 py-8">
        <Outlet />
      </main>

      <footer className="border-t border-slate-800 py-4 text-center text-xs text-slate-500">
        Fusen · Cloud Trial
      </footer>

      <SupportModal
        open={supportOpen}
        onClose={() => setSupportOpen(false)}
      />
    </div>
  );
}