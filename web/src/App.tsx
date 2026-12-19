import { Routes, Route, Navigate, useLocation } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import Layout from "./components/Layout";
import ProtectedRoute from "./components/ProtectedRoute";
import CookieConsent from "./components/CookieConsent";
import Landing from "./pages/Landing";
import Signup from "./pages/Signup";
import Login from "./pages/Login";
import VerifyEmail from "./pages/VerifyEmail";
import ForgotPassword from "./pages/ForgotPassword";
import ResetPassword from "./pages/ResetPassword";
import Dashboard from "./pages/Dashboard";
import Scans from "./pages/Scans";
import ScanSubmit from "./pages/ScanSubmit";
import ScanDetail from "./pages/ScanDetail";
import Account from "./pages/Account";
import Admin from "./pages/Admin";
import About from "./pages/About";
import SelfHosted from "./pages/SelfHosted";
import Privacy from "./pages/Privacy";
import Terms from "./pages/Terms";
import NotFound from "./pages/NotFound";
import Docs from "./pages/Docs";
import Findings from "./pages/Findings";
import Repositories from "./pages/Repositories";
import { api } from "./lib/api";
import { useAuth } from "./lib/auth";

// ---------------------------------------------------------------------
// MFA gate.
//
// When SCANNER_REQUIRE_MFA=true on the backend, users who haven't
// enabled MFA yet are redirected to /account until they do. When the
// setting is false (the default), this component is a pass-through.
// ---------------------------------------------------------------------
function RequireMFA({ children }: { children: React.ReactNode }) {
  const { user } = useAuth();
  const location = useLocation();

  const { data } = useQuery({
    queryKey: ["mfa-required"],
    queryFn: async () => {
      const r = await api.get("/auth/mfa/required");
      return r.data as { required: boolean };
    },
    enabled: !!user,
    staleTime: 30_000,
  });

  if (data?.required && location.pathname !== "/account") {
    return <Navigate to="/account" replace />;
  }
  return <>{children}</>;
}

export default function App() {
  return (
    <>
      <Routes>
        {/* Public marketing */}
        <Route path="/" element={<Landing />} />
        <Route path="/about" element={<About />} />
        <Route path="/self-hosted" element={<SelfHosted />} />
        <Route
          path="/deploy"
          element={<Navigate to="/self-hosted" replace />}
        />
        <Route
          path="/on-prem"
          element={<Navigate to="/self-hosted" replace />}
        />

        {/* Public auth */}
        <Route path="/signup" element={<Signup />} />
        <Route path="/login" element={<Login />} />
        <Route path="/verify-email" element={<VerifyEmail />} />
        <Route path="/forgot-password" element={<ForgotPassword />} />
        <Route path="/reset-password" element={<ResetPassword />} />

        {/* Public legal */}
        <Route path="/privacy" element={<Privacy />} />
        <Route path="/terms" element={<Terms />} />


        {/* Authenticated */}
        <Route element={<ProtectedRoute />}>
          <Route
            element={
              <RequireMFA>
                <Layout />
              </RequireMFA>
            }
          >
            <Route path="/dashboard" element={<Dashboard />} />
            <Route path="/scans" element={<Scans />} />
            <Route path="/scans/new" element={<ScanSubmit />} />
            <Route path="/scans/:id" element={<ScanDetail />} />
            <Route path="/account" element={<Account />} />
            <Route path="/docs" element={<Docs />} />
            <Route path="/findings" element={<Findings />} />
            <Route path="/repositories" element={<Repositories />} />

          </Route>
        </Route>


        {/* Admin only */}
        <Route element={<ProtectedRoute adminOnly />}>
          <Route element={<Layout />}>
            <Route path="/admin" element={<Admin />} />
          </Route>
        </Route>

        {/* Catch-all */}
        <Route path="*" element={<NotFound />} />
      </Routes>

      <CookieConsent />
    </>
  );
}