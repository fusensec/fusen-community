import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { extractError, verifyEmail } from "../lib/api";

export default function VerifyEmail() {
  const [params] = useSearchParams();
  const token = params.get("token") || "";
  const [state, setState] = useState<"loading" | "ok" | "err">("loading");
  const [msg, setMsg] = useState("");

  useEffect(() => {
    if (!token) {
      setState("err");
      setMsg("Missing verification token.");
      return;
    }
    (async () => {
      try {
        await verifyEmail(token);
        setState("ok");
        setMsg("Email verified. You can now sign in.");
      } catch (e) {
        setState("err");
        setMsg(extractError(e));
      }
    })();
  }, [token]);

  return (
    <div className="min-h-screen flex items-center justify-center px-4">
      <div className="w-full max-w-md card text-center">
        <h1 className="text-xl font-bold text-white mb-3">Email verification</h1>
        {state === "loading" && (
          <p className="text-slate-400">Verifying your email...</p>
        )}
        {state === "ok" && (
          <div className="space-y-4">
            <p className="text-green-400">{msg}</p>
            <Link to="/login" className="btn-primary inline-block">Sign in</Link>
          </div>
        )}
        {state === "err" && (
          <div className="space-y-4">
            <p className="text-red-400">{msg}</p>
            <Link to="/login" className="btn-secondary inline-block">Back to sign in</Link>
          </div>
        )}
      </div>
    </div>
  );
}
