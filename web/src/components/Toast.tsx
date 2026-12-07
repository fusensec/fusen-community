import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";

type ToastKind = "success" | "error" | "info";
type Toast = { id: number; kind: ToastKind; message: string };

type Ctx = {
  push: (kind: ToastKind, message: string, ttlMs?: number) => void;
  success: (msg: string) => void;
  error: (msg: string) => void;
  info: (msg: string) => void;
};

const ToastCtx = createContext<Ctx | null>(null);

let nextId = 1;

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);

  const push = useCallback(
    (kind: ToastKind, message: string, ttlMs = 4000) => {
      const id = nextId++;
      setToasts((prev) => [...prev, { id, kind, message }]);
      if (ttlMs > 0) {
        setTimeout(() => {
          setToasts((prev) => prev.filter((t) => t.id !== id));
        }, ttlMs);
      }
    },
    [],
  );

  const value: Ctx = {
    push,
    success: (m) => push("success", m),
    error: (m) => push("error", m),
    info: (m) => push("info", m),
  };

  return (
    <ToastCtx.Provider value={value}>
      {children}
      <ToastViewport
        toasts={toasts}
        dismiss={(id) =>
          setToasts((prev) => prev.filter((t) => t.id !== id))
        }
      />
    </ToastCtx.Provider>
  );
}

function ToastViewport({
  toasts,
  dismiss,
}: {
  toasts: Toast[];
  dismiss: (id: number) => void;
}) {
  if (toasts.length === 0) return null;
  return (
    <div className="fixed bottom-6 right-6 z-50 flex flex-col gap-2 max-w-sm">
      {toasts.map((t) => (
        <ToastItem key={t.id} toast={t} onClose={() => dismiss(t.id)} />
      ))}
    </div>
  );
}

function ToastItem({ toast, onClose }: { toast: Toast; onClose: () => void }) {
  const [mounted, setMounted] = useState(false);
  useEffect(() => {
    const id = requestAnimationFrame(() => setMounted(true));
    return () => cancelAnimationFrame(id);
  }, []);

  const base =
    "rounded-md border px-4 py-3 text-sm shadow-lg transition-all duration-200 " +
    (mounted ? "opacity-100 translate-y-0" : "opacity-0 translate-y-2");

  const palette: Record<ToastKind, string> = {
    success: "bg-green-950 border-green-800 text-green-100",
    error: "bg-red-950 border-red-800 text-red-100",
    info: "bg-slate-800 border-slate-700 text-slate-100",
  };

  return (
    <div className={`${base} ${palette[toast.kind]}`}>
      <div className="flex items-start gap-3">
        <span className="flex-1 whitespace-pre-wrap break-words">
          {toast.message}
        </span>
        <button
          onClick={onClose}
          className="text-xs opacity-60 hover:opacity-100 shrink-0"
          aria-label="Dismiss"
        >
          ✕
        </button>
      </div>
    </div>
  );
}

export function useToast() {
  const ctx = useContext(ToastCtx);
  if (!ctx) throw new Error("useToast must be used inside ToastProvider");
  return ctx;
}
